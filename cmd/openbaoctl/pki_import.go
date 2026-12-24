package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/ceremony"
	"github.com/truvity/secrets/pkg/pki"
)

const (
	flagAddress         = "address"
	flagServerNamespace = "server-namespace"
	flagVerifyOnly      = "verify-only"
	flagCACert          = "ca-cert"
)

type (
	importIntermediateOptions struct {
		contract        string
		artifacts       string
		trustDomain     string
		certificate     string
		address         string
		caCert          string
		serverNamespace string
		verifyOnly      bool
		// token is the OpenBAO CLI's, from the environment; never a flag.
		token string
		now   func() time.Time
	}
)

// firstEnv is the first of the variables that is set: the OpenBAO CLI's
// own name, then the one it still reads for compatibility.
func firstEnv(names ...string) string {
	for _, name := range names {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}

	return ""
}

func pkiImportIntermediateCommand() *cli.Command {
	return &cli.Command{
		Name:  "import-intermediate",
		Usage: "import a domain intermediate your own root signed into this domain's mount on another party's server",
		Description: "For a domain another server declares under your root (its contract's externalRoot, ADR 0010):\n" +
			"loads YOUR contract, finds the domain under your committed root, and holds --certificate (PEM, or the\n" +
			"intermediate artifact sign-intermediate committed) to its profile: it chains to your root and to\n" +
			"nothing else, ECDSA P-384 with SHA-384, the declared subject, path length, key usage and critical\n" +
			"name constraints, a validity inside the root's and no longer than lifetimes.domainIntermediate.\n" +
			"Then it reads the mount's key named after the intermediate and refuses a certificate for another\n" +
			"key, BEFORE it writes anything; writes <mount>/intermediate/set-signed with the certificate and\n" +
			"your root; and names the issuer. Nothing else: no default issuer, no configuration, no issuing CA\n" +
			"-- the server owner's next run verifies it and derives the rest. Run again with the same\n" +
			"certificate it writes nothing; a different certificate under an existing issuer is refused.\n\n" +
			"The token is the OpenBAO CLI's, from BAO_TOKEN (or VAULT_TOKEN): your own login to your own\n" +
			"namespace. A token of the root namespace is refused. --address defaults to BAO_ADDR (or\n" +
			"VAULT_ADDR), --ca-cert to BAO_CACERT (or VAULT_CACERT), --server-namespace to the domain's\n" +
			"namespace. --verify-only reads and prints, and writes nothing; without an address it checks\n" +
			"the certificate offline only.\n\n" +
			"It prints the certificate's SHA-256, its public key's (SPKI) SHA-256 and the root's: compare\n" +
			"them with the server owner through a channel of your own.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: flagContract, Usage: "your private-PKI contract file (docs/pki.md)", Required: true},
			&cli.StringFlag{Name: flagArtifacts, Usage: "override --" + flagContract + "'s own artifact directory"},
			&cli.StringFlag{Name: flagTrustDomain, Usage: "the dns trust domain", Required: true},
			&cli.StringFlag{Name: flagCertificate, Usage: "the signed intermediate: PEM, or its intermediate artifact", Required: true},
			&cli.StringFlag{Name: flagAddress, Usage: "the server's URL (default: BAO_ADDR, then VAULT_ADDR)"},
			&cli.StringFlag{Name: flagCACert, Usage: "PEM bundle the server's certificate is verified against (default: BAO_CACERT, then VAULT_CACERT)"},
			&cli.StringFlag{Name: flagServerNamespace, Usage: "the server namespace the domain's mount is in (default: the domain's namespace)"},
			&cli.BoolFlag{Name: flagVerifyOnly, Usage: "check and print, write nothing"},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return runImportIntermediate(ctx, os.Stdout, importIntermediateOptions{
				contract:        cmd.String(flagContract),
				artifacts:       cmd.String(flagArtifacts),
				trustDomain:     cmd.String(flagTrustDomain),
				certificate:     cmd.String(flagCertificate),
				address:         firstNonEmpty(cmd.String(flagAddress), firstEnv("BAO_ADDR", "VAULT_ADDR")),
				caCert:          firstNonEmpty(cmd.String(flagCACert), firstEnv("BAO_CACERT", "VAULT_CACERT")),
				serverNamespace: cmd.String(flagServerNamespace),
				verifyOnly:      cmd.Bool(flagVerifyOnly),
				token:           firstEnv("BAO_TOKEN", "VAULT_TOKEN"),
				now:             time.Now,
			})
		},
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}

func runImportIntermediate(ctx context.Context, out io.Writer, options importIntermediateOptions) error {
	contract, err := pki.Load(options.contract)
	if err != nil {
		return err
	}

	if options.artifacts != "" {
		contract.ArtifactDir = options.artifacts
	}

	now := options.now
	if now == nil {
		now = time.Now
	}

	contract = contract.WithClock(now)

	domain := contract.DNSTrustDomain(options.trustDomain)
	if domain == nil {
		return fmt.Errorf("--%s %q names no dns trust domain of %s", flagTrustDomain, options.trustDomain, options.contract)
	}

	spec, root, err := contract.ImportSpec(domain.Name)
	if err != nil {
		return err
	}

	raw, err := os.ReadFile(options.certificate)
	if err != nil {
		return fmt.Errorf("read --%s: %w", flagCertificate, err)
	}

	plan, err := ceremony.PrepareImport(spec, root, raw, now())
	if err != nil {
		return err
	}

	namespace := options.serverNamespace
	if namespace == "" {
		namespace = domain.Namespace
	}

	namespace = strings.Trim(namespace, "/")

	text := plan.Text()

	if options.address == "" {
		if !options.verifyOnly {
			return fmt.Errorf("--%s (or BAO_ADDR) is required to import; --%s alone checks the certificate offline", flagAddress, flagVerifyOnly)
		}

		_, err = io.WriteString(out, text+"\nthe server was not read (no --"+flagAddress+"); nothing was written\n")

		return err
	}

	if namespace == "" {
		return fmt.Errorf("the domain %s has no namespace and no --%s is given: a party imports into its own namespace, never root", domain.Name, flagServerNamespace)
	}

	if options.token == "" {
		return fmt.Errorf("no token: set BAO_TOKEN (or VAULT_TOKEN) to your login to namespace %s", namespace)
	}

	server, err := apply.NewServer(options.address, options.token, options.caCert)
	if err != nil {
		return err
	}

	inRoot, err := server.TokenInRoot(ctx, namespace)
	if err != nil {
		return err
	}

	if inRoot {
		return fmt.Errorf("the token belongs to the root namespace: import with your own login to namespace %s", namespace)
	}

	result, err := apply.ImportIntermediate(ctx, server, namespace, domain.DomainMountPath(), plan, options.verifyOnly)
	if err != nil {
		return err
	}

	where := namespace + "/" + domain.DomainMountPath()

	switch {
	case result.Written:
		text += fmt.Sprintf("\nimported into %s as issuer %s (%s); nothing else was written\n", where, spec.IssuerName, result.IssuerID)
	case options.verifyOnly:
		text += fmt.Sprintf("\n%s holds the key of this certificate; nothing was written (--%s)\n", where, flagVerifyOnly)
	default:
		text += fmt.Sprintf("\n%s already holds this certificate as issuer %s; nothing was written\n", where, spec.IssuerName)
	}

	_, err = io.WriteString(out, text)

	return err
}
