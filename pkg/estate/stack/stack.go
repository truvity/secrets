// Package stack is the Pulumi program that applies an estate's desired state
// (pkg/estate) through pkg/apply. It is apart from pkg/estate so that the
// derivation stays free of Pulumi: an estate's configuration loaders can build
// and review the state without linking the provider SDKs.
package stack

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/pki"
)

// The stack's outputs, under the names consumers read.
const (
	// OutputNamespaces lists the environment namespaces: its presence marks
	// the configuration deployed.
	OutputNamespaces = "namespaces"
	// OutputSSHUserCAs and OutputSSHHostCAs are each environment's SSH user
	// and host CA public keys, by environment.
	OutputSSHUserCAs = "sshUserCaPublicKeys"
	OutputSSHHostCAs = "sshHostCaPublicKeys"
)

type (
	// Options is what [Deploy] needs beside the desired state.
	Options struct {
		// Address, Login, BeforeApply and OIDCClientSecrets are pkg/apply's
		// (apply.Options).
		Address           string
		Login             apply.Login
		BeforeApply       func(context.Context) error
		OIDCClientSecrets map[string]pulumi.StringInput
		// Chains loads the committed, ceremony-signed certificates the
		// server imports.
		Chains estate.Chains
		// DomainCSROutputs names the output carrying each trust domain's
		// intermediate request, by trust domain: what the root ceremony
		// signs.
		DomainCSROutputs map[string]string
		// EnvironmentCSROutput names the output carrying every identity
		// environment CA's request of the first identity domain
		// (estate.PKI.IdentityDomains), by environment, whichever phase it
		// is in.
		EnvironmentCSROutput string
		// EnvironmentCSROutputs names the same output of each identity
		// domain, by its name: one output per domain, never shared with
		// another domain's or a trust domain's request output. The first
		// domain may be named here instead of in EnvironmentCSROutput; each
		// further one (estate.PKI.Identities) must be.
		EnvironmentCSROutputs map[string]string
		// Logger records each signed chain installed; nil is slog.Default.
		Logger *slog.Logger
		// Select is apply.Options.Select: this stack applies only part of
		// the estate (docs/decisions/0005). The outputs of what it does
		// not register -- a CA's request, an SSH CA's key -- are left out,
		// and an identity environment CA is bootstrapped only by the stack
		// that selects its mount. nil applies, and exports, everything.
		Select func(apply.Resource) bool
	}
)

// Deploy applies the desired state through pkg/apply -- every namespace below
// root, root's jobs and web UI door, the PKI -- under the names existing state
// holds (estate.Desired.LegacyResourceNames), and exports what consumers
// read: the namespaces, each environment's SSH CA keys, and the certificate
// requests the root ceremony signs.
//
// An identity environment CA that is not signed yet is bootstrapped beside
// the apply: its mount and the request of the key the server generates,
// under the name the apply adopts once it is signed. A pending domain
// intermediate (estate.PKI.PendingDomains) is bootstrapped the same way, in
// root, and its request is exported under the domain's request output.
func Deploy(c *pulumi.Context, desired *estate.Desired, opts Options) error {
	state, err := desired.Model()
	if err != nil {
		return err
	}

	in := desired.Inputs()
	rename := apply.RenameFrom(desired.LegacyResourceNames())

	// Two trust domains' requests under one output would hide one of them
	// from the ceremony.
	outputs := map[string]string{}

	for domain, output := range opts.DomainCSROutputs {
		if other, taken := outputs[output]; taken {
			first, second := min(domain, other), max(domain, other)

			return fmt.Errorf("stack: trust domains %s and %s share the request output %q", first, second, output)
		}

		outputs[output] = domain
	}

	// Which unsigned identity CAs this stack bootstraps, decided -- and a
	// split of one refused -- before anything is registered, with each
	// identity domain's request output.
	identities, err := identityRuns(in, opts, rename, outputs)
	if err != nil {
		return err
	}

	// Which pending domain intermediates this stack bootstraps, decided the
	// same way, before anything is registered.
	pendingDomains := map[string]bool{}

	for i := range desired.PKI.Pending {
		pending := &desired.PKI.Pending[i]

		if _, ok := opts.DomainCSROutputs[pending.TrustDomain]; !ok {
			return fmt.Errorf("stack: trust domain %s has no request output", pending.TrustDomain)
		}

		owned, err := selectsBootstrap(opts.Select, rename, pending.Namespace, pending.Mount, pending.KeyName, pending.Namespace != "")
		if err != nil {
			return err
		}

		pendingDomains[pending.TrustDomain] = owned != bootstrapNone
	}

	result, err := apply.Deploy(c, state, apply.Options{
		Address:           opts.Address,
		Login:             opts.Login,
		BeforeApply:       opts.BeforeApply,
		OIDCClientSecrets: opts.OIDCClientSecrets,
		SignedChain:       desired.SignedChain(c.Context(), opts.Logger, opts.Chains),
		Rename:            rename,
		Select:            opts.Select,
	})
	if err != nil {
		return err
	}

	c.Export(OutputNamespaces, pulumi.ToStringArray(result.Namespaces))
	c.Export(OutputSSHUserCAs, environmentKeys(result.SSHCAPublicKeys, in.Names.SSH.Mount))
	c.Export(OutputSSHHostCAs, environmentKeys(result.SSHHostCAPublicKeys, in.Names.SSH.HostMount))

	for i := range desired.PKI.Domains {
		domain := &desired.PKI.Domains[i]

		output, ok := opts.DomainCSROutputs[domain.TrustDomain]
		if !ok {
			return fmt.Errorf("stack: trust domain %s has no request output", domain.TrustDomain)
		}

		// Registered by another stack: its request is that stack's output.
		csr, registered := result.CertificateRequests[domain.IssuerName]
		if !registered && opts.Select != nil {
			continue
		}

		c.Export(output, csr)
	}

	for i := range desired.PKI.Pending {
		pending := &desired.PKI.Pending[i]
		if !pendingDomains[pending.TrustDomain] {
			continue
		}

		parts, _ := selectsBootstrap(opts.Select, rename, pending.Namespace, pending.Mount, pending.KeyName, pending.Namespace != "")

		csr, err := apply.BootstrapEnvironmentCA(c, result.Provider, apply.BootstrapEnvironmentCAOptions{
			Namespace:        pending.Namespace,
			LoginNamespace:   opts.Login.Namespace,
			MountExists:      parts == bootstrapRequest,
			RequestElsewhere: parts == bootstrapMount,
			Mount:            pending.Mount,
			DefaultLeaseTTL:  pending.LeaseTTL,
			MaxLeaseTTL:      pending.LeaseTTL,
			MountDescription: pending.MountDescription,
			KeyName:          pending.KeyName,
			CommonName:       pending.CommonName,
			Organization:     pending.Organization,
			KeyCurve:         pending.KeyCurve,
			Rename:           rename,
		})
		if err != nil {
			return err
		}

		if parts != bootstrapMount {
			c.Export(opts.DomainCSROutputs[pending.TrustDomain], csr)
		}
	}

	for i := range identities {
		if err := bootstrapIdentity(c, desired, &identities[i], result, opts, rename); err != nil {
			return err
		}
	}

	return nil
}

// identityRun is one identity domain's part of a run: the contract's
// domain, the output its requests go under, and which of its unsigned
// environment CAs this stack bootstraps.
type identityRun struct {
	identity   estate.IdentityDomain
	domain     *pki.URITrustDomain
	output     string
	bootstraps map[string]bool
}

// identityRuns decides each identity domain's request output and
// bootstraps before anything is registered. It refuses a further domain
// without an output, the first domain's output named twice and differently,
// and two domains -- identity or trust domains (taken) -- under one output.
func identityRuns(in *estate.Inputs, opts Options, rename func(string) string, taken map[string]string) ([]identityRun, error) {
	var runs []identityRun

	for i, identity := range in.PKI.IdentityDomains() {
		domain := in.PKI.Contract.URITrustDomain(identity.Name)
		if domain == nil || len(domain.Environments) == 0 {
			continue
		}

		output, named := opts.EnvironmentCSROutputs[identity.Name]

		switch {
		case i == 0 && !named:
			output = opts.EnvironmentCSROutput
		case i == 0 && opts.EnvironmentCSROutput != "" && opts.EnvironmentCSROutput != output:
			return nil, fmt.Errorf("stack: identity domain %s has two request outputs, %q and %q", identity.Name, opts.EnvironmentCSROutput, output)
		case i > 0 && output == "":
			return nil, fmt.Errorf("stack: identity domain %s has no request output (Options.EnvironmentCSROutputs)", identity.Name)
		}

		if other, clash := taken[output]; clash && output != "" {
			return nil, fmt.Errorf("stack: identity domain %s shares the request output %q with %s", identity.Name, output, other)
		}

		taken[output] = identity.Name

		run := identityRun{identity: identity, domain: domain, output: output, bootstraps: map[string]bool{}}

		for _, environment := range domain.Environments {
			if identity.Signed[environment] {
				continue
			}

			owned, err := selectsBootstrap(opts.Select, rename, environment, domain.IssuingMountPath(), domain.EnvironmentCAIssuerName(environment), false)
			if err != nil {
				return nil, err
			}

			run.bootstraps[environment] = owned == bootstrapBoth
		}

		runs = append(runs, run)
	}

	return runs, nil
}

// bootstrapIdentity bootstraps one identity domain's unsigned environment
// CAs this stack owns, and exports every environment's request under the
// domain's output: a signed CA's from the apply, an unsigned one's from its
// bootstrap.
func bootstrapIdentity(c *pulumi.Context, desired *estate.Desired, run *identityRun, result *apply.Result, opts Options, rename func(string) string) error {
	in := desired.Inputs()
	identity := run.domain

	// The identity domain's own root: with one root per party, the CA's
	// organization is the root that signs it.
	generation, err := in.PKI.Contract.TrustDomainRoot(identity.Name)
	if err != nil {
		return err
	}

	csrs := pulumi.StringMap{}

	for _, environment := range identity.Environments {
		if run.identity.Signed[environment] {
			csr, registered := result.CertificateRequests[identity.EnvironmentCAIssuerName(environment)]
			if registered || opts.Select == nil {
				csrs[environment] = csr
			}

			continue
		}

		if !run.bootstraps[environment] {
			continue
		}

		zone, err := desired.IdentityZone(identity.Name, environment)
		if err != nil {
			return err
		}

		csr, err := apply.BootstrapEnvironmentCA(c, result.Provider, apply.BootstrapEnvironmentCAOptions{
			Namespace:        environment,
			Mount:            identity.IssuingMountPath(),
			DefaultLeaseTTL:  identity.Role.Lifetimes.Default,
			MaxLeaseTTL:      identity.Role.Lifetimes.Maximum,
			MountDescription: strings.NewReplacer("{env}", environment, "{domain}", identity.Name).Replace(in.Text.IdentityBootstrap),
			KeyName:          identity.EnvironmentCAIssuerName(environment),
			CommonName:       zone + " " + identity.EnvironmentCA.CommonNameSuffix,
			Organization:     generation.Certificate.Subject.Organization,
			KeyCurve:         identity.EnvironmentCA.KeyCurve,
			Rename:           rename,
		})
		if err != nil {
			return err
		}

		csrs[environment] = csr
	}

	if len(csrs) > 0 || opts.Select == nil {
		c.Export(run.output, csrs)
	}

	return nil
}

// selectsBootstrap reports whether this stack bootstraps an unsigned CA --
// an identity environment CA in its environment's namespace, or a pending
// domain intermediate in root (namespace "") -- always without a selector;
// otherwise when it selects the CA's mount, and then its request too (the
// two are one unit). The names are the ones apply.Deploy gives the same
// objects once the CA is signed.
//
// In a party's namespace (vendor) the two are selected apart: the server
// owner's stack makes the mount, the party's own the key and request.
func selectsBootstrap(
	selects func(apply.Resource) bool, rename func(string) string, namespace, mount, keyName string, vendor bool,
) (bootstrapParts, error) {
	if selects == nil {
		return bootstrapBoth, nil
	}

	mountName := mount
	if namespace != "" {
		mountName = strings.ReplaceAll(namespace, "/", "-") + "-" + mount
	}

	mountResource := apply.Resource{Type: apply.TypeMount, Name: rename(mountName), Namespace: namespace}
	csrResource := apply.Resource{Type: apply.TypePKIIntermediateCertRequest, Name: rename(keyName + "-csr"), Namespace: namespace}

	mountOwned, csrOwned := selects(mountResource), selects(csrResource)

	switch {
	case mountOwned && csrOwned:
		return bootstrapBoth, nil
	case !mountOwned && !csrOwned:
		return bootstrapNone, nil
	case !vendor:
		// Anywhere but in a party's namespace the mount and its request
		// are one unit.
		return bootstrapNone, fmt.Errorf("stack: select: %s %s and %s are selected apart; a mount is applied with its CA, its issuers and its configuration",
			csrResource.Type, csrResource.Name, mountResource.Name)
	case mountOwned:
		// In a party's namespace the server owner makes the mount...
		return bootstrapMount, nil
	default:
		// ...and the party's own stack its key and request.
		return bootstrapRequest, nil
	}
}

// bootstrapParts is what a run registers of a pending domain's phase A.
type bootstrapParts int

const (
	bootstrapNone bootstrapParts = iota
	bootstrapBoth
	bootstrapMount
	bootstrapRequest
)

// environmentKeys is the environments' public keys of one SSH mount, by
// environment.
func environmentKeys(keys map[apply.MountRef]pulumi.StringOutput, mount string) pulumi.StringMap {
	out := pulumi.StringMap{}

	for ref, key := range keys {
		if ref.Namespace != "" && ref.Path == mount {
			out[ref.Namespace] = key
		}
	}

	return out
}

// OIDCClientSecret reads an OIDC client's secret from the Secret another
// system delivers, before the apply touches the server: a client not
// delivered yet stops a preview too. The client id is read back as a check
// that the Secret is the client the mounts name. The value never reaches a
// log or an error; mark it secret.
func OIDCClientSecret(ctx context.Context, kubectl apply.Kubectl, delivered apply.DeliveredSecret, client string) (string, error) {
	id, err := delivered.Key(ctx, kubectl, "client-id")
	if err != nil {
		return "", err
	}

	if id != client {
		return "", fmt.Errorf("secret %s/%s names client %q, want %q", delivered.Namespace, delivered.Name, id, client)
	}

	return delivered.Key(ctx, kubectl, "client-secret")
}
