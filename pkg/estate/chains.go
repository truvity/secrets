package estate

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/truvity/secrets/pkg/model"
)

type (
	// Chains loads signed certificates from where the ceremony committed
	// them. A loader re-proves each one against the contract before it
	// returns it: the apply imports what it is given.
	Chains interface {
		// DomainIntermediate is a trust domain's intermediate of a root
		// generation.
		DomainIntermediate(trustDomain, generationID string) (Chain, error)
		// EnvironmentCA is one environment's root-signed CA of the first
		// identity domain (PKI.IdentityDomains), for the environment's
		// value of its zone.
		EnvironmentCA(environment, zone, generationID string) (Chain, error)
	}

	// IdentityChains is a loader that tells identity domains apart: an
	// estate with more than one (PKI.Identities) needs it, and every
	// identity environment CA is then loaded through it, the first
	// domain's too.
	IdentityChains interface {
		// IdentityEnvironmentCA is one environment's root-signed CA under
		// the named URI trust domain, for the environment's value of its
		// zone.
		IdentityEnvironmentCA(trustDomain, environment, zone, generationID string) (Chain, error)
	}

	// Chain is one signed certificate as the ceremony committed it.
	Chain struct {
		// PEM is the certificate first, then its parents.
		PEM string
		// ArtifactPath and FingerprintSHA256 say which artifact it is.
		ArtifactPath      string
		FingerprintSHA256 string
	}
)

// PrivateZone is one environment's private zone.
func (d *Desired) PrivateZone(environment string) (string, error) {
	at := slices.IndexFunc(d.in.Clusters, func(c Cluster) bool { return c.Name == environment })
	if at < 0 || d.in.Clusters[at].PrivateZone == "" {
		return "", fmt.Errorf("estate: %s identity environment CA: no cluster inputs", environment)
	}

	return d.in.Clusters[at].PrivateZone, nil
}

// IdentityZone is one environment's value for {zone} in an identity domain
// (PKI.IdentityDomains): its private zone or its own entry in
// Cluster.Zones, as the domain's zone source says.
func (d *Desired) IdentityZone(trustDomain, environment string) (string, error) {
	for _, identity := range d.in.PKI.IdentityDomains() {
		if identity.Name != trustDomain {
			continue
		}

		at := slices.IndexFunc(d.in.Clusters, func(c Cluster) bool { return c.Name == environment })
		if at < 0 {
			return "", fmt.Errorf("estate: %s %s environment CA: no cluster inputs", environment, trustDomain)
		}

		return identityZone(&identity, &d.in.Clusters[at])
	}

	return "", fmt.Errorf("estate: %q is no identity domain of the estate", trustDomain)
}

// SignedChain is apply.Options.SignedChain for this state: the chain the
// server imports for each External issuer, from chains.
func (d *Desired) SignedChain(ctx context.Context, logger *slog.Logger, chains Chains) func(model.IssuerRef) (string, error) {
	if logger == nil {
		logger = slog.Default()
	}

	return func(ref model.IssuerRef) (string, error) { return d.signedChain(ctx, logger, chains, ref) }
}

// signedChain is the chain the server imports for one External issuer: THE
// COMMITTED ARTIFACT, NEVER A FRESH SIGNATURE. The root key signs once, in
// the ceremony; the loader re-proves the artifact against the contract
// before the server is touched, so a wrong or swapped file fails the
// preview, not the apply. Nothing here can sign.
func (d *Desired) signedChain(ctx context.Context, logger *slog.Logger, chains Chains, ref model.IssuerRef) (string, error) {
	if chains == nil {
		return "", fmt.Errorf("estate: %s is external and no chain loader is given", ref)
	}

	// Every chain is loaded under its OWN trust domain's root generation:
	// with one root per party, a domain's intermediate is never looked for
	// under another party's root.
	//
	// A domain intermediate is in root or in its party's own namespace
	// (DomainAuthority.Namespace); any other namespaced external issuer is
	// an environment's root-signed identity CA.
	at := slices.IndexFunc(d.PKI.Domains, func(domain DomainAuthority) bool {
		return domain.IssuerName == ref.Issuer && domain.Namespace == ref.Namespace
	})
	if at < 0 {
		if ref.Namespace != "" {
			return d.identityChain(ctx, logger, chains, ref)
		}

		return "", fmt.Errorf("estate: %s is no domain intermediate", ref)
	}

	domain := &d.PKI.Domains[at]

	generation, err := d.in.PKI.Contract.TrustDomainRoot(domain.TrustDomain)
	if err != nil {
		return "", fmt.Errorf("estate: %s domain intermediate: %w", domain.TrustDomain, err)
	}

	chain, err := chains.DomainIntermediate(domain.TrustDomain, generation.ID)
	if err != nil {
		return "", fmt.Errorf("%s domain intermediate: %w", domain.TrustDomain, err)
	}

	attributes := []any{
		slog.String("trust_domain", domain.TrustDomain), slog.String("mount", domain.Mount), slog.String("issuer", domain.IssuerName),
		slog.String("artifact", chain.ArtifactPath), slog.String("fingerprint_sha256", chain.FingerprintSHA256),
	}
	if domain.Namespace != "" {
		attributes = append(attributes, slog.String("namespace", domain.Namespace))
	}

	logger.InfoContext(ctx, "installing a signed domain intermediate", attributes...)

	return chain.PEM, nil
}

// identityChain is the chain of one environment's root-signed identity CA:
// the only external issuer in an environment's namespace. The identity
// domain is the one whose environment CA carries the reference's issuer
// name in that environment; issuer names are unique across the contract,
// so at most one does.
func (d *Desired) identityChain(ctx context.Context, logger *slog.Logger, chains Chains, ref model.IssuerRef) (string, error) {
	environment := ref.Namespace

	for i, identity := range d.in.PKI.IdentityDomains() {
		domain := d.in.PKI.Contract.URITrustDomain(identity.Name)
		if domain == nil || !domain.IsRootSigned(environment) || ref.Issuer != domain.EnvironmentCAIssuerName(environment) {
			continue
		}

		zone, err := d.IdentityZone(identity.Name, environment)
		if err != nil {
			return "", err
		}

		var chain Chain

		switch loader, ok := chains.(IdentityChains); {
		case ok:
			chain, err = loader.IdentityEnvironmentCA(identity.Name, environment, zone, domain.RootGeneration)
		case i == 0:
			chain, err = chains.EnvironmentCA(environment, zone, domain.RootGeneration)
		default:
			return "", fmt.Errorf("estate: %s: the chain loader cannot tell identity domains apart; implement estate.IdentityChains to load %s's", ref, identity.Name)
		}

		if err != nil {
			return "", fmt.Errorf("%s identity environment CA: %w", environment, err)
		}

		attributes := []any{
			slog.String("environment", environment), slog.String("issuer", ref.Issuer),
			slog.String("artifact", chain.ArtifactPath), slog.String("fingerprint_sha256", chain.FingerprintSHA256),
		}
		if i > 0 {
			attributes = append(attributes, slog.String("trust_domain", identity.Name))
		}

		logger.InfoContext(ctx, "installing a signed root-signed identity environment CA", attributes...)

		return chain.PEM, nil
	}

	return "", fmt.Errorf("estate: %s is no external issuer this state declares", ref)
}
