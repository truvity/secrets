package pki

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/truvity/secrets/pkg/ceremony"
)

// A DNS domain intermediate signed by a party under its own root and imported
// by that party (ADR 0010, decisions 2 and 4). Two contracts declare the same
// domain: the party's own, under its authored root generation, where it is
// signed; and the server owner's, under that root trusted by digest
// ([DNSTrustDomain.ExternalRoot]), where it is verified and derived. Both
// hold the certificate to the same profile through [Contract.ImportSpec].

// ImportedIntermediate is what a run reads back from the server about a
// domain under an external root, before it derives anything: the issuer
// named after the domain intermediate, the mount's key of that name, and
// the request the run's own state holds for that key.
type ImportedIntermediate struct {
	// CertificatePEM is the issuer's certificate; empty when the mount holds
	// no issuer of that name (nothing imported yet).
	CertificatePEM string
	// Key is the mount's key of that name and the issuer's key_id.
	Key ceremony.MountKey
	// RequestPEM is the certificate request the run's own state holds for
	// the key: the one it exported for the party to sign.
	RequestPEM string
}

// ErrNotImported is [Contract.VerifyImported]'s answer for a mount that holds
// no issuer of the domain intermediate's name yet.
var ErrNotImported = errors.New("no intermediate is imported yet")

// ImportSpec is the profile an imported intermediate of the named DNS domain
// is held to, and the root it must chain to: under an external root
// ([DNSTrustDomain.ExternalRoot]), that root as pinned by digest
// ([Contract.TrustAnchors]' checks); under an authored generation (the
// party's own contract), its committed root certificate.
func (c *Contract) ImportSpec(name string) (ceremony.ImportSpec, *x509.Certificate, error) {
	domain := c.DNSTrustDomain(name)
	if domain == nil {
		return ceremony.ImportSpec{}, nil, fmt.Errorf("pki: no dns trust domain named %q", name)
	}

	lifetime, err := time.ParseDuration(domain.Lifetimes.DomainIntermediate)
	if err != nil {
		return ceremony.ImportSpec{}, nil, fmt.Errorf("pki: %s domainIntermediate lifetime: %w", name, err)
	}

	var (
		root     *x509.Certificate
		rootName string
	)

	if domain.HasExternalRoot() {
		root, err = c.externalRootCertificate(domain.ExternalRoot)
		rootName = domain.ExternalRoot
	} else {
		root, err = c.generationRootCertificate(domain.RootGeneration)
		rootName = domain.RootGeneration
	}

	if err != nil {
		return ceremony.ImportSpec{}, nil, err
	}

	var permitted []string
	if len(domain.DomainIntermediate.PermittedDNSDomains) != 0 {
		permitted = slices.Clone(domain.DomainIntermediate.PermittedDNSDomains)
	}

	return ceremony.ImportSpec{
		TrustDomain:         name,
		IssuerName:          domain.DomainIntermediate.Name,
		CommonName:          domain.DomainIntermediate.Subject.CommonName,
		Organization:        domain.DomainIntermediate.Subject.Organization,
		MaxPathLen:          domain.DomainIntermediate.MaxPathLen,
		PermittedDNSDomains: permitted,
		MaxLifetime:         lifetime,
		RootName:            rootName,
	}, root, nil
}

// VerifyImported is the server owner's check of a domain under an external
// root, before it derives anything (ADR 0010, decision 2): the certificate
// the mount holds chains to the pinned root and to nothing else; its key is
// the mount's own (the issuer's key_id is the key of that name, whose
// subject key identifier is the certificate's) and the request's; and its
// profile is the declared domain's, valid at the contract's clock
// ([Contract.WithClock]). A mount with no such issuer is [ErrNotImported].
// The domain is derived as imported only when this returns no error.
func (c *Contract) VerifyImported(name string, read ImportedIntermediate) (*ceremony.ImportPlan, error) {
	domain := c.DNSTrustDomain(name)
	if !domain.HasExternalRoot() {
		return nil, fmt.Errorf("pki: %s is no dns trust domain under an external root", name)
	}

	if read.CertificatePEM == "" {
		return nil, fmt.Errorf("pki: %s: %w", name, ErrNotImported)
	}

	spec, root, err := c.ImportSpec(name)
	if err != nil {
		return nil, err
	}

	plan, err := ceremony.PrepareImport(spec, root, []byte(read.CertificatePEM), c.now())
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}

	key := read.Key
	key.Imported = true

	if err := plan.CheckKey(key); err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}

	if read.RequestPEM == "" {
		return nil, fmt.Errorf("pki: %s: no certificate request is given to compare the imported certificate's key with", name)
	}

	if err := plan.CheckRequest([]byte(read.RequestPEM)); err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}

	return plan, nil
}

// externalRootCertificate is a trusted external root, held to its pinned
// digest and to the shape [Contract.TrustAnchors] holds it to.
func (c *Contract) externalRootCertificate(name string) (*x509.Certificate, error) {
	external := c.TrustedExternalRoot(name)
	if external == nil {
		return nil, fmt.Errorf("pki: %q is no migration.trustedExternal root", name)
	}

	anchor, err := c.loadExternalAnchor(*external, c.now())
	if err != nil {
		return nil, err
	}

	return parseAnchor(anchor)
}

// generationRootCertificate is an authored generation's committed root.
func (c *Contract) generationRootCertificate(id string) (*x509.Certificate, error) {
	generation := c.RootGeneration(id)
	if generation == nil {
		return nil, fmt.Errorf("pki: unknown root generation %q", id)
	}

	anchor, err := c.loadTrustAnchor(generation)
	if err != nil {
		return nil, err
	}

	return parseAnchor(anchor)
}

func parseAnchor(anchor *TrustAnchor) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(anchor.CertificatePEM))
	if block == nil {
		return nil, fmt.Errorf("pki: root %s is not PEM", anchor.GenerationID)
	}

	return x509.ParseCertificate(block.Bytes)
}
