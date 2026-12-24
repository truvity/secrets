package ceremony

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha1" //nolint:gosec // RFC 5280 method 1 key identifier, compared, never trusted alone
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// An intermediate signed outside this repository and imported by the party
// that signed it (ADR 0010, decisions 2 and 4): the server owner never sees
// the template the party's root signed, only the certificate in the mount.
// So nothing here re-derives a template byte for byte, as
// [VerifySignedIntermediate] does for a committed artifact; the certificate
// is held to the PROFILE the declared domain allows -- its root, its key,
// its subject, path length, key usage, name constraints, algorithms and
// validity -- and to nothing the party could choose differently without
// widening it. The same checks serve the party before it writes the
// certificate (openbaoctl pki import-intermediate) and the server owner
// before it derives anything under it.

type (
	// ImportSpec is the profile of one domain intermediate that a party
	// signs under its own root and imports itself: what the declared domain
	// allows, never a template.
	ImportSpec struct {
		// TrustDomain names the domain, for messages.
		TrustDomain string
		// IssuerName is the issuer (and key) name in the domain's mount.
		IssuerName   string
		CommonName   string
		Organization string
		// MaxPathLen is the declared path length, exactly; it must be less
		// than the root's when the root bounds it.
		MaxPathLen int
		// PermittedDNSDomains are the declared name constraints: the
		// extension present, critical, exactly these entries and every IP
		// range excluded. Empty means no extension at all.
		PermittedDNSDomains []string
		// MaxLifetime bounds NotAfter - NotBefore: the domain's
		// lifetimes.domainIntermediate.
		MaxLifetime time.Duration
		// RootName names the root (a generation ID or a trustedExternal
		// name), for messages.
		RootName string
	}

	// ImportPlan is a certificate that passed [PrepareImport]: what the
	// party writes into the mount, and what both sides compare out of band.
	ImportPlan struct {
		Spec        ImportSpec
		Root        *x509.Certificate
		Certificate *x509.Certificate
		// ChainPEM is the certificate, then the root: what
		// `<mount>/intermediate/set-signed` takes.
		ChainPEM string
		// FingerprintSHA256 is the certificate's SHA-256 (DER), upper-case
		// hex; PublicKeySHA256 the SHA-256 of its SubjectPublicKeyInfo;
		// RootFingerprintSHA256 the root's SHA-256.
		FingerprintSHA256     string
		PublicKeySHA256       string
		RootFingerprintSHA256 string
		// Proof is one line per property proven.
		Proof []string
	}

	// MountKey is what a mount says about the key an imported certificate
	// must hold: `<mount>/key/<name>` (key_id, subject_key_id) and, once
	// imported, `<mount>/issuer/<name>` (key_id). Read from the server.
	MountKey struct {
		// KeyID is the key's id.
		KeyID string
		// Imported says the issuer named IssuerName exists; IssuerKeyID is
		// then the key_id it reports, empty for an issuer imported keyless.
		Imported    bool
		IssuerKeyID string
		// SubjectKeyID is the key's subject_key_id as OpenBAO prints it:
		// colon-separated hex of the SHA-1 of the public key's bits
		// (RFC 5280, 4.2.1.2, method 1).
		SubjectKeyID string
	}
)

// PrepareImport holds a certificate a party signed to the declared profile
// below root, at now. certificate is PEM: the intermediate, optionally
// followed by the root itself and nothing else, or an [IntermediateArtifact]
// (YAML) whose certificatePem is that. It needs no credential and writes
// nothing.
func PrepareImport(spec ImportSpec, root *x509.Certificate, certificate []byte, now time.Time) (*ImportPlan, error) {
	if spec.IssuerName == "" || spec.CommonName == "" || spec.MaxLifetime <= 0 || spec.MaxPathLen < 0 {
		return nil, fmt.Errorf("import %s: the spec needs an issuer name, a common name, a positive lifetime and a bounded path length", spec.TrustDomain)
	}

	if root == nil {
		return nil, fmt.Errorf("import %s: the root certificate is required", spec.TrustDomain)
	}

	intermediate, err := parseImportCertificate(certificate, root)
	if err != nil {
		return nil, fmt.Errorf("import %s: %w", spec.TrustDomain, err)
	}

	proof, err := verifyImport(spec, root, intermediate, now)
	if err != nil {
		return nil, fmt.Errorf("import %s: %w", spec.TrustDomain, err)
	}

	chain := pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: intermediate.Raw})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: root.Raw})...)

	return &ImportPlan{
		Spec:                  spec,
		Root:                  root,
		Certificate:           intermediate,
		ChainPEM:              string(chain),
		FingerprintSHA256:     fingerprint(intermediate.Raw),
		PublicKeySHA256:       fingerprint(intermediate.RawSubjectPublicKeyInfo),
		RootFingerprintSHA256: fingerprint(root.Raw),
		Proof:                 proof,
	}, nil
}

// CheckKey proves the certificate holds the mount's own key: the key's
// subject key identifier is the one its public key gives, and, once
// imported, the issuer's key_id is that key's. A certificate for another
// key -- or an issuer imported keyless -- is refused.
func (p *ImportPlan) CheckKey(key MountKey) error {
	if key.KeyID == "" {
		return fmt.Errorf("import %s: the mount holds no key named %s", p.Spec.TrustDomain, p.Spec.IssuerName)
	}

	want, err := subjectKeyID(p.Certificate.RawSubjectPublicKeyInfo)
	if err != nil {
		return fmt.Errorf("import %s: %w", p.Spec.TrustDomain, err)
	}

	got := strings.ToLower(strings.ReplaceAll(key.SubjectKeyID, ":", ""))
	if got != hex.EncodeToString(want) {
		return fmt.Errorf("import %s: the mount's key %s (subject key id %s) is not the certificate's key: it was signed for another key",
			p.Spec.TrustDomain, p.Spec.IssuerName, key.SubjectKeyID)
	}

	if key.Imported && key.IssuerKeyID != key.KeyID {
		held := key.IssuerKeyID
		if held == "" {
			held = "no key"
		}

		return fmt.Errorf("import %s: issuer %s holds %s, not the mount's key %s named %s",
			p.Spec.TrustDomain, p.Spec.IssuerName, held, key.KeyID, p.Spec.IssuerName)
	}

	return nil
}

// CheckRequest proves the certificate's public key is the request's: the
// one the mount generated and exported for the root to sign.
func (p *ImportPlan) CheckRequest(requestPEM []byte) error {
	request, err := parseRequest(requestPEM)
	if err != nil {
		return fmt.Errorf("import %s: certificate request: %w", p.Spec.TrustDomain, err)
	}

	if !bytes.Equal(request.RawSubjectPublicKeyInfo, p.Certificate.RawSubjectPublicKeyInfo) {
		return fmt.Errorf("import %s: the certificate's public key (SPKI SHA-256 %s) is not the request's (%s)",
			p.Spec.TrustDomain, p.PublicKeySHA256, fingerprint(request.RawSubjectPublicKeyInfo))
	}

	return nil
}

// Text is what an operator reads and compares with the other side.
func (p *ImportPlan) Text() string {
	var b strings.Builder

	fmt.Fprintf(&b, "%s imported intermediate %s\n", p.Spec.TrustDomain, p.Spec.IssuerName)
	fmt.Fprintf(&b, "  %-24s%s\n", "certificate sha256:", p.FingerprintSHA256)
	fmt.Fprintf(&b, "  %-24s%s\n", "public key (spki) sha256:", p.PublicKeySHA256)
	fmt.Fprintf(&b, "  %-24s%s (%s)\n", "root sha256:", p.RootFingerprintSHA256, p.Spec.RootName)
	b.WriteString("proven:\n")

	for _, statement := range p.Proof {
		fmt.Fprintf(&b, "  - %s\n", statement)
	}

	return b.String()
}

// parseImportCertificate reads the intermediate from PEM (optionally
// followed by the root itself, byte for byte) or from an intermediate
// artifact.
func parseImportCertificate(raw []byte, root *x509.Certificate) (*x509.Certificate, error) {
	if !bytes.Contains(raw, []byte("-----BEGIN")) || bytes.Contains(raw, []byte("certificatePem:")) {
		var artifact IntermediateArtifact
		if err := yaml.Unmarshal(raw, &artifact); err != nil || artifact.CertificatePEM == "" {
			return nil, errors.New("the certificate is neither PEM nor an intermediate artifact with a certificatePem")
		}

		raw = []byte(artifact.CertificatePEM)
	}

	var certificates []*x509.Certificate

	for rest := bytes.TrimSpace(raw); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil || block.Type != certificatePEMType {
			return nil, errors.New("the certificate must be PEM CERTIFICATE blocks and nothing else")
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}

		certificates = append(certificates, certificate)
	}

	switch {
	case len(certificates) == 1:
	case len(certificates) == 2 && bytes.Equal(certificates[1].Raw, root.Raw):
	case len(certificates) == 2:
		return nil, errors.New("the certificate after the intermediate is not the root: a chain ends at the root and holds nothing else")
	default:
		return nil, fmt.Errorf("expected the intermediate, optionally followed by its root; got %d certificates", len(certificates))
	}

	return certificates[0], nil
}

// verifyImport holds the certificate to the profile, one statement per
// property proven.
func verifyImport(spec ImportSpec, root, certificate *x509.Certificate, now time.Time) ([]string, error) {
	var proof []string

	prove := func(ok bool, statement, failure string) error {
		if !ok {
			return errors.New(failure)
		}

		proof = append(proof, statement)

		return nil
	}

	rootKey, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok || rootKey.Curve != elliptic.P384() || !root.IsCA || !bytes.Equal(root.RawSubject, root.RawIssuer) {
		return nil, errors.New("the root must be a self-signed ECDSA P-384 CA")
	}

	if err := certificate.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("the certificate is not signed by the root %s: %w", spec.RootName, err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)

	chains, err := certificate.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("the certificate does not chain to the root %s at %s: %w", spec.RootName, now.UTC().Format(time.RFC3339), err)
	}

	if err := prove(len(chains) == 1 && len(chains[0]) == 2 && chains[0][1].Equal(root),
		"chains to the root "+spec.RootName+" (SHA-256 "+fingerprint(root.Raw)+") and to nothing else",
		"the chain to the root is not exactly intermediate -> root"); err != nil {
		return nil, err
	}

	key, isECDSA := certificate.PublicKey.(*ecdsa.PublicKey)

	rootBounded := root.MaxPathLen > 0 || root.MaxPathLenZero
	lifetime := certificate.NotAfter.Sub(certificate.NotBefore)

	checks := []struct {
		ok                 bool
		statement, failure string
	}{
		{isECDSA && key.Curve == elliptic.P384() && certificate.SignatureAlgorithm == x509.ECDSAWithSHA384,
			"algorithms are ECDSA P-384 with SHA-384", "the certificate must be an ECDSA P-384 key signed with ECDSA SHA-384"},
		{isECDSA && !key.Equal(root.PublicKey),
			"its key is not the root's", "the certificate carries the root's own key"},
		{bytes.Equal(certificate.RawIssuer, root.RawSubject) && (len(root.SubjectKeyId) == 0 || bytes.Equal(certificate.AuthorityKeyId, root.SubjectKeyId)),
			"issuer and authority key id name the root", "the issuer or authority key id does not name the root"},
		{sameSubject(certificate.Subject, subject(spec.CommonName, spec.Organization)),
			"subject is the declared " + subject(spec.CommonName, spec.Organization).String(),
			fmt.Sprintf("subject %q is not the declared %q", certificate.Subject.String(), subject(spec.CommonName, spec.Organization).String())},
		{certificate.IsCA && certificate.BasicConstraintsValid && certificate.MaxPathLen == spec.MaxPathLen &&
			certificate.MaxPathLenZero == (spec.MaxPathLen == 0) && (!rootBounded || spec.MaxPathLen < root.MaxPathLen),
			fmt.Sprintf("CA:TRUE with the declared pathlen %d, below the root's", spec.MaxPathLen),
			fmt.Sprintf("path length %d is not the declared %d below the root's %d", certificate.MaxPathLen, spec.MaxPathLen, root.MaxPathLen)},
		{certificate.KeyUsage == x509.KeyUsageCertSign|x509.KeyUsageCRLSign && len(certificate.ExtKeyUsage) == 0 && len(certificate.UnknownExtKeyUsage) == 0,
			"key usage is exactly certSign and crlSign", "key usage must be exactly certificate signing and CRL signing"},
		{len(certificate.DNSNames)+len(certificate.EmailAddresses)+len(certificate.IPAddresses)+len(certificate.URIs) == 0,
			"no subject alternative name", "the certificate carries a subject alternative name"},
		{!certificate.NotBefore.Before(root.NotBefore) && !certificate.NotAfter.After(root.NotAfter),
			"validity " + certificate.NotBefore.UTC().Format(time.RFC3339) + " to " + certificate.NotAfter.UTC().Format(time.RFC3339) + " is inside the root's",
			"validity " + certificate.NotBefore.UTC().Format(time.RFC3339) + " to " + certificate.NotAfter.UTC().Format(time.RFC3339) + " is not inside the root's " +
				root.NotBefore.UTC().Format(time.RFC3339) + " to " + root.NotAfter.UTC().Format(time.RFC3339)},
		{lifetime > 0 && lifetime <= spec.MaxLifetime,
			"lifetime " + lifetime.String() + " is within the declared " + spec.MaxLifetime.String(),
			"lifetime " + lifetime.String() + " is longer than the declared " + spec.MaxLifetime.String()},
		{!now.Before(certificate.NotBefore) && !now.After(certificate.NotAfter),
			"valid now", "the certificate is not valid at " + now.UTC().Format(time.RFC3339)},
	}

	for _, check := range checks {
		if err := prove(check.ok, check.statement, check.failure); err != nil {
			return nil, err
		}
	}

	if err := prove(importConstraintsMatch(spec, certificate), importConstraintsStatement(spec),
		"the name constraints are not the declared "+importConstraintsStatement(spec)); err != nil {
		return nil, err
	}

	return proof, nil
}

// importConstraintsMatch: none declared, none carried; declared, the
// extension is critical, permits exactly the declared DNS entries (in any
// order), excludes every IP range and nothing else.
func importConstraintsMatch(spec ImportSpec, certificate *x509.Certificate) bool {
	hasExtension := slices.ContainsFunc(certificate.Extensions, func(extension pkix.Extension) bool {
		return extension.Id.Equal(oidNameConstraints)
	})

	if len(spec.PermittedDNSDomains) == 0 {
		return !hasExtension
	}

	permitted := slices.Clone(certificate.PermittedDNSDomains)
	declared := slices.Clone(spec.PermittedDNSDomains)

	slices.Sort(permitted)
	slices.Sort(declared)

	excluded := ipRangeStrings(certificate.ExcludedIPRanges)
	slices.Sort(excluded)

	want := ipRangeStrings(mustIPRanges(allIPv4, allIPv6))
	slices.Sort(want)

	return hasExtension && certificate.PermittedDNSDomainsCritical &&
		reflect.DeepEqual(permitted, declared) && reflect.DeepEqual(excluded, want) &&
		len(certificate.ExcludedDNSDomains)+len(certificate.PermittedIPRanges)+len(certificate.PermittedEmailAddresses)+
			len(certificate.ExcludedEmailAddresses)+len(certificate.PermittedURIDomains)+len(certificate.ExcludedURIDomains) == 0
}

func importConstraintsStatement(spec ImportSpec) string {
	if len(spec.PermittedDNSDomains) == 0 {
		return "no name-constraints extension"
	}

	return "critical name constraints permit DNS " + strings.Join(spec.PermittedDNSDomains, ", ") + " and exclude every IP range"
}

// subjectKeyID is RFC 5280's method 1: the SHA-1 of the subjectPublicKey
// BIT STRING's bytes, the identifier OpenBAO reports for a key.
func subjectKeyID(spki []byte) ([]byte, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		return nil, fmt.Errorf("parse the certificate's public key: %w", err)
	}

	digest := sha1.Sum(info.PublicKey.Bytes) //nolint:gosec // RFC 5280 method 1

	return digest[:], nil
}

// PEMCertificate parses exactly one PEM CERTIFICATE block.
func PEMCertificate(raw []byte) (*x509.Certificate, error) {
	return decodeSingleCertificate(raw)
}

// FingerprintSHA256 is the SHA-256 of DER, upper-case hex.
func FingerprintSHA256(der []byte) string { return fingerprint(der) }

func fingerprint(der []byte) string {
	digest := sha256.Sum256(der)

	return strings.ToUpper(hex.EncodeToString(digest[:]))
}
