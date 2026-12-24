package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // OpenBAO's subject key id, as it reports it
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/truvity/secrets/pkg/ceremony"
)

const (
	importedRoot = "vendor-a-root-2026-12"
	importedFile = "external/vendor-a.pem"

	deriveImportedPendingGolden  = "testdata/derive-imported-pending.yaml"
	deriveImportedVerifiedGolden = "testdata/derive-imported-verified.yaml"
)

var importedClock = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// partyRoot is another party's root: what it signs the vendor-a
// intermediate with, in its own repository.
type partyRoot struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pem         []byte
}

func newPartyRoot(t *testing.T) partyRoot {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Vendor A Root 2026-12", Organization: []string{"Vendor A"}},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2046, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            3,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return partyRoot{certificate: certificate, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// sign is the party's ceremony: the declared vendor-a profile for key.
func (r partyRoot) sign(t *testing.T, key *ecdsa.PublicKey, mutate func(*x509.Certificate)) string {
	t.Helper()

	notBefore := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber:                big.NewInt(2),
		Subject:                     pkix.Name{CommonName: "vendor-a.example Intermediate CA", Organization: []string{"Example Org"}},
		NotBefore:                   notBefore,
		NotAfter:                    notBefore.Add(87600 * time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  2,
		SignatureAlgorithm:          x509.ECDSAWithSHA384,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"vendor-a.example"},
		ExcludedIPRanges:            []*net.IPNet{{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}},
	}

	if mutate != nil {
		mutate(template)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, r.certificate, key, r.key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// withExternalDomain is the estate contract with vendor-a in a party
// namespace, declared under another party's root trusted by digest.
func withExternalDomain(t *testing.T, root partyRoot) *Contract {
	t.Helper()

	contract := withVendorDomain(t)
	domain := contract.DNSTrustDomain("vendor-a")
	domain.Namespace = "vendor-a"
	domain.RootGeneration = ""
	domain.ExternalRoot = importedRoot

	digest := sha256.Sum256(root.certificate.Raw)
	contract.Migration.TrustedExternal = []TrustedExternal{{Name: importedRoot, Certificate: importedFile, SHA256: hex.EncodeToString(digest[:])}}

	require.NoError(t, contract.Validate(), "the contract with a domain under an external root")

	return contract.WithFS(fstest.MapFS{"pki-roots/" + importedFile: {Data: root.pem}}, "testdata").WithClock(func() time.Time { return importedClock })
}

// mountKey is what OpenBAO reports for a key it holds.
func mountKey(t *testing.T, key *ecdsa.PublicKey, id string) ceremony.MountKey {
	t.Helper()

	spki, err := x509.MarshalPKIXPublicKey(key)
	require.NoError(t, err)

	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	_, err = asn1.Unmarshal(spki, &info)
	require.NoError(t, err)

	digest := sha1.Sum(info.PublicKey.Bytes) //nolint:gosec // as OpenBAO computes it

	parts := make([]string, len(digest))
	for i, b := range digest {
		parts[i] = hex.EncodeToString([]byte{b})
	}

	return ceremony.MountKey{KeyID: id, IssuerKeyID: id, SubjectKeyID: strings.Join(parts, ":")}
}

func request(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "vendor-a.example Intermediate CA", Organization: []string{"Example Org"}},
	}, key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	return key
}

// A domain under an external root names one, of migration.trustedExternal,
// instead of a root generation, and lives in a namespace of its own.
func TestAnExternalRootDomainIsRefusedWhen(t *testing.T) {
	root := newPartyRoot(t)

	for name, tc := range map[string]struct {
		mutate func(*Contract)
		want   string
	}{
		"it has no namespace": {func(c *Contract) { c.DNSTrustDomain("vendor-a").Namespace = "" },
			"trustDomains.dns[vendor-a].externalRoot needs a namespace"},
		"it names an unknown root": {func(c *Contract) { c.DNSTrustDomain("vendor-a").ExternalRoot = "vendor-c-root" },
			`trustDomains.dns[vendor-a].externalRoot "vendor-c-root" is no migration.trustedExternal root`},
		"it names an authored generation": {func(c *Contract) { c.DNSTrustDomain("vendor-a").ExternalRoot = "example-root-2026-09" },
			`externalRoot "example-root-2026-09" is an authored root generation: declare the domain under it with rootGeneration`},
		"it names a root generation too": {func(c *Contract) { c.DNSTrustDomain("vendor-a").RootGeneration = "example-root-2026-09" },
			`trustDomains.dns[vendor-a] sets both rootGeneration "example-root-2026-09" and externalRoot`},
		"its intermediate leaves no level for an issuing CA": {func(c *Contract) { c.DNSTrustDomain("vendor-a").DomainIntermediate.MaxPathLen = 0 },
			"maxPathLen must be 1 or more"},
	} {
		t.Run(name, func(t *testing.T) {
			contract := withExternalDomain(t, root)
			tc.mutate(contract)
			wantValidateError(t, contract, tc.want)
		})
	}
}

// Whether it is pending is read from the server, never listed; and only a
// domain under an external root is ever imported.
func TestImportedDomainsOptionsAreRefused(t *testing.T) {
	contract := withExternalDomain(t, newPartyRoot(t))

	wantDeriveError(t, contract, vendorEnvironments(), DeriveOptions{PendingDomains: []string{"vendor-a"}},
		"pending domain vendor-a is under the external root vendor-a-root-2026-12")
	wantDeriveError(t, contract, vendorEnvironments(), DeriveOptions{ImportedDomains: []string{"private"}},
		`imported domain "private" is no dns trust domain under an external root`)
	wantDeriveError(t, contract, vendorEnvironments(), DeriveOptions{ImportedDomains: []string{"vendor-a", "vendor-a"}},
		`imported domain "vendor-a" is named twice`)
}

// Unverified, the domain is pending: its mount, key and request alone, in
// its namespace, and nothing in any environment. Verified, it derives in
// full, its intermediate an imported issuer with no artifact, and its
// issuing CAs signed by it inside OpenBAO.
func TestAnExternalRootDomainIsPendingUntilVerified(t *testing.T) {
	contract := withExternalDomain(t, newPartyRoot(t))

	pending, err := contract.DeriveWith(vendorEnvironments(), DeriveOptions{})
	require.NoError(t, err)
	require.Len(t, pending.Pending, 1)
	assert.Equal(t, "vendor-a", pending.Pending[0].Domain)
	assert.Equal(t, "vendor-a", pending.Pending[0].Namespace)
	assert.NotContains(t, issuingByKey(pending), issuingKey{"dev", "vendor-a"})

	verified, err := contract.DeriveWith(vendorEnvironments(), DeriveOptions{ImportedDomains: []string{"vendor-a"}})
	require.NoError(t, err)
	assert.Empty(t, verified.Pending)

	mounts := verified.DomainMounts("vendor-a")
	require.Len(t, mounts, 1)
	require.Len(t, mounts[0].Issuers, 1)
	assert.True(t, mounts[0].Issuers[0].Imported)
	assert.False(t, mounts[0].Issuers[0].External)
	require.NoError(t, mounts[0].Issuers[0].Validate())

	issuing := issuingByKey(verified)[issuingKey{"dev", "vendor-a"}]
	assert.Equal(t, "Example Org", issuing.Organization, "its intermediate's organization")
	assert.Equal(t, "example-vendor-a-2026-09", issuing.SignedBy.Issuer)
	assert.Equal(t, "vendor-a/dev", issuing.NamespacePath())

	// The domain is the same, pending or verified, to everything else.
	assert.Equal(t, len(pending.Domains)+1, len(verified.Domains))
}

func TestDeriveImportedGoldens(t *testing.T) {
	root := newPartyRoot(t)

	for golden, options := range map[string]DeriveOptions{
		deriveImportedPendingGolden:  {},
		deriveImportedVerifiedGolden: {ImportedDomains: []string{"vendor-a"}},
	} {
		t.Run(golden, func(t *testing.T) {
			derivation, err := withExternalDomain(t, root).DeriveWith(vendorEnvironments(), options)
			require.NoError(t, err)

			var domains, issuing []Authority

			for _, authority := range derivation.Domains {
				if authority.Namespace == "vendor-a" {
					domains = append(domains, authority)
				}
			}

			for _, authority := range derivation.Issuing {
				if authority.Namespace == "vendor-a" {
					issuing = append(issuing, authority)
				}
			}

			got := map[string]any{
				"domains": domains,
				"pending": derivation.Pending,
				"issuing": issuing,
				"party":   derivation.DomainMounts("vendor-a"),
			}

			for _, environment := range []string{"dev", "prod"} {
				mounts, err := derivation.EnvironmentMounts("vendor-a/" + environment)
				require.NoError(t, err)

				got["vendor-a/"+environment] = mounts
			}

			var out bytes.Buffer

			encoder := yaml.NewEncoder(&out)
			encoder.SetIndent(2)
			require.NoError(t, encoder.Encode(got))

			if os.Getenv("UPDATE_GOLDEN") != "" {
				require.NoError(t, os.WriteFile(golden, out.Bytes(), 0o644))

				return
			}

			want, err := os.ReadFile(golden)
			require.NoError(t, err, "read golden (UPDATE_GOLDEN=1 writes it)")
			assert.Equal(t, string(want), out.String(), "derivation differs from %s; review the change and rerun with UPDATE_GOLDEN=1", golden)
		})
	}
}

// What the server owner's run checks before it derives the domain: one
// refusal per property.
func TestVerifyImported(t *testing.T) {
	root := newPartyRoot(t)
	contract := withExternalDomain(t, root)
	key := newKey(t)
	good := root.sign(t, &key.PublicKey, nil)
	held := mountKey(t, &key.PublicKey, "k1")

	plan, err := contract.VerifyImported("vendor-a", ImportedIntermediate{CertificatePEM: good, Key: held, RequestPEM: request(t, key)})
	require.NoError(t, err)

	digest := sha256.Sum256(root.certificate.Raw)
	assert.Equal(t, strings.ToUpper(hex.EncodeToString(digest[:])), plan.RootFingerprintSHA256)

	other := newKey(t)
	otherRoot := newPartyRoot(t)

	for name, tc := range map[string]struct {
		read ImportedIntermediate
		want string
	}{
		"nothing imported yet": {ImportedIntermediate{Key: mountKey(t, &key.PublicKey, "k1"), RequestPEM: request(t, key)}, "no intermediate is imported yet"},
		"a certificate for another key": {ImportedIntermediate{CertificatePEM: root.sign(t, &other.PublicKey, nil), Key: mountKey(t, &key.PublicKey, "k1"),
			RequestPEM: request(t, key)}, "is not the certificate's key"},
		"an issuer imported keyless": {ImportedIntermediate{CertificatePEM: good, Key: ceremony.MountKey{KeyID: "k1", SubjectKeyID: held.SubjectKeyID},
			RequestPEM: request(t, key)}, "holds no key"},
		"a request for another key": {ImportedIntermediate{CertificatePEM: good, Key: mountKey(t, &key.PublicKey, "k1"), RequestPEM: request(t, other)},
			"is not the request's"},
		"no request": {ImportedIntermediate{CertificatePEM: good, Key: mountKey(t, &key.PublicKey, "k1")}, "no certificate request"},
		"a certificate from another root": {ImportedIntermediate{CertificatePEM: otherRoot.sign(t, &key.PublicKey, nil), Key: mountKey(t, &key.PublicKey, "k1"),
			RequestPEM: request(t, key)}, "is not signed by the root vendor-a-root-2026-12"},
		"a wider name constraint": {ImportedIntermediate{CertificatePEM: root.sign(t, &key.PublicKey, func(c *x509.Certificate) {
			c.PermittedDNSDomains = []string{"vendor-a.example", "example.private"}
		}), Key: mountKey(t, &key.PublicKey, "k1"), RequestPEM: request(t, key)}, "name constraints are not the declared"},
		"a longer path length": {ImportedIntermediate{CertificatePEM: root.sign(t, &key.PublicKey, func(c *x509.Certificate) { c.MaxPathLen = 3 }),
			Key: mountKey(t, &key.PublicKey, "k1"), RequestPEM: request(t, key)}, "path length 3 is not the declared 2"},
		"an over-long validity": {ImportedIntermediate{
			CertificatePEM: root.sign(t, &key.PublicKey, func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Hour) }),
			Key:            held, RequestPEM: request(t, key)}, "is longer than the declared 87600h"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := contract.VerifyImported("vendor-a", tc.read)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("a domain under an authored root", func(t *testing.T) {
		_, err := contract.VerifyImported("private", ImportedIntermediate{CertificatePEM: good})
		require.ErrorContains(t, err, "is no dns trust domain under an external root")
	})

	t.Run("a swapped pinned root", func(t *testing.T) {
		swapped := withExternalDomain(t, root).WithFS(fstest.MapFS{"pki-roots/" + importedFile: {Data: otherRoot.pem}}, "testdata")

		_, err := swapped.VerifyImported("vendor-a", ImportedIntermediate{CertificatePEM: good, Key: mountKey(t, &key.PublicKey, "k1"), RequestPEM: request(t, key)})
		require.ErrorContains(t, err, "not the pinned")
	})

	t.Run("ErrNotImported is recognisable", func(t *testing.T) {
		_, err := contract.VerifyImported("vendor-a", ImportedIntermediate{})
		assert.True(t, errors.Is(err, ErrNotImported))
	})
}
