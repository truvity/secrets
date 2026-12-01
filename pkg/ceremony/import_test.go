package ceremony

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

var importNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// importRoot is a stand-in for another party's root: P-384, self-signed,
// path length 1.
type importRoot struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newImportRoot(t *testing.T, commonName string) importRoot {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return importRoot{certificate: certificate, key: key}
}

func importSpec() ImportSpec {
	return ImportSpec{
		TrustDomain:         "vendor-b",
		IssuerName:          "vendor-b-intermediate-2026-12",
		CommonName:          "vendor-b.example Intermediate CA",
		Organization:        "Vendor B",
		MaxPathLen:          0,
		PermittedDNSDomains: []string{"vendor-b.example"},
		MaxLifetime:         5 * 8760 * time.Hour,
		RootName:            "vendor-b-root-2026-12",
	}
}

// importTemplate is the certificate the party's ceremony signs for spec.
func importTemplate(spec ImportSpec) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:                big.NewInt(42),
		Subject:                     subject(spec.CommonName, spec.Organization),
		NotBefore:                   time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:                    time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Add(spec.MaxLifetime),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  spec.MaxPathLen,
		MaxPathLenZero:              spec.MaxPathLen == 0,
		SignatureAlgorithm:          x509.ECDSAWithSHA384,
		AuthorityKeyId:              []byte{1, 2, 3, 4},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         spec.PermittedDNSDomains,
		ExcludedIPRanges:            mustIPRanges(allIPv4, allIPv6),
	}
}

func signImport(t *testing.T, root importRoot, template *x509.Certificate, key *ecdsa.PrivateKey) []byte {
	t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, template, root.certificate, &key.PublicKey, root.key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func p384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	return key
}

func requestFor(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// openBAOSubjectKeyID prints a key's subject key id the way OpenBAO does.
func openBAOSubjectKeyID(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()

	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	id, err := subjectKeyID(spki)
	require.NoError(t, err)

	parts := make([]string, len(id))
	for i, b := range id {
		parts[i] = hex.EncodeToString([]byte{b})
	}

	return strings.Join(parts, ":")
}

func TestAGoodImportPasses(t *testing.T) {
	root := newImportRoot(t, "Vendor B Root")
	key := p384(t)
	spec := importSpec()
	signed := signImport(t, root, importTemplate(spec), key)

	plan, err := PrepareImport(spec, root.certificate, signed, importNow)
	require.NoError(t, err)

	assert.Equal(t, fingerprint(root.certificate.Raw), plan.RootFingerprintSHA256)
	assert.Equal(t, fingerprint(plan.Certificate.RawSubjectPublicKeyInfo), plan.PublicKeySHA256)
	assert.True(t, strings.HasSuffix(plan.ChainPEM, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.certificate.Raw}))),
		"the chain ends with the root")
	assert.Contains(t, plan.Text(), plan.FingerprintSHA256)

	require.NoError(t, plan.CheckKey(MountKey{KeyID: "k1", SubjectKeyID: openBAOSubjectKeyID(t, key)}))
	require.NoError(t, plan.CheckKey(MountKey{KeyID: "k1", Imported: true, IssuerKeyID: "k1", SubjectKeyID: openBAOSubjectKeyID(t, key)}))
	require.NoError(t, plan.CheckRequest(requestFor(t, key)))

	t.Run("followed by its root", func(t *testing.T) {
		_, err := PrepareImport(spec, root.certificate, []byte(plan.ChainPEM), importNow)
		require.NoError(t, err)
	})

	t.Run("as an intermediate artifact", func(t *testing.T) {
		raw, err := yaml.Marshal(IntermediateArtifact{GenerationID: "vendor-b-root-2026-12", TrustDomain: "vendor-b", CertificatePEM: string(signed)})
		require.NoError(t, err)

		_, err = PrepareImport(spec, root.certificate, raw, importNow)
		require.NoError(t, err)
	})

	t.Run("without name constraints, declared so", func(t *testing.T) {
		bare := spec
		bare.PermittedDNSDomains = nil
		template := importTemplate(bare)
		template.PermittedDNSDomainsCritical = false
		template.ExcludedIPRanges = nil

		_, err := PrepareImport(bare, root.certificate, signImport(t, root, template, p384(t)), importNow)
		require.NoError(t, err)
	})
}

// Each property refuses on its own.
func TestAnImportIsRefused(t *testing.T) {
	root := newImportRoot(t, "Vendor B Root")
	spec := importSpec()

	for name, tc := range map[string]struct {
		template func(*x509.Certificate)
		root     func() importRoot
		key      func() *ecdsa.PrivateKey
		want     string
	}{
		"a certificate from another root": {
			root: func() importRoot { return newImportRoot(t, "Vendor B Root") },
			want: "is not signed by the root",
		},
		"a widened name constraint": {
			template: func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"vendor-b.example", "other.example"} },
			want:     "name constraints are not the declared",
		},
		"a missing name constraint": {
			template: func(c *x509.Certificate) {
				c.PermittedDNSDomains, c.ExcludedIPRanges, c.PermittedDNSDomainsCritical = nil, nil, false
			},
			want: "name constraints are not the declared",
		},
		"a non-critical name constraint": {
			template: func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false },
			want:     "name constraints are not the declared",
		},
		"IP ranges not excluded": {
			template: func(c *x509.Certificate) { c.ExcludedIPRanges = []*net.IPNet{mustIPRanges(allIPv4)[0]} },
			want:     "name constraints are not the declared",
		},
		"a longer path length": {
			template: func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false },
			want:     "path length 1 is not the declared 0",
		},
		"an over-long validity": {
			template: func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Hour) },
			want:     "is longer than the declared",
		},
		"a validity outside the root's": {
			template: func(c *x509.Certificate) { c.NotBefore = time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC) },
			want:     "is not inside the root's",
		},
		"a validity ending after the root's": {
			template: func(c *x509.Certificate) { c.NotAfter = time.Date(2036, 6, 1, 0, 0, 0, 0, time.UTC) },
			want:     "is not inside the root's",
		},
		"another subject": {
			template: func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "something else"} },
			want:     "is not the declared",
		},
		"another key usage": {
			template: func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature },
			want:     "key usage must be exactly",
		},
		"another algorithm": {
			key: func() *ecdsa.PrivateKey {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)

				return key
			},
			want: "must be an ECDSA P-384 key",
		},
		"a SHA-256 signature": {
			template: func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA256 },
			want:     "must be an ECDSA P-384 key signed with ECDSA SHA-384",
		},
		"a subject alternative name": {
			template: func(c *x509.Certificate) { c.DNSNames = []string{"x.vendor-b.example"} },
			want:     "subject alternative name",
		},
	} {
		t.Run(name, func(t *testing.T) {
			signer := root
			if tc.root != nil {
				signer = tc.root()
			}

			key := p384(t)
			if tc.key != nil {
				key = tc.key()
			}

			template := importTemplate(spec)
			if tc.template != nil {
				tc.template(template)
			}

			_, err := PrepareImport(spec, root.certificate, signImport(t, signer, template, key), importNow)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("a chain with something other than the root", func(t *testing.T) {
		signed := signImport(t, root, importTemplate(spec), p384(t))
		other := newImportRoot(t, "Other")
		chain := append(append([]byte(nil), signed...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.certificate.Raw})...)

		_, err := PrepareImport(spec, root.certificate, chain, importNow)
		require.ErrorContains(t, err, "is not the root")
	})

	t.Run("an expired certificate", func(t *testing.T) {
		_, err := PrepareImport(spec, root.certificate, signImport(t, root, importTemplate(spec), p384(t)), importNow.Add(6*8760*time.Hour))
		require.ErrorContains(t, err, "does not chain to the root")
	})
}

// The certificate must hold the mount's own key: a certificate for another
// key fails the key read and the request; an issuer on another key, or
// keyless, fails the issuer's key id.
func TestAnImportForAnotherKeyIsRefused(t *testing.T) {
	root := newImportRoot(t, "Vendor B Root")
	spec := importSpec()
	key, other := p384(t), p384(t)

	plan, err := PrepareImport(spec, root.certificate, signImport(t, root, importTemplate(spec), key), importNow)
	require.NoError(t, err)

	require.ErrorContains(t, plan.CheckKey(MountKey{KeyID: "k1", SubjectKeyID: openBAOSubjectKeyID(t, other)}), "is not the certificate's key")
	require.ErrorContains(t, plan.CheckKey(MountKey{SubjectKeyID: openBAOSubjectKeyID(t, key)}), "holds no key named")
	require.ErrorContains(t, plan.CheckKey(MountKey{KeyID: "k1", Imported: true, IssuerKeyID: "k2", SubjectKeyID: openBAOSubjectKeyID(t, key)}), "holds k2")
	require.ErrorContains(t, plan.CheckKey(MountKey{KeyID: "k1", Imported: true, SubjectKeyID: openBAOSubjectKeyID(t, key)}), "holds no key")
	require.ErrorContains(t, plan.CheckRequest(requestFor(t, other)), "is not the request's")
}
