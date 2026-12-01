package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // OpenBAO's subject key id, as it reports it
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	importIssuerName = "example-private-2026-01"
	importMountPath  = "pki-private"
	importNamespace  = "vendor"
)

// fakeBao is the few endpoints import-intermediate calls, in one
// namespace, holding one key.
type fakeBao struct {
	mu sync.Mutex
	t  *testing.T

	keySKI string
	// issuers are the imported certificates by id, names the ids by name.
	issuers map[string]string
	names   map[string]string
	writes  []string
	// tokenNamespace answers lookup-self; "-" denies it.
	tokenNamespace string
}

func newFakeBao(t *testing.T, key *ecdsa.PublicKey) *fakeBao {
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

	return &fakeBao{t: t, keySKI: strings.Join(parts, ":"), issuers: map[string]string{}, names: map[string]string{}, tokenNamespace: "-"}
}

func (f *fakeBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(f.t, importNamespace, r.Header.Get("X-Vault-Namespace"))
	assert.Equal(f.t, "s.party-token.ns1", r.Header.Get("X-Vault-Token"))

	answer := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}

	var body map[string]any

	if r.Method == http.MethodPost {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		f.writes = append(f.writes, r.URL.Path)
	}

	path := strings.TrimPrefix(r.URL.Path, "/v1/")

	switch {
	case path == "auth/token/lookup-self":
		if f.tokenNamespace == "-" {
			answer(http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})

			return
		}

		answer(http.StatusOK, map[string]any{"data": map[string]any{"namespace_path": f.tokenNamespace}})
	case path == importMountPath+"/key/"+importIssuerName:
		answer(http.StatusOK, map[string]any{"data": map[string]any{"key_id": "key-1", "key_name": importIssuerName, "subject_key_id": f.keySKI}})
	case path == importMountPath+"/intermediate/set-signed":
		chain, _ := body["certificate"].(string)
		block, _ := pem.Decode([]byte(chain))
		f.issuers["issuer-1"] = string(pem.EncodeToMemory(block))
		answer(http.StatusOK, map[string]any{"data": map[string]any{"imported_issuers": []string{"issuer-1"}, "mapping": map[string]any{"issuer-1": "key-1"}}})
	case strings.HasPrefix(path, importMountPath+"/issuer/"):
		ref := strings.TrimPrefix(path, importMountPath+"/issuer/")
		if id, named := f.names[ref]; named {
			ref = id
		}

		certificate, ok := f.issuers[ref]
		if !ok {
			answer(http.StatusInternalServerError, map[string]any{"errors": []string{"unable to find PKI issuer for reference: " + ref}})

			return
		}

		if r.Method == http.MethodPost {
			name, _ := body["issuer_name"].(string)
			f.names[name] = ref
		}

		answer(http.StatusOK, map[string]any{"data": map[string]any{"certificate": certificate, "key_id": "key-1"}})
	default:
		answer(http.StatusNotFound, map[string]any{"errors": []string{}})
	}
}

// signedPrivate is the party's ceremony: the contract's root, and the
// private intermediate signed for key; it returns the contract and the
// committed artifact.
func signedPrivate(t *testing.T, key *ecdsa.PrivateKey) (string, string) {
	t.Helper()

	path, client := setupContract(t)
	createContractRoot(t, path, client)

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.internal Intermediate CA", Organization: []string{"Example Org"}},
	}, key)
	require.NoError(t, err)

	csr := filepath.Join(t.TempDir(), "request.csr")
	require.NoError(t, os.WriteFile(csr, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600))

	base := signIntermediateOptions{
		source:      sourceOptions{contract: path, generation: "example-root-2026-01"},
		trustDomain: "private", csrPath: csr, signing: signingOptions{kms: client.factory, custodyOutputs: writeCustodyOutputs(t)},
	}

	var review bytes.Buffer
	printing := base
	printing.printTemplate = true
	require.NoError(t, runSignIntermediate(context.Background(), &review, printing))

	confirming := base
	confirming.confirmTemplate = confirmPattern.FindStringSubmatch(review.String())[1]
	require.NoError(t, runSignIntermediate(context.Background(), io.Discard, confirming))

	return path, filepath.Join(filepath.Dir(path), "pki-roots", "example-root-2026-01-intermediate-private.yaml")
}

func importOptions(contract, certificate, address string) importIntermediateOptions {
	return importIntermediateOptions{
		contract: contract, trustDomain: "private", certificate: certificate, address: address,
		serverNamespace: importNamespace, token: "s.party-token.ns1", now: fixedNow,
	}
}

// The import reads the key first, writes set-signed and names the issuer,
// and prints what both sides compare; again, it writes nothing.
func TestImportIntermediate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	contract, artifact := signedPrivate(t, key)
	bao := newFakeBao(t, &key.PublicKey)
	server := httptest.NewServer(bao)
	t.Cleanup(server.Close)

	var out bytes.Buffer
	require.NoError(t, runImportIntermediate(t.Context(), &out, importOptions(contract, artifact, server.URL)))
	assert.Contains(t, out.String(), "certificate sha256:")
	assert.Contains(t, out.String(), "public key (spki) sha256:")
	assert.Contains(t, out.String(), "root sha256:")
	assert.Contains(t, out.String(), "imported into vendor/pki-private as issuer "+importIssuerName)
	assert.Equal(t, []string{"/v1/pki-private/intermediate/set-signed", "/v1/pki-private/issuer/issuer-1"}, bao.writes)

	out.Reset()
	require.NoError(t, runImportIntermediate(t.Context(), &out, importOptions(contract, artifact, server.URL)))
	assert.Contains(t, out.String(), "already holds this certificate")
	assert.Len(t, bao.writes, 2, "the same certificate again writes nothing")

	t.Run("a different certificate under the existing issuer is refused", func(t *testing.T) {
		other, other2 := signedPrivate(t, key)

		err := runImportIntermediate(t.Context(), io.Discard, importOptions(other, other2, server.URL))
		require.ErrorContains(t, err, "already holds an issuer named "+importIssuerName+" with another certificate")
		assert.Len(t, bao.writes, 2)
	})
}

// Every refusal comes before a write.
func TestImportIntermediateRefusals(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	contract, artifact := signedPrivate(t, key)

	t.Run("a certificate for another key", func(t *testing.T) {
		other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)

		bao := newFakeBao(t, &other.PublicKey)
		server := httptest.NewServer(bao)
		t.Cleanup(server.Close)

		err = runImportIntermediate(t.Context(), io.Discard, importOptions(contract, artifact, server.URL))
		require.ErrorContains(t, err, "is not the certificate's key")
		assert.Empty(t, bao.writes)
	})

	t.Run("a token of the root namespace", func(t *testing.T) {
		bao := newFakeBao(t, &key.PublicKey)
		bao.tokenNamespace = ""
		server := httptest.NewServer(bao)
		t.Cleanup(server.Close)

		err := runImportIntermediate(t.Context(), io.Discard, importOptions(contract, artifact, server.URL))
		require.ErrorContains(t, err, "the token belongs to the root namespace")
		assert.Empty(t, bao.writes)
	})

	t.Run("verify-only writes nothing", func(t *testing.T) {
		bao := newFakeBao(t, &key.PublicKey)
		server := httptest.NewServer(bao)
		t.Cleanup(server.Close)

		options := importOptions(contract, artifact, server.URL)
		options.verifyOnly = true

		var out bytes.Buffer
		require.NoError(t, runImportIntermediate(t.Context(), &out, options))
		assert.Contains(t, out.String(), "nothing was written (--verify-only)")
		assert.Empty(t, bao.writes)
	})

	t.Run("offline, verify-only checks the certificate alone", func(t *testing.T) {
		options := importOptions(contract, artifact, "")
		options.verifyOnly = true

		var out bytes.Buffer
		require.NoError(t, runImportIntermediate(t.Context(), &out, options))
		assert.Contains(t, out.String(), "the server was not read")
	})

	for name, tc := range map[string]struct {
		mutate func(*importIntermediateOptions)
		want   string
	}{
		"no address":        {func(o *importIntermediateOptions) { o.address = "" }, "--address (or BAO_ADDR) is required"},
		"no token":          {func(o *importIntermediateOptions) { o.token = "" }, "no token: set BAO_TOKEN"},
		"no namespace":      {func(o *importIntermediateOptions) { o.serverNamespace = "" }, "a party imports into its own namespace, never root"},
		"an unknown domain": {func(o *importIntermediateOptions) { o.trustDomain = "vendor-x" }, `--trust-domain "vendor-x" names no dns trust domain`},
	} {
		t.Run(name, func(t *testing.T) {
			options := importOptions(contract, artifact, "https://bao.example.invalid")
			tc.mutate(&options)
			require.ErrorContains(t, runImportIntermediate(t.Context(), io.Discard, options), tc.want)
		})
	}
}
