// imported_test.go proves ADR 0010's imported intermediate (decisions 2 and
// 4) against a real `bao server -dev`: the server owner's mount, in a
// party's namespace, generates the key and its request; the party signs the
// request with its own root, outside OpenBAO, and imports the certificate
// through a token scoped to its own namespace with the code
// `openbaoctl pki import-intermediate` runs; the server owner's run reads it
// back the way stack.ReadImports does and verifies it against the root it
// pins by digest; and an issuing CA is then signed under it inside OpenBAO.
// A certificate for another key is refused by the import before it writes,
// and by the read-back when it is imported by other means.
//
// It also proves what the design rests on: OpenBAO reports an issuer's
// key_id and a key's key_id and subject_key_id, and set-signed pairs a
// certificate with the mount's key of the same public key.
package conformance_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/internal/replay"
	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/ceremony"
	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/stack"
	"github.com/truvity/secrets/pkg/pki"
)

const (
	importNamespace    = "vendor-b"
	importDomain       = "vendor-b"
	importMount        = "pki-vendor-b"
	importIssuer       = "vendor-b-intermediate-2026-12"
	importCommonName   = "vendor-b.example Intermediate CA"
	importOrganization = "Vendor B"
	importRootID       = "vendor-b-root-2026-12"
	importKeyARN       = "arn:aws:kms:eu-example-1:111122223333:key/mrk-conformance-vendor-b"
)

// importContract is a contract with the vendor-b domain, under the party's
// authored root (the party's own contract) or under that root trusted by
// digest (the server owner's). Placeholders: {notBefore}, {domainRoot} (a
// rootGeneration or externalRoot line), {external}.
const importContract = `schemaVersion: 1
global:
  immutable: true
  keyAlgorithm: ECDSA
  keyCurve: P-384
  signatureAlgorithm: ECDSA_SHA_384
  minimumTlsVersion: TLS1.3
rootGenerations:
  - id: {generation}
    lifetime: 87600h
    certificate:
      notBefore: "{notBefore}"
      subject:
        commonName: {generationCN}
        organization: Vendor B
      maxPathLen: 2
    custody:
      provider: aws-kms
      accountId: "111122223333"
      profile: example-root@admin
      region: eu-central-1
      trustedPrincipalArnPattern: "arn:aws:iam::111122223333:role/example-*"
      disasterRecovery:
        mode: multi-region-replica
        region: eu-north-1
    state: active
trustDomains:
  dns:
    - name: vendor-b
      suffix: vendor-b.example
      {domainRoot}
      namespace: vendor-b
      environments: [dev]
      domainIntermediate:
        name: vendor-b-intermediate-2026-12
        subject:
          commonName: vendor-b.example Intermediate CA
          organization: Vendor B
        keyCurve: P-384
        maxPathLen: 1
        permittedDnsDomains: [vendor-b.example]
      lifetimes:
        domainIntermediate: 43800h
        clusterIntermediate: 26280h
        leafDefault: 720h
        leafMaximum: 2160h
        renewBefore: 240h
      roles:
        - name: server
          names:
            source: environment-zone
            patterns: ["{zone}"]
            bare: true
            subdomains: true
          usage: {server: true, client: false}
          keyCurve: P-384
          lifetimes:
            default: 720h
            maximum: 2160h
            renewBefore: 240h
alerts:
  enabled: false
  thresholds:
    rootGeneration: 43800h
    domainIntermediate: 17520h
    clusterIntermediate: 4320h
    leaf: 240h
signAlerts:
  notify: [security@example.org]
migration:
  trustedGenerations: [{generation}]
{external}`

func writeImportContract(t *testing.T, dir string, replacements ...string) *pki.Contract {
	t.Helper()

	path := filepath.Join(dir, "private-pki.yaml")
	require.NoError(t, os.WriteFile(path, []byte(strings.NewReplacer(replacements...).Replace(importContract)), 0o600))

	contract, err := pki.Load(path)
	require.NoError(t, err)

	return contract
}

// TestImportedIntermediateConformance is ADR 0010's conformance test.
func TestImportedIntermediateConformance(t *testing.T) {
	binary := tool(t, "bao")
	address := devServer(t, binary)
	owner := &replay.Server{Address: address, Token: rootToken}
	ctx := t.Context()
	notBefore := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	// The party's own contract: the domain under its authored root, whose
	// ceremony it runs in its own repository.
	partyDir := t.TempDir()
	party := writeImportContract(t, partyDir,
		"{generation}", importRootID, "{generationCN}", "Vendor B Root 2026-12", "{notBefore}", notBefore.Format(time.RFC3339),
		"{domainRoot}", "rootGeneration: "+importRootID, "{external}", "")

	kmsClient := newFakeKMSDouble(t)
	rootSpec, err := party.RootSpec(importRootID)
	require.NoError(t, err)

	require.NoError(t, os.MkdirAll(filepath.Dir(party.RootArtifactPath(importRootID)), 0o755))

	rootResult, err := ceremony.CreateRoot(ctx, kmsClient, rootSpec, ceremony.RootOptions{
		KeyARN: importKeyARN, ArtifactPath: party.RootArtifactPath(importRootID),
	})
	require.NoError(t, err)

	rootCertificate, err := rootResult.Artifact.Certificate()
	require.NoError(t, err)

	// The server owner's contract: the same domain under that root, trusted
	// by digest; its own root signs nothing here.
	ownerDir := t.TempDir()
	rootPEM := []byte(rootResult.Artifact.CertificatePEM)
	require.NoError(t, os.MkdirAll(filepath.Join(ownerDir, "pki-roots", "external"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(ownerDir, "pki-roots", "external", "vendor-b.pem"), rootPEM, 0o600))

	digest := sha256.Sum256(rootCertificate.Raw)
	server := writeImportContract(t, ownerDir,
		"{generation}", "example-root-2026-01", "{generationCN}", "Example Root 2026-01", "{notBefore}", notBefore.Format(time.RFC3339),
		"{domainRoot}", "externalRoot: "+importRootID,
		"{external}", "  trustedExternal:\n    - name: "+importRootID+"\n      certificate: external/vendor-b.pem\n      sha256: "+hex.EncodeToString(digest[:])+"\n")

	// 1. The server owner's run: the party namespace, the mount, and the key
	// and its request, generated inside OpenBAO (a pending domain's phase A).
	_, err = owner.Call(ctx, http.MethodPost, "", "sys/namespaces/"+importNamespace, map[string]any{})
	require.NoError(t, err)
	_, err = owner.Call(ctx, http.MethodPost, importNamespace, "sys/mounts/"+importMount, map[string]any{"type": "pki"})
	require.NoError(t, err)

	csrPEM := generateKey(t, owner, importNamespace, importMount)

	// 2. The party signs that request with its own root, in its own
	// repository: the ordinary sign-intermediate ceremony.
	spec, err := party.DNSIntermediateSpec(importDomain, importRootID)
	require.NoError(t, err)

	plan, err := ceremony.PrepareIntermediate(spec, rootResult.Artifact, []byte(csrPEM))
	require.NoError(t, err)

	signed, err := ceremony.SignIntermediate(ctx, kmsClient, plan, ceremony.IntermediateOptions{KeyARN: importKeyARN, ConfirmTemplateSHA256: plan.TemplateSHA256})
	require.NoError(t, err)

	artifact, err := os.ReadFile(spec.ArtifactPath)
	require.NoError(t, err)

	// 3. The party's own login, scoped to its namespace: the door's PKI
	// paths on the intermediate's mount, no default policy.
	partyToken := namespaceToken(t, owner, importNamespace, importMount)
	assert.Contains(t, strings.TrimPrefix(partyToken, "s."), ".", "a token made in a namespace carries the namespace's id")

	importSpec, root, err := party.ImportSpec(importDomain)
	require.NoError(t, err)

	importPlan, err := ceremony.PrepareImport(importSpec, root, artifact, time.Now())
	require.NoError(t, err)

	partyServer, err := apply.NewServer(address, partyToken, "")
	require.NoError(t, err)

	t.Run("the party's token is not root's, the server owner's is", func(t *testing.T) {
		inRoot, err := partyServer.TokenInRoot(ctx, importNamespace)
		require.NoError(t, err)
		assert.False(t, inRoot)

		rootServer, err := apply.NewServer(address, rootToken, "")
		require.NoError(t, err)

		inRoot, err = rootServer.TokenInRoot(ctx, importNamespace)
		require.NoError(t, err)
		assert.True(t, inRoot)
	})

	t.Run("a certificate for another key is refused before anything is written", func(t *testing.T) {
		wrong := signForAnotherKey(t, party, rootResult.Artifact, kmsClient)

		wrongPlan, err := ceremony.PrepareImport(importSpec, root, wrong, time.Now())
		require.NoError(t, err, "its profile is the declared one: only the key is wrong")

		_, err = apply.ImportIntermediate(ctx, partyServer, importNamespace, importMount, wrongPlan, false)
		require.ErrorContains(t, err, "is not the certificate's key")

		_, err = owner.Call(ctx, http.MethodGet, importNamespace, importMount+"/issuer/"+importIssuer, nil)
		require.Error(t, err, "nothing was imported")
	})

	t.Run("verify-only writes nothing", func(t *testing.T) {
		result, err := apply.ImportIntermediate(ctx, partyServer, importNamespace, importMount, importPlan, true)
		require.NoError(t, err)
		assert.False(t, result.Written)

		_, err = owner.Call(ctx, http.MethodGet, importNamespace, importMount+"/issuer/"+importIssuer, nil)
		require.Error(t, err)
	})

	// 4. The import, through the party's own login, with the command's code.
	result, err := apply.ImportIntermediate(ctx, partyServer, importNamespace, importMount, importPlan, false)
	require.NoError(t, err)
	require.True(t, result.Written)

	again, err := apply.ImportIntermediate(ctx, partyServer, importNamespace, importMount, importPlan, false)
	require.NoError(t, err)
	assert.False(t, again.Written, "the same certificate again writes nothing")

	t.Run("OpenBAO pairs the issuer with the mount's key", func(t *testing.T) {
		issuer, err := owner.Call(ctx, http.MethodGet, importNamespace, importMount+"/issuer/"+importIssuer, nil)
		require.NoError(t, err)
		key, err := owner.Call(ctx, http.MethodGet, importNamespace, importMount+"/key/"+importIssuer, nil)
		require.NoError(t, err)

		issuerData, _ := issuer["data"].(map[string]any)
		keyData, _ := key["data"].(map[string]any)

		require.NotEmpty(t, keyData["key_id"])
		assert.Equal(t, keyData["key_id"], issuerData["key_id"], "the issuer holds the mount's key")
		assert.Equal(t, signed.Certificate.Raw, parseCertificate(t, issuerData["certificate"]).Raw)
		assert.Contains(t, issuerData["usage"], "issuing-certificates")
		require.NotEmpty(t, keyData["subject_key_id"], "the key read reports its subject key id")
	})

	// 5. The server owner's next run reads it back and verifies it before it
	// builds anything.
	ownerServer, err := apply.NewServer(address, rootToken, "")
	require.NoError(t, err)

	inputs := &estate.Inputs{Clusters: []estate.Cluster{{Name: "dev"}}}
	inputs.PKI.Contract = server

	imports, err := stack.ReadImports(ctx, ownerServer, inputs, map[string]string{importDomain: csrPEM})
	require.NoError(t, err)
	require.Equal(t, []string{importDomain}, imports.Verified, "pending reasons: %v", imports.Pending)
	assert.Equal(t, importPlan.FingerprintSHA256, imports.Plans[importDomain].FingerprintSHA256, "both sides print the same fingerprint")

	derivation, err := server.DeriveWith([]pki.Environment{{Name: "dev", Zones: map[string]string{importDomain: "dev.vendor-b.example"}}},
		pki.DeriveOptions{ImportedDomains: imports.Verified})
	require.NoError(t, err)
	require.Len(t, derivation.Domains, 1)
	assert.True(t, derivation.Domains[0].Imported)

	t.Run("without the request its state holds, it stays pending", func(t *testing.T) {
		imports, err := stack.ReadImports(ctx, ownerServer, inputs, nil)
		require.NoError(t, err)
		assert.Empty(t, imports.Verified)
		assert.Contains(t, imports.Pending[importDomain], "no certificate request")
	})

	// 6. An issuing CA signed under it inside OpenBAO, in <namespace>/dev.
	_, err = owner.Call(ctx, http.MethodPost, importNamespace, "sys/namespaces/dev", map[string]any{})
	require.NoError(t, err)
	_, err = owner.Call(ctx, http.MethodPost, importNamespace+"/dev", "sys/mounts/"+importMount, map[string]any{"type": "pki"})
	require.NoError(t, err)

	issuingCSR, err := owner.Call(ctx, http.MethodPost, importNamespace+"/dev", importMount+"/intermediate/generate/internal", map[string]any{
		"common_name": "dev.vendor-b.example Issuing CA", "organization": importOrganization,
		"key_name": importIssuer + "-dev", "key_type": "ec", "key_bits": 384, "exclude_cn_from_sans": true,
	})
	require.NoError(t, err)

	issuingData, _ := issuingCSR["data"].(map[string]any)
	issuing, err := owner.Call(ctx, http.MethodPost, importNamespace, importMount+"/root/sign-intermediate", map[string]any{
		"csr": issuingData["csr"], "issuer_ref": importIssuer, "common_name": "dev.vendor-b.example Issuing CA",
		"ttl": "26280h", "max_path_length": 0, "use_csr_values": true, "exclude_cn_from_sans": true,
		"permitted_dns_domains": []string{"dev.vendor-b.example"},
	})
	require.NoError(t, err, "the imported intermediate signs an issuing CA")

	issuingSigned, _ := issuing["data"].(map[string]any)
	issuingCertificate := parseCertificate(t, issuingSigned["certificate"])

	roots := x509.NewCertPool()
	roots.AddCert(rootCertificate)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(signed.Certificate)

	_, err = issuingCertificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	require.NoError(t, err, "party root -> imported intermediate -> issuing CA")

	setSigned, err := owner.Call(ctx, http.MethodPost, importNamespace+"/dev", importMount+"/intermediate/set-signed", map[string]any{
		"certificate": fmtString(issuingSigned["certificate"]),
	})
	require.NoError(t, err)

	setData, _ := setSigned["data"].(map[string]any)
	importedIssuers, _ := setData["imported_issuers"].([]any)
	require.NotEmpty(t, importedIssuers)
	_, err = owner.Call(ctx, http.MethodPost, importNamespace+"/dev", importMount+"/issuer/"+fmtString(importedIssuers[0]), map[string]any{
		"issuer_name": importIssuer + "-dev",
	})
	require.NoError(t, err)

	// 7. Verified once, with its issuing CA in place: a run that cannot
	// verify it now fails rather than build it as pending.
	t.Run("a verified domain that no longer verifies fails the run", func(t *testing.T) {
		_, err := stack.ReadImports(ctx, ownerServer, inputs, map[string]string{importDomain: generateRequestElsewhere(t)})
		require.ErrorContains(t, err, "verified before and its issuing CAs exist")
		assert.Contains(t, err.Error(), importNamespace+"/dev/"+importMount+"/"+importIssuer+"-dev")
	})

	// 8. A certificate for another key, imported by other means: the
	// read-back refuses it.
	t.Run("the read-back refuses a certificate for another key", func(t *testing.T) {
		const other = "pki-vendor-b-other"

		_, err := owner.Call(ctx, http.MethodPost, importNamespace, "sys/mounts/"+other, map[string]any{"type": "pki"})
		require.NoError(t, err)

		otherCSR := generateKey(t, owner, importNamespace, other)
		wrong := signForAnotherKey(t, party, rootResult.Artifact, kmsClient)

		answer, err := owner.Call(ctx, http.MethodPost, importNamespace, other+"/intermediate/set-signed", map[string]any{"certificate": string(wrong)})
		require.NoError(t, err)

		data, _ := answer["data"].(map[string]any)
		ids, _ := data["imported_issuers"].([]any)
		require.NotEmpty(t, ids)
		_, err = owner.Call(ctx, http.MethodPost, importNamespace, other+"/issuer/"+fmtString(ids[0]), map[string]any{"issuer_name": importIssuer})
		require.NoError(t, err)

		certificate, key, err := ownerServer.ReadIntermediate(ctx, importNamespace, other, importIssuer)
		require.NoError(t, err)
		assert.Empty(t, key.IssuerKeyID, "OpenBAO imports it keyless: no key of the mount holds its public key")

		_, err = server.VerifyImported(importDomain, pki.ImportedIntermediate{CertificatePEM: certificate, Key: key, RequestPEM: otherCSR})
		require.ErrorContains(t, err, "is not the certificate's key")
	})
}

// generateKey has the mount generate the domain intermediate's key and
// return its request, as the server owner's run does.
func generateKey(t *testing.T, server *replay.Server, namespace, mount string) string {
	t.Helper()

	answer, err := server.Call(t.Context(), http.MethodPost, namespace, mount+"/intermediate/generate/internal", map[string]any{
		"common_name":          importCommonName,
		"organization":         importOrganization,
		"key_name":             importIssuer,
		"key_type":             "ec",
		"key_bits":             384,
		"exclude_cn_from_sans": true,
	})
	require.NoError(t, err)

	data, _ := answer["data"].(map[string]any)
	csrPEM := fmtString(data["csr"])
	require.NotEmpty(t, csrPEM)

	return csrPEM
}

// namespaceToken is a token made in namespace with the door's paths on the
// mount and no default policy, as a party's own login gives.
func namespaceToken(t *testing.T, server *replay.Server, namespace, mount string) string {
	t.Helper()

	policy := ""
	for path, capabilities := range map[string]string{
		mount + "/intermediate/generate/internal": `"create", "update"`,
		mount + "/intermediate/set-signed":        `"create", "update"`,
		mount + "/issuer/+":                       `"read", "update"`,
		mount + "/issuers":                        `"read", "list"`,
		mount + "/key/+":                          `"read", "update"`,
		mount + "/keys":                           `"read", "list"`,
	} {
		policy += "path \"" + path + "\" { capabilities = [" + capabilities + "] }\n"
	}

	_, err := server.Call(t.Context(), http.MethodPost, namespace, "sys/policies/acl/party-door", map[string]any{"policy": policy})
	require.NoError(t, err)

	answer, err := server.Call(t.Context(), http.MethodPost, namespace, "auth/token/create", map[string]any{
		"policies": []string{"party-door"}, "no_default_policy": true, "ttl": "1h",
	})
	require.NoError(t, err)

	auth, _ := answer["auth"].(map[string]any)
	token := fmtString(auth["client_token"])
	require.NotEmpty(t, token)

	return token
}

// signForAnotherKey is the party's root signing the declared profile for a
// key the mount does not hold.
func signForAnotherKey(t *testing.T, party *pki.Contract, root ceremony.RootArtifact, kmsClient *fakeKMSDouble) []byte {
	t.Helper()

	spec, err := party.DNSIntermediateSpec(importDomain, importRootID)
	require.NoError(t, err)

	plan, err := ceremony.PrepareIntermediate(spec, root, []byte(generateRequestElsewhere(t)))
	require.NoError(t, err)

	rootCertificate, err := root.Certificate()
	require.NoError(t, err)

	der, err := x509.CreateCertificate(rand.Reader, plan.Template, rootCertificate, plan.Request.PublicKey, kmsClient.privateKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// generateRequestElsewhere is a request with the declared subject for a key
// made outside OpenBAO.
func generateRequestElsewhere(t *testing.T) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: importCommonName, Organization: []string{importOrganization}},
	}, key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}
