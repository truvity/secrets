// imported_door_test.go proves, against a real `bao server -dev`, the two
// edges of ADR 0010's imported intermediate around the party's door:
//
//   - the grant the estate gives a party's door while its domain under an
//     external root is pending (pkg/estate's importRules, pinned by
//     pkg/estate/stack's door tests) is enough for
//     `openbaoctl pki import-intermediate` end to end in the party's own
//     namespace, and is refused on another party's mount and on everything
//     else of its own;
//   - the server owner's first run reads before it has created the party
//     namespace and the mount: OpenBAO answers 404 ("namespace not found"),
//     and stack.ReadImports builds the domain as pending rather than fail.
package conformance_test

import (
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/truvity/secrets/pkg/model"
	"github.com/truvity/secrets/pkg/pki"
)

// otherParty is a second party namespace on the same server.
const otherParty = "vendor-c"

// importFixture is the party's contract, root and KMS double, and the
// server owner's contract trusting that root by digest.
type importFixture struct {
	party, server *pki.Contract
	root          ceremony.RootArtifact
	kms           *fakeKMSDouble
}

func newImportFixture(t *testing.T) importFixture {
	t.Helper()

	notBefore := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

	party := writeImportContract(t, t.TempDir(),
		"{generation}", importRootID, "{generationCN}", "Vendor B Root 2026-12", "{notBefore}", notBefore.Format(time.RFC3339),
		"{domainRoot}", "rootGeneration: "+importRootID, "{external}", "")

	kmsClient := newFakeKMSDouble(t)
	rootSpec, err := party.RootSpec(importRootID)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(party.RootArtifactPath(importRootID)), 0o755))

	rootResult, err := ceremony.CreateRoot(t.Context(), kmsClient, rootSpec, ceremony.RootOptions{
		KeyARN: importKeyARN, ArtifactPath: party.RootArtifactPath(importRootID),
	})
	require.NoError(t, err)

	rootCertificate, err := rootResult.Artifact.Certificate()
	require.NoError(t, err)

	ownerDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(ownerDir, "pki-roots", "external"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(ownerDir, "pki-roots", "external", "vendor-b.pem"), []byte(rootResult.Artifact.CertificatePEM), 0o600))

	digest := sha256.Sum256(rootCertificate.Raw)
	server := writeImportContract(t, ownerDir,
		"{generation}", "example-root-2026-01", "{generationCN}", "Example Root 2026-01", "{notBefore}", notBefore.Format(time.RFC3339),
		"{domainRoot}", "externalRoot: "+importRootID,
		"{external}", "  trustedExternal:\n    - name: "+importRootID+"\n      certificate: external/vendor-b.pem\n      sha256: "+hex.EncodeToString(digest[:])+"\n")

	return importFixture{party: party, server: server, root: rootResult.Artifact, kms: kmsClient}
}

// signRequest is the party's sign-intermediate ceremony over the mount's
// request: the committed artifact.
func (f importFixture) signRequest(t *testing.T, csrPEM string) []byte {
	t.Helper()

	spec, err := f.party.DNSIntermediateSpec(importDomain, importRootID)
	require.NoError(t, err)

	plan, err := ceremony.PrepareIntermediate(spec, f.root, []byte(csrPEM))
	require.NoError(t, err)

	_, err = ceremony.SignIntermediate(t.Context(), f.kms, plan, ceremony.IntermediateOptions{KeyARN: importKeyARN, ConfirmTemplateSHA256: plan.TemplateSHA256})
	require.NoError(t, err)

	artifact, err := os.ReadFile(spec.ArtifactPath)
	require.NoError(t, err)

	return artifact
}

// pendingDoorPolicy is the party door's grant while its domain under an
// external root is pending: exactly what pkg/estate/stack's
// TestAPendingImportedDomainsDoorGrantsTheImportAlone pins the estate to.
func pendingDoorPolicy(mount, key string) model.Policy {
	return model.Policy{Name: "pki-admin", Rules: []model.Rule{
		{Path: mount + "/key/" + key, Capabilities: []string{model.CapRead}},
		{Path: mount + "/intermediate/set-signed", Capabilities: []string{model.CapUpdate}},
		{Path: mount + "/issuer/+", Capabilities: []string{model.CapRead, model.CapUpdate}},
	}}
}

// doorToken is a token made in namespace with policy alone, no default
// policy: what the party's door login gives.
func doorToken(t *testing.T, server *replay.Server, namespace string, policy model.Policy) string {
	t.Helper()

	_, err := server.Call(t.Context(), http.MethodPost, namespace, "sys/policies/acl/"+policy.Name, map[string]any{"policy": policy.HCL()})
	require.NoError(t, err)

	answer, err := server.Call(t.Context(), http.MethodPost, namespace, "auth/token/create", map[string]any{
		"policies": []string{policy.Name}, "no_default_policy": true, "ttl": "1h",
	})
	require.NoError(t, err)

	auth, _ := answer["auth"].(map[string]any)
	token := fmtString(auth["client_token"])
	require.NotEmpty(t, token)

	return token
}

// TestAPendingDomainsDoorImportsAndNothingElse is the door's grant on a
// pending domain under an external root, against a real server.
func TestAPendingDomainsDoorImportsAndNothingElse(t *testing.T) {
	binary := tool(t, "bao")
	address := devServer(t, binary)
	owner := &replay.Server{Address: address, Token: rootToken}
	ctx := t.Context()
	fixture := newImportFixture(t)

	// The server owner's run: both party namespaces, each with a domain
	// mount of the same name and a key of the same name in it (the worst
	// case: only the namespace tells them apart).
	csr := map[string]string{}

	for _, namespace := range []string{importNamespace, otherParty} {
		_, err := owner.Call(ctx, http.MethodPost, "", "sys/namespaces/"+namespace, map[string]any{})
		require.NoError(t, err)
		_, err = owner.Call(ctx, http.MethodPost, namespace, "sys/mounts/"+importMount, map[string]any{"type": "pki"})
		require.NoError(t, err)

		csr[namespace] = generateKey(t, owner, namespace, importMount)
	}

	artifact := fixture.signRequest(t, csr[importNamespace])

	importSpec, root, err := fixture.party.ImportSpec(importDomain)
	require.NoError(t, err)

	plan, err := ceremony.PrepareImport(importSpec, root, artifact, time.Now())
	require.NoError(t, err)

	token := doorToken(t, owner, importNamespace, pendingDoorPolicy(importMount, importIssuer))
	door := &replay.Server{Address: address, Token: token}

	partyServer, err := apply.NewServer(address, token, "")
	require.NoError(t, err)

	inRoot, err := partyServer.TokenInRoot(ctx, importNamespace)
	require.NoError(t, err)
	require.False(t, inRoot, "the door's token is the party namespace's")

	t.Run("another party's mount is refused, and nothing is written there", func(t *testing.T) {
		_, err := apply.ImportIntermediate(ctx, partyServer, otherParty, importMount, plan, false)
		require.ErrorContains(t, err, "permission denied")

		_, err = apply.ImportIntermediate(ctx, partyServer, otherParty, importMount, plan, true)
		require.ErrorContains(t, err, "permission denied", "not even the reads")

		for _, path := range []string{
			importMount + "/intermediate/set-signed", importMount + "/issuer/" + importIssuer, importMount + "/key/" + importIssuer,
		} {
			_, err := door.Call(ctx, http.MethodGet, otherParty, path, nil)
			require.ErrorContains(t, err, "permission denied", path)
		}

		_, err = door.Call(ctx, http.MethodPost, otherParty, importMount+"/intermediate/set-signed", map[string]any{"certificate": plan.ChainPEM})
		require.ErrorContains(t, err, "permission denied")

		_, err = owner.Call(ctx, http.MethodGet, otherParty, importMount+"/issuer/"+importIssuer, nil)
		require.Error(t, err, "nothing was imported in the other party's namespace")
	})

	t.Run("nothing else of its own mount", func(t *testing.T) {
		for path, body := range map[string]map[string]any{
			importMount + "/intermediate/generate/internal": {"common_name": "x", "key_type": "ec", "key_bits": 384},
			importMount + "/root/sign-intermediate":         {"csr": csr[otherParty], "common_name": "x"},
			importMount + "/config/urls":                    {"issuing_certificates": "https://x.example"},
			importMount + "/config/issuers":                 {"default": importIssuer},
			importMount + "/roles/x":                        {"allow_any_name": true},
			importMount + "/issuers/import/bundle":          {"pem_bundle": plan.ChainPEM},
			importMount + "/keys/import":                    {"pem_bundle": "x"},
			importMount + "/key/other":                      {"key_name": "y"},
			"sys/mounts/pki-x":                              {"type": "pki"},
		} {
			_, err := door.Call(ctx, http.MethodPost, importNamespace, path, body)
			require.ErrorContains(t, err, "permission denied", path)
		}
	})

	// The import, end to end, through the door's token with the command's
	// code: the key read, set-signed, the issuers read and the one named,
	// and the read-back.
	result, err := apply.ImportIntermediate(ctx, partyServer, importNamespace, importMount, plan, false)
	require.NoError(t, err)
	require.True(t, result.Written)

	again, err := apply.ImportIntermediate(ctx, partyServer, importNamespace, importMount, plan, false)
	require.NoError(t, err)
	assert.False(t, again.Written, "the same certificate again writes nothing")

	// The server owner's next run verifies it.
	ownerServer, err := apply.NewServer(address, rootToken, "")
	require.NoError(t, err)

	inputs := &estate.Inputs{Clusters: []estate.Cluster{{Name: "dev"}}}
	inputs.PKI.Contract = fixture.server

	imports, err := stack.ReadImports(ctx, ownerServer, inputs, map[string]string{importDomain: csr[importNamespace]})
	require.NoError(t, err)
	assert.Equal(t, []string{importDomain}, imports.Verified, "pending reasons: %v", imports.Pending)
}

// TestReadImportsBeforeTheNamespaceExists is the server owner's first run:
// it reads before its own apply creates the party namespace, the mount and
// the environment's child namespace. OpenBAO answers 404 for each, and the
// domain is pending; the run does not fail.
func TestReadImportsBeforeTheNamespaceExists(t *testing.T) {
	binary := tool(t, "bao")
	address := devServer(t, binary)
	ctx := t.Context()
	fixture := newImportFixture(t)

	ownerServer, err := apply.NewServer(address, rootToken, "")
	require.NoError(t, err)

	_, err = (&replay.Server{Address: address, Token: rootToken}).Call(ctx, http.MethodGet, importNamespace, importMount+"/key/"+importIssuer, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404", "OpenBAO's answer for a namespace that does not exist")
	assert.Contains(t, err.Error(), "namespace not found")

	inputs := &estate.Inputs{Clusters: []estate.Cluster{{Name: "dev"}}}
	inputs.PKI.Contract = fixture.server

	imports, err := stack.ReadImports(ctx, ownerServer, inputs, nil)
	require.NoError(t, err, "a namespace not created yet is pending, not a failure")
	assert.Empty(t, imports.Verified)
	assert.Contains(t, imports.Pending[importDomain], "no intermediate is imported yet")

	// The namespace exists, the mount not yet: the same.
	_, err = (&replay.Server{Address: address, Token: rootToken}).Call(ctx, http.MethodPost, "", "sys/namespaces/"+importNamespace, map[string]any{})
	require.NoError(t, err)

	imports, err = stack.ReadImports(ctx, ownerServer, inputs, nil)
	require.NoError(t, err, "a mount not created yet is pending, not a failure")
	assert.True(t, strings.Contains(imports.Pending[importDomain], "no intermediate is imported yet"), "%v", imports.Pending)
}
