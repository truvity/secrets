package apply_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/model"
)

// importedEdge is the example with its external edge intermediate turned
// into one a party imported itself (ADR 0010).
func importedEdge(t *testing.T) *model.Desired {
	t.Helper()

	desired := example(t)

	for i := range desired.Root.PKI {
		for j := range desired.Root.PKI[i].Issuers {
			if issuer := &desired.Root.PKI[i].Issuers[j]; issuer.Name == "example-edge" {
				issuer.External, issuer.Imported = false, true

				return desired
			}
		}
	}

	t.Fatal("the example has no example-edge issuer in root")

	return nil
}

// An imported issuer's key and request are the run's, and the issuer the
// party named is adopted by name; its certificate is never written: no
// set-signed, no signature, and no chain asked for.
func TestAnImportedIssuerRegistersNoSetSigned(t *testing.T) {
	opts := options()
	opts.SignedChain = nil

	m, result, err := deploy(t, importedEdge(t), opts, false)
	require.NoError(t, err)

	_, imported := m.named("example-edge-import")
	assert.False(t, imported, "the party imported the certificate: the run writes none")

	_, signed := m.named("example-edge-signed")
	assert.False(t, signed)

	csr, ok := m.named("example-edge-csr")
	require.True(t, ok, "the key and its request are the run's")
	assert.True(t, csr.Protect)

	issuer, ok := m.named("example-edge-issuer")
	require.True(t, ok)
	assert.Equal(t, "example-edge", issuer.Inputs["issuerRef"], "adopted by the name the party gave it")
	assert.Equal(t, "example-edge", issuer.Inputs["issuerName"])
	assert.Equal(t, "crl-signing,issuing-certificates,read-only", issuer.Inputs["usage"])
	assert.Contains(t, issuer.DependsOn, "example-edge-csr")
	assert.True(t, issuer.Protect)

	assert.Contains(t, result.CertificateRequests, "example-edge", "its request is still exported")
}
