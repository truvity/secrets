// identity_domains_test.go proves ADR 0010's decision 3 against a real
// server: two workload-identity domains in one environment, each with its
// environment CA under a root of its own, constrained to the same SPIFFE
// trust domain (a root rotation), both issuing at once. A peer that trusts
// both roots accepts a leaf of either; a peer that still trusts only the
// first root refuses the second's leaf, which is why the cut-over is per
// cluster and both roots are trusted first.
//
// The names are the ones pkg/pki derives for such a contract: each domain's
// own issuing mount, and an issuer (and key) name that carries the
// generation through environmentCA.issuerNamePattern's "{generation}".
package conformance_test

import (
	"crypto/elliptic"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/internal/replay"
	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/ceremony"
	"github.com/truvity/secrets/pkg/model"
	"github.com/truvity/secrets/pkg/pki"
)

const (
	identityDomainsEnvironment = "dev"
	identityDomainsValue       = "dev.example.internal"
)

// identityDomainCA is one identity domain's environment CA, installed.
type identityDomainCA struct {
	mount  string
	issuer string
	root   *x509.Certificate
	ca     *x509.Certificate
}

func TestTwoIdentityDomainsConformance(t *testing.T) {
	binary := tool(t, "bao")
	address := devServer(t, binary)
	server := &replay.Server{Address: address, Token: rootToken}
	ctx := t.Context()

	_, err := server.Call(ctx, http.MethodPost, "", "sys/namespaces/"+identityDomainsEnvironment, map[string]any{})
	require.NoError(t, err)

	// The two domains as pkg/pki names them: the second's issuer pattern
	// carries its generation, so its name is distinct and recognisable.
	first := &pki.URITrustDomain{
		Name: "identity", RootGeneration: "conformance-root-2026",
		EnvironmentCA: &pki.EnvironmentCA{IssuerNamePattern: "identity-{environment}"},
	}
	second := &pki.URITrustDomain{
		Name: "identity-next", RootGeneration: "conformance-root-2027",
		EnvironmentCA: &pki.EnvironmentCA{IssuerNamePattern: "identity-{generation}-{environment}"},
	}

	install := func(domain *pki.URITrustDomain, mount string) identityDomainCA {
		t.Helper()

		issuer := domain.EnvironmentCAIssuerName(identityDomainsEnvironment)
		kmsClient := newFakeKMSDouble(t)
		keyARN := "arn:aws:kms:eu-example-1:111122223333:key/mrk-" + domain.RootGeneration
		notBefore := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

		rootResult, err := ceremony.CreateRoot(ctx, kmsClient, ceremony.RootSpec{
			GenerationID: domain.RootGeneration, CommonName: "Conformance Root " + domain.RootGeneration,
			NotBefore: notBefore, Lifetime: 87600 * time.Hour, MaxPathLen: 1,
		}, ceremony.RootOptions{KeyARN: keyARN, ArtifactPath: t.TempDir() + "/root.yaml"})
		require.NoError(t, err)

		// The bootstrap: the environment's mount, and the key the server
		// generates under the issuer's name (apply.BootstrapEnvironmentCA).
		_, err = server.Call(ctx, http.MethodPost, identityDomainsEnvironment, "sys/mounts/"+mount, map[string]any{"type": "pki"})
		require.NoError(t, err)

		spec := ceremony.IntermediateSpec{
			TrustDomain:         domain.Name + "-" + identityDomainsEnvironment,
			GenerationID:        domain.RootGeneration,
			CommonName:          identityDomainsValue + " Workload Identity CA",
			NotBefore:           notBefore,
			Lifetime:            8760 * time.Hour,
			MaxPathLen:          0,
			PermittedURIDomains: []string{identityDomainsValue},
			RootArtifactPath:    "root.yaml",
			ArtifactPath:        t.TempDir() + "/" + issuer + ".yaml",
		}

		answer, err := server.Call(ctx, http.MethodPost, identityDomainsEnvironment, mount+"/intermediate/generate/internal", map[string]any{
			"common_name": spec.CommonName, "key_name": issuer, "key_type": "ec", "key_bits": 384, "exclude_cn_from_sans": true,
		})
		require.NoError(t, err)
		data, _ := answer["data"].(map[string]any)

		// The ceremony, under this domain's own root.
		plan, err := ceremony.PrepareIntermediate(spec, rootResult.Artifact, []byte(fmtString(data["csr"])))
		require.NoError(t, err)
		result, err := ceremony.SignIntermediate(ctx, kmsClient, plan, ceremony.IntermediateOptions{KeyARN: keyARN, ConfirmTemplateSHA256: plan.TemplateSHA256})
		require.NoError(t, err)
		signed, err := ceremony.VerifySignedIntermediate(spec, rootResult.Artifact, result.Artifact)
		require.NoError(t, err)

		// The install, and the issuer named as the apply names it.
		answer, err = server.Call(ctx, http.MethodPost, identityDomainsEnvironment, mount+"/intermediate/set-signed", map[string]any{"certificate": signed.ChainPEM})
		require.NoError(t, err)
		data, _ = answer["data"].(map[string]any)
		imported, _ := data["imported_issuers"].([]any)
		require.NotEmpty(t, imported)

		for _, id := range imported {
			read, err := server.Call(ctx, http.MethodGet, identityDomainsEnvironment, mount+"/issuer/"+fmtString(id), nil)
			require.NoError(t, err)
			readData, _ := read["data"].(map[string]any)

			if parseCertificate(t, readData["certificate"]).Equal(signed.Certificate) {
				_, err = server.Call(ctx, http.MethodPost, identityDomainsEnvironment, mount+"/issuer/"+fmtString(id), map[string]any{"issuer_name": issuer})
				require.NoError(t, err)
			}
		}

		root, err := rootResult.Artifact.Certificate()
		require.NoError(t, err)

		return identityDomainCA{mount: mount, issuer: issuer, root: root, ca: signed.Certificate}
	}

	cas := []identityDomainCA{install(first, "pki-identity"), install(second, "pki-identity-next")}
	require.Equal(t, "identity-dev", cas[0].issuer)
	require.Equal(t, "identity-conformance-root-2027-dev", cas[1].issuer)

	role := model.PKIRole{
		Name: "identity", Server: true, Client: true, KeyCurve: model.CurveP384, TTL: "1h", MaxTTL: "1h",
		AllowedURISANs: []string{"spiffe://" + identityDomainsValue + "/*"},
	}
	require.NoError(t, role.Validate())

	leaves := make([]*x509.Certificate, len(cas))

	for i, ca := range cas {
		// Each issuer is read back by its name: two domains, two issuers,
		// in one environment.
		read, err := server.Call(ctx, http.MethodGet, identityDomainsEnvironment, ca.mount+"/issuer/"+ca.issuer, nil)
		require.NoError(t, err, "issuer %s", ca.issuer)
		readData, _ := read["data"].(map[string]any)
		require.True(t, parseCertificate(t, readData["certificate"]).Equal(ca.ca))

		_, err = server.Call(ctx, http.MethodPost, identityDomainsEnvironment, ca.mount+"/roles/"+role.Name, map[string]any{
			"issuer_ref": ca.issuer, "allowed_domains": []string{}, "allow_any_name": false, "allow_ip_sans": false,
			"allowed_uri_sans": role.AllowedURISANs, "enforce_hostnames": false, "require_cn": false, "use_csr_sans": false,
			"server_flag": role.Server, "client_flag": role.Client, "key_type": "ec", "key_bits": apply.LeafKeyBits(role.KeyCurve),
			"ttl": role.TTL, "max_ttl": role.MaxTTL,
		})
		require.NoError(t, err)

		answer, err := server.Call(ctx, http.MethodPost, identityDomainsEnvironment, ca.mount+"/sign/"+role.Name, map[string]any{
			"csr": csr(t, elliptic.P384(), ""), "uri_sans": "spiffe://" + identityDomainsValue + "/ns/a/sa/b",
		})
		require.NoError(t, err, "%s signs", ca.issuer)
		data, _ := answer["data"].(map[string]any)
		leaves[i] = parseCertificate(t, data["certificate"])
	}

	verify := func(leaf *x509.Certificate, roots ...*x509.Certificate) error {
		pool, intermediates := x509.NewCertPool(), x509.NewCertPool()
		for _, root := range roots {
			pool.AddCert(root)
		}

		for _, ca := range cas {
			intermediates.AddCert(ca.ca)
		}

		_, err := leaf.Verify(x509.VerifyOptions{
			Roots: pool, Intermediates: intermediates, CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})

		return err
	}

	t.Run("a peer trusting both roots accepts a leaf of either domain", func(t *testing.T) {
		for _, leaf := range leaves {
			require.NoError(t, verify(leaf, cas[0].root, cas[1].root))
		}
	})

	t.Run("a peer trusting only the first root refuses the second domain's leaf", func(t *testing.T) {
		require.NoError(t, verify(leaves[0], cas[0].root))
		require.Error(t, verify(leaves[1], cas[0].root))
	})

	t.Run("each domain's CA holds its own environment's trust domain alone", func(t *testing.T) {
		for _, ca := range cas {
			_, err := server.Call(ctx, http.MethodPost, identityDomainsEnvironment, ca.mount+"/sign/"+role.Name, map[string]any{
				"csr": csr(t, elliptic.P384(), ""), "uri_sans": "spiffe://other.test/ns/a/sa/b",
			})
			requireStatus(t, err, http.StatusBadRequest, "other.test is not "+identityDomainsValue)
		}
	})
}
