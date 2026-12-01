package estate_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
	"github.com/truvity/secrets/pkg/model"
)

const nextIdentity = example.NextIdentity

func withNextIdentity(t *testing.T) estate.Inputs {
	t.Helper()

	in := example.Inputs(t, "testdata/contract.yaml")
	example.WithNextIdentity(t, &in)

	return in
}

func issuingCAOf(desired estate.Desired, namespace, domain string) *estate.IssuingCA {
	cas := issuingCAsOf(desired, namespace)
	for i := range cas {
		if cas[i].TrustDomain == domain {
			return &cas[i]
		}
	}

	return nil
}

// A second identity domain issues beside the first where both are signed,
// under its own root, issuer name and trust domain; the first is what it
// was everywhere.
func TestASecondIdentityDomainIssuesBesideTheFirst(t *testing.T) {
	was, err := estate.Build(example.Inputs(t, "testdata/contract.yaml"))
	require.NoError(t, err)

	desired, err := estate.Build(withNextIdentity(t))
	require.NoError(t, err)

	for i := range was.Namespaces {
		name := was.Namespaces[i].Name
		assert.Equal(t, issuingCAOf(was, name, "identity"), issuingCAOf(desired, name, "identity"), "%s: the first identity domain changed", name)
	}

	next := issuingCAOf(desired, "alpha", nextIdentity)
	require.NotNil(t, next, "alpha has no CA of the second identity domain")
	assert.Equal(t, "example-identity-example-root-2027-03-alpha", next.IssuerName)
	assert.Equal(t, "pki-identity-next", next.Mount)
	assert.Equal(t, "Example Next", next.Organization)
	assert.Equal(t, []string{"alpha.shared.example.private"}, next.PermittedURIDomains)
	assert.Equal(t, "identity-next-ca", next.AuthRole)
	assert.True(t, next.External)

	first := issuingCAOf(desired, "alpha", "identity")
	require.NotNil(t, first)
	assert.NotEqual(t, first.IssuerName, next.IssuerName)
}

// One identity domain may be pending in an environment where the other is
// live: beta's second CA is unsigned, alpha's first is signed.
func TestOneIdentityDomainPendingWhileTheOtherIsLive(t *testing.T) {
	in := withNextIdentity(t)
	in.PKI.Signed = map[string]bool{"beta": true}

	desired, err := estate.Build(in)
	require.NoError(t, err)

	assert.Nil(t, issuingCAOf(desired, "alpha", "identity"), "alpha's first CA is pending")
	assert.NotNil(t, issuingCAOf(desired, "alpha", nextIdentity), "alpha's second CA is signed")
	assert.NotNil(t, issuingCAOf(desired, "beta", "identity"), "beta's first CA is signed")
	assert.Nil(t, issuingCAOf(desired, "beta", nextIdentity), "beta's second CA is pending")
}

// The second domain may take the private zone too: both CAs constrain an
// environment to the same trust domain (a root rotation), under two roots.
func TestTwoIdentityDomainsMayShareATrustDomain(t *testing.T) {
	in := withNextIdentity(t)
	in.PKI.Identities[0].Zone = estate.ZoneSourcePrivate

	for i := range in.Clusters {
		delete(in.Clusters[i].Zones, nextIdentity)
	}

	desired, err := estate.Build(in)
	require.NoError(t, err)

	first, next := issuingCAOf(desired, "alpha", "identity"), issuingCAOf(desired, "alpha", nextIdentity)
	require.NotNil(t, first)
	require.NotNil(t, next)
	assert.Equal(t, first.PermittedURIDomains, next.PermittedURIDomains)
	assert.NotEqual(t, first.IssuerName, next.IssuerName)
}

// Identity and Signed are the first entry's spelling: the same domain
// spelled as the first entry of Identities builds the same state and the
// same legacy names.
func TestTheFirstIdentityDomainHasTwoSpellings(t *testing.T) {
	in := example.Inputs(t, "testdata/contract.yaml")

	was, err := estate.Build(in)
	require.NoError(t, err)

	in.PKI.Identities = []estate.IdentityDomain{{Name: in.PKI.Identity, Zone: estate.ZoneSourcePrivate, Signed: in.PKI.Signed}}
	in.PKI.Identity, in.PKI.Signed = "", nil

	desired, err := estate.Build(in)
	require.NoError(t, err)

	assert.True(t, reflect.DeepEqual(was.Namespaces, desired.Namespaces), "the namespaces differ")
	assert.Equal(t, was.LegacyResourceNames(), desired.LegacyResourceNames())
}

// Only the first identity domain's resources keep legacy names.
func TestOnlyTheFirstIdentityDomainIsRenamed(t *testing.T) {
	desired, err := estate.Build(withNextIdentity(t))
	require.NoError(t, err)

	for to := range desired.LegacyResourceNames() {
		assert.NotContains(t, to, "example-root-2027-03", "a resource of the second identity domain is renamed")
	}
}

func TestIdentityDomainRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(in *estate.Inputs)
		want   string
	}{
		"no such domain": {func(in *estate.Inputs) {
			in.PKI.Identities[0].Name = "nowhere"
		}, `identity domain "nowhere" is no uri trust domain of the contract`},
		"no zone source": {func(in *estate.Inputs) {
			in.PKI.Identities[0].Zone = ""
		}, `identity domain identity-next has zone source "": it is "private" or "zones"`},
		"named twice": {func(in *estate.Inputs) {
			in.PKI.Identities[0].Name = "identity"
		}, `identity domain "identity" is named twice`},
		"a shared issuing mount": {func(in *estate.Inputs) {
			in.PKI.Contract.URITrustDomain(nextIdentity).Placement.IssuingMount = "pki-identity"
		}, "identity domains identity and identity-next share the issuing mount pki-identity"},
		"no zone on a cluster it reaches": {func(in *estate.Inputs) {
			delete(in.Clusters[clusterAtIn(in, "beta")].Zones, nextIdentity)
		}, "cluster beta has no identity-next zone"},
		"a zone on a cluster it does not reach": {func(in *estate.Inputs) {
			in.PKI.Contract.URITrustDomain(nextIdentity).Environments = []string{"alpha"}
		}, `cluster beta has a zone for "identity-next"`},
		"a zone for a private-zone domain": {func(in *estate.Inputs) {
			in.PKI.Identities[0].Zone = estate.ZoneSourcePrivate
		}, `cluster alpha has a zone for "identity-next"`},
		"in a party's namespace": {func(in *estate.Inputs) {
			in.PKI.Contract.URITrustDomain(nextIdentity).Namespace = "vendor-a"
		}, "trust domain identity-next is the estate's own"},
	} {
		t.Run(name, func(t *testing.T) {
			in := withNextIdentity(t)
			tc.mutate(&in)
			wantBuildError(t, in, tc.want)
		})
	}
}

func clusterAtIn(in *estate.Inputs, name string) int {
	for i := range in.Clusters {
		if in.Clusters[i].Name == name {
			return i
		}
	}

	return -1
}

// identityChains tells identity domains apart.
type identityChains struct {
	recordingChains
}

func (r *identityChains) IdentityEnvironmentCA(trustDomain, environment, zone, generation string) (estate.Chain, error) {
	r.asked[trustDomain+" "+environment] = zone + " " + generation

	return estate.Chain{PEM: "chain"}, nil
}

// Each identity domain's environment CA is loaded under its own name, zone
// and root; a loader that cannot tell them apart still loads the first and
// refuses the second.
func TestIdentityChainsLoadEachDomainsOwnCA(t *testing.T) {
	desired, err := estate.Build(withNextIdentity(t))
	require.NoError(t, err)

	first := model.IssuerRef{Namespace: "alpha", Mount: "pki-identity", Issuer: "example-identity-2026-09-alpha-root-signed"}
	next := model.IssuerRef{Namespace: "alpha", Mount: "pki-identity-next", Issuer: "example-identity-example-root-2027-03-alpha"}

	chains := &identityChains{recordingChains{asked: map[string]string{}}}
	signed := desired.SignedChain(context.Background(), nil, chains)

	for _, ref := range []model.IssuerRef{first, next} {
		_, err := signed(ref)
		require.NoError(t, err, ref.String())
	}

	assert.Equal(t, map[string]string{
		"identity alpha":        "alpha.example.private example-root-2026-09",
		nextIdentity + " alpha": "alpha.shared.example.private " + example.NextIdentityRoot,
	}, chains.asked)

	plain := &recordingChains{asked: map[string]string{}}
	signed = desired.SignedChain(context.Background(), nil, plain)

	_, err = signed(first)
	require.NoError(t, err)
	assert.Equal(t, "example-root-2026-09", plain.asked["environment alpha"])

	_, err = signed(next)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "implement estate.IdentityChains"), err.Error())
}
