package estate_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
	"github.com/truvity/secrets/pkg/model"
)

// withPartySuccessor is the vendor domain in its party namespace under the
// party's own root, with a signed successor beside it: both intermediates
// live in `vendor-a`, both are the party root's.
func withPartySuccessor(t *testing.T) estate.Inputs {
	t.Helper()

	in := withVendorNamespace(t, false)
	example.WithVendorRoot(t, &in)
	addSuccessor(t, &in)

	return in
}

// A domain intermediate in a party's namespace carries that namespace in
// the view; one in root carries none.
func TestAPartyDomainAuthorityCarriesItsNamespace(t *testing.T) {
	desired, err := estate.Build(withPartySuccessor(t))
	require.NoError(t, err)

	for _, domain := range desired.PKI.Domains {
		switch domain.TrustDomain {
		case vendor, successor:
			assert.Equal(t, example.VendorNamespace, domain.Namespace, domain.TrustDomain)
		default:
			assert.Empty(t, domain.Namespace, domain.TrustDomain)
		}
	}
}

// The chain the apply asks for each external issuer of the party's
// namespace, exactly as the apply names it, is the domain intermediate's,
// loaded under the domain's own root: never looked for as an environment's
// identity CA.
func TestAPartyNamespaceDomainIntermediateLoadsUnderItsOwnRoot(t *testing.T) {
	desired, err := estate.Build(withPartySuccessor(t))
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	chains := &recordingChains{asked: map[string]string{}}
	signed := desired.SignedChain(context.Background(), nil, chains)

	party := modelNamespace(t, m, example.VendorNamespace)

	asked := 0

	for _, mount := range party.PKI {
		for _, issuer := range mount.Issuers {
			if !issuer.External {
				continue
			}

			chain, err := signed(model.IssuerRef{Namespace: party.Name, Mount: mount.Path, Issuer: issuer.Name})
			require.NoError(t, err, issuer.Name)
			assert.Equal(t, "chain", chain)

			asked++
		}
	}

	assert.Equal(t, 2, asked, "the domain and its successor")
	assert.Equal(t, map[string]string{"domain " + vendor: example.VendorRoot, "domain " + successor: example.VendorRoot}, chains.asked)

	// The same issuer named in another namespace is none this state
	// declares: the namespace is part of the reference.
	at := slices.IndexFunc(desired.PKI.Domains, func(d estate.DomainAuthority) bool { return d.TrustDomain == successor })
	require.GreaterOrEqual(t, at, 0)

	domain := desired.PKI.Domains[at]

	for _, namespace := range []string{"", "alpha", "vendor-c"} {
		_, err := signed(model.IssuerRef{Namespace: namespace, Mount: domain.Mount, Issuer: domain.IssuerName})
		require.Error(t, err, "namespace %q", namespace)
	}
}

// The restore check, whose policy lives in root, reads a party domain's
// intermediate under `<namespace>/`, and names no root path for it.
func TestTheRestoreCheckReadsAPartyDomainInItsNamespace(t *testing.T) {
	desired, err := estate.Build(withPartySuccessor(t))
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	policy := restoreCheckPolicy(t, &desired, m)

	for _, domain := range desired.PKI.Domains {
		prefix := domain.Mount
		if domain.Namespace != "" {
			prefix = domain.Namespace + "/" + domain.Mount
		}

		assert.Equal(t, []string{model.CapRead}, policy[prefix+"/cert/ca"], domain.TrustDomain)
		assert.Equal(t, []string{model.CapRead}, policy[prefix+"/issuer/"+domain.IssuerName+"/json"], domain.TrustDomain)

		if domain.Namespace != "" {
			for path := range policy {
				assert.False(t, strings.HasPrefix(path, domain.Mount+"/"), "%s's mount is named as a root path: %s", domain.TrustDomain, path)
			}
		}
	}
}

// An estate without a party namespace keeps its restore check as it was:
// every domain intermediate in root.
func TestTheRestoreCheckOfRootDomainsIsUnchanged(t *testing.T) {
	desired, err := estate.Build(withVendorRoot(t))
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	policy := restoreCheckPolicy(t, &desired, m)

	for _, domain := range desired.PKI.Domains {
		assert.Empty(t, domain.Namespace)
		assert.Equal(t, []string{model.CapRead}, policy[domain.Mount+"/cert/ca"], domain.TrustDomain)
	}
}

// restoreCheckPolicy is the restore check's root policy, path to
// capabilities.
func restoreCheckPolicy(t *testing.T, desired *estate.Desired, m *model.Desired) map[string][]string {
	t.Helper()

	name := desired.Inputs().Names.Jobs.RestoreCheck.Policy

	at := slices.IndexFunc(m.Root.Policies, func(p model.Policy) bool { return p.Name == name })
	require.GreaterOrEqual(t, at, 0, "root has no %s policy", name)

	policy := map[string][]string{}
	for _, rule := range m.Root.Policies[at].Rules {
		policy[rule.Path] = rule.Capabilities
	}

	return policy
}
