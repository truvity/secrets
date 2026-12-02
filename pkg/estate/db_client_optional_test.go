package estate_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/pki"
)

// withoutDBClient is the estate with no shared client role: PKI.DBClientRole
// empty and the private domain declaring none.
func withoutDBClient(t *testing.T, in estate.Inputs) estate.Inputs {
	t.Helper()

	private := in.PKI.Contract.DNSTrustDomain(in.PKI.Private)
	private.CredentialRoles = slices.DeleteFunc(slices.Clone(private.CredentialRoles), func(r pki.CredentialRole) bool {
		return r.Name == in.PKI.DBClientRole
	})
	in.PKI.DBClientRole = ""

	require.NoError(t, in.PKI.Contract.Validate())

	return in
}

// An empty PKI.DBClientRole is an estate with no shared client role: it
// builds with the private domain declaring none, grants neither the client
// group nor any project's DBA group a signing path, lists no shared role,
// and leaves the per-customer level grants exactly as they were.
func TestAnEstateWithNoDBClientRoleBuildsWithoutItsGrants(t *testing.T) {
	rows := map[string]estate.CatalogRow{"shop-generic": {Vendor: "acme", Product: "shop", Customer: "generic"}}
	roles := []string{"db-acme-shop-generic-read", "db-shop-read"}
	vendorRoles := []string{"db-acme-shop-generic-admin"}

	with := catalogEstate(t, rows, roles, vendorRoles)
	withDesired, withModel := buildModel(t, with)

	// The shared role is granted, listed and signed while it is declared.
	require.NotEmpty(t, signsIn(t, withModel, "alpha", "alpha:db:client"))
	require.NotEmpty(t, signsIn(t, withModel, "alpha", "alpha:shop:dba"))
	require.True(t, slices.ContainsFunc(withDesired.DBRoles(), func(r estate.DBRole) bool { return r.Project == "" }))

	without := withoutDBClient(t, catalogEstate(t, rows, roles, vendorRoles))
	withoutDesired, withoutModel := buildModel(t, without)

	for _, group := range []string{"alpha:db:client", "alpha:shop:dba", "alpha:shop-generic:dba", "beta:db:client", "beta:shop:dba"} {
		for _, namespace := range []string{"alpha", "beta", "vendor-a/alpha"} {
			assert.Empty(t, signsIn(t, withoutModel, namespace, group), "%s signs in %s", group, namespace)
		}
	}

	for _, role := range withoutDesired.DBRoles() {
		assert.NotEmpty(t, role.Project, "the shared client role is listed: %+v", role)
	}

	// The level grants, and the roles that carry them, are what they were.
	isLevel := func(r estate.DBRole) bool { return r.Project != "" }
	assert.Equal(t,
		slices.DeleteFunc(withDesired.DBRoles(), func(r estate.DBRole) bool { return !isLevel(r) }),
		withoutDesired.DBRoles())

	for _, group := range []string{"alpha:shop-generic:admin", "alpha:shop-generic:read", "alpha:shop:read", "alpha:shop:admin"} {
		for _, namespace := range []string{"alpha", "vendor-a/alpha"} {
			assert.Equal(t, signsIn(t, withModel, namespace, group), signsIn(t, withoutModel, namespace, group), "%s in %s", group, namespace)
		}
	}

	assert.NotEmpty(t, signsIn(t, withoutModel, "alpha", "alpha:shop-generic:read"))
	assert.NotEmpty(t, signsIn(t, withoutModel, "vendor-a/alpha", "alpha:shop-generic:admin"))
}

// A client role that is named but not declared is still refused, with the
// message it always had: a typo must fail loudly, not opt out.
func TestADBClientRoleNamedButNotDeclaredIsRefused(t *testing.T) {
	in := withVendorNamespace(t, true)
	in.PKI.DBClientRole = "db-clinet"

	_, err := estate.Build(in)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the PKI contract declares no db-clinet credential role on the private trust domain")
}
