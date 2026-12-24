package estate_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/model"
	"github.com/truvity/secrets/pkg/pki"
)

// catalogEstate is the example estate with a party's namespace (doors on),
// database levels admin and read, and the given projects (all in "alpha")
// with their catalog rows. declaredPrivate and declaredVendor are the
// credential roles the private domain and the party's domain declare.
func catalogEstate(t *testing.T, rows map[string]estate.CatalogRow, declaredPrivate, declaredVendor []string) estate.Inputs {
	t.Helper()

	in := withVendorNamespace(t, true)
	withDatabaseLevels(&in)

	in.ProjectCatalog = rows
	for project := range rows {
		in.Projects[project] = []string{"alpha"}
	}

	// Each role pins an organizational unit of its own.
	n := 0

	declare := func(domain *pki.DNSTrustDomain, names []string) {
		for _, name := range names {
			n++

			domain.CredentialRoles = append(domain.CredentialRoles, credentialRole(t, &in, name, fmt.Sprintf("ou_%d", n)))
		}
	}

	declare(in.PKI.Contract.DNSTrustDomain(in.PKI.Private), declaredPrivate)
	declare(in.PKI.Contract.DNSTrustDomain(vendor), declaredVendor)

	require.NoError(t, in.PKI.Contract.Validate())

	return in
}

// signsIn is the sign paths a group's policy grants in a model namespace.
func signsIn(t *testing.T, m *model.Desired, namespace, group string) []string {
	t.Helper()

	var paths []string

	for _, policy := range modelNamespace(t, m, namespace).Policies {
		if policy.Name == group {
			for _, rule := range policy.Rules {
				paths = append(paths, rule.Path)
			}
		}
	}

	return paths
}

func buildModel(t *testing.T, in estate.Inputs) (estate.Desired, *model.Desired) {
	t.Helper()

	desired, err := estate.Build(in)
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	return desired, m
}

func mountOf(t *testing.T, m *model.Desired, namespace string) string {
	t.Helper()

	mounts := modelNamespace(t, m, namespace).PKI
	for i := range mounts {
		if len(mounts[i].CredentialRoles) > 0 {
			return mounts[i].Path
		}
	}

	t.Fatalf("%s has no mount with credential roles", namespace)

	return ""
}

// A project with a catalog row signs with
// {db}-{vendor}-{product}-{customer}-{level}: in the environment's own
// namespace where the private domain declares it, in the party's
// `<vendor>/<env>` where the party's domain does. A project without a row
// keeps {db}-{project}-{level}.
func TestAPerCustomerScopeGrantsItsRoleWhereADomainDeclaresIt(t *testing.T) {
	in := catalogEstate(t,
		map[string]estate.CatalogRow{"shop-generic": {Vendor: "acme", Product: "shop", Customer: "generic"}},
		[]string{"db-acme-shop-generic-read", "db-shop-read"},
		[]string{"db-acme-shop-generic-admin"},
	)

	_, m := buildModel(t, in)

	const party = "vendor-a/alpha"

	assert.Equal(t, []string{mountOf(t, m, party) + "/sign/db-acme-shop-generic-admin"}, signsIn(t, m, party, "alpha:shop-generic:admin"))
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:shop-generic:admin"), "the private domain declares no admin role")

	assert.Equal(t, []string{mountOf(t, m, "alpha") + "/sign/db-acme-shop-generic-read"}, signsIn(t, m, "alpha", "alpha:shop-generic:read"))
	assert.Empty(t, signsIn(t, m, party, "alpha:shop-generic:read"))

	// The party's group is admitted through the roster's login alone.
	assert.Contains(t, modelNamespace(t, m, party).Groups, model.Group{
		Name: "alpha:shop-generic:admin", Policies: []string{"alpha:shop-generic:admin"}, Doors: []string{model.RosterMount},
	})

	// The project without a row is as it was: its own name, its own groups.
	assert.Equal(t, []string{mountOf(t, m, "alpha") + "/sign/db-shop-read"}, signsIn(t, m, "alpha", "alpha:shop:read"))
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:shop:admin"))
}

// The role name is derived from the row's parts, never matched by prefix,
// suffix or substring: a project whose product or customer contains
// another's gets exactly its own roles, and a role of the longer name does
// not grant the shorter's group, nor the other way round.
func TestPerCustomerRolesOfNamesThatContainEachOtherAreNotMixedUp(t *testing.T) {
	rows := map[string]estate.CatalogRow{
		"shop":       {Vendor: "acme", Product: "shop", Customer: "generic"},
		"shop-admin": {Vendor: "acme", Product: "shop-admin", Customer: "generic"},
		"cust-a":     {Vendor: "acme", Product: "crm", Customer: "a"},
		"cust-a-b":   {Vendor: "acme", Product: "crm", Customer: "a-b"},
	}

	in := catalogEstate(t, rows, []string{
		"db-acme-shop-generic-admin",      // shop
		"db-acme-shop-admin-generic-read", // shop-admin
		"db-acme-crm-a-admin",             // cust-a
	}, nil)

	_, m := buildModel(t, in)
	mount := mountOf(t, m, "alpha")

	assert.Equal(t, []string{mount + "/sign/db-acme-shop-generic-admin"}, signsIn(t, m, "alpha", "alpha:shop:admin"))
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:shop:read"))

	assert.Equal(t, []string{mount + "/sign/db-acme-shop-admin-generic-read"}, signsIn(t, m, "alpha", "alpha:shop-admin:read"))
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:shop-admin:admin"), "the shorter project's admin role is not the longer one's")

	assert.Equal(t, []string{mount + "/sign/db-acme-crm-a-admin"}, signsIn(t, m, "alpha", "alpha:cust-a:admin"))
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:cust-a-b:admin"), "customer a-b has no role of its own declared")
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:cust-a-b:read"))

	// Declared for the longer names too, each gets its own and only its own.
	rolesAll := []string{
		"db-acme-crm-a-admin", "db-acme-crm-a-b-admin", "db-acme-crm-a-b-read",
	}
	_, m = buildModel(t, catalogEstate(t, rows, rolesAll, nil))
	mount = mountOf(t, m, "alpha")

	assert.Equal(t, []string{mount + "/sign/db-acme-crm-a-admin"}, signsIn(t, m, "alpha", "alpha:cust-a:admin"))
	assert.Empty(t, signsIn(t, m, "alpha", "alpha:cust-a:read"))
	assert.Equal(t, []string{mount + "/sign/db-acme-crm-a-b-admin"}, signsIn(t, m, "alpha", "alpha:cust-a-b:admin"))
	assert.Equal(t, []string{mount + "/sign/db-acme-crm-a-b-read"}, signsIn(t, m, "alpha", "alpha:cust-a-b:read"))
}

// A role nobody declares grants nothing: no group, no policy, no DBRole.
func TestAPerCustomerScopeWithNoDeclaredRoleGetsNoGrant(t *testing.T) {
	in := catalogEstate(t,
		map[string]estate.CatalogRow{"shop-generic": {Vendor: "acme", Product: "shop", Customer: "generic"}},
		[]string{"db-other-shop-generic-admin"}, // a different vendor's
		[]string{"db-shop-generic-admin"},       // the old-style name of a project that has a row
	)

	desired, m := buildModel(t, in)

	for _, namespace := range []string{"alpha", "vendor-a/alpha"} {
		for _, level := range []string{"admin", "read"} {
			assert.Empty(t, signsIn(t, m, namespace, "alpha:shop-generic:"+level), "%s %s", namespace, level)
		}

		for _, group := range modelNamespace(t, m, namespace).Groups {
			assert.NotContains(t, []string{"alpha:shop-generic:admin", "alpha:shop-generic:read"}, group.Name, namespace)
		}
	}

	for _, role := range desired.DBRoles() {
		assert.NotEqual(t, "shop-generic", role.Project)
	}
}

// DBRoles lists a per-customer role once for each domain that declares it,
// with the level group that signs it and where it signs and logs in.
func TestDBRolesListsThePerCustomerRolesWithTheirGroups(t *testing.T) {
	in := catalogEstate(t,
		map[string]estate.CatalogRow{"shop-generic": {Vendor: "acme", Product: "shop", Customer: "generic"}},
		[]string{"db-acme-shop-generic-read"},
		[]string{"db-acme-shop-generic-admin"},
	)

	desired, m := buildModel(t, in)

	var got []estate.DBRole

	for _, role := range desired.DBRoles() {
		if role.Project == "shop-generic" {
			got = append(got, role)
		}
	}

	require.Len(t, got, 2)

	admin := got[slices.IndexFunc(got, func(r estate.DBRole) bool { return r.Level == "admin" })]
	assert.Equal(t, estate.DBRole{
		Environment: "alpha", Project: "shop-generic", Level: "admin", Group: "alpha:shop-generic:admin",
		TrustDomain: vendor, Namespace: "vendor-a/alpha", Mount: mountOf(t, m, "vendor-a/alpha"), Role: "db-acme-shop-generic-admin",
		LoginNamespace: "vendor-a/alpha", LoginMount: model.RosterMount, LoginRole: model.RosterRole,
	}, admin)

	read := got[slices.IndexFunc(got, func(r estate.DBRole) bool { return r.Level == "read" })]
	assert.Equal(t, "db-acme-shop-generic-read", read.Role)
	assert.Equal(t, "alpha:shop-generic:read", read.Group)
	assert.Equal(t, "alpha", read.Namespace)
	assert.Equal(t, "private", read.TrustDomain)
	assert.Equal(t, read.Mount+"/sign/db-acme-shop-generic-read", read.SignPath())
}

// An empty ProjectCatalog is no catalog: the estate builds exactly what it
// does without the field.
func TestAnEmptyProjectCatalogChangesNothing(t *testing.T) {
	was := catalogEstate(t, nil, []string{"db-shop-read"}, []string{"db-shop-admin"})
	now := catalogEstate(t, map[string]estate.CatalogRow{}, []string{"db-shop-read"}, []string{"db-shop-admin"})

	wasDesired, wasModel := buildModel(t, was)
	nowDesired, nowModel := buildModel(t, now)

	assert.Equal(t, wasModel, nowModel)
	assert.Equal(t, wasDesired.Namespaces, nowDesired.Namespaces)
	assert.Equal(t, wasDesired.Vendors, nowDesired.Vendors)
	assert.Equal(t, wasDesired.DBRoles(), nowDesired.DBRoles())
	assert.NotEmpty(t, signsIn(t, wasModel, "vendor-a/alpha", "alpha:shop:admin"), "the old-style roles still grant")
}

// The input's refusals: a row names a project of Projects and all three
// parts as plain name parts, and no two projects derive one role.
func TestProjectCatalogRefusals(t *testing.T) {
	row := estate.CatalogRow{Vendor: "acme", Product: "shop", Customer: "generic"}

	for name, test := range map[string]struct {
		rows map[string]estate.CatalogRow
		want string
	}{
		"a row for no project":    {map[string]estate.CatalogRow{"ghost": row}, `"ghost", which is no project`},
		"no vendor":               {map[string]estate.CatalogRow{"p": {Product: "shop", Customer: "generic"}}, `the vendor ""`},
		"no product":              {map[string]estate.CatalogRow{"p": {Vendor: "acme", Customer: "generic"}}, `the product ""`},
		"a customer with a colon": {map[string]estate.CatalogRow{"p": {Vendor: "acme", Product: "shop", Customer: "a:b"}}, `the customer "a:b"`},
		"a product with a slash":  {map[string]estate.CatalogRow{"p": {Vendor: "acme", Product: "a/b", Customer: "generic"}}, `the product "a/b"`},
		"a vendor with a space":   {map[string]estate.CatalogRow{"p": {Vendor: "ac me", Product: "shop", Customer: "generic"}}, `the vendor "ac me"`},
		"two rows, one role":      {map[string]estate.CatalogRow{"p": row, "q": row}, `both derive the database role "db-acme-shop-generic-admin"`},
		"parts that join the same": {map[string]estate.CatalogRow{
			"p": {Vendor: "acme", Product: "shop", Customer: "admin-generic"},
			"q": {Vendor: "acme", Product: "shop-admin", Customer: "generic"},
		}, "both derive the database role"},
		"a row and a plain name": {map[string]estate.CatalogRow{"acme-shop-generic": row, "p": row}, "both derive the database role"},
	} {
		t.Run(name, func(t *testing.T) {
			in := withVendorNamespace(t, false)
			withDatabaseLevels(&in)

			for project := range test.rows {
				if project != "ghost" {
					in.Projects[project] = []string{"alpha"}
				}
			}

			in.ProjectCatalog = test.rows

			wantBuildError(t, in, test.want)
		})
	}

	// A project without a row named like another's derived name is refused
	// too: the plain name is the one the other's row derives.
	in := withVendorNamespace(t, false)
	withDatabaseLevels(&in)
	in.Projects["acme-shop-generic"] = []string{"alpha"}
	in.Projects["p"] = []string{"alpha"}
	in.ProjectCatalog = map[string]estate.CatalogRow{"p": row}

	wantBuildError(t, in, `projects "acme-shop-generic" and "p" both derive the database role "db-acme-shop-generic-admin"`)
}
