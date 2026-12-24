package estate_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
	"github.com/truvity/secrets/pkg/model"
	"github.com/truvity/secrets/pkg/pki"
)

// withDatabaseLevels gives the example estate project database levels: the
// "shop" project (in alpha and beta) has an admin and a read group, each
// signing with {db}-shop-{level}.
func withDatabaseLevels(in *estate.Inputs) {
	in.Groups.DBLevels = []string{"admin", "read"}
	in.PKI.DBProjectRole = "db"
}

// credentialRole is the example private domain's credential role under
// another name, pinned to ou: a person's own CSR, the common name their
// email, the organizational unit the database role.
func credentialRole(t *testing.T, in *estate.Inputs, name, ou string) pki.CredentialRole {
	t.Helper()

	roles := in.PKI.Contract.DNSTrustDomain(in.PKI.Private).CredentialRoles
	require.NotEmpty(t, roles, "the example's private domain declares a credential role")

	role := roles[0]
	role.Name = name
	role.OrganizationalUnit = ou

	return role
}

// A party's domain with credential roles (the roster-authenticated people
// roles) renders them in its own namespace, with the roster's login beside
// them: the mount and role every environment has, in `<vendor>/<env>`.
func TestAPartyDomainWithCredentialRolesGetsARosterLoginInItsNamespace(t *testing.T) {
	in := withVendorNamespace(t, true)
	withDatabaseLevels(&in)
	vendorDomain := in.PKI.Contract.DNSTrustDomain(vendor)
	vendorDomain.CredentialRoles = []pki.CredentialRole{credentialRole(t, &in, "db-shop-admin", "shop_admin")}
	require.NoError(t, in.PKI.Contract.Validate())

	desired, err := estate.Build(in)
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	child := modelNamespace(t, m, "vendor-a/alpha")
	require.Len(t, child.PKI, 1)
	require.Len(t, child.PKI[0].CredentialRoles, 1)

	role := child.PKI[0].CredentialRoles[0]
	assert.Equal(t, "db-shop-admin", role.Name)
	assert.Equal(t, "shop_admin", role.OU)
	assert.Equal(t, []string{model.CNValidationEmail}, role.CNValidations)
	assert.Equal(t, model.RosterMount, role.SubjectMount)

	// The login the role reads its subject from: the roster's door, the same
	// mount, role and audience as an environment's, here.
	at := slices.IndexFunc(child.Auth, func(a model.JWTMount) bool { return a.Path == model.RosterMount })
	require.GreaterOrEqual(t, at, 0, "vendor-a/alpha has no roster login: %v", child.Auth)

	assert.Equal(t, desired.Inputs().Roster.Door(), child.Auth[at])
	assert.Equal(t, model.RosterRole, child.Auth[at].Roles[0].Name)

	// The group that signs with it, admitted through that login alone, with
	// a policy on that one sign path in the namespace.
	assert.Equal(t, []model.Group{{Name: "alpha:shop:admin", Policies: []string{"alpha:shop:admin"}, Doors: []string{model.RosterMount}}}, child.Groups)

	policy := slices.IndexFunc(child.Policies, func(p model.Policy) bool { return p.Name == "alpha:shop:admin" })
	require.GreaterOrEqual(t, policy, 0)
	assert.Equal(t, []model.Rule{{Path: child.PKI[0].Path + "/sign/db-shop-admin", Capabilities: []string{model.CapUpdate}}}, child.Policies[policy].Rules)

	// The party's own door does not collide with it, and the party's other
	// namespaces and the environments gain nothing.
	assert.True(t, slices.ContainsFunc(child.Auth, func(a model.JWTMount) bool { return a.Path == "jwt-pki" }))
	assert.Empty(t, modelNamespace(t, m, "vendor-a").Groups)
	assert.Len(t, modelNamespace(t, m, "vendor-a").Auth, 1, "the party's own door alone")

	// The view says the same.
	for _, namespace := range desired.Vendors {
		if namespace.Name == "vendor-a/alpha" {
			require.Len(t, namespace.Auth, 1)
			assert.Equal(t, model.RosterMount, namespace.Auth[0].Path)
			require.Len(t, namespace.Groups, 1)
			assert.Equal(t, "alpha:shop:admin", namespace.Groups[0].Name)
		}
	}
}

// The roles a project's groups sign with go to the domain that declares
// them: the party's namespace for the party's, the environment's own for
// the private domain's; a role nobody declares gets no grant. The shared
// client role stays the private domain's.
func TestDatabaseRolesAreGrantedWhereTheirDomainDeclaresThem(t *testing.T) {
	in := withVendorNamespace(t, false, "alpha", "beta")
	withDatabaseLevels(&in)

	private := in.PKI.Contract.DNSTrustDomain(in.PKI.Private)
	private.CredentialRoles = append(private.CredentialRoles, credentialRole(t, &in, "db-shop-read", "shop_read"))
	in.PKI.Contract.DNSTrustDomain(vendor).CredentialRoles = []pki.CredentialRole{credentialRole(t, &in, "db-shop-admin", "shop_admin")}
	require.NoError(t, in.PKI.Contract.Validate())

	desired, err := estate.Build(in)
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	signs := func(namespace, group string) []string {
		t.Helper()

		ns := modelNamespace(t, m, namespace)

		var paths []string

		for _, policy := range ns.Policies {
			if policy.Name == group {
				for _, rule := range policy.Rules {
					paths = append(paths, rule.Path)
				}
			}
		}

		return paths
	}

	pkiMount := func(namespace string) string {
		t.Helper()

		for _, mount := range modelNamespace(t, m, namespace).PKI {
			if len(mount.CredentialRoles) > 0 {
				return mount.Path
			}
		}

		return ""
	}

	for _, env := range []string{"alpha", "beta"} {
		party := "vendor-a/" + env

		assert.Equal(t, []string{pkiMount(party) + "/sign/db-shop-admin"}, signs(party, env+":shop:admin"), party)
		assert.Empty(t, signs(env, env+":shop:admin"), "%s's own namespace does not sign the party's role", env)

		assert.Equal(t, []string{pkiMount(env) + "/sign/db-shop-read"}, signs(env, env+":shop:read"), env)
		assert.Empty(t, signs(party, env+":shop:read"), "%s does not sign the private domain's role", party)

		// The client and DBA groups sign the private domain's client role
		// only, in the environment.
		assert.Equal(t, []string{pkiMount(env) + "/sign/db-client"}, signs(env, env+":db:client"))
		assert.Equal(t, []string{pkiMount(env) + "/sign/db-client"}, signs(env, env+":shop:dba"))
		assert.Empty(t, signs(party, env+":db:client"))
	}

	// The estate's view of each role: where it signs, where its holder logs
	// in, and the path a consumer renders.
	roles := desired.DBRoles()
	byRole := map[string][]estate.DBRole{}

	for _, role := range roles {
		byRole[role.Environment+" "+role.Role] = append(byRole[role.Environment+" "+role.Role], role)
	}

	require.Len(t, byRole["alpha db-shop-admin"], 1)

	admin := byRole["alpha db-shop-admin"][0]
	assert.Equal(t, estate.DBRole{
		Environment: "alpha", Project: "shop", Level: "admin", Group: "alpha:shop:admin",
		TrustDomain: vendor, Namespace: "vendor-a/alpha", Mount: pkiMount("vendor-a/alpha"), Role: "db-shop-admin",
		LoginNamespace: "vendor-a/alpha", LoginMount: model.RosterMount, LoginRole: model.RosterRole,
	}, admin)
	assert.Equal(t, pkiMount("vendor-a/alpha")+"/sign/db-shop-admin", admin.SignPath())

	require.Len(t, byRole["alpha db-shop-read"], 1)
	assert.Equal(t, "alpha", byRole["alpha db-shop-read"][0].Namespace)
	assert.Equal(t, "alpha", byRole["alpha db-shop-read"][0].LoginNamespace)
	assert.Equal(t, "private", byRole["alpha db-shop-read"][0].TrustDomain)

	require.Len(t, byRole["beta db-client"], 1)
	assert.Equal(t, "beta", byRole["beta db-client"][0].Namespace)
	assert.Empty(t, byRole["beta db-client"][0].Project)
	assert.Equal(t, "beta:db:client", byRole["beta db-client"][0].Group)
}

// A party domain with no credential roles builds exactly what it did: no
// roster login, group or policy in its namespaces, and the issuer views
// say the same.
func TestAPartyDomainWithoutCredentialRolesIsUnchanged(t *testing.T) {
	in := withVendorNamespace(t, true)
	withDatabaseLevels(&in)

	desired, err := estate.Build(in)
	require.NoError(t, err)

	m, err := desired.Model()
	require.NoError(t, err)

	for _, namespace := range []string{"vendor-a", "vendor-a/alpha"} {
		got := modelNamespace(t, m, namespace)
		assert.Empty(t, got.Groups, namespace)
		assert.False(t, slices.ContainsFunc(got.Auth, func(a model.JWTMount) bool { return a.Path == model.RosterMount }), namespace)
	}

	child := modelNamespace(t, m, "vendor-a/alpha")
	assert.Len(t, child.Auth, 2, "the cluster's mount and the party's door")
	assert.Len(t, child.Policies, 2, "cert-manager's and the party's door's")

	for _, namespace := range desired.Vendors {
		assert.Empty(t, namespace.Auth, namespace.Name)
		assert.Empty(t, namespace.Groups, namespace.Name)
		assert.Empty(t, namespace.Policies, namespace.Name)
	}

	// Only the private domain's roles are database roles.
	for _, role := range desired.DBRoles() {
		assert.Equal(t, "private", role.TrustDomain)
		assert.Equal(t, role.Environment, role.Namespace)
	}

	// Declaring credential roles in the party adds exactly its login, group
	// and policy, and nothing else of the model.
	with := withVendorNamespace(t, true)
	withDatabaseLevels(&with)
	with.PKI.Contract.DNSTrustDomain(vendor).CredentialRoles = []pki.CredentialRole{credentialRole(t, &with, "db-shop-admin", "shop_admin")}
	require.NoError(t, with.PKI.Contract.Validate())

	changed, err := estate.Build(with)
	require.NoError(t, err)

	changedModel, err := changed.Model()
	require.NoError(t, err)

	assert.Equal(t, m.Root, changedModel.Root)
	assert.Equal(t, m.Namespaces, changedModel.Namespaces)
	assert.Equal(t, modelNamespace(t, m, "vendor-a"), modelNamespace(t, changedModel, "vendor-a"))
}

// The issuer view names the mount as well as the namespace, so a consumer
// renders the sign path and the namespace it is in.
func TestAnIssuerViewNamesItsMountAndNamespace(t *testing.T) {
	in := withVendorNamespace(t, false)

	view, err := in.PKI.Issuer(vendor, vendor)
	require.NoError(t, err)

	assert.Equal(t, "vendor-a", view.Namespace)
	assert.Equal(t, "pki-vendor-a", view.Mount)
	assert.Equal(t, view.Mount+"/sign/"+vendor, view.SignPath)
	assert.Equal(t, "vendor-a/alpha", view.ServerNamespace("alpha"))

	private, err := in.PKI.Issuer("private", "private")
	require.NoError(t, err)
	assert.Empty(t, private.Namespace)
	assert.Equal(t, in.PKI.Contract.DNSTrustDomain("private").IssuingMountPath(), private.Mount)
}

// A credential role of a party's domain reads its subject from the
// roster's login, the one a party's namespace gets: any other subject mount
// has no such login there, and is refused by name.
func TestAPartyCredentialRoleMustReadTheRostersLogin(t *testing.T) {
	in := withVendorNamespace(t, false)
	withDatabaseLevels(&in)

	role := credentialRole(t, &in, "db-shop-admin", "shop_admin")
	role.SubjectMount = "jwt-elsewhere"
	in.PKI.Contract.DNSTrustDomain(vendor).CredentialRoles = []pki.CredentialRole{role}
	require.NoError(t, in.PKI.Contract.Validate())

	wantBuildError(t, in, `reads its subject from "jwt-elsewhere", but a party's roster login is the roster's own mount "jwt-roster"`)
}

// A domain that is pending (its intermediate not signed, or not imported
// yet) derives no issuing CA and so no role: its credential roles, like its
// leaf roles, appear with the domain, and the roster login with them. The
// pending namespace gets no login and no group.
func TestCredentialRolesOfAPendingPartyDomainRenderNothingYet(t *testing.T) {
	in := withVendorNamespace(t, true)
	withDatabaseLevels(&in)
	example.WithAuthoredPendingVendor(t, &in)

	pending := in.PKI.Contract.DNSTrustDomain(example.AuthoredPendingDomain)
	pending.CredentialRoles = []pki.CredentialRole{credentialRole(t, &in, "db-shop-admin", "shop_admin")}
	require.NoError(t, in.PKI.Contract.Validate())

	desired, err := estate.Build(in)
	require.NoError(t, err)
	require.Len(t, desired.PKI.Pending, 1)

	m, err := desired.Model()
	require.NoError(t, err)

	for _, namespace := range m.Vendors {
		if vendorName, _, _ := strings.Cut(namespace.Name, "/"); vendorName != example.AuthoredPendingDomain {
			continue
		}

		assert.Empty(t, namespace.Groups, namespace.Name)
		assert.False(t, slices.ContainsFunc(namespace.Auth, func(a model.JWTMount) bool { return a.Path == model.RosterMount }), namespace.Name)

		for _, mount := range namespace.PKI {
			assert.Empty(t, mount.CredentialRoles, namespace.Name)
		}
	}

	for _, role := range desired.DBRoles() {
		assert.NotEqual(t, example.AuthoredPendingDomain, role.TrustDomain)
	}
}
