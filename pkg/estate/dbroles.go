package estate

import (
	"slices"
	"strings"
)

// DBRole is where one database credential role signs and where its holder
// logs in, from the same desired state the server is configured from: what
// a consumer needs to publish the sign path of a database
// ([DBRole.SignPath]) and the login that reaches it.
//
// A role is the shared client role ([PKI.DBClientRole], where the estate has one; Project and Level
// empty, Group the environment's client group) or one project level's
// ([PKI.DBProjectRole]-{project}-{level}, or for a project with a catalog row
// [PKI.DBProjectRole]-{vendor}-{product}-{customer}-{level}). It sits in the namespace of the
// trust domain that declares it: an environment's own for a domain in root,
// a party's `<vendor>/<env>` for a party's. The roster's login is in that
// same namespace, because a credential role reads its subject from an auth
// mount of the namespace it signs in.
type DBRole struct {
	Environment string
	// Project and Level are empty for the shared client role.
	Project string
	Level   string
	// Group is the identity group a holder is admitted through the login
	// by: the level group, or the environment's client group. A project's
	// DBA group signs the same client role and is not listed.
	Group string
	// TrustDomain is the domain that declares the role.
	TrustDomain string
	// Namespace is the server namespace the role signs in, the issuing
	// mount's.
	Namespace string
	// Mount and Role are the PKI mount and the credential role in it.
	Mount string
	Role  string
	// LoginNamespace, LoginMount and LoginRole are the roster's login that
	// the holder authenticates through: the signing namespace itself, the
	// roster's mount (model.RosterMount by default) and its role
	// (model.RosterRole). A login at a parent of Namespace would reach it
	// too; none is declared.
	LoginNamespace string
	LoginMount     string
	LoginRole      string
}

// SignPath is `<mount>/sign/<role>`, relative to Namespace.
func (r DBRole) SignPath() string { return r.Mount + "/sign/" + r.Role }

// DBRoles are the database credential roles the estate declares, with where
// each one signs and logs in: per environment (in the order of
// Desired.Namespaces), the shared client role of the private domain, then
// each project's level roles (projects sorted, levels in Groups.DBLevels
// order), one entry for every domain that declares the role.
func (d *Desired) DBRoles() []DBRole {
	in := d.in
	roster := in.Roster.Door()

	var out []DBRole

	add := func(env string, ca *IssuingCA, namespace, project, level, group, role string) {
		out = append(out, DBRole{
			Environment: env, Project: project, Level: level, Group: group,
			TrustDomain: ca.TrustDomain, Namespace: namespace, Mount: ca.Mount, Role: role,
			LoginNamespace: namespace, LoginMount: roster.Path, LoginRole: roster.Roles[0].Name,
		})
	}

	// The namespaces that sign in environment env: its own, then the
	// party's `<vendor>/<env>`, in the order the view lists them.
	inEnvironment := func(env string) []*Namespace {
		var out []*Namespace

		for i := range d.Namespaces {
			if d.Namespaces[i].Name == env {
				out = append(out, &d.Namespaces[i])
			}
		}

		for i := range d.Vendors {
			if _, child, nested := strings.Cut(d.Vendors[i].Name, "/"); nested && child == env {
				out = append(out, &d.Vendors[i])
			}
		}

		return out
	}

	declares := func(ca *IssuingCA, role string) bool {
		return slices.ContainsFunc(ca.CredentialRoles, func(r CredentialRole) bool { return r.Name == role })
	}

	for i := range d.Namespaces {
		env := d.Namespaces[i].Name

		for _, namespace := range inEnvironment(env) {
			for j := range namespace.IssuingCAs {
				ca := &namespace.IssuingCAs[j]
				if in.PKI.DBClientRole != "" && ca.TrustDomain == in.PKI.Private && declares(ca, in.PKI.DBClientRole) {
					add(env, ca, namespace.Name, "", "", in.Groups.Name(env, in.Groups.Database, in.Groups.DatabaseClient), in.PKI.DBClientRole)
				}
			}
		}

		for _, project := range projectsIn(in.Projects, env) {
			for _, level := range dbLevelRoles(in, env, project) {
				for _, namespace := range inEnvironment(env) {
					for j := range namespace.IssuingCAs {
						if ca := &namespace.IssuingCAs[j]; declares(ca, level.role) {
							add(env, ca, namespace.Name, project, level.level, level.group, level.role)
						}
					}
				}
			}
		}
	}

	return out
}
