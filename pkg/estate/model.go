package estate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/truvity/secrets/pkg/model"
	"github.com/truvity/secrets/pkg/pki"
)

// The view ([Desired]) becomes the public model here: what pkg/apply
// converges the server onto. Everything the apply would otherwise name
// differently from what state already holds is data here: the Pulumi names
// a resource has always had ([Desired.LegacyResourceNames]).

// Model is the desired state as the public model, ready for pkg/apply: the
// library's derivation (builder.Spec.Build) joined to the PKI.
func (d *Desired) Model() (*model.Desired, error) {
	if d.built == nil || d.derivation == nil || d.in == nil {
		return nil, fmt.Errorf("estate: the desired state was never built")
	}

	out := *d.built.Model
	out.Namespaces = slices.Clone(out.Namespaces)

	vendors, err := d.vendorNamespaces()
	if err != nil {
		return nil, err
	}

	out.Vendors = vendors

	// The contract's authorities are the server's PKI: the domain
	// intermediates in root, each environment's issuing CAs in its
	// namespace -- or a party's domains in the party's namespaces. The
	// library derives them, Apply places them.
	if err := d.derivation.Apply(&out); err != nil {
		return nil, err
	}

	if err := d.vendorDoors(&out); err != nil {
		return nil, err
	}

	if err := out.Validate(); err != nil {
		return nil, err
	}

	return &out, nil
}

// vendorNamespaces are the parties' namespaces as the model holds them,
// before the PKI is placed in them: each `<vendor>/<env>` holds the
// environment's cluster mount, carrying the cert-manager logins of the
// party's issuing CAs there and their policies. The mount trusts the
// cluster's own issuer, as the environment's does.
func (d *Desired) vendorNamespaces() ([]model.Namespace, error) {
	out := make([]model.Namespace, 0, len(d.Vendors))

	for i := range d.Vendors {
		view := &d.Vendors[i]
		namespace := model.Namespace{Name: view.Name}

		if _, env, nested := strings.Cut(view.Name, "/"); nested {
			at := slices.IndexFunc(d.in.Clusters, func(c Cluster) bool { return c.Name == env })
			if at < 0 {
				return nil, fmt.Errorf("estate: party namespace %s has no cluster %s", view.Name, env)
			}

			trust := clusterTrust(d.in, d.in.Names.ClusterMountPrefix+env, d.in.Clusters[at].Issuer)
			trust.Workloads = slices.Clone(d.vendorLogins[view.Name])

			mount, policies, err := trust.Model()
			if err != nil {
				return nil, fmt.Errorf("estate: party namespace %s: %w", view.Name, err)
			}

			namespace.Auth = []model.JWTMount{mount}
			namespace.Policies = policies
		}

		// A party namespace with credential roles has the roster's login
		// and the groups that sign with them ([vendorRoster]).
		if len(view.Auth) > 0 {
			namespace.Auth = append(namespace.Auth, d.in.Roster.Door())
			namespace.Policies = append(namespace.Policies, slices.Clone(view.Policies)...)
			namespace.Groups = append(namespace.Groups, slices.Clone(view.Groups)...)
		}

		out = append(out, namespace)
	}

	return out, nil
}

// vendorDoors gives each party namespace its own login (PKI.VendorDoors):
// in `<vendor>/<env>` a door admitting that environment's groups to that
// environment's PKI mounts alone, for day-to-day work; and in `<vendor>` a
// door admitting the intermediate's environment's groups (production) to
// the intermediate's mount AND every child's PKI mounts, for the one run
// that (re)issues the party's issuing CAs: the request in the child, the
// signature at the intermediate, the import in the child. A domain of
// `<vendor>` that is pending under an external root (ADR 0010, decision 2)
// adds to that door the party's import into its mount alone
// ([importRules]); once the import verifies, the domain is a PKI mount of
// the namespace like any other. A namespace whose domains all wait on the
// server owner's own ceremony gets no door until one of them is live
// ([Desired.waitsOnTheServerOwner]). No door names anything of `sys/`, and an
// environment's door nothing of another environment or of the
// intermediate.
func (d *Desired) vendorDoors(out *model.Desired) error {
	doors := d.in.PKI.VendorDoors
	if doors == nil {
		return nil
	}

	if err := doors.validate(); err != nil {
		return err
	}

	if !slices.ContainsFunc(d.in.Clusters, func(c Cluster) bool { return c.Name == doors.IntermediateEnvironment }) {
		return fmt.Errorf("estate: PKI.VendorDoors.IntermediateEnvironment %q is no cluster of the estate", doors.IntermediateEnvironment)
	}

	for i := range out.Vendors {
		namespace := &out.Vendors[i]

		vendor, environment, nested := strings.Cut(namespace.Name, "/")
		if !nested {
			environment = doors.IntermediateEnvironment
		}

		for j := range namespace.Auth {
			if namespace.Auth[j].Path == doors.Mount {
				return fmt.Errorf("estate: PKI.VendorDoors.Mount %s is also an auth mount of %s", doors.Mount, namespace.Name)
			}
		}

		var rules []model.Rule
		for j := range namespace.PKI {
			rules = append(rules, doorRules("", namespace.PKI[j].Path, !nested)...)
		}

		// A pending domain under an external root waits for the party's
		// own import (ADR 0010, decision 2), through this door.
		for j := range d.derivation.Pending {
			pending := &d.derivation.Pending[j]
			if pending.Namespace == namespace.Name && d.in.PKI.Contract.DNSTrustDomain(pending.Domain).HasExternalRoot() {
				rules = append(rules, importRules(pending.Mount, pending.KeyName)...)
			}
		}

		// The intermediate's door reaches its children's PKI mounts too.
		if !nested {
			for k := range out.Vendors {
				child := &out.Vendors[k]

				prefix, ok := strings.CutPrefix(child.Name, namespace.Name+"/")
				if !ok {
					continue
				}

				for j := range child.PKI {
					rules = append(rules, doorRules(prefix+"/", child.PKI[j].Path, false)...)
				}
			}
		}

		// A party namespace whose domains all wait on the server owner's
		// own ceremony (pending under a root the server owner authors and
		// signs, never an external root) has nothing for the party to do
		// yet: no PKI mount, no import, so a door would grant nothing, and
		// the model refuses an empty policy. Because the doors are one
		// setting for every party, that refusal would block every other
		// party's door. Leave this namespace's door out instead; once the
		// domain is signed and live, its mount is the namespace's and the
		// door appears with today's grant on the next run. Any other empty
		// grant is still refused below, never silently dropped.
		if len(rules) == 0 && d.waitsOnTheServerOwner(namespace.Name) {
			continue
		}

		groups := make([]string, 0, len(doors.Groups))
		for _, group := range doors.Groups {
			groups = append(groups, doors.expand(group, environment, vendor))
		}

		namespace.Auth = append(namespace.Auth, model.JWTMount{
			Path:         doors.Mount,
			Description:  "the roster's tokens for " + vendor + "'s own stack, " + environment + "'s groups",
			DiscoveryURL: d.in.Roster.Issuer,
			Roles: []model.Role{{
				Name:            doors.Role,
				BoundAudiences:  []string{doors.expand(doors.Audience, environment, vendor)},
				UserClaim:       doors.UserClaim,
				GroupsClaim:     doors.GroupsClaim,
				BoundClaims:     map[string][]string{doors.GroupsClaim: groups},
				Policies:        []string{doors.Role},
				NoDefaultPolicy: true,
				TTL:             doors.TTL,
			}},
		})
		namespace.Policies = append(namespace.Policies, model.Policy{Name: doors.Role, Rules: rules})
	}

	return nil
}

// waitsOnTheServerOwner is whether every trust domain of the party
// namespace name is pending under a root the server owner authors: at
// least one domain, each in the derivation's pending list, none under an
// external root (ADR 0010, decision 2: the party imports into those, so
// they need the door). Such a namespace holds no PKI mount the party may
// touch yet.
func (d *Desired) waitsOnTheServerOwner(name string) bool {
	contract := d.in.PKI.Contract
	domains := 0

	for _, domain := range contract.TrustDomainNames() {
		if vendorOf(contract, domain) != name {
			continue
		}

		domains++

		if dns := contract.DNSTrustDomain(domain); dns == nil || dns.HasExternalRoot() {
			return false
		}

		if !slices.ContainsFunc(d.derivation.Pending, func(p pki.PendingIntermediate) bool {
			return p.Domain == domain && p.Namespace == name
		}) {
			return false
		}
	}

	return domains > 0
}

// doorRules are what a party's own stack does in one PKI mount, and no
// more: generate a key that never leaves the mount and its request, import
// the signed certificate, name the issuer and the key, write the four
// configurations the apply manages, and manage the roles; on the
// intermediate's mount also sign the party's issuing CAs. Every path is
// exact or ends in `+` (one segment): an `issuer/*` would also reach
// `issuer/<ref>/issue/<role>` and `issuer/<ref>/sign-intermediate`, and a
// `config/*` would reach `config/ca`, a key import. Never a leaf (cert-manager
// has its own login), never an exportable or imported key, never `sys/`.
//
// prefix is the child namespace the mount is in, relative to the policy's
// own ("" for its own namespace).
func doorRules(prefix, mount string, intermediate bool) []model.Rule {
	mount = prefix + mount
	write := []string{model.CapCreate, model.CapUpdate}
	readUpdate := []string{model.CapRead, model.CapUpdate}
	list := []string{model.CapRead, model.CapList}

	rules := []model.Rule{
		{Path: mount + "/intermediate/generate/internal", Capabilities: write},
		{Path: mount + "/intermediate/set-signed", Capabilities: write},
		{Path: mount + "/issuer/+", Capabilities: readUpdate},
		{Path: mount + "/issuers", Capabilities: list},
		{Path: mount + "/key/+", Capabilities: readUpdate},
		{Path: mount + "/keys", Capabilities: list},
		{Path: mount + "/config/issuers", Capabilities: readUpdate},
		{Path: mount + "/config/urls", Capabilities: readUpdate},
		{Path: mount + "/config/crl", Capabilities: readUpdate},
		{Path: mount + "/config/auto-tidy", Capabilities: readUpdate},
		{Path: mount + "/roles/+", Capabilities: []string{model.CapCreate, model.CapRead, model.CapUpdate, model.CapDelete}},
		{Path: mount + "/roles", Capabilities: list},
		{Path: mount + "/cert/+", Capabilities: []string{model.CapRead}},
	}

	if intermediate {
		rules = append(rules, model.Rule{Path: mount + "/root/sign-intermediate", Capabilities: write})
	}

	return rules
}

// importRules are what `openbaoctl pki import-intermediate`
// (apply.ImportIntermediate) does in a pending domain's mount under an
// external root, and no more: read the key named after the intermediate
// (before anything is written, to pair it with the certificate); import
// the certificate and its root through `intermediate/set-signed`; read the
// issuers that made (their ids are the server's, hence `+`) and name the
// imported one; read it back. Nothing else of the mount -- no key
// generation, no configuration, no role, no signature -- and nothing of any
// other mount: the server owner's run made the mount and the key, and
// derives the rest once the import verifies (then [doorRules] apply).
func importRules(mount, key string) []model.Rule {
	return []model.Rule{
		{Path: mount + "/key/" + key, Capabilities: []string{model.CapRead}},
		{Path: mount + "/intermediate/set-signed", Capabilities: []string{model.CapUpdate}},
		{Path: mount + "/issuer/+", Capabilities: []string{model.CapRead, model.CapUpdate}},
	}
}

// IdentityBootstrapCSRName is the Pulumi name of the certificate signing
// request of one environment's root-signed identity CA: named after the
// mount and the environment, because no issuer existed yet to name it
// after when the bootstrap created it. It is the first identity domain's
// ([PKI.IdentityDomains]) alone: a further one's request is named after its
// issuer.
func (d *Desired) IdentityBootstrapCSRName(environment string) string {
	identity := firstIdentity(&d.in.PKI)

	return identity.IssuingMountPath() + "-" + environment + d.in.PKI.BootstrapSuffix + "-csr"
}

// LegacyResourceNames maps the Pulumi name pkg/apply gives a resource that
// already exists under a different name to the name it has always had, so
// adopting it is an empty preview (apply.RenameFrom). pkg/apply names an
// issuer's resources after the issuer; these resources were named
// otherwise when they were created:
//
//   - an identity environment CA's bootstrap certificate signing request,
//     named after the MOUNT, before any issuer existed to name it after;
//   - the identity roles of an environment PKI.LegacyRoleIssuers names: a
//     role that moved onto the root-signed CA as the same object keeps the
//     name of the issuer that first carried it;
//   - the restore role of the private domain's issuing CAs, named after
//     its namespace and mount (<namespace>-<mount>-role-<role>): the
//     issuing mount it sits on predates the issuer it signs with.
//
// Without an entry the preview would create the resource under the new
// name and DELETE it under the old one, removing the object both name.
func (d *Desired) LegacyResourceNames() map[string]string {
	pkiIn := &d.in.PKI
	renames := map[string]string{}

	for environment, issuer := range d.identityIssuers {
		renames[issuer+"-csr"] = d.IdentityBootstrapCSRName(environment)

		if old, ok := pkiIn.LegacyRoleIssuers[environment]; ok {
			for _, role := range d.identityRoles {
				renames[issuer+"-role-"+role] = old + "-role-" + role
			}
		}
	}

	for i := range d.Namespaces {
		namespace := &d.Namespaces[i]

		for j := range namespace.IssuingCAs {
			issuing := &namespace.IssuingCAs[j]
			if issuing.TrustDomain != pkiIn.Private {
				continue
			}

			for k := range issuing.Roles {
				if issuing.Roles[k].Name == pkiIn.RestoreRole {
					renames[issuing.IssuerName+"-role-"+pkiIn.RestoreRole] = namespace.Name + "-" + issuing.Mount + "-role-" + pkiIn.RestoreRole
				}
			}
		}
	}

	return renames
}
