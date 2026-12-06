package pki

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/truvity/secrets/pkg/model"
)

// The derivation: a validated [Contract] plus the facts it cannot know (the
// environments, their zones, the names an external catalog supplies) become
// the authorities, roles and mounts of a [model.Desired]. Everything a
// deployed CA is named after -- its mount, its issuer, its roles -- is
// decided here and nowhere else, so two callers built on the same contract
// can never disagree about what a path is called, and a name that changes is
// a change to the contract a reviewer can see.

type (
	// Environment is one environment's inputs to the derivation: the
	// per-domain facts the contract deliberately does not author.
	Environment struct {
		// Name is the OpenBAO namespace's name.
		Name string
		// Zones maps a trust domain's name to this environment's value for
		// [ZonePlaceholder] there: its DNS zone for a DNS domain, its
		// trust domain (a host) for a URI domain.
		Zones map[string]string
		// Catalog holds the allowed names of every role whose names.source
		// is [NameSourceCatalog], keyed by [CatalogKey]. Each list is the
		// external catalog's answer for this environment.
		Catalog map[string][]string
		// PendingCAs names the URI trust domains whose root-signed CA for
		// THIS environment has not been through the ceremony's second
		// phase (the signed certificate is not committed yet). Nothing is
		// derived for such an environment in that domain: its mount and
		// key exist only through [github.com/truvity/secrets/pkg/apply]'s
		// BootstrapEnvironmentCA, and the installed CA, its roles and
		// everything that follows them appear once the artifact does.
		PendingCAs []string
	}

	// Authority is one CA the contract declares: a domain intermediate in
	// the root namespace, or one environment's issuing CA in that
	// environment's namespace -- or, for a domain with a namespace of its
	// own, in `<Namespace>/` and `<Namespace>/<Environment>`
	// ([Authority.NamespacePath]).
	Authority struct {
		// Domain is the trust domain's name, Kind its shape.
		Domain string
		Kind   string
		// Environment is "" for a domain intermediate.
		Environment string
		// Namespace is the domain's own namespace ([DNSTrustDomain.Namespace]),
		// empty for one in root.
		Namespace string
		// Mount is the PKI mount that holds it, in [Authority.NamespacePath].
		Mount string
		// Issuer is its OpenBAO issuer (and key) name.
		Issuer       string
		CommonName   string
		Organization string
		KeyCurve     string
		// TTL is what the signer puts in the certificate: a Go duration.
		TTL           string
		MaxPathLength int
		// PermittedDNSDomains and PermittedURIDomains are its name
		// constraints; both empty means it carries none.
		PermittedDNSDomains []string
		PermittedURIDomains []string
		// External marks a CA signed outside OpenBAO, by the root: its
		// certificate is the committed ceremony artifact at ArtifactPath.
		// Imported marks a domain intermediate signed under an external
		// root and imported into its mount by the party that holds that
		// root ([DNSTrustDomain.ExternalRoot]): nothing is committed and
		// ArtifactPath is empty. Every other authority is signed inside
		// OpenBAO by SignedBy.
		External     bool
		Imported     bool `yaml:",omitempty"`
		SignedBy     *model.IssuerRef
		ArtifactPath string
		// Roles are the leaf roles on this authority (Issuer filled),
		// CredentialRoles the roles that sign a caller's own CSR.
		Roles           []model.PKIRole
		CredentialRoles []model.CredentialRole

		mountDescription string
	}

	// Derivation is every authority the contract declares for a set of
	// environments, in authored order: domain intermediates first (DNS
	// domains, then URI), and each environment's issuing CAs in the same
	// order.
	Derivation struct {
		// Domains are the root namespace's authorities: the domain
		// intermediates. A trust domain with no shared intermediate has
		// none, and neither has a pending one.
		Domains []Authority
		// Issuing are the environments' issuing CAs, environment by
		// environment in the order the environments were given.
		Issuing []Authority
		// Pending are the DNS domain intermediates the root has not signed
		// yet ([DeriveOptions.PendingDomains]), and the domains under an
		// external root whose import is not verified
		// ([DeriveOptions.ImportedDomains]), in authored order.
		Pending []PendingIntermediate
	}

	// DeriveOptions is what [Contract.DeriveWith] takes beside the
	// environments.
	DeriveOptions struct {
		// PendingDomains names the DNS trust domains whose intermediate the
		// root has not signed yet: its ceremony artifact is not committed.
		// Such a domain derives no authority and nothing in any environment,
		// so no environment needs its zone; it derives only a
		// [PendingIntermediate], what the key and request the root signs
		// are made from. Leave a domain out once its artifact is committed:
		// it then derives in full, under the same names.
		PendingDomains []string
		// ImportedDomains names the DNS trust domains under an external root
		// ([DNSTrustDomain.ExternalRoot]) whose imported intermediate a run
		// read back from the server and verified ([Contract.VerifyImported])
		// before deriving. Such a domain derives in full, its intermediate an
		// imported issuer; a domain under an external root that is not named
		// here is pending, as a domain of PendingDomains is. Its state is read
		// from the server, never authored, so PendingDomains does not name
		// it.
		ImportedDomains []string
	}

	// PendingIntermediate is a DNS domain intermediate the root has not
	// signed yet: phase A of its ceremony, a mount of its own in the root
	// namespace and a key there whose certificate request the root signs.
	// Its mount and key carry exactly the path, name and settings the signed
	// domain derives, so the signed apply adopts them in place
	// ([github.com/truvity/secrets/pkg/apply]'s BootstrapEnvironmentCA
	// registers them under the names Deploy later gives the same objects).
	PendingIntermediate struct {
		// Domain is the trust domain's name.
		Domain string
		// Namespace is the domain's own namespace, empty for root: the
		// mount and key are in it.
		Namespace string
		// Mount is the domain mount's path in the root namespace, and
		// MountDescription its description.
		Mount            string
		MountDescription string
		// LeaseTTL is the mount's default and maximum lease: the domain
		// intermediate's lifetime, as [Derivation.RootMounts] gives it once
		// signed.
		LeaseTTL string
		// KeyName is the key's name in the mount: the intermediate's issuer
		// name.
		KeyName      string
		CommonName   string
		Organization string
		KeyCurve     string
	}
)

// CatalogKey is the key of [Environment.Catalog] for a role.
func CatalogKey(domain, role string) string { return domain + "/" + role }

// allIPRanges excludes every IP SAN from a constrained CA: nothing this
// contract signs has one.
var allIPRanges = []string{"0.0.0.0/0", "::/0"}

// Derive computes the contract's authorities for the given environments,
// every domain signed: [Contract.DeriveWith] with no options.
func (c *Contract) Derive(environments []Environment) (*Derivation, error) {
	return c.DeriveWith(environments, DeriveOptions{})
}

// DeriveWith computes the contract's authorities for the given
// environments. The contract must already be valid. A trust domain reaches
// the environments it lists; a DNS trust domain that lists none reaches
// every environment ([DNSTrustDomain.Reaches]). An environment needs a zone
// only for the domains that reach it, and a pending domain
// ([DeriveOptions.PendingDomains]) reaches none.
//
// It refuses what it could not derive whole: a zone the contract needs and
// the environment does not have, a zone outside its own domain, two
// environments whose zones nest in a name-constrained domain, a catalog role
// with no names, a domain below a generation that is not active, and a
// pending domain that is no DNS domain, shares its domain mount, or is a
// predecessor.
//
// A successor ([DNSTrustDomain.SuccessorOf]) derives like any other domain,
// independently of its predecessor: pending until its intermediate is
// signed, then in full beside it, each with its own mounts and issuers. A
// catalog name of either may be one of the other's names, and no third
// domain's.
//
// Each domain derives under its own root generation: with several active
// generations (one root per party), a domain's intermediate, its artifacts
// and its issuing CAs' organization are that root's, never another's.
func (c *Contract) DeriveWith(environments []Environment, options DeriveOptions) (*Derivation, error) {
	if len(c.ActiveGenerations()) == 0 {
		return nil, fmt.Errorf("pki: the contract declares no active root generation")
	}

	if err := c.namespacesApart(environments); err != nil {
		return nil, err
	}

	if err := c.credentialRoleEnvironmentsKnown(environments); err != nil {
		return nil, err
	}

	pending, err := c.pendingDomains(options.PendingDomains, options.ImportedDomains)
	if err != nil {
		return nil, err
	}

	derivation := &Derivation{}

	for i := range c.TrustDomains.DNS {
		domain := &c.TrustDomains.DNS[i]

		var generation *RootGeneration

		if !domain.HasExternalRoot() {
			generation, err = c.activeRootOf(domain.Name, domain.RootGeneration)
			if err != nil {
				return nil, err
			}
		}

		authority := c.dnsDomainAuthority(domain, generation)

		if pending[domain.Name] {
			derivation.Pending = append(derivation.Pending, PendingIntermediate{
				Domain:           domain.Name,
				Namespace:        domain.Namespace,
				Mount:            authority.Mount,
				MountDescription: authority.mountDescription,
				LeaseTTL:         authority.TTL,
				KeyName:          authority.Issuer,
				CommonName:       authority.CommonName,
				Organization:     authority.Organization,
				KeyCurve:         authority.KeyCurve,
			})

			continue
		}

		derivation.Domains = append(derivation.Domains, authority)
	}

	for i := range c.TrustDomains.URI {
		domain := &c.TrustDomains.URI[i]

		generation, err := c.activeRootOf(domain.Name, domain.RootGeneration)
		if err != nil {
			return nil, err
		}

		if domain.hasSharedIntermediate() {
			derivation.Domains = append(derivation.Domains, c.uriDomainAuthority(domain, generation))
		}
	}

	// zones holds, per DNS domain, the zone of each environment it
	// reaches, for the check across environments below.
	zones := map[string][]environmentZone{}

	for i := range environments {
		environment := &environments[i]

		for j := range c.TrustDomains.DNS {
			domain := &c.TrustDomains.DNS[j]
			if pending[domain.Name] || !domain.Reaches(environment.Name) {
				continue
			}

			authority, err := c.dnsIssuingAuthority(domain, c.issuingOrganization(domain), environment)
			if err != nil {
				return nil, err
			}

			derivation.Issuing = append(derivation.Issuing, authority)
			zones[domain.Name] = append(zones[domain.Name], environmentZone{environment.Name, strings.TrimSpace(environment.Zones[domain.Name])})
		}

		for j := range c.TrustDomains.URI {
			domain := &c.TrustDomains.URI[j]
			if !slices.Contains(domain.Environments, environment.Name) || slices.Contains(environment.PendingCAs, domain.Name) {
				continue
			}

			authority, err := c.uriIssuingAuthority(domain, c.RootGeneration(domain.RootGeneration), environment)
			if err != nil {
				return nil, err
			}

			derivation.Issuing = append(derivation.Issuing, authority)
		}
	}

	for i := range c.TrustDomains.DNS {
		if err := zonesApart(&c.TrustDomains.DNS[i], zones[c.TrustDomains.DNS[i].Name]); err != nil {
			return nil, err
		}
	}

	return derivation, nil
}

// environmentZone is one environment's zone in one DNS domain.
type environmentZone struct{ environment, zone string }

// pendingDomains checks DeriveOptions.PendingDomains and ImportedDomains
// and returns the pending set: the domains PendingDomains names, and every
// domain under an external root ImportedDomains does not name. Each is a
// DNS trust domain, named once, no other domain's predecessor, with a
// domain mount no other domain shares. A shared mount is refused because its
// default issuer, its URLs and its CRL belong to whichever domain is
// authored first, and signing a pending one would move them.
func (c *Contract) pendingDomains(names, imported []string) (map[string]bool, error) {
	verified := make(map[string]bool, len(imported))

	for _, name := range imported {
		domain := c.DNSTrustDomain(name)
		if !domain.HasExternalRoot() {
			return nil, fmt.Errorf("pki: imported domain %q is no dns trust domain under an external root", name)
		}

		if verified[name] {
			return nil, fmt.Errorf("pki: imported domain %q is named twice", name)
		}

		verified[name] = true
	}

	for _, name := range names {
		if c.DNSTrustDomain(name).HasExternalRoot() {
			return nil, fmt.Errorf("pki: pending domain %s is under the external root %s: whether it is pending is read from the server "+
				"(DeriveOptions.ImportedDomains), never listed", name, c.DNSTrustDomain(name).ExternalRoot)
		}
	}

	all := slices.Clone(names)

	for i := range c.TrustDomains.DNS {
		if domain := &c.TrustDomains.DNS[i]; domain.HasExternalRoot() && !verified[domain.Name] {
			all = append(all, domain.Name)
		}
	}

	pending := make(map[string]bool, len(all))

	for _, name := range all {
		domain := c.DNSTrustDomain(name)
		if domain == nil {
			return nil, fmt.Errorf("pki: pending domain %q is no dns trust domain of the contract", name)
		}

		if pending[name] {
			return nil, fmt.Errorf("pki: pending domain %q is named twice", name)
		}

		pending[name] = true

		// A predecessor is live by definition: pending, it would derive
		// nothing, and every environment it reaches would lose its issuing
		// CAs, roles and logins before its successor is signed (ADR 0010).
		if successor := c.Successor(name); successor != nil {
			return nil, fmt.Errorf("pki: pending domain %s is the predecessor of %s: "+
				"a predecessor stays signed until it is removed; the successor is the one that is pending",
				name, successor.Name)
		}

		for i := range c.TrustDomains.DNS {
			other := &c.TrustDomains.DNS[i]
			if other.Name != name && other.DomainMountPath() == domain.DomainMountPath() {
				return nil, fmt.Errorf("pki: pending domain %s shares its domain mount %s with %s: a pending domain needs a mount of its own",
					name, domain.DomainMountPath(), other.Name)
			}
		}

		for i := range c.TrustDomains.URI {
			other := &c.TrustDomains.URI[i]
			if other.hasSharedIntermediate() && other.DomainMountPath() == domain.DomainMountPath() {
				return nil, fmt.Errorf("pki: pending domain %s shares its domain mount %s with %s: a pending domain needs a mount of its own",
					name, domain.DomainMountPath(), other.Name)
			}
		}
	}

	return pending, nil
}

// checkZone refuses a zone that is not a lower-case DNS name, is not the
// domain's suffix or under it, or falls outside the domain intermediate's
// name constraint: an issuing CA constrained to such a zone could sign
// nothing its domain may, or something it may not.
func checkZone(domain *DNSTrustDomain, environment, zone string) error {
	if !isDNSName(zone) {
		return fmt.Errorf("pki: environment %s: zone %q of trust domain %s is not a lower-case DNS name", environment, zone, domain.Name)
	}

	if !strings.EqualFold(zone, domain.Suffix) && !isNameUnderDomain(zone, domain.Suffix) {
		return fmt.Errorf("pki: environment %s: zone %q of trust domain %s is not %s or under it", environment, zone, domain.Name, domain.Suffix)
	}

	if permitted := domain.DomainIntermediate.PermittedDNSDomains; len(permitted) != 0 && !nameIsPermitted(zone, permitted) {
		return fmt.Errorf("pki: environment %s: zone %q of trust domain %s is outside its name constraint %v", environment, zone, domain.Name, permitted)
	}

	return nil
}

// zonesApart refuses, in a name-constrained domain, environments whose
// issuing CAs would overlap: a zone equal to the suffix (that CA could sign
// every other environment's names), a zone that nests with a constraint
// entry beside the suffix (every environment's CA carries those entries),
// two environments with one zone, or one zone under another. An
// unconstrained domain has no such boundary to keep.
func zonesApart(domain *DNSTrustDomain, zones []environmentZone) error {
	permitted := domain.DomainIntermediate.PermittedDNSDomains
	if len(permitted) == 0 {
		return nil
	}

	for _, a := range zones {
		if strings.EqualFold(a.zone, domain.Suffix) {
			return fmt.Errorf("pki: environment %s: zone %q of trust domain %s is the domain's whole suffix; "+
				"in a name-constrained domain each environment's zone is below it", a.environment, a.zone, domain.Name)
		}

		for _, entry := range permitted {
			if !strings.EqualFold(entry, domain.Suffix) && namesNest(a.zone, entry) {
				return fmt.Errorf("pki: environment %s: zone %q of trust domain %s nests with its constraint entry %q, which every environment's issuing CA carries",
					a.environment, a.zone, domain.Name, entry)
			}
		}
	}

	for i, a := range zones {
		for _, b := range zones[i+1:] {
			switch {
			case strings.EqualFold(a.zone, b.zone):
				return fmt.Errorf("pki: environments %s and %s share zone %q in trust domain %s", a.environment, b.environment, a.zone, domain.Name)
			case isNameUnderDomain(a.zone, b.zone), isNameUnderDomain(b.zone, a.zone):
				return fmt.Errorf("pki: the zones %q (%s) and %q (%s) of trust domain %s nest", a.zone, a.environment, b.zone, b.environment, domain.Name)
			}
		}
	}

	return nil
}

// NamespacePath is the server namespace the authority lives in: "" (root)
// or the environment's, for a domain in root; `<Namespace>` or
// `<Namespace>/<Environment>` for a domain with a namespace of its own.
func (a *Authority) NamespacePath() string {
	switch {
	case a.Namespace == "":
		return a.Environment
	case a.Environment == "":
		return a.Namespace
	default:
		return a.Namespace + "/" + a.Environment
	}
}

// namespacesApart refuses a trust domain's namespace that is also an
// environment's name: the two would be one server namespace, and the
// environment's own logins would reach the domain's CAs.
func (c *Contract) namespacesApart(environments []Environment) error {
	for _, name := range c.TrustDomainNames() {
		namespace := c.domainNamespace(name)
		if namespace == "" {
			continue
		}

		for i := range environments {
			if environments[i].Name == namespace {
				return fmt.Errorf("pki: trust domain %s's namespace %q is also an environment's name", name, namespace)
			}
		}
	}

	return nil
}

func (c *Contract) domainNamespace(name string) string {
	if domain := c.DNSTrustDomain(name); domain != nil {
		return domain.Namespace
	}

	if domain := c.URITrustDomain(name); domain != nil {
		return domain.Namespace
	}

	return ""
}

// activeRootOf is the root generation a trust domain derives under: the one
// it names, which must be authored and active.
func (c *Contract) activeRootOf(domain, id string) (*RootGeneration, error) {
	generation := c.RootGeneration(id)
	if generation == nil {
		return nil, fmt.Errorf("pki: trust domain %s is declared below root generation %q, which the contract does not author", domain, id)
	}

	if generation.State != GenerationActive {
		return nil, fmt.Errorf("pki: trust domain %s is declared below root generation %q, which is %s, not active",
			domain, id, generation.State)
	}

	return generation, nil
}

// domainMountPath is the root-namespace mount that holds a domain's
// intermediate.
func (p Placement) domainMountPath(domain string) string {
	if p.DomainMount != "" {
		return p.DomainMount
	}

	return "pki-" + domain
}

// issuingMountPath is the mount, in each environment, that holds a domain's
// issuing CA.
func (p Placement) issuingMountPath(domain string) string {
	if p.IssuingMount != "" {
		return p.IssuingMount
	}

	return "pki-" + domain
}

// DomainMountPath is where the domain intermediate of a DNS trust domain
// lives, in the root namespace.
func (d *DNSTrustDomain) DomainMountPath() string { return d.Placement.domainMountPath(d.Name) }

// IssuingMountPath is the mount, inside every environment's namespace, that
// holds the domain's issuing CA and its roles.
func (d *DNSTrustDomain) IssuingMountPath() string { return d.Placement.issuingMountPath(d.Name) }

// DomainMountPath is [DNSTrustDomain.DomainMountPath] for a URI trust
// domain that has a shared intermediate.
func (d *URITrustDomain) DomainMountPath() string { return d.Placement.domainMountPath(d.Name) }

// IssuingMountPath is [DNSTrustDomain.IssuingMountPath] for a URI trust
// domain.
func (d *URITrustDomain) IssuingMountPath() string { return d.Placement.issuingMountPath(d.Name) }

func describe(template, fallback, commonName, domain, environment string) string {
	if template == "" {
		template = fallback
	}

	replacer := strings.NewReplacer("{commonName}", commonName, "{domain}", domain, "{environment}", environment)

	return replacer.Replace(template)
}

const (
	defaultDomainMountDescription  = "{commonName}; signs environment issuing CAs only"
	defaultIssuingMountDescription = "{commonName}; the {domain} chain's leaves in {environment}"
)

// nameConstraints is the extension a constrained authority carries: its
// permitted subtrees, and no IP address at all. An authority with no
// permitted subtree carries no extension.
func nameConstraints(dnsDomains, uriDomains []string) *model.NameConstraints {
	if len(dnsDomains) == 0 && len(uriDomains) == 0 {
		return nil
	}

	return &model.NameConstraints{
		PermittedDNSDomains: slices.Clone(dnsDomains),
		PermittedURIDomains: slices.Clone(uriDomains),
		ExcludedIPRanges:    slices.Clone(allIPRanges),
	}
}

// dnsDomainAuthority is a DNS domain's intermediate: committed under its
// root generation, or, with a nil generation, imported under its external
// root.
func (c *Contract) dnsDomainAuthority(domain *DNSTrustDomain, generation *RootGeneration) Authority {
	intermediate := &domain.DomainIntermediate

	external, imported, artifact := true, false, ""
	if generation == nil {
		external, imported = false, true
	} else {
		artifact = c.ArtifactPath(IntermediateArtifactName(generation.ID, domain.Name, ""))
	}

	return Authority{
		Domain:              domain.Name,
		Kind:                KindDNS,
		Namespace:           domain.Namespace,
		Mount:               domain.DomainMountPath(),
		Issuer:              intermediate.Name,
		CommonName:          intermediate.Subject.CommonName,
		Organization:        intermediate.Subject.Organization,
		KeyCurve:            intermediate.KeyCurve,
		TTL:                 domain.Lifetimes.DomainIntermediate,
		MaxPathLength:       intermediate.MaxPathLen,
		PermittedDNSDomains: slices.Clone(intermediate.PermittedDNSDomains),
		External:            external,
		Imported:            imported,
		ArtifactPath:        artifact,
		mountDescription: describe(domain.Placement.DomainMountDescription, defaultDomainMountDescription,
			intermediate.Subject.CommonName, domain.Name, ""),
	}
}

// issuingOrganization is the organization of a DNS domain's issuing CAs:
// its root generation's, or, under an external root (whose certificate the
// derivation does not read), its intermediate's own.
func (c *Contract) issuingOrganization(domain *DNSTrustDomain) string {
	if domain.HasExternalRoot() {
		return domain.DomainIntermediate.Subject.Organization
	}

	return c.RootGeneration(domain.RootGeneration).Certificate.Subject.Organization
}

func (c *Contract) uriDomainAuthority(domain *URITrustDomain, generation *RootGeneration) Authority {
	intermediate := &domain.DomainIntermediate

	return Authority{
		Domain:              domain.Name,
		Kind:                KindURI,
		Namespace:           domain.Namespace,
		Mount:               domain.DomainMountPath(),
		Issuer:              intermediate.Name,
		CommonName:          intermediate.Subject.CommonName,
		Organization:        intermediate.Subject.Organization,
		KeyCurve:            intermediate.KeyCurve,
		TTL:                 domain.Lifetimes.DomainIntermediate,
		MaxPathLength:       intermediate.MaxPathLen,
		PermittedURIDomains: slices.Clone(intermediate.PermittedURIDomains),
		External:            true,
		ArtifactPath:        c.ArtifactPath(IntermediateArtifactName(generation.ID, domain.Name, "")),
		mountDescription: describe(domain.Placement.DomainMountDescription, defaultDomainMountDescription,
			intermediate.Subject.CommonName, domain.Name, ""),
	}
}

func issuingSuffix(ca IssuingCA) string {
	if ca.CommonNameSuffix != "" {
		return ca.CommonNameSuffix
	}

	return DefaultIssuingCACommonNameSuffix
}

func zoneOf(environment *Environment, domain string) (string, error) {
	zone := strings.TrimSpace(environment.Zones[domain])
	if zone == "" {
		return "", fmt.Errorf("pki: environment %s has no value for %s in trust domain %s", environment.Name, ZonePlaceholder, domain)
	}

	return zone, nil
}

func (c *Contract) dnsIssuingAuthority(domain *DNSTrustDomain, organization string, environment *Environment) (Authority, error) {
	zone, err := zoneOf(environment, domain.Name)
	if err != nil {
		return Authority{}, err
	}

	if err := checkZone(domain, environment.Name, zone); err != nil {
		return Authority{}, err
	}

	intermediate := &domain.DomainIntermediate
	issuer := intermediate.Name + "-" + environment.Name
	commonName := zone + " " + issuingSuffix(domain.IssuingCA)

	roles := make([]model.PKIRole, 0, len(domain.Roles))

	for i := range domain.Roles {
		authored := &domain.Roles[i]

		names, err := roleNames(authored, domain.Name, zone, environment)
		if err != nil {
			return Authority{}, fmt.Errorf("pki: %s %s role %s: %w", environment.Name, domain.Name, authored.Name, err)
		}

		if len(names) == 0 {
			return Authority{}, fmt.Errorf("pki: %s %s role %s resolves to no allowed domain, so it could sign nothing",
				environment.Name, domain.Name, authored.Name)
		}

		// A catalog is the caller's list, never authored: each name is
		// fenced off another DNS domain's names here, as an authored static
		// pattern is when the contract is validated.
		if authored.Names.Source == NameSourceCatalog {
			for _, name := range names {
				// A name that is no DNS name (a trailing dot or blank, a bare
				// "*") would compare unequal to every fence below.
				if !isDNSName(strings.TrimPrefix(name, "*.")) {
					return Authority{}, fmt.Errorf("pki: %s %s role %s: catalog name %q is not a lower-case DNS name (a leading \"*.\" aside)",
						environment.Name, domain.Name, authored.Name, name)
				}

				if other, theirs, nests := c.TrustDomains.otherDomainName(domain.Name, name); nests {
					return Authority{}, fmt.Errorf("pki: %s %s role %s: catalog name %q nests with trust domain %s's %q: a role signs no name of another dns domain",
						environment.Name, domain.Name, authored.Name, name, other, theirs)
				}
			}
		}

		roles = append(roles, model.PKIRole{
			Name:             authored.Name,
			Issuer:           issuer,
			AllowedDomains:   names,
			AllowBareDomains: authored.Names.Bare,
			AllowSubdomains:  authored.Names.Subdomains,
			AllowWildcards:   authored.AllowWildcard,
			Server:           authored.Usage.Server,
			Client:           authored.Usage.Client,
			KeyCurve:         authored.KeyCurve,
			TTL:              authored.Lifetimes.Default,
			MaxTTL:           authored.Lifetimes.Maximum,
			RenewBefore:      authored.Lifetimes.RenewBefore,
		})
	}

	credentials := make([]model.CredentialRole, 0, len(domain.CredentialRoles))

	for i := range domain.CredentialRoles {
		authored := &domain.CredentialRoles[i]
		if !authored.Reaches(environment.Name) {
			continue
		}

		credentials = append(credentials, model.CredentialRole{
			Name:          authored.Name,
			Issuer:        issuer,
			SubjectMount:  authored.SubjectMount,
			CNValidations: slices.Clone(authored.CNValidations),
			OU:            authored.OrganizationalUnit,
			Server:        authored.Usage.Server,
			Client:        authored.Usage.Client,
			KeyCurve:      authored.KeyCurve,
			TTL:           authored.Lifetimes.Default,
			MaxTTL:        authored.Lifetimes.Maximum,
		})
	}

	return Authority{
		Domain:              domain.Name,
		Kind:                KindDNS,
		Environment:         environment.Name,
		Namespace:           domain.Namespace,
		Mount:               domain.IssuingMountPath(),
		Issuer:              issuer,
		CommonName:          commonName,
		Organization:        organization,
		KeyCurve:            c.Global.KeyCurve,
		TTL:                 domain.Lifetimes.ClusterIntermediate,
		MaxPathLength:       intermediate.MaxPathLen - 1,
		PermittedDNSDomains: issuingPermittedDomains(domain, zone),
		SignedBy:            &model.IssuerRef{Namespace: domain.Namespace, Mount: domain.DomainMountPath(), Issuer: intermediate.Name},
		Roles:               roles,
		CredentialRoles:     credentials,
		mountDescription: describe(domain.Placement.IssuingMountDescription, defaultIssuingMountDescription,
			commonName, domain.Name, environment.Name),
	}, nil
}

// credentialRoleEnvironmentsKnown refuses a credential role that names an
// environment the estate does not have. Validation cannot: a domain that
// lists no environments reaches every one the estate passes in, which only
// the derivation knows. Without this a misspelled name would derive the
// role nowhere, silently.
func (c *Contract) credentialRoleEnvironmentsKnown(environments []Environment) error {
	known := make(map[string]struct{}, len(environments))
	for i := range environments {
		known[environments[i].Name] = struct{}{}
	}

	for i := range c.TrustDomains.DNS {
		domain := &c.TrustDomains.DNS[i]

		for j := range domain.CredentialRoles {
			role := &domain.CredentialRoles[j]

			for _, environment := range role.Environments {
				if _, ok := known[environment]; !ok {
					return fmt.Errorf("pki: trustDomains.dns[%s].credentialRoles[%d].environments names %q, which is no environment of the estate",
						domain.Name, j, environment)
				}
			}
		}
	}

	return nil
}

func (c *Contract) uriIssuingAuthority(domain *URITrustDomain, generation *RootGeneration, environment *Environment) (Authority, error) {
	value, err := zoneOf(environment, domain.Name)
	if err != nil {
		return Authority{}, err
	}

	role := &domain.Role

	var (
		issuer, commonName string
		signedBy           *model.IssuerRef
		external           bool
		artifact           string
		maxPathLength      int
		keyCurve           = c.Global.KeyCurve
	)

	if domain.IsRootSigned(environment.Name) {
		issuer = domain.EnvironmentCAIssuerName(environment.Name)
		commonName = value + " " + domain.EnvironmentCA.CommonNameSuffix
		maxPathLength = domain.EnvironmentCA.MaxPathLen
		keyCurve = domain.EnvironmentCA.KeyCurve
		external = true
		artifact = c.ArtifactPath(domain.EnvironmentCAArtifactName(generation.ID, environment.Name))
	} else {
		issuer = domain.DomainIntermediate.Name + "-" + environment.Name
		commonName = value + " " + issuingSuffix(domain.IssuingCA)
		maxPathLength = domain.DomainIntermediate.MaxPathLen - 1
		signedBy = &model.IssuerRef{Namespace: domain.Namespace, Mount: domain.DomainMountPath(), Issuer: domain.DomainIntermediate.Name}
	}

	return Authority{
		Domain:       domain.Name,
		Kind:         KindURI,
		Environment:  environment.Name,
		Namespace:    domain.Namespace,
		Mount:        domain.IssuingMountPath(),
		Issuer:       issuer,
		CommonName:   commonName,
		Organization: generation.Certificate.Subject.Organization,
		KeyCurve:     keyCurve,
		TTL:          domain.Lifetimes.ClusterIntermediate,
		// This environment's own trust domain alone, an exact host match:
		// the CA cannot mint another environment's identity even if a
		// role were ever misconfigured to allow it.
		PermittedURIDomains: []string{value},
		MaxPathLength:       maxPathLength,
		External:            external,
		SignedBy:            signedBy,
		ArtifactPath:        artifact,
		Roles: []model.PKIRole{{
			Name:           role.Name,
			Issuer:         issuer,
			AllowedURISANs: []string{role.URISAN(value)},
			Server:         role.Usage.Server,
			Client:         role.Usage.Client,
			KeyCurve:       role.KeyCurve,
			TTL:            role.Lifetimes.Default,
			MaxTTL:         role.Lifetimes.Maximum,
			RenewBefore:    role.Lifetimes.RenewBefore,
		}},
		mountDescription: describe(domain.Placement.IssuingMountDescription, defaultIssuingMountDescription,
			commonName, domain.Name, environment.Name),
	}, nil
}

// roleNames resolves one role's name shape for one environment:
// environment-zone substitutes the environment's value, static is literal,
// catalog is the caller's list.
func roleNames(role *LeafRole, domain, zone string, environment *Environment) ([]string, error) {
	switch role.Names.Source {
	case NameSourceEnvironmentZone:
		names := make([]string, 0, len(role.Names.Patterns))
		for _, pattern := range role.Names.Patterns {
			names = append(names, strings.ReplaceAll(pattern, ZonePlaceholder, zone))
		}

		return names, nil
	case NameSourceStatic:
		return slices.Clone(role.Names.Patterns), nil
	case NameSourceCatalog:
		return slices.Clone(environment.Catalog[CatalogKey(domain, role.Name)]), nil
	default:
		return nil, fmt.Errorf("unknown name source %q", role.Names.Source)
	}
}

// issuingPermittedDomains is the issuing CA's name constraint: the
// environment's own zone, plus whatever the domain intermediate permits
// beside its suffix (a name constraint applies to the whole chain below it,
// so an issuing CA constrained to its zone alone would reject a role that
// signs names elsewhere in the intermediate's list). An unconstrained domain
// intermediate gives an unconstrained issuing CA.
func issuingPermittedDomains(domain *DNSTrustDomain, zone string) []string {
	if len(domain.DomainIntermediate.PermittedDNSDomains) == 0 {
		return nil
	}

	permitted := []string{zone}

	for _, constraint := range domain.DomainIntermediate.PermittedDNSDomains {
		if strings.EqualFold(constraint, domain.Suffix) || slices.Contains(permitted, constraint) {
			continue
		}

		permitted = append(permitted, constraint)
	}

	return permitted
}

// issuer builds the model's issuer for this authority.
func (a *Authority) issuer() model.PKIIssuer {
	return model.PKIIssuer{
		Name:            a.Issuer,
		CommonName:      a.CommonName,
		Organization:    a.Organization,
		KeyCurve:        a.KeyCurve,
		TTL:             a.TTL,
		MaxPathLength:   a.MaxPathLength,
		NameConstraints: nameConstraints(a.PermittedDNSDomains, a.PermittedURIDomains),
		SignedBy:        a.SignedBy,
		External:        a.External,
		Imported:        a.Imported,
	}
}

// RootMounts is the root namespace's mounts for the domain intermediates,
// in authored order. Two domains that share a mount share it: the mount is
// created once, from the first, and the others are further issuers in it.
// The first issuer of a mount is its default. A domain with a namespace of
// its own is in [Derivation.DomainMounts] of that namespace instead.
func (d *Derivation) RootMounts() []model.PKIMount {
	return d.DomainMounts("")
}

// DomainMounts is [Derivation.RootMounts] for the domains whose namespace is
// namespace ("" is root).
func (d *Derivation) DomainMounts(namespace string) []model.PKIMount {
	var mounts []model.PKIMount

	for i := range d.Domains {
		domain := &d.Domains[i]
		if domain.Namespace != namespace {
			continue
		}

		issuer := domain.issuer()

		if at := slices.IndexFunc(mounts, func(m model.PKIMount) bool { return m.Path == domain.Mount }); at >= 0 {
			mounts[at].Issuers = append(mounts[at].Issuers, issuer)

			continue
		}

		mounts = append(mounts, model.PKIMount{
			Path:            domain.Mount,
			Description:     domain.mountDescription,
			DefaultLeaseTTL: domain.TTL,
			MaxLeaseTTL:     domain.TTL,
			DefaultIssuer:   domain.Issuer,
			Issuers:         []model.PKIIssuer{issuer},
		})
	}

	return mounts
}

// EnvironmentMounts is the mounts of the issuing CAs, and their roles, that
// live in one namespace: an environment's own (for the domains in root), or
// a party's `<namespace>/<environment>` ([Authority.NamespacePath]).
// Authorities that share a mount share it; the mount's lease bounds are the
// longest default and the longest maximum any leaf role on it declares (the
// CA itself is imported, not issued, so its own lifetime is not bounded by
// them).
func (d *Derivation) EnvironmentMounts(environment string) ([]model.PKIMount, error) {
	var mounts []model.PKIMount

	for i := range d.Issuing {
		issuing := &d.Issuing[i]
		if issuing.NamespacePath() != environment {
			continue
		}

		issuer := issuing.issuer()

		if at := slices.IndexFunc(mounts, func(m model.PKIMount) bool { return m.Path == issuing.Mount }); at >= 0 {
			mounts[at].Issuers = append(mounts[at].Issuers, issuer)
			mounts[at].Roles = append(mounts[at].Roles, slices.Clone(issuing.Roles)...)
			mounts[at].CredentialRoles = append(mounts[at].CredentialRoles, slices.Clone(issuing.CredentialRoles)...)

			continue
		}

		mounts = append(mounts, model.PKIMount{
			Path:            issuing.Mount,
			Description:     issuing.mountDescription,
			DefaultIssuer:   issuing.Issuer,
			Issuers:         []model.PKIIssuer{issuer},
			Roles:           slices.Clone(issuing.Roles),
			CredentialRoles: slices.Clone(issuing.CredentialRoles),
		})
	}

	for i := range mounts {
		mount := &mounts[i]

		defaultTTL, maxTTL, err := leafLeaseBounds(mount.Path, mount.Roles)
		if err != nil {
			return nil, fmt.Errorf("pki: %s issuing mount: %w", environment, err)
		}

		mount.DefaultLeaseTTL, mount.MaxLeaseTTL = defaultTTL, maxTTL
	}

	return mounts, nil
}

// leafLeaseBounds is what an issuing mount may hand out: the longest default
// and the longest maximum any of its roles declares.
func leafLeaseBounds(mount string, roles []model.PKIRole) (defaultTTL, maxTTL string, err error) {
	var longestDefault, longestMax time.Duration

	for i := range roles {
		role := &roles[i]

		ttl, err := time.ParseDuration(role.TTL)
		if err != nil {
			return "", "", fmt.Errorf("role %s ttl: %w", role.Name, err)
		}

		most, err := time.ParseDuration(role.MaxTTL)
		if err != nil {
			return "", "", fmt.Errorf("role %s max ttl: %w", role.Name, err)
		}

		if ttl > longestDefault {
			longestDefault, defaultTTL = ttl, role.TTL
		}

		if most > longestMax {
			longestMax, maxTTL = most, role.MaxTTL
		}
	}

	if longestMax == 0 {
		return "", "", fmt.Errorf("mount %s declares no leaf role", mount)
	}

	return defaultTTL, maxTTL, nil
}

// Apply adds the derivation to a desired state: the domain intermediates to
// the root namespace's PKI mounts, and each environment's issuing CAs to
// the namespace of that name. A mount the desired state already holds keeps
// its own path, description, lease bounds and default issuer, and receives
// the derived issuers and roles after what it already has -- the way a
// retiring chain and its replacement share one mount while both are trusted.
// An environment with authorities but no namespace is an error.
//
// A domain with a namespace of its own goes to the desired state's party
// namespaces ([model.Desired.Vendors]): its intermediate to `<namespace>`,
// its issuing CAs to `<namespace>/<environment>`. Either missing is an error.
func (d *Derivation) Apply(desired *model.Desired) error {
	desired.Root.PKI = mergeMounts(desired.Root.PKI, d.RootMounts())

	domains := map[string]bool{}

	for i := range d.Domains {
		if d.Domains[i].Namespace != "" {
			domains[d.Domains[i].Namespace] = true
		}
	}

	environments := map[string]bool{}

	for i := range d.Issuing {
		environments[d.Issuing[i].NamespacePath()] = true
	}

	for i := range desired.Namespaces {
		namespace := &desired.Namespaces[i]
		if !environments[namespace.Name] {
			continue
		}

		mounts, err := d.EnvironmentMounts(namespace.Name)
		if err != nil {
			return err
		}

		namespace.PKI = mergeMounts(namespace.PKI, mounts)

		delete(environments, namespace.Name)
	}

	for i := range desired.Vendors {
		namespace := &desired.Vendors[i]

		if domains[namespace.Name] {
			namespace.PKI = mergeMounts(namespace.PKI, d.DomainMounts(namespace.Name))
			delete(domains, namespace.Name)
		}

		if environments[namespace.Name] {
			mounts, err := d.EnvironmentMounts(namespace.Name)
			if err != nil {
				return err
			}

			namespace.PKI = mergeMounts(namespace.PKI, mounts)
			delete(environments, namespace.Name)
		}
	}

	for _, namespace := range sortedKeys(domains) {
		return fmt.Errorf("pki: namespace %q holds domain intermediates but the desired state has no such party namespace", namespace)
	}

	for _, environment := range sortedKeys(environments) {
		return fmt.Errorf("pki: environment %q has issuing CAs but the desired state has no such namespace", environment)
	}

	return nil
}

// mergeMounts adds mounts to base: a mount whose path base holds gains the
// issuers and roles, any other is appended.
func mergeMounts(base, add []model.PKIMount) []model.PKIMount {
	for i := range add {
		mount := &add[i]

		at := slices.IndexFunc(base, func(m model.PKIMount) bool { return m.Path == mount.Path })
		if at < 0 {
			base = append(base, *mount)

			continue
		}

		base[at].Issuers = append(base[at].Issuers, mount.Issuers...)
		base[at].Roles = append(base[at].Roles, mount.Roles...)
		base[at].CredentialRoles = append(base[at].CredentialRoles, mount.CredentialRoles...)
	}

	return base
}
