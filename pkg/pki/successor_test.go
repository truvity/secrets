package pki

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

const (
	successorName = "vendor-a-2027"

	deriveSuccessorPendingGolden = "testdata/derive-successor-pending.yaml"
	deriveSuccessorLiveGolden    = "testdata/derive-successor-live.yaml"
)

// withSuccessor is the estate contract with the vendor domain in a party
// namespace of its own and a successor for it in the same namespace: the
// same suffix and name constraint, its own name, intermediate and mounts
// (the defaults, "pki-vendor-a-2027"). It is validated.
func withSuccessor(t *testing.T) *Contract {
	t.Helper()

	contract := withVendorDomain(t)
	predecessor := contract.DNSTrustDomain("vendor-a")
	predecessor.Namespace = "vendor-a"

	successor := *predecessor
	successor.Name = successorName
	successor.SuccessorOf = "vendor-a"
	successor.DomainIntermediate.Name = "example-vendor-a-2027-09"
	successor.DomainIntermediate.Subject.CommonName = "vendor-a.example Intermediate CA 2027"
	successor.DomainIntermediate.PermittedDNSDomains = []string{"vendor-a.example"}
	successor.Placement = Placement{}
	successor.Roles = append([]LeafRole(nil), predecessor.Roles...)

	contract.TrustDomains.DNS = append(contract.TrustDomains.DNS, successor)

	require.NoError(t, contract.Validate(), "the contract with a successor")

	return contract
}

// successorEnvironments gives the successor the predecessor's zones: the
// two sign the same names during the overlap.
func successorEnvironments() []Environment {
	environments := vendorEnvironments()
	for i := range environments {
		environments[i].Zones[successorName] = environments[i].Zones["vendor-a"]
	}

	return environments
}

// The successor validates beside its predecessor: in the predecessor's
// namespace or another, with a further static role under the shared
// suffix, and with its name constraint listed in another order.
func TestASuccessorIsAccepted(t *testing.T) {
	for name, mutate := range map[string]func(*Contract){
		"in the predecessor's namespace": func(*Contract) {},
		"in a namespace of its own":      func(c *Contract) { c.DNSTrustDomain(successorName).Namespace = "vendor-a-next" },
		"in root":                        func(c *Contract) { c.DNSTrustDomain(successorName).Namespace = "" },
		"with authored mounts of its own": func(c *Contract) {
			c.DNSTrustDomain(successorName).Placement = Placement{DomainMount: "pki-vendor-a-next", IssuingMount: "pki-vendor-a-next"}
		},
		"with a static role under the shared suffix": func(c *Contract) {
			successor := c.DNSTrustDomain(successorName)
			successor.Roles = append(successor.Roles, LeafRole{
				Name:     "static",
				Names:    NameShape{Source: NameSourceStatic, Patterns: []string{"svc.vendor-a.example"}, Subdomains: true},
				Usage:    Usage{Server: true},
				KeyCurve: successor.Roles[0].KeyCurve,
				Lifetimes: LeafLifetimes{
					Default: successor.Roles[0].Lifetimes.Default,
					Maximum: successor.Roles[0].Lifetimes.Maximum,
				},
			})
		},
		"with its constraint in another order": func(c *Contract) {
			for _, name := range []string{"vendor-a", successorName} {
				c.DNSTrustDomain(name).DomainIntermediate.PermittedDNSDomains = []string{"vendor-a.example", "vendor-a.internal"}
			}

			c.DNSTrustDomain(successorName).DomainIntermediate.PermittedDNSDomains = []string{"vendor-a.internal", "vendor-a.example"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			contract := withSuccessor(t)
			mutate(contract)
			require.NoError(t, contract.Validate())
		})
	}
}

// Every successor rule of ADR 0010 refuses on its own.
func TestASuccessorIsRefusedWhen(t *testing.T) {
	// third is a further DNS domain the cases below shape.
	third := func(c *Contract, mutate func(*DNSTrustDomain)) {
		domain := *c.DNSTrustDomain(successorName)
		domain.Name = "vendor-a-2028"
		domain.SuccessorOf = ""
		domain.DomainIntermediate.Name = "example-vendor-a-2028-09"
		domain.Roles = append([]LeafRole(nil), domain.Roles...)
		mutate(&domain)
		c.TrustDomains.DNS = append(c.TrustDomains.DNS, domain)
	}

	for name, tc := range map[string]struct {
		mutate func(*Contract)
		want   string
	}{
		"it names itself": {func(c *Contract) { c.DNSTrustDomain(successorName).SuccessorOf = successorName },
			`trustDomains.dns[vendor-a-2027].successorOf names the domain itself`},
		"it names no domain": {func(c *Contract) { c.DNSTrustDomain(successorName).SuccessorOf = "vendor-b" },
			`trustDomains.dns[vendor-a-2027].successorOf "vendor-b" is no dns trust domain of the contract`},
		"it names a uri domain": {func(c *Contract) { c.DNSTrustDomain(successorName).SuccessorOf = "identity" },
			`successorOf "identity" is a uri trust domain`},
		"its suffix nests under the predecessor's but is not equal": {func(c *Contract) {
			successor := c.DNSTrustDomain(successorName)
			successor.Suffix = "eu.vendor-a.example"
			successor.DomainIntermediate.PermittedDNSDomains = []string{"eu.vendor-a.example"}
		}, `trustDomains.dns[vendor-a-2027].suffix "eu.vendor-a.example" differs from its predecessor vendor-a's "vendor-a.example"`},
		"its constraint is wider": {func(c *Contract) {
			c.DNSTrustDomain(successorName).DomainIntermediate.PermittedDNSDomains = []string{"vendor-a.example", "vendor-a.internal"}
		}, `permittedDnsDomains [vendor-a.example vendor-a.internal] differs from its predecessor vendor-a's [vendor-a.example]`},
		"its constraint is dropped": {func(c *Contract) {
			c.DNSTrustDomain(successorName).DomainIntermediate.PermittedDNSDomains = nil
		}, `differs from its predecessor vendor-a's [vendor-a.example]: a successor's name constraint equals it`},
		"it succeeds a successor": {func(c *Contract) {
			third(c, func(d *DNSTrustDomain) { d.SuccessorOf = successorName })
		}, `trustDomains.dns[vendor-a-2028].successorOf "vendor-a-2027" is itself the successor of vendor-a`},
		"the domain has two successors": {func(c *Contract) {
			third(c, func(d *DNSTrustDomain) { d.SuccessorOf = "vendor-a" })
		}, `vendor-a-2027 and vendor-a-2028 both succeed vendor-a: one rotation at a time`},
		"it shares the predecessor's domain mount": {func(c *Contract) {
			c.DNSTrustDomain(successorName).Placement.DomainMount = "pki-vendor-a"
		}, `trustDomains.dns[vendor-a-2027] shares its domain mount pki-vendor-a with its predecessor vendor-a`},
		"it shares the predecessor's issuing mount": {func(c *Contract) {
			c.DNSTrustDomain(successorName).Placement.IssuingMount = "pki-vendor-a"
		}, `trustDomains.dns[vendor-a-2027] shares its issuing mount pki-vendor-a with its predecessor vendor-a`},
		"it reuses the predecessor's issuer name": {func(c *Contract) {
			c.DNSTrustDomain(successorName).DomainIntermediate.Name = "example-vendor-a-2026-09"
		}, `is used by both trustDomains.dns[vendor-a].domainIntermediate.name and trustDomains.dns[vendor-a-2027].domainIntermediate.name`},
		"a third domain overlaps the pair": {func(c *Contract) {
			third(c, func(d *DNSTrustDomain) {
				d.Suffix = "eu.vendor-a.example"
				d.DomainIntermediate.PermittedDNSDomains = []string{"eu.vendor-a.example"}
				d.Placement = Placement{}
			})
		}, `trust domains vendor-a and vendor-a-2028 overlap`},
		"a third domain's constraint nests with the pair's": {func(c *Contract) {
			c.DNSTrustDomain("vendor-a").DomainIntermediate.PermittedDNSDomains = []string{"vendor-a.example", "vendor-a.internal"}
			c.DNSTrustDomain(successorName).DomainIntermediate.PermittedDNSDomains = []string{"vendor-a.example", "vendor-a.internal"}
			third(c, func(d *DNSTrustDomain) {
				d.Suffix = "vendor-b.example"
				d.DomainIntermediate.PermittedDNSDomains = []string{"vendor-b.example", "x.vendor-a.internal"}
				d.Placement = Placement{}
			})
		}, `overlap: "vendor-a.internal" and "x.vendor-a.internal"`},
		"a third domain's static role signs the pair's names": {func(c *Contract) {
			origin := c.DNSTrustDomain("origin")
			role := origin.Roles[0]
			role.Name = "static"
			role.Names = NameShape{Source: NameSourceStatic, Patterns: []string{"svc.vendor-a.example"}, Bare: true}
			role.AllowWildcard = false
			origin.Roles = append(origin.Roles, role)
		}, `trustDomains.dns[origin].roles[static] pattern "svc.vendor-a.example" nests with trust domain vendor-a's "vendor-a.example"`},
	} {
		t.Run(name, func(t *testing.T) {
			contract := withSuccessor(t)
			tc.mutate(contract)
			wantValidateError(t, contract, tc.want)
		})
	}
}

// A catalog name of the successor may be one of its predecessor's names, as
// it would be its own; it is still fenced off every third domain's.
func TestASuccessorsCatalogIsFencedLikeOneDomain(t *testing.T) {
	catalogued := func(t *testing.T, names ...string) (*Contract, []Environment) {
		t.Helper()

		contract := withSuccessor(t)
		successor := contract.DNSTrustDomain(successorName)
		successor.Roles = append(successor.Roles, LeafRole{
			Name:      "catalog",
			Names:     NameShape{Source: NameSourceCatalog, Bare: true},
			Usage:     Usage{Server: true},
			KeyCurve:  successor.Roles[0].KeyCurve,
			Lifetimes: LeafLifetimes{Default: successor.Roles[0].Lifetimes.Default, Maximum: successor.Roles[0].Lifetimes.Maximum},
		})
		require.NoError(t, contract.Validate())

		environments := successorEnvironments()
		for i := range environments {
			environments[i].Catalog[CatalogKey(successorName, "catalog")] = names
		}

		return contract, environments
	}

	contract, environments := catalogued(t, "app.vendor-a.example")
	_, err := contract.Derive(environments)
	require.NoError(t, err)

	contract, environments = catalogued(t, "app.example.private")
	wantDeriveError(t, contract, environments, DeriveOptions{},
		`catalog name "app.example.private" nests with trust domain private's "example.private"`)
}

// A predecessor is live until it is removed: listing it as pending is the
// outage a successor exists to avoid.
func TestAPendingPredecessorIsRefused(t *testing.T) {
	wantDeriveError(t, withSuccessor(t), successorEnvironments(), DeriveOptions{PendingDomains: []string{"vendor-a"}},
		"pending domain vendor-a is the predecessor of vendor-a-2027")
}

// Phase A of a rotation: the successor is pending (its mount, key and
// request alone) and the predecessor derives exactly what it did before the
// successor was declared.
func TestAPendingSuccessorLeavesItsPredecessorAsItWas(t *testing.T) {
	before := withVendorDomain(t)
	before.DNSTrustDomain("vendor-a").Namespace = "vendor-a"
	require.NoError(t, before.Validate())

	was, err := before.Derive(vendorEnvironments())
	require.NoError(t, err)

	derivation, err := withSuccessor(t).DeriveWith(successorEnvironments(), DeriveOptions{PendingDomains: []string{successorName}})
	require.NoError(t, err)

	assert.Equal(t, was.Domains, derivation.Domains)
	assert.Equal(t, was.Issuing, derivation.Issuing)

	require.Len(t, derivation.Pending, 1)
	assert.Equal(t, PendingIntermediate{
		Domain:           successorName,
		Namespace:        "vendor-a",
		Mount:            "pki-vendor-a-2027",
		MountDescription: "vendor-a.example Intermediate CA 2027; signs environment issuing CAs only",
		LeaseTTL:         "87600h",
		KeyName:          "example-vendor-a-2027-09",
		CommonName:       "vendor-a.example Intermediate CA 2027",
		Organization:     "Example Org",
		KeyCurve:         "P-384",
	}, derivation.Pending[0])
}

// Phase B: both derive in full, side by side, each with its own mounts and
// issuers, in the one party namespace.
func TestALiveSuccessorDerivesBesideItsPredecessor(t *testing.T) {
	derivation, err := withSuccessor(t).Derive(successorEnvironments())
	require.NoError(t, err)

	issuing := issuingByKey(derivation)

	for _, environment := range []string{"dev", "prod"} {
		old, ok := issuing[issuingKey{environment, "vendor-a"}]
		require.True(t, ok, "%s has the predecessor's issuing CA", environment)

		next, ok := issuing[issuingKey{environment, successorName}]
		require.True(t, ok, "%s has the successor's issuing CA", environment)

		assert.Equal(t, "pki-vendor-a", old.Mount)
		assert.Equal(t, "pki-vendor-a-2027", next.Mount)
		assert.Equal(t, "example-vendor-a-2026-09-"+environment, old.Issuer)
		assert.Equal(t, "example-vendor-a-2027-09-"+environment, next.Issuer)
		assert.Equal(t, "vendor-a/"+environment, next.NamespacePath())
		assert.Equal(t, old.PermittedDNSDomains, next.PermittedDNSDomains, "the two sign the same names")
		assert.Equal(t, "pki-vendor-a-2027", next.SignedBy.Mount)
		assert.Equal(t, "example-vendor-a-2027-09", next.SignedBy.Issuer)
	}

	assert.Len(t, derivation.DomainMounts("vendor-a"), 2, "two domain mounts in the party namespace")
}

func TestDeriveSuccessorGoldens(t *testing.T) {
	for golden, options := range map[string]DeriveOptions{
		deriveSuccessorPendingGolden: {PendingDomains: []string{successorName}},
		deriveSuccessorLiveGolden:    {},
	} {
		t.Run(golden, func(t *testing.T) {
			derivation, err := withSuccessor(t).DeriveWith(successorEnvironments(), options)
			require.NoError(t, err)

			// The pair alone: every other domain derives as the estate
			// golden holds it.
			var domains, issuing []Authority

			for _, authority := range derivation.Domains {
				if authority.Namespace == "vendor-a" {
					domains = append(domains, authority)
				}
			}

			for _, authority := range derivation.Issuing {
				if authority.Namespace == "vendor-a" {
					issuing = append(issuing, authority)
				}
			}

			got := map[string]any{
				"domains": domains,
				"pending": derivation.Pending,
				"issuing": issuing,
				"party":   derivation.DomainMounts("vendor-a"),
			}

			for _, environment := range []string{"dev", "prod"} {
				mounts, err := derivation.EnvironmentMounts("vendor-a/" + environment)
				require.NoError(t, err)

				got["vendor-a/"+environment] = mounts
			}

			var out bytes.Buffer

			encoder := yaml.NewEncoder(&out)
			encoder.SetIndent(2)
			require.NoError(t, encoder.Encode(got))

			if os.Getenv("UPDATE_GOLDEN") != "" {
				require.NoError(t, os.WriteFile(golden, out.Bytes(), 0o644))

				return
			}

			want, err := os.ReadFile(golden)
			require.NoError(t, err, "read golden (UPDATE_GOLDEN=1 writes it)")
			assert.Equal(t, string(want), out.String(), "derivation differs from %s; review the change and rerun with UPDATE_GOLDEN=1", golden)
		})
	}
}
