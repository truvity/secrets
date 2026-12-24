package estate_test

import (
	"slices"
	"testing"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
)

const originSuccessor = "origin-next"

// withOriginSuccessor is the example estate with a successor of its origin
// domain (ADR 0010): the same suffix, its own name, intermediate, mounts,
// cluster issuer and zone entry. Its origin role takes the edge catalog, as
// the origin domain's does.
func withOriginSuccessor(t *testing.T) estate.Inputs {
	t.Helper()

	in := example.Inputs(t, "testdata/contract.yaml")
	contract := in.PKI.Contract

	next := *contract.DNSTrustDomain(in.PKI.Origin)
	next.Name = originSuccessor
	next.SuccessorOf = in.PKI.Origin
	next.DomainIntermediate.Name = "example-origin-next-2026-12"
	next.Placement.IssuingMount = "pki-origin-next"

	contract.TrustDomains.DNS = append(contract.TrustDomains.DNS, next)
	if err := contract.Validate(); err != nil {
		t.Fatalf("the contract with an origin successor does not validate: %v", err)
	}

	in.PKI.ClusterIssuers[originSuccessor] = "origin-next-ca"

	for i := range in.Clusters {
		cluster := &in.Clusters[i]
		if cluster.Zones == nil {
			cluster.Zones = map[string]string{}
		}

		cluster.Zones[originSuccessor] = cluster.OriginZone
	}

	return in
}

// A signed successor of the origin domain, whose origin role is fed by the
// catalog, signs the same names as the origin domain on every cluster.
func TestAnOriginSuccessorSignsTheEdgeCatalog(t *testing.T) {
	desired, err := estate.Build(withOriginSuccessor(t))
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	for _, cluster := range example.Inputs(t, "testdata/contract.yaml").Clusters {
		var origin, next []string

		for _, ca := range issuingCAsOf(desired, cluster.Name) {
			for _, role := range ca.Roles {
				switch {
				case ca.TrustDomain == "origin" && role.Name == "origin":
					origin = role.AllowedDomains
				case ca.TrustDomain == originSuccessor && role.Name == "origin":
					next = role.AllowedDomains
				}
			}
		}

		if len(next) == 0 {
			t.Errorf("%s: the successor's origin role signs nothing", cluster.Name)

			continue
		}

		if !slices.Equal(origin, next) {
			t.Errorf("%s: successor signs %v, origin signs %v", cluster.Name, next, origin)
		}
	}
}
