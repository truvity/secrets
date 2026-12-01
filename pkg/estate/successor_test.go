package estate_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/truvity/secrets/pkg/estate"
)

const successor = "vendor-a-2027"

// withSuccessor is the estate with the vendor domain and a successor for it
// (ADR 0010): the same suffix and name constraint, its own name,
// intermediate, mounts, cluster issuer and zone entry.
func withSuccessor(t *testing.T) estate.Inputs {
	t.Helper()

	in := withVendorDomain(t)
	addSuccessor(t, &in)

	return in
}

// addSuccessor adds the vendor domain's successor to in: a copy of the
// vendor domain as in holds it (its root generation and namespace too).
func addSuccessor(t *testing.T, in *estate.Inputs) {
	t.Helper()

	contract := in.PKI.Contract

	next := *contract.DNSTrustDomain(vendor)
	next.Name = successor
	next.SuccessorOf = vendor
	next.DomainIntermediate.Name = "example-vendor-a-2027-09"
	next.Placement.IssuingMount = ""

	contract.TrustDomains.DNS = append(contract.TrustDomains.DNS, next)
	if err := contract.Validate(); err != nil {
		t.Fatalf("the contract with a successor does not validate: %v", err)
	}

	in.PKI.ClusterIssuers[successor] = "vendor-a-2027-ca"

	for i := range in.Clusters {
		if zone, ok := in.Clusters[i].Zones[vendor]; ok {
			in.Clusters[i].Zones[successor] = zone
		}
	}
}

// A pending successor renders its mount, key and request alone, and every
// issuing CA of the predecessor is what it was.
func TestAPendingSuccessorLeavesItsPredecessorAsItWas(t *testing.T) {
	was, err := estate.Build(withVendorDomain(t))
	if err != nil {
		t.Fatal(err)
	}

	in := withSuccessor(t)
	in.PKI.PendingDomains = []string{successor}

	desired, err := estate.Build(in)
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	if len(desired.PKI.Pending) != 1 || desired.PKI.Pending[0].TrustDomain != successor {
		t.Fatalf("pending = %+v, want the successor alone", desired.PKI.Pending)
	}

	if !reflect.DeepEqual(was.PKI.Domains, desired.PKI.Domains) {
		t.Error("the root namespace's domain intermediates changed")
	}

	for i := range was.Namespaces {
		name := was.Namespaces[i].Name
		if !reflect.DeepEqual(issuingCAsOf(was, name), issuingCAsOf(desired, name)) {
			t.Errorf("%s: issuing CAs changed while the successor is pending", name)
		}
	}
}

// Signed, the successor issues beside its predecessor where it reaches.
func TestASignedSuccessorIssuesBesideItsPredecessor(t *testing.T) {
	desired, err := estate.Build(withSuccessor(t))
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	var domains []string

	for _, ca := range issuingCAsOf(desired, "alpha") {
		domains = append(domains, ca.TrustDomain)
	}

	if !slices.Contains(domains, vendor) || !slices.Contains(domains, successor) {
		t.Errorf("alpha issues for %v, want both %s and %s", domains, vendor, successor)
	}
}

func TestSuccessorInputRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(in *estate.Inputs)
		want   string
	}{
		"a pending predecessor": {func(in *estate.Inputs) {
			in.PKI.PendingDomains = []string{vendor}
		}, "trust domain vendor-a cannot be pending: it is the predecessor of vendor-a-2027"},
		"a pending predecessor beside its pending successor": {func(in *estate.Inputs) {
			in.PKI.PendingDomains = []string{successor, vendor}
		}, "trust domain vendor-a cannot be pending: it is the predecessor of vendor-a-2027"},
		"the predecessor's cluster issuer": {func(in *estate.Inputs) {
			in.PKI.ClusterIssuers[successor] = in.PKI.ClusterIssuers[vendor]
		}, `trust domain vendor-a-2027 has the cluster issuer "vendor-a-ca" of its predecessor vendor-a`},
	} {
		t.Run(name, func(t *testing.T) {
			in := withSuccessor(t)
			tc.mutate(&in)
			wantBuildError(t, in, tc.want)
		})
	}
}
