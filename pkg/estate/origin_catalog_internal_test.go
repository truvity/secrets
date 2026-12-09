package estate

import (
	"reflect"
	"slices"
	"testing"

	"github.com/truvity/secrets/pkg/pki"
)

// domainsOf is a contract whose DNS domains are the given (name, successorOf)
// pairs: originCatalog reads nothing else of it.
func domainsOf(pairs ...[2]string) *pki.Contract {
	contract := &pki.Contract{}

	for _, pair := range pairs {
		contract.TrustDomains.DNS = append(contract.TrustDomains.DNS, pki.DNSTrustDomain{Name: pair[0], SuccessorOf: pair[1]})
	}

	return contract
}

// The origin role's names are keyed under the origin domain and under each
// successor of it, and under no other domain.
func TestOriginCatalogKeysSuccessorsOfTheOriginDomain(t *testing.T) {
	names := []string{"shop.example.net", "*.alpha.example.net"}

	for name, tc := range map[string]struct {
		domains *pki.Contract
		want    []string
	}{
		"no successor is the catalog as it was": {
			domains: domainsOf([2]string{"private", ""}, [2]string{"origin", ""}),
			want:    []string{"origin/origin"},
		},
		"a successor of the origin domain gets the names": {
			domains: domainsOf([2]string{"private", ""}, [2]string{"origin", ""}, [2]string{"origin-next", "origin"}),
			want:    []string{"origin/origin", "origin-next/origin"},
		},
		"a successor of another domain does not": {
			domains: domainsOf([2]string{"private", ""}, [2]string{"origin", ""}, [2]string{"private-next", "private"}),
			want:    []string{"origin/origin"},
		},
		"only the origin's successor of several": {
			domains: domainsOf([2]string{"private", ""}, [2]string{"origin", ""},
				[2]string{"private-next", "private"}, [2]string{"origin-next", "origin"}),
			want: []string{"origin/origin", "origin-next/origin"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := &PKI{Origin: "origin", OriginRole: "origin", Contract: tc.domains}
			cluster := &Cluster{Name: "alpha", OriginNames: slices.Clone(names)}

			got := originCatalog(in, cluster)

			var keys []string
			for key := range got {
				keys = append(keys, key)
			}

			slices.Sort(keys)

			want := slices.Clone(tc.want)
			slices.Sort(want)

			if !reflect.DeepEqual(keys, want) {
				t.Fatalf("catalog keys = %v, want %v", keys, want)
			}

			for key, value := range got {
				if !reflect.DeepEqual(value, names) {
					t.Errorf("%s = %v, want %v", key, value, names)
				}
			}
		})
	}
}

// Every entry is its own copy: changing one list never changes another, nor
// the cluster's.
func TestOriginCatalogEntriesAreClones(t *testing.T) {
	in := &PKI{Origin: "origin", OriginRole: "origin", Contract: domainsOf([2]string{"origin", ""}, [2]string{"origin-next", "origin"})}
	cluster := &Cluster{Name: "alpha", OriginNames: []string{"shop.example.net"}}

	catalog := originCatalog(in, cluster)

	catalog["origin-next/origin"][0] = "changed.example.net"

	if got := catalog["origin/origin"][0]; got != "shop.example.net" {
		t.Errorf("the origin's list changed with the successor's: %q", got)
	}

	if got := cluster.OriginNames[0]; got != "shop.example.net" {
		t.Errorf("the cluster's names changed: %q", got)
	}
}
