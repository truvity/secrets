package stack

import (
	"reflect"
	"slices"
	"testing"

	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
	"github.com/truvity/secrets/pkg/model"
)

// The party's door on a domain under its own root (ADR 0010, decision 2):
// while the domain is pending, the import `openbaoctl pki import-intermediate`
// makes into the domain's mount, and nothing else; once it verifies, the
// door every party namespace has.

// withDoors is externalInputs with the parties' doors.
func withDoors(t *testing.T, p party) estate.Inputs {
	t.Helper()

	in := externalInputs(t, p)
	in.PKI.VendorDoors = &estate.VendorDoors{
		Mount:                   "jwt-pki",
		Role:                    "pki-admin",
		Audience:                "{env}:openbao:{vendor}",
		Groups:                  []string{"{env}:{vendor}:pki:internal:deployer"},
		UserClaim:               "sub",
		GroupsClaim:             "groups",
		TTL:                     "15m",
		IntermediateEnvironment: "beta",
	}

	return in
}

// doorGrant is the door policy of a party namespace, path to capabilities.
func doorGrant(t *testing.T, desired estate.Desired, name string) map[string][]string {
	t.Helper()

	m, err := desired.Model()
	if err != nil {
		t.Fatalf("Model: %v", err)
	}

	at := slices.IndexFunc(m.Vendors, func(n model.Namespace) bool { return n.Name == name })
	if at < 0 {
		t.Fatalf("no party namespace %s", name)
	}

	namespace := m.Vendors[at]

	policy := slices.IndexFunc(namespace.Policies, func(p model.Policy) bool { return p.Name == "pki-admin" })
	if policy < 0 {
		t.Fatalf("%s has no door policy", name)
	}

	grant := map[string][]string{}
	for _, rule := range namespace.Policies[policy].Rules {
		grant[rule.Path] = rule.Capabilities
	}

	return grant
}

// While the party has not imported, its namespace holds the pending
// domain's mount alone, and its door grants exactly the import into it:
// the key the import pairs the certificate with, set-signed, and the
// issuers set-signed makes (read, and named). No key generation, no
// configuration, no role, no signature; and no issuing mount, which does
// not exist yet.
func TestAPendingImportedDomainsDoorGrantsTheImportAlone(t *testing.T) {
	p := newParty(t)
	in := withDoors(t, p)

	imports, err := ReadImports(t.Context(), &fakeServer{key: p.mountKey(t)}, &in, map[string]string{example.VendorDomain: p.request})
	if err != nil {
		t.Fatalf("ReadImports: %v", err)
	}

	desired := build(t, in, imports)

	want := map[string][]string{
		"pki-vendor-a/key/example-vendor-a-2026-09": {"read"},
		"pki-vendor-a/intermediate/set-signed":      {"update"},
		"pki-vendor-a/issuer/+":                     {"read", "update"},
	}

	if got := doorGrant(t, desired, "vendor-a"); !reflect.DeepEqual(got, want) {
		t.Errorf("the pending domain's door grants\n%v\nwant\n%v", got, want)
	}
}

// Imported and verified, the domain is the namespace's PKI mount like any
// other, and its door is today's: the intermediate's mount, signing
// included, and the child environment's issuing mount.
func TestAnImportedDomainsDoorIsEveryDoor(t *testing.T) {
	p := newParty(t)
	in := withDoors(t, p)

	imports, err := ReadImports(t.Context(), &fakeServer{certificate: p.certificate, key: p.mountKey(t)}, &in,
		map[string]string{example.VendorDomain: p.request})
	if err != nil {
		t.Fatalf("ReadImports: %v", err)
	}

	desired := build(t, in, imports)

	want := fullGrant("", "pki-vendor-a", true)
	for path, caps := range fullGrant("alpha/", "pki-vendor-a", false) {
		want[path] = caps
	}

	if got := doorGrant(t, desired, "vendor-a"); !reflect.DeepEqual(got, want) {
		t.Errorf("the imported domain's door grants\n%v\nwant\n%v", got, want)
	}
}

// fullGrant is the door's grant on one live PKI mount (prefix: the child
// namespace it is in), as pkg/estate's door tests hold it.
func fullGrant(prefix, mount string, intermediate bool) map[string][]string {
	m := prefix + mount
	grant := map[string][]string{
		m + "/intermediate/generate/internal": {"create", "update"},
		m + "/intermediate/set-signed":        {"create", "update"},
		m + "/issuer/+":                       {"read", "update"},
		m + "/issuers":                        {"read", "list"},
		m + "/key/+":                          {"read", "update"},
		m + "/keys":                           {"read", "list"},
		m + "/config/issuers":                 {"read", "update"},
		m + "/config/urls":                    {"read", "update"},
		m + "/config/crl":                     {"read", "update"},
		m + "/config/auto-tidy":               {"read", "update"},
		m + "/roles/+":                        {"create", "read", "update", "delete"},
		m + "/roles":                          {"read", "list"},
		m + "/cert/+":                         {"read"},
	}

	if intermediate {
		grant[m+"/root/sign-intermediate"] = []string{"create", "update"}
	}

	return grant
}

// Beside a party waiting on the server owner (its only domain pending under
// the server owner's own root), the doors are one setting: the waiting
// party gets no door at all, and the external-root party's door is the
// import alone while pending, today's door once imported.
func TestAPartyWaitingOnTheServerOwnerLeavesTheOtherDoorsAlone(t *testing.T) {
	p := newParty(t)

	for name, certificate := range map[string]string{"pending": "", "imported": p.certificate} {
		t.Run(name, func(t *testing.T) {
			in := withDoors(t, p)
			example.WithAuthoredPendingVendor(t, &in)

			imports, err := ReadImports(t.Context(), &fakeServer{certificate: certificate, key: p.mountKey(t)}, &in,
				map[string]string{example.VendorDomain: p.request})
			if err != nil {
				t.Fatalf("ReadImports: %v", err)
			}

			desired := build(t, in, imports)

			want := map[string][]string{
				"pki-vendor-a/key/example-vendor-a-2026-09": {"read"},
				"pki-vendor-a/intermediate/set-signed":      {"update"},
				"pki-vendor-a/issuer/+":                     {"read", "update"},
			}
			if certificate != "" {
				want = fullGrant("", "pki-vendor-a", true)
				for path, caps := range fullGrant("alpha/", "pki-vendor-a", false) {
					want[path] = caps
				}
			}

			if got := doorGrant(t, desired, "vendor-a"); !reflect.DeepEqual(got, want) {
				t.Errorf("vendor-a's door grants\n%v\nwant\n%v", got, want)
			}

			m, err := desired.Model()
			if err != nil {
				t.Fatalf("Model: %v", err)
			}

			at := slices.IndexFunc(m.Vendors, func(n model.Namespace) bool { return n.Name == example.AuthoredPendingDomain })
			if at < 0 {
				t.Fatalf("no party namespace %s", example.AuthoredPendingDomain)
			}

			if waiting := m.Vendors[at]; len(waiting.Auth) != 0 || len(waiting.Policies) != 0 {
				t.Errorf("the waiting party has a door: auth %+v, policies %+v", waiting.Auth, waiting.Policies)
			}
		})
	}
}
