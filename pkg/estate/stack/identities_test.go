package stack

import (
	"slices"
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
)

// identityChainsFake is fakeChains that tells identity domains apart.
type identityChainsFake struct{ fakeChains }

func (f *identityChainsFake) IdentityEnvironmentCA(trustDomain, environment, zone, generation string) (estate.Chain, error) {
	return f.chain("identity " + trustDomain + " " + environment + " " + zone + " " + generation)
}

func nextIdentityEstate(t *testing.T) estate.Desired {
	t.Helper()

	in := example.Inputs(t, "../testdata/contract.yaml")
	example.WithNextIdentity(t, &in)

	desired, err := estate.Build(in)
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	return desired
}

func nextIdentityOptions(chains estate.Chains) Options {
	opts := deployOptions(chains)
	opts.EnvironmentCSROutputs = map[string]string{example.NextIdentity: "nextEnvironmentCsrs"}

	return opts
}

// Two identity domains bootstrap apart: each unsigned environment CA in its
// own mount and under its own name, and each signed one loaded under its
// own domain, zone and root.
func TestTwoIdentityDomainsBootstrapApart(t *testing.T) {
	desired := nextIdentityEstate(t)
	chains := &identityChainsFake{}

	mocks := deployRecorded(t, desired, nextIdentityOptions(chains))

	for _, want := range []string{
		// The first domain's beta CA, under its legacy name.
		"vault:pkiSecret/secretBackendIntermediateCertRequest:SecretBackendIntermediateCertRequest pki-identity-beta-root-signed-csr",
		// The second domain's beta CA, under its issuer's name.
		"vault:pkiSecret/secretBackendIntermediateCertRequest:SecretBackendIntermediateCertRequest example-identity-example-root-2027-03-beta-csr",
	} {
		if !slices.Contains(mocks.names, want) {
			t.Errorf("no %s among %d resources", want, len(mocks.names))
		}
	}

	var nextMounts []string

	for _, name := range mocks.names {
		if strings.HasPrefix(name, "vault:index/mount:Mount ") && strings.HasSuffix(name, "pki-identity-next") {
			nextMounts = append(nextMounts, name)
		}
	}

	if len(nextMounts) != 2 {
		t.Errorf("the second domain's mounts are %v, want alpha's (signed) and beta's (bootstrapped)", nextMounts)
	}

	slices.Sort(chains.asked)

	if want := []string{
		"domain origin example-root-2026-09",
		"domain private example-root-2026-09",
		"identity identity alpha alpha.example.private example-root-2026-09",
		"identity identity-next alpha alpha.shared.example.private example-root-2027-03",
	}; !slices.Equal(chains.asked, want) {
		t.Errorf("chains asked for %v, want %v", chains.asked, want)
	}

	var commonName string

	for name, inputs := range mocks.inputs {
		if strings.HasSuffix(name, " example-identity-example-root-2027-03-beta-csr") {
			commonName = inputs["commonName"].StringValue()
		}
	}

	if commonName != "beta.shared.example.private Workload Identity CA" {
		t.Errorf("the second domain's beta request is for %q, want its own zone's", commonName)
	}
}

// Each identity domain's requests go under an output of its own.
func TestIdentityRequestOutputs(t *testing.T) {
	desired := nextIdentityEstate(t)
	in := desired.Inputs()
	rename := apply.RenameFrom(desired.LegacyResourceNames())

	outputs := func(opts Options) (map[string]string, error) {
		taken := map[string]string{}
		for domain, output := range opts.DomainCSROutputs {
			taken[output] = domain
		}

		runs, err := identityRuns(in, opts, rename, taken)
		if err != nil {
			return nil, err
		}

		got := map[string]string{}
		for _, run := range runs {
			got[run.identity.Name] = run.output
		}

		return got, nil
	}

	got, err := outputs(nextIdentityOptions(&fakeChains{}))
	if err != nil {
		t.Fatal(err)
	}

	if got["identity"] != "environmentCsrs" || got[example.NextIdentity] != "nextEnvironmentCsrs" {
		t.Errorf("outputs = %v", got)
	}

	// The first domain may be named in EnvironmentCSROutputs instead.
	opts := nextIdentityOptions(&fakeChains{})
	opts.EnvironmentCSROutput = ""
	opts.EnvironmentCSROutputs["identity"] = "firstCsrs"

	if got, err := outputs(opts); err != nil || got["identity"] != "firstCsrs" {
		t.Errorf("outputs = %v, %v", got, err)
	}

	for name, tc := range map[string]struct {
		mutate func(*Options)
		want   string
	}{
		"a further domain without an output": {func(o *Options) {
			o.EnvironmentCSROutputs = nil
		}, "identity domain identity-next has no request output"},
		"two identity domains under one output": {func(o *Options) {
			o.EnvironmentCSROutputs[example.NextIdentity] = o.EnvironmentCSROutput
		}, `identity domain identity-next shares the request output "environmentCsrs" with identity`},
		"an identity domain under a trust domain's output": {func(o *Options) {
			o.EnvironmentCSROutputs[example.NextIdentity] = "privateCsr"
		}, `identity domain identity-next shares the request output "privateCsr" with private`},
		"the first domain under two outputs": {func(o *Options) {
			o.EnvironmentCSROutputs["identity"] = "otherCsrs"
		}, `identity domain identity has two request outputs, "environmentCsrs" and "otherCsrs"`},
	} {
		t.Run(name, func(t *testing.T) {
			opts := nextIdentityOptions(&identityChainsFake{})
			tc.mutate(&opts)

			if _, err := outputs(opts); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}

			// Deploy refuses the same before registering anything.
			mocks := &recorder{}

			err := pulumi.RunErr(func(c *pulumi.Context) error {
				return Deploy(c, &desired, opts)
			}, pulumi.WithMocks("example", "openbao-config", mocks))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("deploy: err = %v, want %q", err, tc.want)
			}

			if len(mocks.names) != 0 {
				t.Errorf("%d resources registered before the refusal", len(mocks.names))
			}
		})
	}
}
