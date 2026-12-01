package apply_test

import (
	"strings"
	"testing"

	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/model"
)

// partyBootstraps are phase A runs into the party's namespaces: a pending
// domain's mount and request in the party's own namespace, and a
// root-signed CA's in its nested environment namespace.
func partyBootstraps() []apply.BootstrapEnvironmentCAOptions {
	return []apply.BootstrapEnvironmentCAOptions{
		{
			Namespace: vendor, Mount: "pki-vendor-a-pending",
			DefaultLeaseTTL: "43800h", MaxLeaseTTL: "43800h", MountDescription: "vendor-a's pending domain",
			KeyName: "vendor-a-pending", CommonName: "pending.vendor-a.example Intermediate CA",
			Organization: "Vendor A", KeyCurve: model.CurveP384,
		},
		{
			Namespace: vendor + "/dev", Mount: "pki-vendor-a-identity",
			DefaultLeaseTTL: "1h", MaxLeaseTTL: "1h", MountDescription: "vendor-a's dev identity CA",
			KeyName: "vendor-a-dev-identity", CommonName: "dev.vendor-a.example Workload Identity CA",
			Organization: "Vendor A", KeyCurve: model.CurveP384,
		},
	}
}

// deployAndBootstrap is one program, as a consumer stack runs it: Deploy,
// then phase A with the provider Deploy made.
func deployAndBootstrap(t *testing.T, desired *model.Desired, bootstraps []apply.BootstrapEnvironmentCAOptions) *mocks {
	t.Helper()

	m := &mocks{}

	err := pulumi.RunErr(func(c *pulumi.Context) error {
		result, err := apply.Deploy(c, desired, options())
		if err != nil {
			return err
		}

		for i := range bootstraps {
			if _, err := apply.BootstrapEnvironmentCA(c, result.Provider, bootstraps[i]); err != nil {
				return err
			}
		}

		return nil
	}, pulumi.WithMocks("example", "openbao-config", m))
	require.NoError(t, err)

	return m
}

// Every resource placed inside a namespace the same program creates waits
// for that namespace's resource, directly or through what it waits for --
// the phase A mount and request included, which once raced their party's
// namespace and lost ("namespace not found"). A nested namespace waits for
// its parent's.
func TestEveryResourceInANamespaceWaitsForIt(t *testing.T) {
	m := deployAndBootstrap(t, withVendor(t), partyBootstraps())

	byName := map[string]registered{}
	namespaces := map[string]string{}

	for _, r := range m.sorted() {
		require.NotContains(t, byName, r.Name, "names are unique in this fixture")
		byName[r.Name] = r

		if r.Type == apply.TypeNamespace {
			path, _ := r.Inputs["path"].(string)
			if parent, _ := r.Inputs["namespace"].(string); parent != "" {
				path = parent + "/" + path
			}

			namespaces[path] = r.Name
		}
	}

	require.Contains(t, namespaces, vendor)
	require.Contains(t, namespaces, vendor+"/dev")

	reaches := func(from, to string) bool {
		seen := map[string]bool{}
		queue := []string{from}

		for len(queue) > 0 {
			name := queue[0]
			queue = queue[1:]

			if seen[name] {
				continue
			}

			seen[name] = true

			for _, next := range byName[name].DependsOn {
				if next == to {
					return true
				}

				queue = append(queue, next)
			}
		}

		return false
	}

	checked := 0

	for _, r := range m.sorted() {
		path, _ := r.Inputs["namespace"].(string)
		if path == "" || r.Type == "pulumi:providers:vault" {
			continue
		}

		namespace, ok := namespaces[path]
		require.True(t, ok, "%s %s is placed in %s, which this program does not create", r.Type, r.Name, path)

		assert.True(t, reaches(r.Name, namespace), "%s %s is placed in %s and does not wait for %s", r.Type, r.Name, path, namespace)

		checked++
	}

	assert.Positive(t, checked)

	for _, name := range []string{"vendor-a-pki-vendor-a-pending", "vendor-a-pending-csr"} {
		r, ok := m.named(name)
		require.True(t, ok, name)
		assert.Contains(t, r.DependsOn, "ns-vendor-a", "%s waits for its party's namespace directly", name)
	}

	for _, name := range []string{"vendor-a-dev-pki-vendor-a-identity", "vendor-a-dev-identity-csr"} {
		r, ok := m.named(name)
		require.True(t, ok, name)
		assert.Contains(t, r.DependsOn, "ns-vendor-a-dev", "%s waits for its nested namespace directly", name)
	}
}

// The wait changes no name, input or protection: phase A in a program
// with Deploy registers exactly what it registers alone.
func TestTheNamespaceWaitChangesNothingElse(t *testing.T) {
	together := deployAndBootstrap(t, withVendor(t), partyBootstraps())

	alone := bootstrapMocks(t, func(c *pulumi.Context, provider *vault.Provider) error {
		bootstraps := partyBootstraps()

		for i := range bootstraps {
			if _, err := apply.BootstrapEnvironmentCA(c, provider, bootstraps[i]); err != nil {
				return err
			}
		}

		return nil
	})

	compared := 0

	for _, want := range alone.sorted() {
		if want.Type == "pulumi:providers:vault" {
			continue
		}

		got, ok := together.named(want.Name)
		require.True(t, ok, want.Name)

		assert.Equal(t, want.Type, got.Type, want.Name)
		assert.Equal(t, want.Protect, got.Protect, want.Name)
		assert.Equal(t, want.Inputs, got.Inputs, want.Name)

		for _, dependency := range want.DependsOn {
			assert.Contains(t, got.DependsOn, dependency, want.Name)
		}

		for _, dependency := range got.DependsOn {
			if !strings.HasPrefix(dependency, "ns-") {
				assert.Contains(t, want.DependsOn, dependency, "%s gains only the namespace wait", want.Name)
			}
		}

		compared++
	}

	assert.Equal(t, 4, compared)
}
