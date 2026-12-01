package pki

import (
	"testing"
)

const (
	nextIdentity   = "identity-next"
	nextGeneration = "example-root-2027-03"
)

// withNextIdentity is the estate contract with a second URI trust domain
// under a second root generation (ADR 0010, decision 3): its own name and
// issuing mount, and an issuer name that carries its generation.
func withNextIdentity(t *testing.T) *Contract {
	t.Helper()

	contract, err := Load("testdata/contract-estate.yaml")
	if err != nil {
		t.Fatal(err)
	}

	generation := contract.Generations[0]
	generation.ID = nextGeneration
	generation.Certificate.Subject = Subject{CommonName: "Example Private Root 2027-03", Organization: "Example"}
	generation.State = GenerationActive
	contract.Generations = append(contract.Generations, generation)
	contract.Migration.TrustedGenerations = append(contract.Migration.TrustedGenerations, nextGeneration)

	next := *contract.URITrustDomain("identity")
	next.Name = nextIdentity
	next.RootGeneration = nextGeneration
	next.Placement.IssuingMount = "pki-identity-next"
	ca := *next.EnvironmentCA
	ca.IssuerNamePattern = "example-identity-{generation}-{environment}"
	ca.ArtifactPattern = "{generation}-identity-{environment}.yaml"
	next.EnvironmentCA = &ca

	contract.TrustDomains.URI = append(contract.TrustDomains.URI, next)

	if err := contract.Validate(); err != nil {
		t.Fatalf("the contract with a second identity domain does not validate: %v", err)
	}

	return contract
}

func TestAnIssuerNamePatternCarriesTheGeneration(t *testing.T) {
	contract := withNextIdentity(t)

	next := contract.URITrustDomain(nextIdentity)
	if got, want := next.EnvironmentCAIssuerName("dev"), "example-identity-example-root-2027-03-dev"; got != want {
		t.Errorf("issuer = %q, want %q", got, want)
	}

	if got, want := contract.URITrustDomain("identity").EnvironmentCAIssuerName("dev"), "example-identity-2026-09-dev-root-signed"; got != want {
		t.Errorf("the first domain's issuer = %q, want %q (unchanged)", got, want)
	}

	if got, want := next.EnvironmentCAArtifactName(nextGeneration, "dev"), "example-root-2027-03-identity-dev.yaml"; got != want {
		t.Errorf("artifact = %q, want %q", got, want)
	}
}

// Two identity domains derive side by side in one environment, each under
// its own root, and one may be pending in an environment where the other is
// live. Their values are not kept apart: both may constrain one
// environment's CA to the same trust domain.
func TestTwoIdentityDomainsDeriveSideBySide(t *testing.T) {
	contract := withNextIdentity(t)

	environments := estateEnvironments()
	// dev: both live, the second under the same trust domain (a root
	// rotation).
	environments[0].Zones[nextIdentity] = environments[0].Zones["identity"]
	// prod: the first is pending, the second live under a trust domain of
	// its own (a trust-domain move).
	environments[1].Zones[nextIdentity] = "prod.shared.private"

	derivation, err := contract.Derive(environments)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}

	issuing := issuingByKey(derivation)

	for _, tc := range []struct {
		environment, domain, issuer, organization, value string
		live                                             bool
	}{
		{"dev", "identity", "example-identity-2026-09-dev-root-signed", "Example", "dev.example.private", true},
		{"dev", nextIdentity, "example-identity-example-root-2027-03-dev", "Example", "dev.example.private", true},
		{"prod", "identity", "", "", "", false},
		{"prod", nextIdentity, "example-identity-example-root-2027-03-prod", "Example", "prod.shared.private", true},
	} {
		authority, ok := issuing[issuingKey{tc.environment, tc.domain}]
		if ok != tc.live {
			t.Errorf("%s %s: derived = %v, want %v", tc.environment, tc.domain, ok, tc.live)

			continue
		}

		if !ok {
			continue
		}

		if authority.Issuer != tc.issuer || !authority.External || len(authority.PermittedURIDomains) != 1 || authority.PermittedURIDomains[0] != tc.value {
			t.Errorf("%s %s: issuer %q external %v constraint %v, want %q, external, [%s]",
				tc.environment, tc.domain, authority.Issuer, authority.External, authority.PermittedURIDomains, tc.issuer, tc.value)
		}

		domain := contract.URITrustDomain(tc.domain)
		if want := contract.ArtifactPath(domain.EnvironmentCAArtifactName(domain.RootGeneration, tc.environment)); authority.ArtifactPath != want {
			t.Errorf("%s %s: artifact %q, want %q", tc.environment, tc.domain, authority.ArtifactPath, want)
		}
	}

	// The second domain's ceremony is under its own root.
	spec, err := contract.EnvironmentCASpec(nextIdentity, "prod", "prod.shared.private", nextGeneration)
	if err != nil {
		t.Fatalf("spec: %v", err)
	}

	if spec.GenerationID != nextGeneration || spec.CommonName != "prod.shared.private Workload Identity CA" {
		t.Errorf("spec = %s %q", spec.GenerationID, spec.CommonName)
	}
}

func TestTwoIdentityDomainsAreRefusedWhen(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(next *URITrustDomain)
		want   string
	}{
		"their issuer names clash": {func(next *URITrustDomain) {
			next.EnvironmentCA.IssuerNamePattern = "example-identity-2026-09-{environment}-root-signed"
		}, `name "example-identity-2026-09-dev-root-signed" is used by both ` +
			`trustDomains.uri[identity].environmentCA issuer for dev and trustDomains.uri[identity-next]`},
		"their issuer names clash under one root": {func(next *URITrustDomain) {
			next.RootGeneration = "example-root-2026-09"
			next.EnvironmentCA.IssuerNamePattern = "example-identity-2026-09-{environment}-root-signed"
			next.EnvironmentCA.ArtifactPattern = "{generation}-next-{environment}.yaml"
		}, `is used by both trustDomains.uri[identity].environmentCA issuer for dev`},
		"their artifact names clash": {func(next *URITrustDomain) {
			next.RootGeneration = "example-root-2026-09"
		}, `artifact "example-root-2026-09-identity-dev.yaml" is declared by both ` +
			`trustDomains.uri[identity].environmentCA artifact for dev and trustDomains.uri[identity-next].environmentCA artifact for dev`},
		"an artifact pattern without the generation clashes": {func(next *URITrustDomain) {
			next.EnvironmentCA.ArtifactPattern = "example-root-2026-09-identity-{environment}.yaml"
		}, `artifact "example-root-2026-09-identity-dev.yaml" is declared by both`},
		"an artifact pattern spells another domain's intermediate": {func(next *URITrustDomain) {
			next.EnvironmentCA.ArtifactPattern = "example-root-2026-09-intermediate-{environment}.yaml"
			next.Environments = []string{"dev", "private"}
		}, `artifact "example-root-2026-09-intermediate-private.yaml" is declared by both trustDomains.dns[private].domainIntermediate`},
		"an issuer name pattern is no DNS name": {func(next *URITrustDomain) {
			next.EnvironmentCA.IssuerNamePattern = "{generation}_{environment}"
		}, `issuerNamePattern "{generation}_{environment}" must be a DNS-safe issuer name`},
	} {
		t.Run(name, func(t *testing.T) {
			contract := withNextIdentity(t)
			tc.mutate(contract.URITrustDomain(nextIdentity))
			wantValidateError(t, contract, tc.want)
		})
	}
}
