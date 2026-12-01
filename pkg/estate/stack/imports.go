package stack

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/ceremony"
	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/pki"
)

type (
	// ImportReader is what [ReadImports] reads from the server with the
	// run's own login: pkg/apply's Server ([github.com/truvity/secrets/pkg/apply.LoginServer]).
	ImportReader interface {
		// ReadIntermediate reads the issuer and the key named name in a
		// mount: the issuer's certificate ("" with no such issuer) and the
		// key's pairing with it.
		ReadIntermediate(ctx context.Context, namespace, mount, name string) (string, ceremony.MountKey, error)
		// IssuerExists reports whether a mount holds an issuer named name.
		IssuerExists(ctx context.Context, namespace, mount, name string) (bool, error)
	}

	// Imports is what [ReadImports] found for the domains under an external
	// root.
	Imports struct {
		// Verified are the domains whose imported intermediate verified:
		// estate.PKI.ImportedDomains.
		Verified []string
		// Pending says, for every other such domain, why it stays pending.
		Pending map[string]string
		// Plans are the verified certificates, by domain: their
		// fingerprints are what an operator compares with the party.
		Plans map[string]*ceremony.ImportPlan
	}
)

// ReadImports reads, before the desired state is built, the intermediate
// each DNS domain under an external root holds in its mount, and verifies
// it (pki.Contract.VerifyImported): against the pinned root, the mount's own
// key, the request requests holds for the domain -- the one this stack
// exported under its request output on an earlier run, as its own state
// holds it -- and the declared profile. Pass Imports.Verified as
// estate.PKI.ImportedDomains; the other domains build as pending.
//
// A domain that verified once does not return to pending on its own (ADR
// 0010): when its intermediate is missing or fails verification while any
// of its issuing CAs exists in an environment it reaches, this is an error,
// and the run stops rather than build the domain as pending, which would
// delete them. Going back to pending is a reviewed change to the inputs. A
// read that fails is an error too, never a pending domain: a preview of an
// estate with such a domain needs the server reachable. A read of a
// namespace or mount that does not exist yet (the first run, which creates
// the party namespace and the mount after this read) is not a failure: it
// holds nothing imported, and the domain is pending under the same guard.
func ReadImports(ctx context.Context, reader ImportReader, in *estate.Inputs, requests map[string]string) (*Imports, error) {
	contract := in.PKI.Contract
	if contract == nil {
		return nil, fmt.Errorf("stack: the private PKI contract is required")
	}

	imports := &Imports{Pending: map[string]string{}, Plans: map[string]*ceremony.ImportPlan{}}

	for i := range contract.TrustDomains.DNS {
		domain := &contract.TrustDomains.DNS[i]
		if !domain.HasExternalRoot() {
			continue
		}

		// A read that fails is no answer: the run stops, never guesses. A
		// namespace or mount that does not exist yet is an answer (OpenBAO's
		// 404, apply.ErrNotFound): the first run creates them, after this
		// read. It holds nothing imported, so it is pending -- unless the
		// domain's issuing CAs exist, which the guard below refuses.
		certificate, key, err := reader.ReadIntermediate(ctx, domain.Namespace, domain.DomainMountPath(), domain.DomainIntermediate.Name)

		switch {
		case errors.Is(err, apply.ErrNotFound):
			certificate, key = "", ceremony.MountKey{}
		case err != nil:
			return nil, fmt.Errorf("stack: trust domain %s: read %s/%s: %w", domain.Name, domain.Namespace, domain.DomainMountPath(), err)
		}

		plan, err := contract.VerifyImported(domain.Name, pki.ImportedIntermediate{CertificatePEM: certificate, Key: key, RequestPEM: requests[domain.Name]})
		if err == nil {
			imports.Verified = append(imports.Verified, domain.Name)
			imports.Plans[domain.Name] = plan

			continue
		}

		issuing, existsErr := existingIssuingCAs(ctx, reader, in, domain)
		if existsErr != nil {
			return nil, existsErr
		}

		if len(issuing) > 0 {
			return nil, fmt.Errorf("stack: trust domain %s verified before and its issuing CAs exist (%s), but its imported intermediate does not verify now: %w; "+
				"refusing to build it as pending, which would delete them -- going back to pending is a reviewed change to the inputs",
				domain.Name, strings.Join(issuing, ", "), err)
		}

		imports.Pending[domain.Name] = err.Error()
	}

	return imports, nil
}

// existingIssuingCAs are the issuing CAs of the domain the server holds, as
// `<namespace>/<env>/<mount>/<issuer>`, in the order of the estate's
// clusters.
func existingIssuingCAs(ctx context.Context, reader ImportReader, in *estate.Inputs, domain *pki.DNSTrustDomain) ([]string, error) {
	var found []string

	for i := range in.Clusters {
		environment := in.Clusters[i].Name
		if !domain.Reaches(environment) {
			continue
		}

		namespace := domain.Namespace + "/" + environment
		issuer := domain.DomainIntermediate.Name + "-" + environment

		exists, err := reader.IssuerExists(ctx, namespace, domain.IssuingMountPath(), issuer)
		if errors.Is(err, apply.ErrNotFound) {
			exists, err = false, nil
		}

		if err != nil {
			return nil, fmt.Errorf("stack: trust domain %s: read %s/%s: %w", domain.Name, namespace, domain.IssuingMountPath(), err)
		}

		if exists {
			found = append(found, namespace+"/"+domain.IssuingMountPath()+"/"+issuer)
		}
	}

	return found, nil
}
