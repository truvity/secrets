package stack

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // OpenBAO's subject key id, as it reports it
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/truvity/secrets/pkg/apply"
	"github.com/truvity/secrets/pkg/ceremony"
	"github.com/truvity/secrets/pkg/estate"
	"github.com/truvity/secrets/pkg/estate/internal/example"
	"github.com/truvity/secrets/pkg/pki"
)

const (
	externalRootName = "vendor-a-root-2026-12"
	externalRootFile = "external/vendor-a.pem"

	importedMount = "vault:index/mount:Mount vendor-a-pki-vendor-a"
	importedCSR   = "vault:pkiSecret/secretBackendIntermediateCertRequest:SecretBackendIntermediateCertRequest example-vendor-a-2026-09-csr"
	importedSet   = "vault:pkiSecret/secretBackendIntermediateSetSigned:SecretBackendIntermediateSetSigned example-vendor-a-2026-09-import"
	importedName  = "vault:pkiSecret/secretBackendIssuer:SecretBackendIssuer example-vendor-a-2026-09-issuer"
	issuingSigned = "vault:pkiSecret/secretBackendRootSignIntermediate:SecretBackendRootSignIntermediate example-vendor-a-2026-09-alpha-signed"
)

// party is another party's root and the vendor-a intermediate it signed
// for the key the mount generated.
type party struct {
	rootPEM     []byte
	certificate string
	key         *ecdsa.PrivateKey
	request     string
}

func newParty(t *testing.T) party {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Vendor A Root 2026-12"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2046, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 3,
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}

	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	root, _ := x509.ParseCertificate(rootDER)

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	subject := pkix.Name{CommonName: "vendor-a.example Intermediate CA", Organization: []string{"Example Org"}}
	notBefore := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: subject, NotBefore: notBefore, NotAfter: notBefore.Add(87600 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 2,
		SignatureAlgorithm: x509.ECDSAWithSHA384, PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"vendor-a.example"},
		ExcludedIPRanges: []*net.IPNet{{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}},
	}, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, key)
	if err != nil {
		t.Fatal(err)
	}

	return party{
		rootPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
		certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		key:         key,
		request:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	}
}

// mountKey is what OpenBAO reports for the mount's key.
func (p party) mountKey(t *testing.T) ceremony.MountKey {
	t.Helper()

	spki, err := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		t.Fatal(err)
	}

	digest := sha1.Sum(info.PublicKey.Bytes) //nolint:gosec // as OpenBAO computes it

	parts := make([]string, len(digest))
	for i, b := range digest {
		parts[i] = hex.EncodeToString([]byte{b})
	}

	return ceremony.MountKey{KeyID: "key-1", SubjectKeyID: strings.Join(parts, ":")}
}

// externalInputs is the example estate with vendor-a on alpha, in a party
// namespace, under the party's root trusted by digest.
func externalInputs(t *testing.T, p party) estate.Inputs {
	t.Helper()

	in := example.Inputs(t, "../testdata/contract.yaml")
	example.WithVendorDomain(t, &in, "alpha")

	contract := in.PKI.Contract
	vendor := contract.DNSTrustDomain(example.VendorDomain)
	vendor.Namespace = "vendor-a"
	vendor.RootGeneration = ""
	vendor.ExternalRoot = externalRootName

	digest := sha256.Sum256(mustDER(t, p.rootPEM))
	contract.Migration.TrustedExternal = []pki.TrustedExternal{{Name: externalRootName, Certificate: externalRootFile, SHA256: hex.EncodeToString(digest[:])}}

	if err := contract.Validate(); err != nil {
		t.Fatalf("the contract with an external-root domain does not validate: %v", err)
	}

	dir := strings.TrimSuffix(contract.ArtifactPath(""), "/"+contract.ArtifactDirectory())
	in.PKI.Contract = contract.
		WithFS(fstest.MapFS{contract.ArtifactDirectory() + "/" + externalRootFile: {Data: p.rootPEM}}, dir).
		WithClock(func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) })

	return in
}

func mustDER(t *testing.T, raw []byte) []byte {
	t.Helper()

	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("not PEM")
	}

	return block.Bytes
}

// fakeServer answers ReadImports' reads.
type fakeServer struct {
	certificate string
	key         ceremony.MountKey
	issuing     map[string]bool
	err         error
}

func (f *fakeServer) ReadIntermediate(_ context.Context, namespace, mount, name string) (string, ceremony.MountKey, error) {
	if f.err != nil {
		return "", ceremony.MountKey{}, f.err
	}

	if namespace != "vendor-a" || mount != "pki-vendor-a" || name != "example-vendor-a-2026-09" {
		return "", ceremony.MountKey{}, errors.New("read of " + namespace + "/" + mount + "/" + name)
	}

	key := f.key
	if f.certificate != "" {
		key.Imported, key.IssuerKeyID = true, key.KeyID
	}

	return f.certificate, key, nil
}

func (f *fakeServer) IssuerExists(_ context.Context, namespace, mount, name string) (bool, error) {
	return f.issuing[namespace+"/"+mount+"/"+name], nil
}

func build(t *testing.T, in estate.Inputs, imports *Imports) estate.Desired {
	t.Helper()

	in.PKI.ImportedDomains = imports.Verified

	desired, err := estate.Build(in)
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	return desired
}

// Before the party imports, the domain is pending: its mount and its key's
// request in its namespace, and nothing else. Once the import verifies, the
// same mount and request stay as they were, the issuer the party named is
// adopted with no set-signed, and the issuing CAs are signed under it.
func TestAnImportedDomainGoesFromPendingToImported(t *testing.T) {
	p := newParty(t)
	in := externalInputs(t, p)
	requests := map[string]string{example.VendorDomain: p.request}

	pendingImports, err := ReadImports(t.Context(), &fakeServer{key: p.mountKey(t)}, &in, requests)
	if err != nil {
		t.Fatalf("ReadImports: %v", err)
	}

	if len(pendingImports.Verified) != 0 || !strings.Contains(pendingImports.Pending[example.VendorDomain], "no intermediate is imported yet") {
		t.Fatalf("before the import: %+v", pendingImports)
	}

	chains := &fakeChains{}
	pending := deployRecorded(t, build(t, in, pendingImports), vendorOptions(chains))

	for _, want := range []string{importedMount, importedCSR} {
		if !slices.Contains(pending.names, want) {
			t.Errorf("the pending domain does not register %s", want)
		}
	}

	for _, unwanted := range []string{importedSet, importedName, issuingSigned} {
		if slices.Contains(pending.names, unwanted) {
			t.Errorf("the pending domain registers %s", unwanted)
		}
	}

	imports, err := ReadImports(t.Context(), &fakeServer{certificate: p.certificate, key: p.mountKey(t)}, &in, requests)
	if err != nil {
		t.Fatalf("ReadImports: %v", err)
	}

	if !slices.Equal(imports.Verified, []string{example.VendorDomain}) {
		t.Fatalf("after the import: %+v", imports)
	}

	imported := deployRecorded(t, build(t, in, imports), vendorOptions(chains))

	for _, name := range []string{importedMount, importedCSR} {
		if !reflect.DeepEqual(pending.inputs[name], imported.inputs[name]) {
			t.Errorf("%s changes on import:\npending  %v\nimported %v", name, pending.inputs[name], imported.inputs[name])
		}
	}

	if slices.Contains(imported.names, importedSet) {
		t.Error("an imported domain registers a set-signed: the party imported the certificate")
	}

	for _, want := range []string{importedName, issuingSigned} {
		if !slices.Contains(imported.names, want) {
			t.Errorf("the imported domain does not register %s", want)
		}
	}

	for _, asked := range chains.asked {
		if strings.Contains(asked, example.VendorDomain) {
			t.Errorf("a committed chain was asked for an imported domain: %s", asked)
		}
	}
}

// A domain that verified once does not fall back to pending on its own:
// with its issuing CAs on the server, a run that cannot verify it fails.
func TestAVerifiedDomainThatNoLongerVerifiesFailsTheRun(t *testing.T) {
	p := newParty(t)
	in := externalInputs(t, p)
	issuing := map[string]bool{"vendor-a/alpha/pki-vendor-a/example-vendor-a-2026-09-alpha": true}

	other := newParty(t)

	for name, server := range map[string]*fakeServer{
		"its certificate is gone":           {key: p.mountKey(t), issuing: issuing},
		"its certificate is another root's": {certificate: other.certificate, key: other.mountKey(t), issuing: issuing},
		"the mount's key is another":        {certificate: p.certificate, key: other.mountKey(t), issuing: issuing},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadImports(t.Context(), server, &in, map[string]string{example.VendorDomain: p.request})
			if err == nil || !strings.Contains(err.Error(), "verified before and its issuing CAs exist (vendor-a/alpha/pki-vendor-a/example-vendor-a-2026-09-alpha)") {
				t.Errorf("ReadImports() = %v, want the run stopped", err)
			}
		})
	}

	t.Run("without the request the state holds", func(t *testing.T) {
		_, err := ReadImports(t.Context(), &fakeServer{certificate: p.certificate, key: p.mountKey(t), issuing: issuing}, &in, nil)
		if err == nil || !strings.Contains(err.Error(), "no certificate request") {
			t.Errorf("ReadImports() = %v, want the run stopped", err)
		}
	})

	t.Run("a read that fails stops the run", func(t *testing.T) {
		_, err := ReadImports(t.Context(), &fakeServer{err: errors.New("permission denied"), issuing: issuing}, &in, nil)
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("ReadImports() = %v, want the read's error", err)
		}
	})
}

// A domain under an external root that declares credential roles has their
// roster login in its namespace once its import verifies, and none before:
// a domain that waits for the party's import renders no role of any kind.
func TestAnImportedDomainsCredentialRolesGetTheirLoginOnImport(t *testing.T) {
	in := externalInputs(t, newParty(t))

	vendor := in.PKI.Contract.DNSTrustDomain(example.VendorDomain)
	role := in.PKI.Contract.DNSTrustDomain(in.PKI.Private).CredentialRoles[0]
	role.Name = "db-shop-admin"
	vendor.CredentialRoles = []pki.CredentialRole{role}

	in.Groups.DBLevels, in.PKI.DBProjectRole = []string{"admin"}, "db"

	if err := in.PKI.Contract.Validate(); err != nil {
		t.Fatal(err)
	}

	groups := func(imported []string) []string {
		in.PKI.ImportedDomains = imported

		desired, err := estate.Build(in)
		if err != nil {
			t.Fatalf("build: %v", err)
		}

		var names []string

		for _, namespace := range desired.Vendors {
			for _, group := range namespace.Groups {
				names = append(names, namespace.Name+" "+group.Name)
			}
		}

		return names
	}

	if got := groups(nil); len(got) != 0 {
		t.Errorf("a pending domain renders groups: %v", got)
	}

	if got, want := groups([]string{example.VendorDomain}), []string{"vendor-a/alpha alpha:shop:admin"}; !slices.Equal(got, want) {
		t.Errorf("an imported domain's groups = %v, want %v", got, want)
	}
}

// A domain under an external root is never listed as pending: the estate
// refuses it.
func TestAnExternalRootDomainIsNeverListedPending(t *testing.T) {
	in := externalInputs(t, newParty(t))
	in.PKI.PendingDomains = []string{example.VendorDomain}

	if _, err := estate.Build(in); err == nil || !strings.Contains(err.Error(), "never listed in PKI.PendingDomains") {
		t.Errorf("Build() = %v, want the listing refused", err)
	}
}

// The first run reads before it creates the party namespace and the mount:
// OpenBAO answers 404 (apply.ErrNotFound). Nothing is imported there, so the
// domain is pending -- unless its issuing CAs exist, when the guard stops
// the run as for any other domain that no longer verifies.
func TestANamespaceNotCreatedYetIsPending(t *testing.T) {
	p := newParty(t)
	in := externalInputs(t, p)
	missing := fmt.Errorf("GET pki-vendor-a/key/x in namespace %q: %w", "vendor-a", apply.ErrNotFound)

	imports, err := ReadImports(t.Context(), &fakeServer{err: missing}, &in, nil)
	if err != nil {
		t.Fatalf("ReadImports: %v", err)
	}

	if len(imports.Verified) != 0 || !strings.Contains(imports.Pending[example.VendorDomain], "no intermediate is imported yet") {
		t.Errorf("a namespace not created yet: %+v, want pending", imports)
	}

	issuing := map[string]bool{"vendor-a/alpha/pki-vendor-a/example-vendor-a-2026-09-alpha": true}

	_, err = ReadImports(t.Context(), &fakeServer{err: missing, issuing: issuing}, &in, nil)
	if err == nil || !strings.Contains(err.Error(), "verified before and its issuing CAs exist") {
		t.Errorf("ReadImports() = %v, want the guard to stop the run", err)
	}
}
