package apply

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/truvity/secrets/pkg/ceremony"
)

// An intermediate signed under another party's root and imported by that
// party (ADR 0010): the server owner's run reads it back before it builds
// the desired state ([Server.ReadIntermediate]), and the party's own import
// writes it ([ImportIntermediate]). Both go through [Server], a client of
// exactly the calls these two make -- never a general-purpose API client.

// ErrNotFound is a read of something the server does not hold: a namespace,
// a mount, an issuer or a key.
var ErrNotFound = errors.New("not found")

type (
	// Server is a minimal OpenBAO HTTP client holding one token. Every call
	// names the namespace it is made in, as a full path from root ("" is
	// root).
	Server struct {
		Address string
		Token   string
		HTTP    *http.Client
	}

	// ImportResult is what [ImportIntermediate] did.
	ImportResult struct {
		// Written is false when the issuer already held this certificate
		// (or with verifyOnly): nothing was written.
		Written bool
		// IssuerID is the issuer's id, empty when nothing is imported yet.
		IssuerID string
	}
)

// NewServer is a client of address with token, trusting the system roots
// plus caCertFile's certificates when it is set.
func NewServer(address, token, caCertFile string) (*Server, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // the standard library's

	if caCertFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}

		raw, err := os.ReadFile(caCertFile) //nolint:gosec // the operator's CA bundle
		if err != nil {
			return nil, fmt.Errorf("apply: read CA bundle %s: %w", caCertFile, err)
		}

		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("apply: CA bundle %s has no usable certificate", caCertFile)
		}

		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}

	return &Server{
		Address: strings.TrimSuffix(address, "/"),
		Token:   token,
		HTTP:    &http.Client{Transport: transport, Timeout: 30 * time.Second},
	}, nil
}

// LoginServer logs in the way [Deploy]'s provider does (a JWT login on
// login.Mount, role login.Role, in login.Namespace) and returns a client
// holding the token: the server owner's run reads with its own login.
func LoginServer(ctx context.Context, address string, login Login) (*Server, error) {
	if login.Token == nil || login.Mount == "" || login.Role == "" {
		return nil, fmt.Errorf("apply: the login needs a mount, a role and a token")
	}

	jwt, err := login.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("apply: login token: %w", err)
	}

	server, err := NewServer(address, "", login.CACertFile)
	if err != nil {
		return nil, err
	}

	answer, err := server.call(ctx, http.MethodPost, login.Namespace, "auth/"+login.Mount+"/login", map[string]any{"role": login.Role, "jwt": jwt})
	if err != nil {
		return nil, fmt.Errorf("apply: login: %w", err)
	}

	auth, _ := answer["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)

	if token == "" {
		return nil, fmt.Errorf("apply: login: the server returned no token")
	}

	server.Token = token

	return server, nil
}

// call sends one request and returns the decoded body. A 404, and OpenBAO's
// 500 for an issuer or key reference it cannot resolve, are [ErrNotFound].
func (s *Server) call(ctx context.Context, method, namespace, path string, body any) (map[string]any, error) {
	var reader io.Reader

	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}

		reader = bytes.NewReader(encoded)
	}

	request, err := http.NewRequestWithContext(ctx, method, s.Address+"/v1/"+path, reader)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", "application/json")

	if namespace != "" {
		request.Header.Set("X-Vault-Namespace", namespace)
	}

	if s.Token != "" {
		request.Header.Set("X-Vault-Token", s.Token)
	}

	client := s.HTTP
	if client == nil {
		client = http.DefaultClient
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}

	defer func() { _ = response.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%s %s: read response: %w", method, path, err)
	}

	if response.StatusCode == http.StatusNotFound ||
		(response.StatusCode == http.StatusInternalServerError && bytes.Contains(raw, []byte("unable to find PKI"))) {
		return nil, fmt.Errorf("%s %s in namespace %q: %w", method, path, namespace, ErrNotFound)
	}

	if response.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s in namespace %q: %s: %s", method, path, namespace, response.Status, bytes.TrimSpace(raw))
	}

	out := map[string]any{}

	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}

	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s %s: decode response: %w", method, path, err)
	}

	return out, nil
}

func (s *Server) read(ctx context.Context, namespace, path string) (map[string]any, error) {
	answer, err := s.call(ctx, http.MethodGet, namespace, path, nil)
	if err != nil {
		return nil, err
	}

	data, _ := answer["data"].(map[string]any)
	if data == nil {
		return nil, fmt.Errorf("GET %s in namespace %q: no data", path, namespace)
	}

	return data, nil
}

// ReadIntermediate reads the issuer and the key named name in a mount:
// the issuer's certificate ("" with no such issuer) and what pairs it with
// the key ([ceremony.MountKey]). A mount with no key of that name reads as
// a key with no id.
func (s *Server) ReadIntermediate(ctx context.Context, namespace, mount, name string) (string, ceremony.MountKey, error) {
	var key ceremony.MountKey

	data, err := s.read(ctx, namespace, mount+"/key/"+name)

	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return "", key, err
	default:
		key.KeyID, _ = data["key_id"].(string)
		key.SubjectKeyID, _ = data["subject_key_id"].(string)
	}

	data, err = s.read(ctx, namespace, mount+"/issuer/"+name)

	switch {
	case errors.Is(err, ErrNotFound):
		return "", key, nil
	case err != nil:
		return "", key, err
	}

	key.Imported = true
	key.IssuerKeyID, _ = data["key_id"].(string)
	certificate, _ := data["certificate"].(string)

	return certificate, key, nil
}

// IssuerExists reports whether a mount holds an issuer named name; a
// namespace or mount that does not exist holds none.
func (s *Server) IssuerExists(ctx context.Context, namespace, mount, name string) (bool, error) {
	_, err := s.read(ctx, namespace, mount+"/issuer/"+name)

	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}

	return true, nil
}

// TokenInRoot reports whether the client's token belongs to the root
// namespace: from the token's own lookup, or, when its policy does not
// grant that (a party's door grants no default policy), from its form -- a
// token made in a namespace carries the namespace's id after a last dot.
func (s *Server) TokenInRoot(ctx context.Context, namespace string) (bool, error) {
	data, err := s.read(ctx, namespace, "auth/token/lookup-self")
	if err == nil {
		path, _ := data["namespace_path"].(string)

		return path == "", nil
	}

	if !strings.Contains(err.Error(), "403") {
		return false, err
	}

	token := s.Token
	for _, prefix := range []string{"hvs.", "hvb.", "s.", "b."} {
		token = strings.TrimPrefix(token, prefix)
	}

	return !strings.Contains(token, "."), nil
}

// ImportIntermediate writes a verified certificate into its mount, the way
// the party that signed it imports it (ADR 0010, decision 4): it reads the
// key named after the issuer first and refuses a certificate for another
// key; it refuses a different certificate under an existing issuer of that
// name, and writes nothing when that issuer already holds this one. Then it
// writes `<mount>/intermediate/set-signed` with the certificate and its
// root, names the imported issuer with the usage every imported issuer has
// and proves it holds the mount's key -- and nothing else: no default
// issuer, no configuration, no issuing CA. verifyOnly stops after the reads.
func ImportIntermediate(ctx context.Context, server *Server, namespace, mount string, plan *ceremony.ImportPlan, verifyOnly bool) (*ImportResult, error) {
	name := plan.Spec.IssuerName
	where := strings.TrimPrefix(namespace+"/"+mount, "/")

	certificate, key, err := server.ReadIntermediate(ctx, namespace, mount, name)
	if err != nil {
		return nil, fmt.Errorf("apply: read %s: %w", where, err)
	}

	if err := plan.CheckKey(key); err != nil {
		return nil, fmt.Errorf("apply: %s: %w", where, err)
	}

	if key.Imported {
		held, err := ceremony.PEMCertificate([]byte(certificate))
		if err != nil {
			return nil, fmt.Errorf("apply: %s issuer %s: %w", where, name, err)
		}

		if !held.Equal(plan.Certificate) {
			return nil, fmt.Errorf("apply: %s already holds an issuer named %s with another certificate (SHA-256 %s): refusing to import a second one under its name",
				where, name, ceremony.FingerprintSHA256(held.Raw))
		}

		return &ImportResult{}, nil
	}

	if verifyOnly {
		return &ImportResult{}, nil
	}

	answer, err := server.call(ctx, http.MethodPost, namespace, mount+"/intermediate/set-signed", map[string]any{"certificate": plan.ChainPEM})
	if err != nil {
		return nil, fmt.Errorf("apply: import into %s: %w", where, err)
	}

	id, err := importedIssuerID(ctx, server, namespace, mount, answer, plan)
	if err != nil {
		return nil, fmt.Errorf("apply: import into %s: %w", where, err)
	}

	if _, err := server.call(ctx, http.MethodPost, namespace, mount+"/issuer/"+id, map[string]any{
		"issuer_name": name,
		"usage":       importedIssuerUsage,
	}); err != nil {
		return nil, fmt.Errorf("apply: name the issuer %s in %s: %w", id, where, err)
	}

	_, key, err = server.ReadIntermediate(ctx, namespace, mount, name)
	if err != nil {
		return nil, fmt.Errorf("apply: read back %s: %w", where, err)
	}

	if err := plan.CheckKey(key); err != nil {
		return nil, fmt.Errorf("apply: %s after the import: %w", where, err)
	}

	return &ImportResult{Written: true, IssuerID: id}, nil
}

// importedIssuerID is the issuer set-signed made (or found) for the
// certificate: the one of the bundle's issuers whose certificate is it.
func importedIssuerID(ctx context.Context, server *Server, namespace, mount string, answer map[string]any, plan *ceremony.ImportPlan) (string, error) {
	data, _ := answer["data"].(map[string]any)
	mapping, _ := data["mapping"].(map[string]any)

	for id := range mapping {
		issuer, err := server.read(ctx, namespace, mount+"/issuer/"+id)
		if err != nil {
			return "", err
		}

		raw, _ := issuer["certificate"].(string)

		certificate, err := ceremony.PEMCertificate([]byte(raw))
		if err != nil {
			return "", fmt.Errorf("issuer %s: %w", id, err)
		}

		if certificate.Equal(plan.Certificate) {
			return id, nil
		}
	}

	return "", fmt.Errorf("the server reports no issuer for the imported certificate")
}
