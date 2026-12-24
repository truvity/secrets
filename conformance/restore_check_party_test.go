// restore_check_party_test.go proves, against a real `bao server -dev`,
// how the restore check's root policy reaches a domain intermediate that
// lives in a party's own namespace: the grant pkg/estate gives it
// (builder.CA with the domain's namespace, pinned by pkg/estate's
// TestTheRestoreCheckReadsAPartyDomainInItsNamespace) is a root-namespace
// policy naming `<namespace>/<mount>/...`. OpenBAO evaluates a root token's
// request into a child namespace against that full path, so the grant reads
// the party's CA and nothing wider: not another party's mount of the same
// name, not a root mount of the same name, and nothing but the two reads on
// its own mount.
package conformance_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/internal/replay"
	"github.com/truvity/secrets/pkg/builder"
	"github.com/truvity/secrets/pkg/model"
)

const (
	partyNamespace = "vendor-a"
	partyMount     = "pki-vendor-a-private-2027"
	partyIssuer    = "vendor-a-private-2027"
)

func TestTheRestoreCheckReadsAPartyNamespaceCAAndNothingWider(t *testing.T) {
	binary := tool(t, "bao")
	address := devServer(t, binary)
	owner := &replay.Server{Address: address, Token: rootToken}
	ctx := t.Context()

	// The worst case: the party's mount, another party's mount and a root
	// mount all share the name and hold an issuer of the same name; only
	// the namespace tells them apart.
	for _, namespace := range []string{partyNamespace, otherParty, ""} {
		if namespace != "" {
			_, err := owner.Call(ctx, http.MethodPost, "", "sys/namespaces/"+namespace, map[string]any{})
			require.NoError(t, err)
		}

		_, err := owner.Call(ctx, http.MethodPost, namespace, "sys/mounts/"+partyMount, map[string]any{"type": "pki"})
		require.NoError(t, err)

		_, err = owner.Call(ctx, http.MethodPost, namespace, partyMount+"/root/generate/internal", map[string]any{
			"common_name": "vendor-a.example Intermediate CA", "issuer_name": partyIssuer, "key_name": partyIssuer,
			"key_type": "ec", "key_bits": 384, "ttl": "24h",
		})
		require.NoError(t, err)
	}

	rules, err := builder.Access{builder.CA(partyNamespace, partyMount, partyIssuer)}.Rules("")
	require.NoError(t, err)

	// The policy and the token live in root, as the restore check's do.
	token := doorToken(t, owner, "", model.Policy{Name: "restore-check", Rules: rules})
	check := &replay.Server{Address: address, Token: token}

	t.Run("the grant is the party's CA, by ACL", func(t *testing.T) {
		party := partyNamespace + "/" + partyMount
		want := map[string]string{
			party + "/cert/ca":                         model.CapRead,
			party + "/issuer/" + partyIssuer + "/json": model.CapRead,

			otherParty + "/" + partyMount + "/cert/ca":                         "deny",
			otherParty + "/" + partyMount + "/issuer/" + partyIssuer + "/json": "deny",
			partyMount + "/cert/ca":                                            "deny",
			partyMount + "/issuer/" + partyIssuer + "/json":                    "deny",
			party + "/issuer/" + partyIssuer:                                   "deny",
			party + "/key/" + partyIssuer:                                      "deny",
			party + "/root/sign-intermediate":                                  "deny",
			party + "/intermediate/set-signed":                                 "deny",
			party + "/config/issuers":                                          "deny",
			partyNamespace + "/sys/policies/acl/x":                             "deny",
		}

		paths := make([]string, 0, len(want))
		for path := range want {
			paths = append(paths, path)
		}

		// The token carries no default policy, so the owner asks for it.
		answer, err := owner.Call(ctx, http.MethodPost, "", "sys/capabilities", map[string]any{"token": token, "paths": paths})
		require.NoError(t, err)

		for path, capability := range want {
			assert.Equal(t, []any{capability}, answer[path], path)
		}
	})

	t.Run("the reads answer in the party's namespace", func(t *testing.T) {
		answer, err := check.Call(ctx, http.MethodGet, partyNamespace, partyMount+"/issuer/"+partyIssuer+"/json", nil)
		require.NoError(t, err)

		data, _ := answer["data"].(map[string]any)
		assert.Equal(t, partyIssuer, fmtString(data["issuer_name"]))
	})

	t.Run("an authenticated path beside them is refused", func(t *testing.T) {
		for _, namespace := range []string{partyNamespace, otherParty, ""} {
			_, err := check.Call(ctx, http.MethodGet, namespace, partyMount+"/issuer/"+partyIssuer, nil)
			require.ErrorContains(t, err, "permission denied", "namespace %q", namespace)
		}
	})
}
