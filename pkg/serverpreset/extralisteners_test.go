package serverpreset_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/truvity/secrets/pkg/serverpreset"
)

const secondTLS = "openbao-tls-second"

func withSecondName(cfg *serverpreset.Config) *serverpreset.Config {
	cfg.ExtraListeners = []serverpreset.ExtraListener{{
		Address:     "[::]:8210",
		TLSCertFile: "/openbao/userconfig/" + secondTLS + "/tls.crt",
		TLSKeyFile:  "/openbao/userconfig/" + secondTLS + "/tls.key",
	}}

	return cfg
}

// A second name on its own certificate: one more listener stanza with no
// cluster_address and no telemetry, the Secret mounted, a named port, and the
// sidecar watching both certificates.
func TestExtraListenerServesASecondCertificate(t *testing.T) {
	cfg := withSecondName(handWrittenConfig())

	hcl, err := cfg.HCL()
	require.NoError(t, err)

	stanza := "listener \"tcp\" {\n" +
		"  address       = \"[::]:8210\"\n" +
		"  tls_cert_file = \"/openbao/userconfig/openbao-tls-second/tls.crt\"\n" +
		"  tls_key_file  = \"/openbao/userconfig/openbao-tls-second/tls.key\"\n" +
		"}\n"
	assert.Contains(t, hcl, stanza)
	assert.Equal(t, 1, strings.Count(hcl, "cluster_address"), "Raft stays on the API listener")
	assert.Less(t, strings.Index(hcl, "[::]:8200"), strings.Index(hcl, "[::]:8210"), "the API listener stays first, where WithForwardedFor writes")

	opts := handWrittenOptions()
	opts.ExtraTLSSecretNames = []string{secondTLS}

	values, err := cfg.ServerValues(opts)
	require.NoError(t, err)

	server := values["server"].(map[string]any)
	assert.Equal(t, []any{
		map[string]any{"type": "secret", "name": "openbao-tls"},
		map[string]any{"type": "secret", "name": secondTLS},
	}, server["extraVolumes"])
	assert.Equal(t, []any{
		map[string]any{"containerPort": 9101, "name": "metrics", "protocol": "TCP"},
		map[string]any{"containerPort": 8210, "name": "api-8210", "protocol": "TCP"},
	}, server["extraPorts"])

	sidecar := server["extraContainers"].([]any)[0].(map[string]any)
	script := sidecar["args"].([]any)[0].(string)
	assert.Contains(t, script, "crt='/openbao/userconfig/openbao-tls/tls.crt /openbao/userconfig/openbao-tls-second/tls.crt'\n")
	assert.Contains(t, script, "last=$(cksum $crt)\n")
	assert.Contains(t, script, "a certificate (openbao-tls, openbao-tls-second) changed")
	assert.Contains(t, sidecar["volumeMounts"], map[string]any{
		"name": "userconfig-" + secondTLS, "mountPath": "/openbao/userconfig/" + secondTLS, "readOnly": true,
	})
}

// Without extra listeners nothing changes: the sidecar keeps its one-file
// watch, byte for byte.
func TestNoExtraListenerKeepsTheOneCertificateWatch(t *testing.T) {
	values, err := handWrittenConfig().ServerValues(handWrittenOptions())
	require.NoError(t, err)

	sidecar := values["server"].(map[string]any)["extraContainers"].([]any)[0].(map[string]any)
	script := sidecar["args"].([]any)[0].(string)
	assert.Contains(t, script, "crt=/openbao/userconfig/openbao-tls/tls.crt\nlast=$(cksum \"$crt\")\n")
	assert.Len(t, sidecar["volumeMounts"], 2)
}

func TestExtraListenerRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		edit    func(*serverpreset.Config, *serverpreset.ServerValuesOptions)
		wantErr string
	}{
		"the API port": {
			edit: func(c *serverpreset.Config, _ *serverpreset.ServerValuesOptions) {
				c.ExtraListeners[0].Address = "[::]:8200"
			},
			wantErr: "the API listener's",
		},
		"the metrics port": {
			edit: func(c *serverpreset.Config, _ *serverpreset.ServerValuesOptions) {
				c.ExtraListeners[0].Address = "[::]:9101"
			},
			wantErr: "the metrics listener's",
		},
		"no key": {
			edit:    func(c *serverpreset.Config, _ *serverpreset.ServerValuesOptions) { c.ExtraListeners[0].TLSKeyFile = "" },
			wantErr: "TLSKeyFile is required",
		},
		"Secret not mounted": {
			edit:    func(_ *serverpreset.Config, o *serverpreset.ServerValuesOptions) { o.ExtraTLSSecretNames = nil },
			wantErr: "not both under one mounted Secret",
		},
		"Secret nobody serves": {
			edit: func(_ *serverpreset.Config, o *serverpreset.ServerValuesOptions) {
				o.ExtraTLSSecretNames = append(o.ExtraTLSSecretNames, "openbao-tls-unused")
			},
			wantErr: `no extra listener serves from Secret "openbao-tls-unused"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := withSecondName(handWrittenConfig())
			opts := handWrittenOptions()
			opts.ExtraTLSSecretNames = []string{secondTLS}
			tc.edit(cfg, &opts)

			_, err := cfg.ServerValues(opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
