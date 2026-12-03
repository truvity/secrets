package serverpreset

import (
	"fmt"
	"strings"
)

// validateExtraListeners refuses an extra listener the server would not
// start with, or one that would take another listener's port: every address
// set, a port of its own (not the API, cluster, metrics or another extra
// listener's), and a certificate and key.
func (c *Config) validateExtraListeners() error {
	taken := map[string]string{}

	for what, address := range map[string]string{
		"the API listener":     c.Listener.Address,
		"the cluster listener": c.Listener.ClusterAddress,
	} {
		if address != "" {
			taken[address] = what
		}
	}

	if c.Telemetry != nil && c.Telemetry.MetricsAddress != "" {
		taken[c.Telemetry.MetricsAddress] = "the metrics listener"
	}

	for i, l := range c.ExtraListeners {
		name := fmt.Sprintf("ExtraListeners[%d]", i)

		if strings.TrimSpace(l.Address) == "" {
			return fmt.Errorf("config: %s.Address is required", name)
		}

		if _, err := portOf(l.Address); err != nil {
			return fmt.Errorf("config: %s.Address: %w", name, err)
		}

		if other, ok := taken[l.Address]; ok {
			return fmt.Errorf("config: %s.Address %q is %s's — an extra listener needs a port of its own", name, l.Address, other)
		}

		taken[l.Address] = name

		for field, v := range map[string]string{"TLSCertFile": l.TLSCertFile, "TLSKeyFile": l.TLSKeyFile} {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("config: %s.%s is required — an extra listener serves a certificate of its own", name, field)
			}
		}
	}

	return nil
}

// ExtraListenersHCL renders one `listener "tcp" { ... }` stanza per
// Config.ExtraListeners entry, or "" for none. Each carries its address,
// certificate and key only: Raft stays on the API listener's
// cluster_address, and the metrics stay on the metrics listener.
func (c *Config) ExtraListenersHCL() string {
	var b strings.Builder

	for _, l := range c.ExtraListeners {
		fmt.Fprintf(&b, "listener \"tcp\" {\n")
		fmt.Fprintf(&b, "  address       = %q\n", l.Address)
		fmt.Fprintf(&b, "  tls_cert_file = %q\n", l.TLSCertFile)
		fmt.Fprintf(&b, "  tls_key_file  = %q\n", l.TLSKeyFile)
		fmt.Fprintf(&b, "}\n")
	}

	return b.String()
}

// extraListenerWiring is what ServerValues adds for Config.ExtraListeners:
// one chart extraVolume per ExtraTLSSecretNames entry, one container port
// per extra listener (named "api-<port>"), and the certificates the
// tls-reload sidecar watches beside the API listener's. It refuses an extra
// listener whose files are under no mounted Secret, and a Secret no extra
// listener uses.
func (c *Config) extraListenerWiring(opts ServerValuesOptions) (volumes, ports []any, certificates []TLSReloadCertificate, err error) {
	mounted := map[string]bool{opts.TLSSecretName: true}
	used := map[string]bool{}

	for _, name := range opts.ExtraTLSSecretNames {
		if strings.TrimSpace(name) == "" {
			return nil, nil, nil, fmt.Errorf("ServerValues: ExtraTLSSecretNames holds an empty name")
		}

		if mounted[name] {
			return nil, nil, nil, fmt.Errorf("ServerValues: ExtraTLSSecretNames: Secret %q is already mounted", name)
		}

		mounted[name] = true

		volumes = append(volumes, map[string]any{"type": "secret", "name": name})
	}

	for i, l := range c.ExtraListeners {
		secret := ""

		for name := range mounted {
			mount := chartUserConfig + name + "/"
			if strings.HasPrefix(l.TLSCertFile, mount) && strings.HasPrefix(l.TLSKeyFile, mount) {
				secret = name
			}
		}

		if secret == "" {
			return nil, nil, nil, fmt.Errorf("ServerValues: ExtraListeners[%d]'s %q and %q are not both under one mounted Secret's directory (%s<name>/)",
				i, l.TLSCertFile, l.TLSKeyFile, chartUserConfig)
		}

		used[secret] = true

		port, err := portOf(l.Address)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ServerValues: ExtraListeners[%d].Address: %w", i, err)
		}

		ports = append(ports, map[string]any{"containerPort": port, "name": fmt.Sprintf("api-%d", port), "protocol": "TCP"})

		if secret != opts.TLSSecretName {
			certificates = append(certificates, TLSReloadCertificate{File: l.TLSCertFile, Volume: "userconfig-" + secret})
		}
	}

	for _, name := range opts.ExtraTLSSecretNames {
		if !used[name] {
			return nil, nil, nil, fmt.Errorf("ServerValues: ExtraTLSSecretNames: no extra listener serves from Secret %q", name)
		}
	}

	return volumes, ports, certificates, nil
}
