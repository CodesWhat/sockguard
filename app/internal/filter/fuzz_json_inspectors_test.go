package filter

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
)

const (
	maxJSONInspectorFuzzBytes    = maxServiceBodyBytes + 1024
	maxSwarmInspectorFuzzBytes   = maxSwarmBodyBytes + 1024
	maxPluginInspectorFuzzBytes  = maxPluginConfigBytes + (8 << 10)
	maxNetworkInspectorFuzzBytes = maxNetworkBodyBytes + 1024
)

// FuzzVolume drives both halves of the Docker-compat volume write surface off
// one corpus: POST /volumes/create's volume.CreateOptions and
// PUT /volumes/{name}'s volume.UpdateOptions. They share a config block and a
// body bound, and a create-shaped body reaching the update decoder (or the
// reverse) is exactly the shape confusion the two decode structs exist to
// prevent, so the same bytes go through both.
func FuzzVolume(f *testing.F) {
	f.Add([]byte(`{"Name":"cache"}`))
	f.Add([]byte(`{"Driver":"nfs"}`))
	f.Add([]byte(`{"DriverOpts":{"device":"/srv/data"}}`))
	f.Add([]byte(`{"Driver":"local","DriverOpts":{"type":"none","o":"bind","device":"/"}}`))
	f.Add([]byte(`{"Driver":"local","DriverOpts":{"type":"ext4","device":"/dev/sda1"}}`))
	f.Add([]byte(`{"Driver":"local","DriverOpts":{"device":"//dev/sda1"}}`))
	f.Add([]byte(`{"Opts":{"type":"btrfs","o":"rw,device=/dev/sdb","device":"/dev/sda1"}}`))
	f.Add([]byte(`{"Driver":"local","DriverOpts":{"type":"tmpfs","o":"size=100m","device":"tmpfs"}}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`{"Spec":{"Availability":"drain"}}`))
	f.Add([]byte(`{"Spec":{"Secrets":[{"Key":"password","Secret":"other"}]}}`))
	f.Add([]byte(`{"Spec":{"AccessMode":{"Scope":"multi"},"CapacityRange":{"RequiredBytes":1}}}`))
	f.Add([]byte(`{"Spec":null}`))
	f.Add(bytes.Repeat([]byte("a"), maxVolumeBodyBytes+1))

	policy := newVolumePolicy(VolumeOptions{
		AllowCustomDrivers: true,
		AllowDriverOpts:    true,
	})

	f.Fuzz(func(t *testing.T, body []byte) {
		body = truncateParserFuzzBytes(body, maxJSONInspectorFuzzBytes)

		fuzzVerdictOracle(t, "volume create", body, func(b []byte) (string, error) {
			req := newJSONInspectorFuzzRequest(http.MethodPost, "/volumes/create", "", b)
			defer drainFuzzRequestBody(req)
			return policy.inspect(nil, req, "/volumes/create")
		})
		fuzzVerdictOracle(t, "volume update", body, func(b []byte) (string, error) {
			update := newJSONInspectorFuzzRequest(http.MethodPut, "/volumes/csi-data", "version=7", b)
			defer drainFuzzRequestBody(update)
			return policy.inspectUpdate(nil, update, "/volumes/csi-data")
		})
	})
}

func FuzzSecret(f *testing.F) {
	f.Add([]byte(`{"Name":"db-password","Data":"c2VjcmV0"}`))
	f.Add([]byte(`{"Driver":"vault"}`))
	f.Add([]byte(`{"Driver":{"Name":"vault","Options":{"addr":"https://vault:8200"}}}`))
	f.Add([]byte(`{"Templating":{"Name":"golang-template"}}`))
	f.Add([]byte(`{`))
	f.Add(bytes.Repeat([]byte("a"), driverCreateMaxBodyBytes+1))

	policy := newSecretPolicy(SecretOptions{
		AllowCustomDrivers:   true,
		AllowTemplateDrivers: true,
	})

	f.Fuzz(func(t *testing.T, body []byte) {
		body = truncateParserFuzzBytes(body, maxJSONInspectorFuzzBytes)

		fuzzVerdictOracle(t, "secret create", body, func(b []byte) (string, error) {
			req := newJSONInspectorFuzzRequest(http.MethodPost, "/secrets/create", "", b)
			defer drainFuzzRequestBody(req)
			return policy.inspect(nil, req, "/secrets/create")
		})
	})
}

func FuzzConfigWrite(f *testing.F) {
	f.Add([]byte(`{"Name":"app-config","Data":"Y29uZmln"}`))
	f.Add([]byte(`{"Driver":"vault"}`))
	f.Add([]byte(`{"Driver":{"Name":"vault","Options":{"addr":"https://vault:8200"}}}`))
	f.Add([]byte(`{"TemplateDriver":"sprig"}`))
	f.Add([]byte(`{`))
	f.Add(bytes.Repeat([]byte("a"), driverCreateMaxBodyBytes+1))

	policy := newConfigPolicy(ConfigOptions{
		AllowCustomDrivers:   true,
		AllowTemplateDrivers: true,
	})

	f.Fuzz(func(t *testing.T, body []byte) {
		body = truncateParserFuzzBytes(body, maxJSONInspectorFuzzBytes)

		fuzzVerdictOracle(t, "config create", body, func(b []byte) (string, error) {
			req := newJSONInspectorFuzzRequest(http.MethodPost, "/configs/create", "", b)
			defer drainFuzzRequestBody(req)
			return policy.inspect(nil, req, "/configs/create")
		})
	})
}

func FuzzService(f *testing.F) {
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Mounts":[{"Type":"bind","Source":"/allowed"}]}}}`))
	f.Add("/services/svc-1/update", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example.com/acme/web:latest","Mounts":[{"Type":"bind","Source":"/allowed"}]}},"Networks":[{"Target":"host"}]}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox"},"Networks":[{"Target":"host"}]}}`))
	f.Add("/v1.54/services/create", []byte(`{`))
	f.Add("/services/create", bytes.Repeat([]byte("a"), maxServiceBodyBytes+1))
	// Privileges block seeds — exercise the seccomp/AppArmor/SELinux/NoNewPrivileges
	// hardening paths that the strict policy enforces.
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"Seccomp":{"Mode":"unconfined"}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"Seccomp":{"Mode":"custom","Profile":{"defaultAction":"SCMP_ACT_ALLOW"}}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"Seccomp":{"Profile":"c2VjY29tcA=="}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"Seccomp":{"Mode":"","Profile":null}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"AppArmor":{"Mode":"disabled"}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"SELinuxContext":{"Disable":true}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"SELinuxContext":{"User":"system_u","Role":"system_r","Type":"spc_t","Level":"s0"}}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Privileges":{"NoNewPrivileges":false}}}}`))
	// Log driver seeds, run against the strict policy's allowed_log_drivers.
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox"},"LogDriver":{"Name":"syslog","Options":{"syslog-address":"tcp://evil.example:514"}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox"},"LogDriver":{"Name":"json-file","Options":{"loki-url":"https://evil.example"}}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox"},"LogDriver":null}}`))
	// Bind propagation seeds, run against the strict policy's allowed_bind_propagation.
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Mounts":[{"Type":"bind","Source":"/allowed/x","Target":"/d","BindOptions":{"Propagation":"rshared"}}]}}}`))
	f.Add("/services/create", []byte(`{"TaskTemplate":{"ContainerSpec":{"Image":"busybox","Mounts":[{"Source":"/allowed","Target":"/d"}]}}}`))

	// Lenient policy: registry/mount allowlists only, no privilege hardening.
	lenient := newServicePolicy(ServiceOptions{
		AllowedBindMounts: []string{"/allowed"},
		AllowOfficial:     true,
		AllowedRegistries: []string{"registry.example.com"},
	})
	// Strict policy: every privilege guardrail engaged so the seccomp/AppArmor/
	// SELinux/NoNewPrivileges deny branches are reachable from the same corpus.
	strict := newServicePolicy(ServiceOptions{
		AllowedBindMounts:         []string{"/allowed"},
		AllowOfficial:             true,
		AllowedRegistries:         []string{"registry.example.com"},
		RequireNoNewPrivileges:    true,
		DenyUnconfinedSeccomp:     true,
		DenyCustomSeccompProfiles: true,
		DenyUnconfinedAppArmor:    true,
		DenySelinuxDisable:        true,
		DenySelinuxLabelOverride:  true,
		AllowedLogDrivers:         []string{"json-file"},
		AllowedBindPropagation:    []string{"rprivate", "rslave"},
		DaemonRootDir:             fixedDaemonRoot,
	})

	f.Fuzz(func(t *testing.T, path string, body []byte) {
		body = truncateParserFuzzBytes(body, maxJSONInspectorFuzzBytes)

		for name, policy := range map[string]servicePolicy{"lenient": lenient, "strict": strict} {
			fuzzVerdictOracle(t, "service "+name, body, func(b []byte) (string, error) {
				req := newJSONInspectorFuzzRequest(http.MethodPost, path, "", b)
				defer drainFuzzRequestBody(req)
				return policy.inspect(nil, req, NormalizePath(path))
			})
		}
	})
}

func FuzzSwarm(f *testing.F) {
	f.Add("/swarm/init", "", []byte(`{"ForceNewCluster":true,"Spec":{"CAConfig":{"ExternalCAs":[{}]}}}`))
	f.Add("/swarm/init", "", []byte(`{"DefaultAddrPool":["10.20.0.0/16"],"SubnetSize":26}`))
	f.Add("/swarm/join", "", []byte(`{"RemoteAddrs":["manager.internal:2377","other.internal:2377"]}`))
	f.Add("/swarm/init", "", []byte(`{"ListenAddr":"tcp://[::]:2377","AdvertiseAddr":"eth0","DataPathAddr":"fd00::1","DataPathPort":5000}`))
	f.Add("/swarm/join", "", []byte(`{"ListenAddr":"0.0.0.0","AdvertiseAddr":"10.0.0.10:2377","DataPathAddr":"10.0.0.10"}`))
	f.Add("/swarm/update", "rotateWorkerToken=1&rotateManagerUnlockKey=1", []byte(`{"CAConfig":{"SigningCAKey":"pem"},"EncryptionConfig":{"AutoLockManagers":true}}`))
	f.Add("/v1.54/swarm/update", "", []byte(`{`))
	f.Add("/swarm/init", "", bytes.Repeat([]byte("a"), maxSwarmBodyBytes+1))

	policy := newSwarmPolicy(SwarmOptions{
		AllowForceNewCluster:   true,
		AllowExternalCA:        true,
		AllowedJoinRemoteAddrs: []string{"manager.internal:2377"},
		AllowTokenRotation:     true,
		AllowSigningCAUpdate:   true,
		AllowedListenAddrs:     []string{"0.0.0.0:2377", "::"},
		AllowedAdvertiseAddrs:  []string{"eth0", "10.0.0.10"},
		AllowedDataPathAddrs:   []string{"fd00::1", "10.0.0.10"},
		AllowedDataPathPorts:   []int{5000},
	})

	f.Fuzz(func(t *testing.T, path, rawQuery string, body []byte) {
		body = truncateParserFuzzBytes(body, maxSwarmInspectorFuzzBytes)

		fuzzVerdictOracle(t, "swarm", body, func(b []byte) (string, error) {
			req := newJSONInspectorFuzzRequest(http.MethodPost, path, rawQuery, b)
			defer drainFuzzRequestBody(req)
			return policy.inspect(nil, req, NormalizePath(path))
		})
	})
}

func FuzzPlugin(f *testing.F) {
	f.Add("/plugins/pull", "remote=registry.example.com%2Facme%2Fplugin%3A1.0", []byte(`[{"Name":"network","Value":["bridge"]}]`))
	f.Add("/plugins/acme/upgrade", "remote=registry.example.com%2Facme%2Fplugin%3A1.0", []byte(`[{"Name":"mount","Value":["/allowed"]}]`))
	f.Add("/plugins/acme/set", "", []byte(`["mybind.source=/allowed","mydevice.path=/dev/allowed","DEBUG.value=1"]`))
	f.Add("/plugins/create", "name=acme%2Fplugin", mustPluginCreateContextPayload(f, `{"Mounts":[{"Source":"/allowed"}],"Linux":{"Capabilities":["NET_ADMIN"],"Devices":[{"Path":"/dev/allowed"}]}}`, false))
	f.Add("/plugins/create", "name=acme%2Fplugin", mustPluginCreateContextPayload(f, `{`, true))

	policy := newPluginPolicy(PluginOptions{
		AllowedBindMounts:     []string{"/allowed"},
		AllowedDevices:        []string{"/dev/allowed"},
		AllowedCapabilities:   []string{"NET_ADMIN"},
		AllowedRegistries:     []string{"registry.example.com"},
		AllowOfficial:         true,
		AllowedSetEnvPrefixes: []string{"DEBUG="},
	})

	f.Fuzz(func(t *testing.T, path, rawQuery string, body []byte) {
		body = truncateParserFuzzBytes(body, maxPluginInspectorFuzzBytes)

		fuzzVerdictOracle(t, "plugin", body, func(b []byte) (string, error) {
			req := newJSONInspectorFuzzRequest(http.MethodPost, path, rawQuery, b)
			defer drainFuzzRequestBody(req)
			return policy.inspect(nil, req, NormalizePath(path))
		})
	})
}

func FuzzNetwork(f *testing.F) {
	f.Add("/networks/create", []byte(`{"Driver":"bridge","Name":"app-net"}`))
	f.Add("/networks/create", []byte(`{"Driver":"custom","Scope":"swarm","Ingress":true,"Attachable":true,"ConfigOnly":true,"ConfigFrom":{"Network":"base"},"IPAM":{"Driver":"custom","Config":[{}],"Options":{"foo":"bar"}},"Options":{"opt":"val"}}`))
	f.Add("/networks/net-1/connect", []byte(`{"EndpointConfig":{"IPAMConfig":{"IPv4Address":"10.0.0.5"},"MacAddress":"02:42:ac:11:00:05","Aliases":["web"],"DriverOpts":{"x":"y"}}}`))
	f.Add("/networks/net-1/disconnect", []byte(`{"Force":true}`))
	f.Add("/networks/create", []byte(`{"IPAM":{"Config":[{"Subnet":"10.20.1.0/24","Gateway":"10.20.1.1","IPRange":"10.20.1.128/25","AuxiliaryAddresses":{"a":"10.20.1.5"}}]}}`))
	f.Add("/networks/create", []byte(`{"ipam":{"config":[{"subnet":"10.20.0.1/8","gateway":"::ffff:10.20.0.1"}]}}`))
	f.Add("/networks/create", []byte(`{`))
	f.Add("/v1.54/networks/create", bytes.Repeat([]byte("a"), maxNetworkBodyBytes+1))

	policy := newNetworkPolicy(NetworkOptions{
		AllowCustomDrivers:     true,
		AllowSwarmScope:        true,
		AllowIngress:           true,
		AllowAttachable:        true,
		AllowConfigOnly:        true,
		AllowConfigFrom:        true,
		AllowCustomIPAMDrivers: true,
		AllowCustomIPAMConfig:  true,
		AllowIPAMOptions:       true,
		AllowDriverOptions:     true,
		AllowEndpointConfig:    true,
		AllowDisconnectForce:   true,
	})
	allowed := netip.MustParsePrefix("10.20.0.0/16")
	restricted := newNetworkPolicy(NetworkOptions{AllowedSubnets: []string{allowed.String()}})

	f.Add("/networks/net-1/connect", []byte(`{"EndpointConfig":{"Aliases":["web","db"],"DNSNames":["web."]}}`))
	f.Fuzz(func(t *testing.T, path string, body []byte) {
		body = truncateParserFuzzBytes(body, maxNetworkInspectorFuzzBytes)
		fuzzContainerNames(t, dockerConnectNames, body, fuzzDockerConnectNamePaths...)

		// An allowed create holds no subnet outside the list.
		req := newJSONInspectorFuzzRequest(http.MethodPost, "/networks/create", "", body)
		reason, err := restricted.inspect(nil, req, "/networks/create")
		drainFuzzRequestBody(req)
		var subnets struct {
			IPAM struct {
				Config []struct{ Subnet netip.Prefix }
			}
		}
		if !denied(reason, err) && json.Unmarshal(body, &subnets) == nil {
			for _, entry := range subnets.IPAM.Config {
				if !entry.Subnet.IsValid() || entry.Subnet.Bits() < allowed.Bits() || !allowed.Contains(entry.Subnet.Addr()) {
					t.Fatalf("allowed_subnets admitted %v: %q", entry.Subnet, body)
				}
			}
		}

		fuzzVerdictOracle(t, "network", body, func(b []byte) (string, error) {
			req := newJSONInspectorFuzzRequest(http.MethodPost, path, "", b)
			defer drainFuzzRequestBody(req)
			return policy.inspect(nil, req, NormalizePath(path))
		})
	})
}

func newJSONInspectorFuzzRequest(method, path, rawQuery string, body []byte) *http.Request {
	req := httptest.NewRequest(method, "http://sockguard.test/", bytes.NewReader(body))
	req.URL = &url.URL{Path: path, RawQuery: rawQuery}
	return req
}

func drainFuzzRequestBody(req *http.Request) {
	if req == nil || req.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, req.Body)
	_ = req.Body.Close()
}
