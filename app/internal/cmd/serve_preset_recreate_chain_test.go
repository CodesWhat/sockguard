package cmd

import (
	"cmp"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// docker29InspectBody is a Docker 29 GET /containers/{id}/json body for a plain
// `docker run` on a daemon whose daemon.json sets the local driver's rotation.
const docker29InspectBody = `{"Id":"abc123","Name":"/web","Image":"sha256:deadbeef",` +
	`"Config":{"Hostname":"abc123","Domainname":"","User":"","AttachStdin":false,"AttachStdout":false,"AttachStderr":false,` +
	`"Tty":false,"OpenStdin":false,"StdinOnce":false,"Env":["PATH=/usr/bin"],"Cmd":["nginx","-g","daemon off;"],` +
	`"Image":"nginx:1","Volumes":null,"WorkingDir":"","Entrypoint":["/docker-entrypoint.sh"],"Labels":{},"StopSignal":"SIGQUIT"},` +
	`"HostConfig":{"Binds":null,"ContainerIDFile":"","LogConfig":{"Type":"local","Config":{"max-file":"3","max-size":"10m"}},` +
	`"NetworkMode":"bridge","PortBindings":{},"RestartPolicy":{"Name":"no","MaximumRetryCount":0},"AutoRemove":false,` +
	`"VolumeDriver":"","VolumesFrom":null,"ConsoleSize":[0,0],"CapAdd":null,"CapDrop":null,"CgroupnsMode":"private",` +
	`"Dns":[],"DnsOptions":[],"DnsSearch":[],"ExtraHosts":null,"GroupAdd":null,"IpcMode":"private","Cgroup":"",` +
	`"Links":null,"OomScoreAdj":0,"PidMode":"","Privileged":false,"PublishAllPorts":false,"ReadonlyRootfs":false,` +
	`"SecurityOpt":null,"UTSMode":"","UsernsMode":"","ShmSize":67108864,"Runtime":"runc","Isolation":"","CpuShares":0,` +
	`"Memory":0,"NanoCpus":0,"CgroupParent":"","BlkioWeight":0,"BlkioWeightDevice":[],"BlkioDeviceReadBps":[],` +
	`"BlkioDeviceWriteBps":[],"BlkioDeviceReadIOps":[],"BlkioDeviceWriteIOps":[],"CpuPeriod":0,"CpuQuota":0,` +
	`"CpuRealtimePeriod":0,"CpuRealtimeRuntime":0,"CpusetCpus":"","CpusetMems":"","Devices":[],"DeviceCgroupRules":null,` +
	`"DeviceRequests":null,"MemoryReservation":0,"MemorySwap":0,"MemorySwappiness":null,"OomKillDisable":null,` +
	`"PidsLimit":null,"Ulimits":[],"CpuCount":0,"CpuPercent":0,"IOMaximumIOps":0,"IOMaximumBandwidth":0,` +
	`"MaskedPaths":["/proc/asound","/proc/acpi","/proc/kcore","/proc/keys","/proc/latency_stats","/proc/timer_list",` +
	`"/proc/timer_stats","/proc/sched_debug","/proc/scsi","/sys/firmware","/sys/devices/virtual/powercap"],` +
	`"ReadonlyPaths":["/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"]},` +
	`"NetworkSettings":{"Networks":{"bridge":{"NetworkID":"4f1c2a9d8b7e","IPAddress":"172.17.0.2"}}}}`

// TestPresetChainRecreateKeepsLogOptions reads an inspect body through each
// updater preset's response policy and replays it into create through the same
// preset's request policy.
func TestPresetChainRecreateKeepsLogOptions(t *testing.T) {
	for _, preset := range []string{"drydock.yaml", "portwing.yaml", "portainer.yaml", "watchtower.yaml"} {
		t.Run(preset, func(t *testing.T) {
			created := make(chan []byte, 1)
			daemon := &presetCreateDaemon{}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch path := apipath.NormalizePath(r.URL.Path); {
				case r.Method == http.MethodGet && path == "/containers/abc123/json":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, docker29InspectBody)
				case r.Method == http.MethodPost && path == "/containers/create":
					body, _ := io.ReadAll(r.Body)
					created <- body
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"Id":"c2"}`)
				default:
					daemon.ServeHTTP(w, r)
				}
			})
			addr := newPresetChain(t, "preset-recreate", preset, handler, nil)

			resp, err := http.Get("http://" + addr + "/v1.53/containers/abc123/json")
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			defer resp.Body.Close()
			var inspect struct {
				Config     map[string]any
				HostConfig map[string]any
			}
			if err := json.NewDecoder(resp.Body).Decode(&inspect); err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("inspect status = %d, decode error = %v", resp.StatusCode, err)
			}

			replay := maps.Clone(inspect.Config)
			replay["HostConfig"] = inspect.HostConfig
			body, err := json.Marshal(replay)
			if err != nil {
				t.Fatalf("encode create: %v", err)
			}
			status, out := presetChainPost(t, addr, "/v1.53/containers/create", string(body))
			if status != http.StatusCreated {
				t.Fatalf("create status = %d, body = %s, want 201", status, strings.TrimSpace(out))
			}

			var sent struct {
				HostConfig struct {
					Runtime   string
					LogConfig struct {
						Type   string
						Config map[string]string
					}
				}
			}
			if err := json.Unmarshal(<-created, &sent); err != nil {
				t.Fatalf("decode create sent to daemon: %v", err)
			}
			want := map[string]string{"max-file": "3", "max-size": "10m"}
			if sent.HostConfig.Runtime != "runc" || sent.HostConfig.LogConfig.Type != "local" ||
				!reflect.DeepEqual(sent.HostConfig.LogConfig.Config, want) {
				t.Errorf("daemon got runtime %q log %+v, want runc, local %v", sent.HostConfig.Runtime, sent.HostConfig.LogConfig, want)
			}
		})
	}
}

// arcaneInspectBody is a Docker 29 GET /containers/{id}/json body for a
// running labeled container with env, a bind, log options and both default path
// lists. BIND, MOUNT, PORTS, DNSLIST, HOSTLIST and STATICIP are filled per case.
const arcaneInspectBody = `{"Id":"abc123","Name":"/web","Image":"sha256:deadbeef",` +
	`"Config":{"Hostname":"abc123","Image":"nginx:1","Env":["PATH=/usr/bin","DB_PASSWORD=hunter2"],` +
	`"Cmd":["nginx","-g","daemon off;"],"Labels":{"com.sockguard.owner":"arcane"}},` +
	`"HostConfig":{"Binds":["BIND:/usr/share/nginx/html:ro"],"Mounts":MOUNT,` +
	`"LogConfig":{"Type":"local","Config":{"max-file":"3","max-size":"10m"}},` +
	`"NetworkMode":"bridge","PortBindings":PORTS,"Dns":DNSLIST,"ExtraHosts":HOSTLIST,"CapAdd":null,"CgroupnsMode":"private","IpcMode":"private",` +
	`"Privileged":false,"PublishAllPorts":false,"SecurityOpt":null,"Runtime":"runc",` +
	`"MaskedPaths":["/proc/asound","/proc/acpi","/proc/kcore","/proc/keys","/proc/latency_stats","/proc/timer_list",` +
	`"/proc/timer_stats","/proc/sched_debug","/proc/scsi","/sys/firmware","/sys/devices/virtual/powercap"],` +
	`"ReadonlyPaths":["/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"]},` +
	`"NetworkSettings":{"Networks":{"bridge":{"IPAMConfig":STATICIP,"Links":null,"Aliases":null,"DriverOpts":null,` +
	`"GwPriority":0,"NetworkID":"4f1c2a9d8b7e","Gateway":"172.17.0.1","IPAddress":"172.17.0.2",` +
	`"MacAddress":"02:42:ac:11:00:02"}}}}`

// arcaneCase fills arcaneInspectBody. A zero field takes the value the opted-in
// preset admits.
type arcaneCase struct{ bind, mounts, ports, dns, hosts, ipam string }

// loadArcaneOptIn loads arcane-with-management with the named commented blocks
// uncommented, so the opt-in tests read what an operator would turn on. A block
// is the "# key" line and the comment lines that follow it at the same indent.
func loadArcaneOptIn(t *testing.T, keys ...string) *config.Config {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "arcane-with-management.yaml"))
	if err != nil {
		t.Fatalf("read preset: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	for _, key := range keys {
		start := slices.IndexFunc(lines, func(line string) bool { return strings.TrimSpace(line) == "# "+key })
		if start < 0 {
			t.Fatalf("preset has no commented block %q", key)
		}
		indent := lines[start][:strings.Index(lines[start], "#")]
		for i := start; i < len(lines) && strings.HasPrefix(lines[i], indent+"# "); i++ {
			lines[i] = indent + strings.TrimPrefix(lines[i], indent+"# ")
		}
	}
	path := filepath.Join(t.TempDir(), "arcane-with-management.yaml")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatalf("write preset copy: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load preset with %q uncommented: %v", keys, err)
	}
	return cfg
}

var arcaneOptInKeys = []string{"response:", "allowed_runtimes:", "network:"}

// arcaneOptIn is a newPresetChain tweak that serves the preset with the named
// opt-in blocks uncommented.
func arcaneOptIn(t *testing.T, keys ...string) func(*config.Config) {
	t.Helper()
	opted := loadArcaneOptIn(t, keys...)
	return func(cfg *config.Config) {
		socket := cfg.Upstream.Socket
		*cfg = *opted
		cfg.Upstream.Socket = socket
		cfg.Health.Enabled = false
		cfg.Log.AccessLog = false
		cfg.Response.DenyVerbosity = "verbose"
	}
}

// arcaneRecreate reads arcaneInspectBody through arcane-with-management and
// replays it into create the way Arcane's updater (kit updater v0.12.4)
// builds the request: Config and HostConfig as inspected, and one endpoint per
// network carrying IPAMConfig, Links, Aliases, DriverOpts, GwPriority and
// MacAddress. It returns the create status, the response body and what reached
// the daemon.
func arcaneRecreate(t *testing.T, c arcaneCase, tweak func(*config.Config)) (int, string, []byte) {
	t.Helper()
	inspectBody := strings.NewReplacer(
		"BIND", cmp.Or(c.bind, "/opt/arcane/projects"),
		"MOUNT", cmp.Or(c.mounts, "null"),
		"PORTS", cmp.Or(c.ports, "{}"),
		"DNSLIST", cmp.Or(c.dns, "[]"),
		"HOSTLIST", cmp.Or(c.hosts, "null"),
		"STATICIP", cmp.Or(c.ipam, "null"),
	).Replace(arcaneInspectBody)
	created := make(chan []byte, 1)
	daemon := &presetCreateDaemon{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch path := apipath.NormalizePath(r.URL.Path); {
		case r.Method == http.MethodGet && path == "/containers/abc123/json":
			_, _ = io.WriteString(w, inspectBody)
		// The owner policy resolves the image before it admits a create.
		case r.Method == http.MethodGet && path == "/images/nginx:1/json":
			_, _ = io.WriteString(w, `{"Id":"sha256:deadbeef","Config":{}}`)
		// An anonymous volume as dockerd creates it for an image's VOLUME.
		case r.Method == http.MethodGet && path == "/volumes/anon1":
			_, _ = io.WriteString(w, `{"Name":"anon1","Driver":"local","Labels":{"com.docker.volume.anonymous":""}}`)
		case r.Method == http.MethodPost && path == "/containers/create":
			body, _ := io.ReadAll(r.Body)
			created <- body
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"Id":"c2"}`)
		default:
			daemon.ServeHTTP(w, r)
		}
	})
	addr := newPresetChain(t, "preset-arcane-recreate", "arcane-with-management.yaml", handler, tweak)

	resp, err := http.Get("http://" + addr + "/v1.53/containers/abc123/json")
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	defer resp.Body.Close()
	var inspect struct {
		Config          map[string]any
		HostConfig      map[string]any
		NetworkSettings struct{ Networks map[string]map[string]any }
	}
	if err := json.NewDecoder(resp.Body).Decode(&inspect); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("inspect status = %d, decode error = %v", resp.StatusCode, err)
	}

	endpoints := map[string]any{}
	for name, endpoint := range inspect.NetworkSettings.Networks {
		sent := map[string]any{}
		for _, key := range []string{"IPAMConfig", "Links", "Aliases", "DriverOpts", "GwPriority", "MacAddress"} {
			sent[key] = endpoint[key]
		}
		endpoints[name] = sent
	}
	replay := maps.Clone(inspect.Config)
	replay["HostConfig"] = inspect.HostConfig
	replay["NetworkingConfig"] = map[string]any{"EndpointsConfig": endpoints}
	body, err := json.Marshal(replay)
	if err != nil {
		t.Fatalf("encode create: %v", err)
	}
	status, out := presetChainPost(t, addr, "/v1.53/containers/create?name=web", string(body))
	select {
	case sent := <-created:
		return status, out, sent
	default:
		return status, out, nil
	}
}

// TestPresetChainArcaneRefusesUpdaterRecreate pins that Arcane's updater cannot
// recreate a standalone container with arcane-with-management as shipped. The
// preset redacts env, so the replayed create carries an empty Env and must stay
// refused.
func TestPresetChainArcaneRefusesUpdaterRecreate(t *testing.T) {
	status, out, body := arcaneRecreate(t, arcaneCase{}, nil)
	if status != http.StatusForbidden || !strings.Contains(out, "runtime") || body != nil {
		t.Errorf("status = %d, body = %s, sent = %s, want 403 naming the runtime", status, strings.TrimSpace(out), body)
	}
}

// TestPresetChainArcaneOptInUpdaterRecreate uncomments the preset's standalone
// updates opt-in and replays a running container, MAC address included.
func TestPresetChainArcaneOptInUpdaterRecreate(t *testing.T) {
	// On cgroup v1 the replay also carries CgroupnsMode "host".
	if !loadArcaneOptIn(t, arcaneOptInKeys...).RequestBody.ContainerCreate.AllowHostCgroupNSOnCgroupV1 {
		t.Error("opt-in leaves allow_host_cgroupns_on_cgroup_v1 off")
	}
	status, out, body := arcaneRecreate(t, arcaneCase{}, arcaneOptIn(t, arcaneOptInKeys...))
	if status != http.StatusCreated || body == nil {
		t.Fatalf("create status = %d, body = %s, want 201", status, strings.TrimSpace(out))
	}
	var sent struct {
		Env        []string
		HostConfig struct {
			Binds   []string
			Runtime string
		}
		NetworkingConfig struct {
			EndpointsConfig map[string]struct{ MacAddress string }
		}
	}
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatalf("decode create sent to daemon: %v", err)
	}
	if want := []string{"PATH=/usr/bin", "DB_PASSWORD=hunter2"}; !reflect.DeepEqual(sent.Env, want) {
		t.Errorf("daemon got Env %v, want %v", sent.Env, want)
	}
	if want := []string{"/opt/arcane/projects:/usr/share/nginx/html:ro"}; !reflect.DeepEqual(sent.HostConfig.Binds, want) {
		t.Errorf("daemon got Binds %v, want %v", sent.HostConfig.Binds, want)
	}
	if sent.HostConfig.Runtime != "runc" {
		t.Errorf("daemon got Runtime %q, want runc", sent.HostConfig.Runtime)
	}
	if got := sent.NetworkingConfig.EndpointsConfig["bridge"].MacAddress; got != "02:42:ac:11:00:02" {
		t.Errorf("daemon got MacAddress %q, want the inspected one", got)
	}
}

// TestPresetChainArcaneOptInLimits pins what the preset still refuses with the
// opt-in, and that the MAC piece is needed.
func TestPresetChainArcaneOptInLimits(t *testing.T) {
	for name, tc := range map[string]struct {
		c      arcaneCase
		keys   []string
		reason string
	}{
		"without the MAC piece": {keys: []string{"response:", "allowed_runtimes:"}, reason: "MAC address"},
		"published port":        {c: arcaneCase{ports: `{"80/tcp":[{"HostPort":"8080"}]}`}, reason: "publish"},
		"bind subdirectory":     {c: arcaneCase{bind: "/opt/arcane/projects/web"}, reason: "not allowlisted"},
		"static IP":             {c: arcaneCase{ipam: `{"IPv4Address":"172.17.0.9"}`}, reason: "static IP"},
		"extra hosts":           {c: arcaneCase{hosts: `["db:10.0.0.5"]`}, reason: "ExtraHosts"},
		"unlabeled anonymous volume": {
			c:      arcaneCase{mounts: `[{"Type":"volume","Source":"anon1","Target":"/data"}]`},
			reason: "volume",
		},
	} {
		t.Run(name, func(t *testing.T) {
			keys := tc.keys
			if keys == nil {
				keys = arcaneOptInKeys
			}
			status, out, body := arcaneRecreate(t, tc.c, arcaneOptIn(t, keys...))
			if status != http.StatusForbidden || !strings.Contains(out, tc.reason) || body != nil {
				t.Errorf("status = %d, body = %s, sent = %s, want 403 naming %q", status, strings.TrimSpace(out), body, tc.reason)
			}
		})
	}
}

// TestPresetChainArcaneOptInWithoutARedactionKeyIsLossy pins why the preset
// says to uncomment all three redaction keys: with runc allowed, a key left out
// admits the replayed create and the new container silently loses settings.
func TestPresetChainArcaneOptInWithoutARedactionKeyIsLossy(t *testing.T) {
	type daemonGot struct {
		Env        []string
		HostConfig struct {
			Dns        []string
			ExtraHosts []string
		}
		NetworkingConfig struct {
			EndpointsConfig map[string]struct {
				IPAMConfig *struct{ IPv4Address string }
				MacAddress string
			}
		}
	}
	recreate := func(t *testing.T, c arcaneCase, leftOn func(*config.ResponseConfig)) daemonGot {
		t.Helper()
		optIn := arcaneOptIn(t, arcaneOptInKeys...)
		status, out, body := arcaneRecreate(t, c, func(cfg *config.Config) {
			optIn(cfg)
			// The same as leaving that key commented: redaction defaults on.
			leftOn(&cfg.Response)
		})
		if status != http.StatusCreated || body == nil {
			t.Fatalf("create status = %d, body = %s, want 201", status, strings.TrimSpace(out))
		}
		var got daemonGot
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode create sent to daemon: %v", err)
		}
		return got
	}

	t.Run("redact_network_topology left on", func(t *testing.T) {
		c := arcaneCase{dns: `["10.53.0.53"]`, hosts: `["db:10.0.0.5"]`, ipam: `{"IPv4Address":"172.17.0.9"}`}
		got := recreate(t, c, func(r *config.ResponseConfig) { r.RedactNetworkTopology = true })
		endpoint := got.NetworkingConfig.EndpointsConfig["bridge"]
		if len(got.HostConfig.Dns) != 0 || len(got.HostConfig.ExtraHosts) != 0 || endpoint.MacAddress != "" ||
			endpoint.IPAMConfig == nil || endpoint.IPAMConfig.IPv4Address != "" {
			t.Errorf("daemon got Dns %v, ExtraHosts %v, endpoint %+v, want them dropped",
				got.HostConfig.Dns, got.HostConfig.ExtraHosts, endpoint)
		}
	})
	t.Run("redact_container_env left on", func(t *testing.T) {
		got := recreate(t, arcaneCase{}, func(r *config.ResponseConfig) { r.RedactContainerEnv = true })
		if len(got.Env) != 0 {
			t.Errorf("daemon got Env %v, want it dropped", got.Env)
		}
	})
}

// TestPresetChainReplayingPresetsKeepEnv guards the shipped presets that allow
// runc by default for a client that recreates containers from inspect output. With env redaction on and
// the runc runtime allowed, the replayed create is admitted with an empty Env
// and the new container silently loses its environment.
func TestPresetChainReplayingPresetsKeepEnv(t *testing.T) {
	for _, preset := range []string{
		"drydock.yaml", "drydock-with-build.yaml", "drydock-with-compose.yaml",
		"drydock-with-mediated-build.yaml", "drydock-with-selfupdate.yaml", "portainer.yaml", "portwing.yaml",
		"portwing-with-build.yaml", "portwing-with-compose.yaml", "portwing-with-exec.yaml",
		"portwing-with-mediated-build.yaml", "watchtower.yaml",
	} {
		cfg, err := config.Load(filepath.Join("..", "..", "configs", preset))
		if err != nil {
			t.Fatalf("load preset %s: %v", preset, err)
		}
		if !rulesAllowReplayCreate(cfg.Rules) || !slices.Contains(cfg.RequestBody.ContainerCreate.AllowedRuntimes, "runc") {
			t.Errorf("%s: want a create-capable preset that allows runc", preset)
		}
		if cfg.Response.RedactionSettings().ContainerEnv {
			t.Errorf("%s: redact_container_env is on, a replayed create would lose Env", preset)
		}
	}
}
