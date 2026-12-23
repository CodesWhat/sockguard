package cmd

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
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

// TestPresetChainArcaneRefusesUpdaterRecreate pins that Arcane's updater cannot
// recreate a standalone container with arcane-with-management. The preset
// redacts env, so the replayed create carries an empty Env. It must stay refused
// while env redaction is on: an admitted create would replace a working
// container with one that lost its environment. Allowlisting "runc" here would
// open that path.
func TestPresetChainArcaneRefusesUpdaterRecreate(t *testing.T) {
	// No MaskedPaths or ReadonlyPaths, which the preset also refuses, so the
	// runtime is what this replay is refused on.
	const inspectBody = `{"Id":"abc123","Name":"/web",` +
		`"Config":{"Image":"nginx:1","Env":["DB_PASSWORD=hunter2"],"Labels":{"com.sockguard.owner":"arcane"}},` +
		`"HostConfig":{"NetworkMode":"bridge","Runtime":"runc","LogConfig":{"Type":"local","Config":{"max-size":"10m"}}}}`

	daemon := &presetCreateDaemon{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path := apipath.NormalizePath(r.URL.Path); {
		case r.Method == http.MethodGet && path == "/containers/abc123/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, inspectBody)
		// The owner policy resolves the image before it admits a create.
		case r.Method == http.MethodGet && path == "/images/nginx:1/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Id":"sha256:deadbeef","Config":{}}`)
		default:
			daemon.ServeHTTP(w, r)
		}
	})
	addr := newPresetChain(t, "preset-arcane-recreate", "arcane-with-management.yaml", handler, nil)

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
	if env, ok := inspect.Config["Env"].([]any); !ok || len(env) != 0 {
		t.Fatalf("inspect Env = %v, want it emptied by redaction", inspect.Config["Env"])
	}

	replay := maps.Clone(inspect.Config)
	replay["HostConfig"] = inspect.HostConfig
	body, err := json.Marshal(replay)
	if err != nil {
		t.Fatalf("encode create: %v", err)
	}
	status, out := presetChainPost(t, addr, "/v1.53/containers/create", string(body))
	if status != http.StatusForbidden || !strings.Contains(out, "runtime") {
		t.Errorf("create status = %d, body = %s, want 403 naming the runtime", status, strings.TrimSpace(out))
	}
	if got := daemon.created.Load(); got != 0 {
		t.Errorf("daemon creates = %d, want 0", got)
	}
}
