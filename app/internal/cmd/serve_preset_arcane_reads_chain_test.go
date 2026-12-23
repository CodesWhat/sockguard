package cmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestPresetChainArcaneReads pins what arcane-with-management returns, as
// shipped and with the standalone updates opt-in uncommented.
func TestPresetChainArcaneReads(t *testing.T) {
	t.Run("default", func(t *testing.T) { checkArcaneReads(t, nil, false) })
	t.Run("opt-in", func(t *testing.T) { checkArcaneReads(t, arcaneOptIn(t, arcaneOptInKeys...), true) })
}

func checkArcaneReads(t *testing.T, tweak func(*config.Config), optIn bool) {
	t.Helper()
	const (
		envValue    = "hunter2"
		hostPath    = "/srv/private/data"
		address     = "172.30.9.9"
		logEndpoint = "logs.internal:24224"
		foreign     = `{"Id":"f1","Names":["/other"],"Labels":{},"Mounts":[{"Type":"bind","Source":"/srv/private/data"}],"NetworkSettings":{"Networks":{"n":{"IPAddress":"172.30.9.9"}}}}`
		ownNetwork  = `{"Id":"ownnet","Name":"ownnet","Labels":{"com.sockguard.owner":"arcane"},` +
			`"Containers":{"f1":{"Name":"other","IPv4Address":"172.30.9.9/16"}}}`
	)
	filters := make(chan string, 8)
	daemon := &presetCreateDaemon{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch path := apipath.NormalizePath(r.URL.Path); path {
		case "/containers/f1/json":
			_, _ = io.WriteString(w, `{"Id":"f1","Config":{"Labels":{},"Env":["DB_PASSWORD=`+envValue+`"]},"Mounts":[{"Source":"`+hostPath+`"}]}`)
		case "/containers/own1/json":
			_, _ = io.WriteString(w, `{"Id":"own1","Config":{"Labels":{"com.sockguard.owner":"arcane"},"Env":["DB_PASSWORD=`+envValue+`"]},`+
				`"HostConfig":{"LogConfig":{"Type":"fluentd","Config":{"fluentd-address":"`+logEndpoint+`"}}},`+
				`"Mounts":[{"Source":"`+hostPath+`"}],"NetworkSettings":{"Networks":{"n":{"IPAddress":"`+address+`"}}}}`)
		case "/containers/json", "/volumes", "/networks":
			filters <- path + " " + r.URL.Query().Get("filters")
			if path == "/volumes" {
				_, _ = io.WriteString(w, `{"Volumes":[]}`)
				return
			}
			_, _ = io.WriteString(w, `[]`)
		case "/system/df":
			_, _ = io.WriteString(w, `{"Containers":[`+foreign+`],"Volumes":[{"Name":"v","Labels":{},"Mountpoint":"`+hostPath+`"}],`+
				`"Images":[{"Id":"sha256:1","Labels":{}}]}`)
		case "/networks/foreignnet":
			_, _ = io.WriteString(w, `{"Id":"foreignnet","Name":"foreignnet","Labels":{},"IPAM":{"Config":[{"Subnet":"`+address+`/16"}]}}`)
		case "/networks/ownnet":
			_, _ = io.WriteString(w, ownNetwork)
		case "/volumes/v":
			_, _ = io.WriteString(w, `{"Name":"v","Labels":{},"Mountpoint":"`+hostPath+`"}`)
		case "/images/app:1/json":
			_, _ = io.WriteString(w, `{"Id":"sha256:1","Config":{"Env":["DB_PASSWORD=`+envValue+`"]},"GraphDriver":{"Data":{"UpperDir":"`+hostPath+`"}}}`)
		case "/images/theirs:1/json":
			_, _ = io.WriteString(w, `{"Id":"sha256:2","Config":{"Labels":{"com.sockguard.owner":"other"}}}`)
		case "/images/app:1/history":
			_, _ = io.WriteString(w, `[{"CreatedBy":"ENV DB_PASSWORD=`+envValue+`"}]`)
		case "/info":
			_, _ = io.WriteString(w, `{"Swarm":{"NodeAddr":"`+address+`","RemoteManagers":[{"Addr":"`+address+`:2377"}],`+
				`"Cluster":{"DefaultAddrPool":["`+address+`/8"]}},"DefaultAddressPools":[{"Base":"`+address+`/16","Size":24}]}`)
		default:
			daemon.ServeHTTP(w, r)
		}
	})
	addr := newPresetChain(t, "preset-arcane-reads", "arcane-with-management.yaml", handler, tweak)

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get("http://" + addr + "/v1.51" + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	for _, path := range []string{
		"/containers/f1/json", "/containers/f1/stats", "/containers/f1/logs?stdout=1",
		"/containers/f1/top", "/networks/foreignnet", "/volumes/v", "/images/theirs:1/json",
	} {
		if status, body := get(path); status != http.StatusForbidden {
			t.Errorf("GET %s: status = %d, body = %s, want 403", path, status, body)
		}
	}

	for _, path := range []string{"/containers/json", "/volumes", "/networks"} {
		get(path)
		if got := <-filters; !strings.HasPrefix(got, path+" ") || !strings.Contains(got, "com.sockguard.owner=arcane") {
			t.Errorf("daemon got %q, want the owner filter on %s", got, path)
		}
	}

	for _, path := range []string{"/system/df", "/networks/ownnet"} {
		status, body := get(path)
		if status != http.StatusOK || strings.Contains(body, hostPath) || strings.Contains(body, address) {
			t.Errorf("GET %s: status = %d, body = %s, want 200 without unlabeled details", path, status, body)
		}
	}

	// The labeled container, images with no owner label and /info follow the
	// redaction settings. Log option endpoints stay redacted either way.
	for path, values := range map[string][]string{
		"/containers/own1/json": {envValue, hostPath, address},
		"/images/app:1/json":    {envValue, hostPath},
		"/images/app:1/history": {envValue},
		"/info":                 {`"NodeAddr":"` + address, address + ":2377", address + "/8", address + "/16"},
	} {
		status, body := get(path)
		if status != http.StatusOK || strings.Contains(body, logEndpoint) {
			t.Errorf("GET %s: status = %d, body = %s, want 200 without the log endpoint", path, status, body)
		}
		for _, value := range values {
			if strings.Contains(body, value) != optIn {
				t.Errorf("GET %s: body = %s, want %q present = %t", path, body, value, optIn)
			}
		}
	}
}

// TestPresetChainArcaneUnownedImagesOffBreaksUpdates is why the preset does not
// suggest ownership.allow_unowned_images: false. A pulled image carries no owner
// label, so Arcane could neither inspect nor re-pull it.
func TestPresetChainArcaneUnownedImagesOffBreaksUpdates(t *testing.T) {
	daemon := &presetCreateDaemon{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch path := apipath.NormalizePath(r.URL.Path); path {
		case "/images/app:1/json":
			_, _ = io.WriteString(w, `{"Id":"sha256:1","Config":{}}`)
		case "/images/create":
			_, _ = io.WriteString(w, `{"status":"Pull complete"}`)
		default:
			daemon.ServeHTTP(w, r)
		}
	})
	addr := newPresetChain(t, "preset-arcane-unowned", "arcane-with-management.yaml", handler, func(cfg *config.Config) {
		cfg.Ownership.AllowUnownedImages = false
	})

	resp, err := http.Get("http://" + addr + "/v1.51/images/app:1/json")
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("image inspect status = %d, want 403", resp.StatusCode)
	}
	if status, body := presetChainPost(t, addr, "/v1.51/images/create?fromImage=app&tag=1", ""); status != http.StatusForbidden {
		t.Errorf("re-pull status = %d, body = %s, want 403", status, body)
	}
}
