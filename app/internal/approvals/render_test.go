package approvals

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden rendering files")

func renderInput(path, rawQuery, body string) RenderInput {
	return RenderInput{
		Profile:   "ci",
		Listener:  "main",
		Upstream:  "0",
		Principal: "unix:1000;1000",
		Source:    "unix:1000",
		Rule:      3,
		Reason:    "containers need a human",
		Method:    http.MethodPost,
		Path:      path,
		RawQuery:  rawQuery,
		Header: http.Header{
			"Content-Type": {"application/json"},
			"User-Agent":   {"Docker-Client/27.0"},
			"X-Request-Id": {"abc"},
		},
		Body:  []byte(body),
		Gates: []string{"ownership", "request_body"},
	}
}

const dockerRunBody = `{
  "Image": "alpine:3.20",
  "Cmd": ["sh", "-c", "echo hi"],
  "Env": ["TOKEN_NAME=s3cret", "PLAIN"],
  "Labels": {"com.example.team": "ops"},
  "Tty": true,
  "OpenStdin": false,
  "HostConfig": {
    "Binds": ["/srv/data:/data:ro", "cache:/cache"],
    "NetworkMode": "bridge",
    "PortBindings": {"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]},
    "Memory": 536870912,
    "PidsLimit": 100,
    "Privileged": false
  }
}`

const composeBody = `{
  "Hostname": "web-1",
  "Image": "nginx:1.27",
  "Labels": {
    "com.docker.compose.project": "shop",
    "com.docker.compose.service": "web",
    "com.docker.compose.version": "2.29.0"
  },
  "ExposedPorts": {"80/tcp": {}},
  "HostConfig": {
    "NetworkMode": "shop_default",
    "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
    "Mounts": [{"Type": "volume", "Source": "shop_data", "Target": "/var/www", "ReadOnly": false}],
    "Memory": 268435456,
    "PidsLimit": 200
  },
  "NetworkingConfig": {"EndpointsConfig": {"shop_default": {"Aliases": ["web"]}}}
}`

const execBody = `{"AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": true, "User": "root", "Cmd": ["/bin/sh", "-c", "cat /etc/shadow"], "Env": ["DB_PASSWORD=hunter2"]}`

func TestRenderGolden(t *testing.T) {
	tests := []struct {
		name  string
		input RenderInput
	}{
		{"docker_run", renderInput("/v1.45/containers/create", "name=job", dockerRunBody)},
		{"compose_create", renderInput("/v1.45/containers/create", "name=shop-web-1&platform=linux%2Famd64", composeBody)},
		{"exec_create", renderInput("/v1.45/containers/abc123/exec", "", execBody)},
		{"image_pull", func() RenderInput {
			in := renderInput("/v1.45/images/create", "fromImage=alpine&tag=3.20", "")
			in.Header.Set("X-Registry-Auth", base64.StdEncoding.EncodeToString([]byte(`{"user":"e"}`)))
			return in
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(tt.input)
			if err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			file := filepath.Join("testdata", "render_"+tt.name+".golden")
			if *updateGolden {
				if err := os.WriteFile(file, got.Text, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("reading golden file (run with -update to create it): %v", err)
			}
			if !bytes.Equal(got.Text, want) {
				t.Fatalf("rendering differs from %s.\n--- got ---\n%s\n--- want ---\n%s", file, got.Text, want)
			}
		})
	}
}

func TestRenderHidesSecrets(t *testing.T) {
	in := renderInput("/v1.45/containers/create", "", dockerRunBody)
	in.Header.Set("X-Registry-Auth", "SECRETAUTH")
	in.Header.Set("X-Registry-Config", "SECRETCONFIG")
	got, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got.Text)
	for _, secret := range []string{"s3cret", "SECRETAUTH", "SECRETCONFIG"} {
		if strings.Contains(text, secret) {
			t.Errorf("rendering leaks %q", secret)
		}
	}
	for _, want := range []string{`"TOKEN_NAME=<hidden>"`, `"PLAIN"`, `"X-Registry-Auth"`, `"X-Registry-Config"`} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %s", want)
		}
	}
	// A command is shown in full: an exec approval that hides the argv
	// approves nothing.
	if !strings.Contains(text, `"echo hi"`) {
		t.Error("rendering hides the command")
	}
}

func TestRenderEnvRedactionIsCaseInsensitiveAndNested(t *testing.T) {
	got, err := Render(renderInput("/v1.45/containers/create", "", `{"env": ["A=1", "B="], "TaskTemplate": {"ContainerSpec": {"ENV": ["C=2"]}, "PluginSpec": {"Env": ["D=3"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	text := string(got.Text)
	for _, want := range []string{`"A=<hidden>"`, `"B=<hidden>"`, `"C=<hidden>"`, `"D=<hidden>"`} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks %s:\n%s", want, text)
		}
	}
	for _, leak := range []string{`"A=1"`, `"C=2"`, `"D=3"`} {
		if strings.Contains(text, leak) {
			t.Errorf("rendering leaks %s", leak)
		}
	}
}

func TestRenderPrivilegedWithHostBindShowsBothFlagsAndBothLeaves(t *testing.T) {
	body := `{"Image":"alpine","HostConfig":{"Privileged":true,"Binds":["/:/host"]}}`
	got, err := Render(renderInput("/v1.45/containers/create", "", body))
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]string{}
	for _, f := range got.Flags {
		codes[f.Code] = f.Detail
	}
	if codes[FlagPrivileged] != "true" {
		t.Errorf("flags = %v, want privileged", got.Flags)
	}
	if d := codes[FlagBindMount]; !strings.Contains(d, `"/"`) || !strings.Contains(d, `"/host"`) || !strings.Contains(d, `"rw"`) {
		t.Errorf("bind flag = %q", d)
	}
	text := string(got.Text)
	for _, want := range []string{"HostConfig.Privileged = true", `HostConfig.Binds[0] = "/:/host"`, `Image = "alpine"`} {
		if !strings.Contains(text, want) {
			t.Errorf("rendering lacks leaf %q:\n%s", want, text)
		}
	}
}

func TestContainerCreateFlags(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string // flag codes, in order
	}{
		{"empty", `{}`, []string{FlagMemoryUnlimited, FlagPidsUnlimited}},
		{"limits set", `{"HostConfig":{"Memory":1,"PidsLimit":5}}`, nil},
		{"pids -1 is unlimited", `{"HostConfig":{"Memory":1,"PidsLimit":-1}}`, []string{FlagPidsUnlimited}},
		{"cap add", `{"HostConfig":{"Memory":1,"PidsLimit":5,"CapAdd":["SYS_ADMIN"]}}`, []string{FlagCapAdd}},
		{"devices", `{"HostConfig":{"Memory":1,"PidsLimit":5,"Devices":[{"PathOnHost":"/dev/sda"}]}}`, []string{FlagDevices}},
		{"device requests", `{"HostConfig":{"Memory":1,"PidsLimit":5,"DeviceRequests":[{"Count":-1}]}}`, []string{FlagDeviceRequests}},
		{"every host namespace", `{"HostConfig":{"Memory":1,"PidsLimit":5,"NetworkMode":"host","PidMode":"host","IpcMode":"host","UTSMode":"host","UsernsMode":"host","CgroupnsMode":"host"}}`,
			[]string{FlagHostNetwork, FlagHostPID, FlagHostIPC, FlagHostUTS, FlagHostUserns, FlagHostCgroupns}},
		{"join another container", `{"HostConfig":{"Memory":1,"PidsLimit":5,"NetworkMode":"container:abc"}}`, []string{FlagContainerJoin}},
		{"security opt", `{"HostConfig":{"Memory":1,"PidsLimit":5,"SecurityOpt":["seccomp=unconfined"]}}`, []string{FlagSecurityOpt}},
		{"user", `{"User":"0","HostConfig":{"Memory":1,"PidsLimit":5}}`, []string{FlagUser}},
		{"published ports", `{"HostConfig":{"Memory":1,"PidsLimit":5,"PortBindings":{"80/tcp":[{"HostPort":"80"}]}}}`, []string{FlagPublishedPorts}},
		{"publish all", `{"HostConfig":{"Memory":1,"PidsLimit":5,"PublishAllPorts":true}}`, []string{FlagPublishedPorts}},
		{"runtime", `{"HostConfig":{"Memory":1,"PidsLimit":5,"Runtime":"nvidia"}}`, []string{FlagRuntime}},
		{"volumes from", `{"HostConfig":{"Memory":1,"PidsLimit":5,"VolumesFrom":["db:ro"]}}`, []string{FlagVolumesFrom}},
		{"named volume bind", `{"HostConfig":{"Memory":1,"PidsLimit":5,"Binds":["data:/data"]}}`, []string{FlagVolumeMount}},
		{"bind mount entry", `{"HostConfig":{"Memory":1,"PidsLimit":5,"Mounts":[{"Type":"bind","Source":"/etc","Target":"/e","ReadOnly":true}]}}`, []string{FlagBindMount}},
		{"tmpfs mount entry", `{"HostConfig":{"Memory":1,"PidsLimit":5,"Mounts":[{"Type":"tmpfs","Target":"/t"}]}}`, []string{FlagMount}},
		{"lowercase field names still flag", `{"hostconfig":{"memory":1,"pidslimit":5,"PRIVILEGED":true}}`, []string{FlagPrivileged}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(renderInput("/v1.45/containers/create", "", tt.body))
			if err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, f := range got.Flags {
				codes = append(codes, f.Code)
			}
			if strings.Join(codes, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("flags = %v, want %v", codes, tt.want)
			}
		})
	}
}

func TestBindFlagModes(t *testing.T) {
	tests := []struct {
		bind     string
		wantCode string
		wantMode string
	}{
		{"/srv:/data", FlagBindMount, `"rw"`},
		{"/srv:/data:ro", FlagBindMount, `"ro"`},
		{"/srv:/data:rw,z", FlagBindMount, `"rw,z"`},
		{"vol:/data:ro", FlagVolumeMount, `"ro"`},
		{"/just-a-path", FlagVolumeMount, ""},
		{"/home/user/.ssh:/root/.ssh", FlagBindMount, `"rw"`},
	}
	for _, tt := range tests {
		t.Run(tt.bind, func(t *testing.T) {
			code, detail := bindFlag(tt.bind)
			if code != tt.wantCode || !strings.HasSuffix(detail, tt.wantMode) || (tt.wantMode == "" && !strings.Contains(detail, "anonymous volume")) {
				t.Fatalf("bindFlag(%q) = %q, %q", tt.bind, code, detail)
			}
		})
	}
}

func TestExecCreateFlags(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"plain", `{"Cmd":["ls"]}`, nil},
		{"privileged root tty stdin", execBody, []string{FlagPrivileged, FlagUser, FlagTTY, FlagStdin}},
		{"user only", `{"User":"app","Cmd":["ls"]}`, []string{FlagUser}},
	}
	// execBody has no Privileged key, so add it for the full case.
	tests[1].body = strings.Replace(execBody, `"Tty": true`, `"Tty": true, "Privileged": true`, 1)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(renderInput("/v1.45/containers/abc/exec", "", tt.body))
			if err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, f := range got.Flags {
				codes = append(codes, f.Code)
			}
			if strings.Join(codes, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("flags = %v, want %v", codes, tt.want)
			}
		})
	}
}

func TestFlagsOnlyForRoutesTheyAreDefinedFor(t *testing.T) {
	body := `{"HostConfig":{"Privileged":true}}`
	tests := []struct {
		name   string
		method string
		path   string
	}{
		{"service create", http.MethodPost, "/v1.45/services/create"},
		{"libpod container create", http.MethodPost, "/v5.0.0/libpod/containers/create"},
		{"get on the create path", http.MethodGet, "/v1.45/containers/create"},
		{"no version prefix still matches create", http.MethodPost, "/containers/create"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := renderInput(tt.path, "", body)
			in.Method = tt.method
			got, err := Render(in)
			if err != nil {
				t.Fatal(err)
			}
			hasFlags := len(got.Flags) > 0
			want := tt.name == "no version prefix still matches create"
			if hasFlags != want {
				t.Fatalf("flags = %v", got.Flags)
			}
		})
	}
}

func TestRenderLeafListing(t *testing.T) {
	body := `{
		"s": "x", "n": 5, "f": 1.5, "t": true, "z": 0, "zf": 0.0, "nz": -0, "ze": 0e5, "tiny": 1e-999,
		"fa": false, "nl": null, "es": "", "ea": [], "eo": {},
		"arr": [1, [2, 0], {"k": "v", "e": ""}],
		"weird key": 1, "dot.key": 2, "": 3
	}`
	got, err := Render(renderInput("/v1.45/containers/create", "", body))
	if err != nil {
		t.Fatal(err)
	}
	listed := listedLeaves(t, got.Text)
	want := []string{
		`s = "x"`, `n = 5`, `f = 1.5`, `t = true`,
		`z = 0`, `zf = 0.0`, `nz = -0`, `ze = 0e5`, `tiny = 1e-999`,
		`fa = false`, `nl = null`, `es = ""`, `ea = []`, `eo = {}`,
		`arr[0] = 1`, `arr[1][0] = 2`, `arr[1][1] = 0`, `arr[2].k = "v"`, `arr[2].e = ""`,
		`["weird key"] = 1`, `["dot.key"] = 2`, `[""] = 3`,
	}
	if strings.Join(listed, "\n") != strings.Join(want, "\n") {
		t.Fatalf("leaves =\n%s\nwant\n%s", strings.Join(listed, "\n"), strings.Join(want, "\n"))
	}
	if got.Leaves != len(want) {
		t.Fatalf("Leaves = %d, want %d", got.Leaves, len(want))
	}
	// z, zf, nz, ze, fa, nl, es, ea, eo, arr[1][1], arr[2].e
	if got.ZeroLeaves != 11 {
		t.Fatalf("ZeroLeaves = %d, want 11", got.ZeroLeaves)
	}
	if !strings.Contains(string(got.Text), "leaves: 22 listed, 11 zero-valued\n") {
		t.Fatalf("counts line missing:\n%s", got.Text)
	}
}

// listedLeaves returns the "path = value" lines after the marker.
func listedLeaves(t *testing.T, text []byte) []string {
	t.Helper()
	_, after, ok := strings.Cut(string(text), "\n"+leavesMarker+"\n")
	if !ok {
		t.Fatalf("no leaf marker in:\n%s", text)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(after, "\n"), "\n") {
		if line == "" {
			continue
		}
		out = append(out, strings.TrimPrefix(line, "  "))
	}
	return out
}

func TestRenderEmptyBodyHasNoLeaves(t *testing.T) {
	got, err := Render(renderInput("/v1.45/images/create", "fromImage=alpine", ""))
	if err != nil {
		t.Fatal(err)
	}
	if got.Leaves != 0 || got.ZeroLeaves != 0 || !strings.Contains(string(got.Text), "body: none\n") {
		t.Fatalf("rendering = %+v\n%s", got, got.Text)
	}
}

func TestRenderRefusals(t *testing.T) {
	manyLeaves := func(n int) string {
		var b strings.Builder
		b.WriteString("{")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"k%d":1`, i)
		}
		b.WriteString("}")
		return b.String()
	}
	deep := strings.Repeat("[", maxRenderDepth+2) + "1" + strings.Repeat("]", maxRenderDepth+2)

	tests := []struct {
		name   string
		mutate func(*RenderInput)
		reason string
	}{
		{"257 leaves", func(in *RenderInput) { in.Body = []byte(manyLeaves(MaxRenderLeaves + 1)) }, ReasonTooManyLeaves},
		{"over 32 KiB", func(in *RenderInput) {
			// 100 values of 400 bytes each is under every other cap.
			var b strings.Builder
			b.WriteString("{")
			for i := 0; i < 100; i++ {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, `"k%d":"%s"`, i, strings.Repeat("a", 400))
			}
			b.WriteString("}")
			in.Body = []byte(b.String())
		}, ReasonTooLarge},
		{"oversize value", func(in *RenderInput) {
			in.Body = []byte(`{"Image":"` + strings.Repeat("a", MaxRenderValueBytes+1) + `"}`)
		}, ReasonValueTooLong},
		{"value that is oversize only once escaped", func(in *RenderInput) {
			in.Body = []byte(`{"Image":"` + strings.Repeat(`\u00e9`, 200) + `"}`) // 200 chars, 1200 escaped bytes
		}, ReasonValueTooLong},
		{"oversize path", func(in *RenderInput) {
			in.Body = []byte(`{"` + strings.Repeat("a", MaxRenderPathBytes+1) + `":1}`)
		}, ReasonPathTooLong},
		{"path that is oversize only once escaped", func(in *RenderInput) {
			in.Body = []byte(`{"` + strings.Repeat("é", 100) + `":1}`)
		}, ReasonPathTooLong},
		{"duplicate key", func(in *RenderInput) { in.Body = []byte(`{"Image":"a","Image":"b"}`) }, ReasonDuplicateKey},
		{"case variant duplicate key", func(in *RenderInput) { in.Body = []byte(`{"Image":"a","image":"b"}`) }, ReasonDuplicateKey},
		{"unicode fold duplicate key", func(in *RenderInput) { in.Body = []byte(`{"k":1,"\u212a":2}`) }, ReasonDuplicateKey},
		{"nested duplicate key", func(in *RenderInput) { in.Body = []byte(`{"a":{"B":1,"b":2}}`) }, ReasonDuplicateKey},
		{"duplicate key in array element", func(in *RenderInput) { in.Body = []byte(`{"a":[{"x":1,"X":1}]}`) }, ReasonDuplicateKey},
		{"too deep", func(in *RenderInput) { in.Body = []byte(deep) }, ReasonTooDeep},
		{"not json", func(in *RenderInput) { in.Body = []byte(`{"a":`) }, ReasonInvalidJSON},
		{"whitespace only", func(in *RenderInput) { in.Body = []byte("  \n") }, ReasonInvalidJSON},
		{"trailing data", func(in *RenderInput) { in.Body = []byte(`{"a":1} {"b":2}`) }, ReasonInvalidJSON},
		{"trailing garbage", func(in *RenderInput) { in.Body = []byte(`{"a":1}x`) }, ReasonInvalidJSON},
		{"body over 1 MiB", func(in *RenderInput) { in.Body = bytes.Repeat([]byte(" "), maxRenderBodyBytes+1) }, ReasonBodyTooLarge},
		{"bad query escape in a value", func(in *RenderInput) { in.RawQuery = "a=%zz" }, ReasonInvalidQuery},
		{"bad query escape in a key", func(in *RenderInput) { in.RawQuery = "%zz=1" }, ReasonInvalidQuery},
		{"unescaped semicolon in a query", func(in *RenderInput) { in.RawQuery = "name=job;extra=value" }, ReasonInvalidQuery},
		{"257 query pairs", func(in *RenderInput) {
			parts := make([]string, MaxRenderLeaves+1)
			for i := range parts {
				parts[i] = fmt.Sprintf("k%d=v", i)
			}
			in.RawQuery = strings.Join(parts, "&")
		}, ReasonTooManyLeaves},
		{"query value over the cap", func(in *RenderInput) { in.RawQuery = "a=" + strings.Repeat("b", MaxRenderValueBytes+1) }, ReasonValueTooLong},
		{"profile over the cap", func(in *RenderInput) { in.Profile = strings.Repeat("p", MaxRenderValueBytes+1) }, ReasonValueTooLong},
		{"header name over the cap", func(in *RenderInput) { in.Header.Set("X-"+strings.Repeat("a", MaxRenderPathBytes), "1") }, ReasonValueTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := renderInput("/v1.45/containers/create", "", `{"Image":"alpine"}`)
			tt.mutate(&in)
			got, err := Render(in)
			if !errors.Is(err, ErrNotRenderable) {
				t.Fatalf("Render() error = %v, want ErrNotRenderable", err)
			}
			var re *RenderError
			if !errors.As(err, &re) || re.Reason != tt.reason {
				t.Fatalf("Render() error = %v, want reason %s", err, tt.reason)
			}
			if got.Text != nil {
				t.Fatal("a refused rendering returned text")
			}
		})
	}
}

func TestRenderAtTheBounds(t *testing.T) {
	var leaves strings.Builder
	leaves.WriteString("{")
	for i := 0; i < MaxRenderLeaves; i++ {
		if i > 0 {
			leaves.WriteString(",")
		}
		fmt.Fprintf(&leaves, `"k%d":1`, i)
	}
	leaves.WriteString("}")

	tests := []struct {
		name string
		body string
	}{
		{"256 leaves", leaves.String()},
		{"512 byte value", `{"Image":"` + strings.Repeat("a", MaxRenderValueBytes) + `"}`},
		{"256 byte path", `{"` + strings.Repeat("a", MaxRenderPathBytes) + `":1}`},
		{"depth at the limit", strings.Repeat("[", maxRenderDepth) + "1" + strings.Repeat("]", maxRenderDepth)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(renderInput("/v1.45/containers/create", "", tt.body))
			if err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			if len(got.Text) > MaxRenderBytes {
				t.Fatalf("rendering is %d bytes", len(got.Text))
			}
		})
	}
}

func TestRenderEscapesHostileText(t *testing.T) {
	hostile := []struct {
		name string
		raw  string
	}{
		{"ANSI clear screen", "\x1b[2J\x1b[H"},
		{"bidi override", "safe\u202egnp.exe"},
		{"bidi isolate", "\u2066x\u2069"},
		{"newline forging a leaf line", "a\n  Privileged = true"},
		{"newline forging the marker", "a\n" + leavesMarker + "\n"},
		{"carriage return", "a\rb"},
		{"nul", "a\x00b"},
		{"line separator", "a\u2028b"},
		{"zero width", "a\u200bb"},
		{"look-alike", "p\u0430ypal"}, // Cyrillic a
		{"quote and backslash", `a"b\c`},
		{"invalid utf8", "a\xffb"},
	}
	for _, tt := range hostile {
		t.Run(tt.name, func(t *testing.T) {
			// Marshal the hostile text into the body, and percent-encode it
			// into the query, the way a client could send it.
			quoted, err := json.Marshal(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"Image":` + string(quoted) + `,"Labels":{` + string(quoted) + `:"v"}}`
			in := renderInput("/v1.45/containers/create", "x="+percentEncode(tt.raw), body)
			in.Profile = tt.raw
			in.Reason = tt.raw
			in.Header.Set("X-Hostile", "v")
			got, err := Render(in)
			if err != nil {
				t.Fatal(err)
			}
			assertSafeText(t, got.Text)
			// The forged lines never become real ones.
			if n := strings.Count(string(got.Text), "\n"+leavesMarker+"\n"); n != 1 {
				t.Fatalf("leaf marker appears %d times:\n%s", n, got.Text)
			}
			for _, line := range listedLeaves(t, got.Text) {
				if strings.HasPrefix(line, "Privileged") {
					t.Fatalf("a forged leaf line appeared: %q", line)
				}
			}
		})
	}
}

// percentEncode escapes every byte of s, the way a client could.
func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// assertSafeText fails unless every byte is printable ASCII or a newline.
func assertSafeText(t *testing.T, text []byte) {
	t.Helper()
	for i, c := range text {
		if c == '\n' || (c >= 0x20 && c <= 0x7e) {
			continue
		}
		t.Fatalf("byte %#x at offset %d is not printable ASCII:\n%q", c, i, text)
	}
}

func TestRenderDigestChangesWithAnyLeaf(t *testing.T) {
	base := `{"Image":"alpine","Cmd":["ls","-l"],"HostConfig":{"Binds":["/a:/b"],"Memory":5}}`
	baseline, err := Render(renderInput("/v1.45/containers/create", "name=x", base))
	if err != nil {
		t.Fatal(err)
	}
	if baseline.Digest() != RenderDigest(baseline.Text) {
		t.Fatal("Digest() and RenderDigest disagree")
	}

	variants := map[string]string{
		"string leaf":   `{"Image":"alpinf","Cmd":["ls","-l"],"HostConfig":{"Binds":["/a:/b"],"Memory":5}}`,
		"array element": `{"Image":"alpine","Cmd":["ls","-a"],"HostConfig":{"Binds":["/a:/b"],"Memory":5}}`,
		"number":        `{"Image":"alpine","Cmd":["ls","-l"],"HostConfig":{"Binds":["/a:/b"],"Memory":6}}`,
		"bind source":   `{"Image":"alpine","Cmd":["ls","-l"],"HostConfig":{"Binds":["/c:/b"],"Memory":5}}`,
		"added leaf":    `{"Image":"alpine","Cmd":["ls","-l"],"Tty":true,"HostConfig":{"Binds":["/a:/b"],"Memory":5}}`,
		"removed leaf":  `{"Image":"alpine","Cmd":["ls","-l"],"HostConfig":{"Memory":5}}`,
		"reordered key": `{"Cmd":["ls","-l"],"Image":"alpine","HostConfig":{"Binds":["/a:/b"],"Memory":5}}`,
	}
	for name, body := range variants {
		t.Run(name, func(t *testing.T) {
			got, err := Render(renderInput("/v1.45/containers/create", "name=x", body))
			if err != nil {
				t.Fatal(err)
			}
			if got.Digest() == baseline.Digest() {
				t.Fatal("the digest did not change")
			}
		})
	}

	for name, mutate := range map[string]func(*RenderInput){
		"query":     func(in *RenderInput) { in.RawQuery = "name=y" },
		"profile":   func(in *RenderInput) { in.Profile = "other" },
		"upstream":  func(in *RenderInput) { in.Upstream = "1" },
		"principal": func(in *RenderInput) { in.Principal = "unix:0;0" },
		"rule":      func(in *RenderInput) { in.Rule = 4 },
		"path":      func(in *RenderInput) { in.Path = "/v1.46/containers/create" },
		"header":    func(in *RenderInput) { in.Header.Set("X-Extra", "1") },
		"gates":     func(in *RenderInput) { in.Gates = nil },
	} {
		t.Run("envelope "+name, func(t *testing.T) {
			in := renderInput("/v1.45/containers/create", "name=x", base)
			mutate(&in)
			got, err := Render(in)
			if err != nil {
				t.Fatal(err)
			}
			if got.Digest() == baseline.Digest() {
				t.Fatal("the digest did not change")
			}
		})
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	in := renderInput("/v1.45/containers/create", "a=1&b=2", dockerRunBody)
	first, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		got, err := Render(in)
		if err != nil || !bytes.Equal(got.Text, first.Text) {
			t.Fatalf("run %d differs (err %v)", i, err)
		}
	}
}

func TestRenderRawPathShownOnlyWhenItDiffers(t *testing.T) {
	in := renderInput("/v1.45/containers/create", "", "")
	in.RawPath = in.Path
	got, _ := Render(in)
	if strings.Contains(string(got.Text), "raw_path") {
		t.Fatal("raw_path shown for an identical path")
	}
	in.RawPath = "/v1.45//containers/%63reate"
	got, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got.Text), `raw_path: "/v1.45//containers/%63reate"`) {
		t.Fatalf("raw_path missing:\n%s", got.Text)
	}
}

func TestRenderHeaderListing(t *testing.T) {
	in := renderInput("/v1.45/images/create", "", "")
	in.Header = http.Header{
		"Content-Type":    {"application/json"},
		"User-Agent":      {"x"},
		"X-Request-Id":    {"1"},
		"Traceparent":     {"00-a-b-01"},
		"X-Registry-Auth": {"SECRET"},
		"authorization":   {"Bearer SECRET"},
		"X-Custom":        {"1", "2"},
	}
	got, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got.Text)
	want := "headers beyond the standard ones (names only, values are not shown):\n  \"Authorization\"\n  \"X-Custom\"\n  \"X-Registry-Auth\"\n"
	if !strings.Contains(text, want) {
		t.Fatalf("header listing wrong:\n%s", text)
	}
	if strings.Contains(text, "SECRET") {
		t.Fatal("a header value leaked")
	}
}

func TestSummaryDropsEveryLeafValue(t *testing.T) {
	got, err := Render(renderInput("/v1.45/containers/create", "", dockerRunBody))
	if err != nil {
		t.Fatal(err)
	}
	sum := Summary(got.Text)
	if sum == nil {
		t.Fatal("Summary() = nil")
	}
	s := string(sum)
	for _, leak := range []string{"alpine:3.20", "echo hi", "Labels", leavesMarker} {
		if strings.Contains(s, leak) {
			t.Errorf("summary contains %q", leak)
		}
	}
	for _, want := range []string{`profile: "ci"`, "flags:", "bind_mount", "leaves: "} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q:\n%s", want, s)
		}
	}
	if !bytes.HasPrefix(got.Text, sum) {
		t.Fatal("summary is not a prefix of the rendering")
	}
}

func TestSummaryOfUnrecognizedTextIsEmpty(t *testing.T) {
	for _, text := range [][]byte{nil, []byte("hello"), []byte("--- leaves ---\nx"), []byte("a" + leavesMarker)} {
		if got := Summary(text); got != nil {
			t.Errorf("Summary(%q) = %q, want nil", text, got)
		}
	}
}

func TestRenderErrorMessage(t *testing.T) {
	_, err := Render(renderInput("/p", "", `{"a":1,"A":2}`))
	if err == nil || !strings.Contains(err.Error(), ReasonDuplicateKey) || !errors.Is(err, ErrNotRenderable) {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), `"a"`) {
		t.Fatal("the error carries request bytes")
	}
}

func TestFoldKeyMatchesEqualFold(t *testing.T) {
	keys := []string{"k", "K", "\u212a", "ss", "SS", "\u00df", "\u1e9e", "\u03c3", "\u03c2", "\u03a3", "a", "b", "", "é", "É"}
	for _, a := range keys {
		for _, b := range keys {
			if got, want := foldKey(a) == foldKey(b), strings.EqualFold(a, b); got != want {
				t.Errorf("foldKey(%q) == foldKey(%q) is %v, EqualFold is %v", a, b, got, want)
			}
		}
	}
}

func TestNumberIsZero(t *testing.T) {
	tests := map[string]bool{
		"0": true, "-0": true, "0.0": true, "0.000": true, "0e5": true, "0E-3": true,
		"1": false, "-1": false, "0.1": false, "10": false, "1e-999": false, "0.0001": false, "5e0": false,
	}
	for lit, want := range tests {
		if got := numberIsZero(lit); got != want {
			t.Errorf("numberIsZero(%q) = %v, want %v", lit, got, want)
		}
	}
}

func TestRouteKind(t *testing.T) {
	tests := map[string]string{
		"/containers/create":                  containerCreateRoute,
		"/v1.45/containers/create":            containerCreateRoute,
		"/v1.45/containers/abc/exec":          execCreateRoute,
		"/containers/abc/exec":                execCreateRoute,
		"/v1.45/containers/abc/start":         "",
		"/v1.45/containers/create/extra":      "",
		"/v1.45/exec/abc/start":               "",
		"/libpod/containers/create":           libpodContainerCreateRoute,
		"/v5.0.0/libpod/containers/create":    libpodContainerCreateRoute,
		"/versions/containers/create":         "",
		"/v1.45/containers/abc/exec/trailing": "",
		"/containers/app/web/exec":            execCreateRoute,
		"/v1.45/containers/a/b/c/exec":        execCreateRoute,
		"/libpod/containers/abc/exec":         execCreateRoute,
		"/v5.0.0/libpod/containers/abc/exec":  execCreateRoute,
		"/libpod/containers/a/b/exec":         "",
	}
	for path, want := range tests {
		if got := routeKind(path); got != want {
			t.Errorf("routeKind(%q) = %q, want %q", path, got, want)
		}
	}
}

func FuzzRenderRequest(f *testing.F) {
	for _, body := range []string{
		"", "{}", "[]", "null", dockerRunBody, composeBody, execBody,
		`{"a":1,"A":2}`, `{"Env":["A=1"]}`, `{"k":"\u202e\u001b[2J"}`, `{"a":[[[[[1]]]]]}`,
		`{"HostConfig":{"Privileged":true,"Binds":["/:/h"]}}`, "\xff\xfe", `{"a":1e999999}`,
		"udp://evil.example:12201/@", "https://user:12/pw@logs.example", "tcp://u@h:1/p?q==#f",
	} {
		f.Add([]byte(body), "/v1.45/containers/create", "a=1&b=%zz", "X-Registry-Auth")
	}
	f.Add([]byte(execBody), "/containers/x/exec", "", "X-Y")
	f.Add([]byte(""), "/images/create", "fromImage=a%00b", "")

	f.Fuzz(func(t *testing.T, body []byte, path, rawQuery, header string) {
		assertLogHostShown(t, body)
		in := renderInput(path, rawQuery, "")
		in.Body = body
		in.RawPath = path + "/"
		if header != "" {
			in.Header.Set(header, "v")
		}
		got, err := Render(in)
		if err != nil {
			var re *RenderError
			if !errors.Is(err, ErrNotRenderable) || !errors.As(err, &re) || got.Text != nil {
				t.Fatalf("refusal is not a clean *RenderError: %v", err)
			}
			return
		}
		if len(got.Text) > MaxRenderBytes {
			t.Fatalf("rendering is %d bytes, over the %d cap", len(got.Text), MaxRenderBytes)
		}
		assertSafeText(t, got.Text)
		if got.Leaves > MaxRenderLeaves {
			t.Fatalf("%d leaves listed", got.Leaves)
		}
		if n := bytes.Count(got.Text, []byte("\n"+leavesMarker+"\n")); n != 1 {
			t.Fatalf("leaf marker appears %d times", n)
		}
		if listed := listedLeavesFuzz(got.Text); len(listed) != got.Leaves {
			t.Fatalf("listed %d leaves, counted %d", len(listed), got.Leaves)
		}
		if Summary(got.Text) == nil {
			t.Fatal("Summary() lost a valid rendering")
		}
		again, err := Render(in)
		if err != nil || !bytes.Equal(again.Text, got.Text) {
			t.Fatalf("rendering is not deterministic (err %v)", err)
		}
		if got.Digest() != RenderDigest(got.Text) {
			t.Fatal("Digest() and RenderDigest disagree")
		}
		// The summary tier is the leaf-free prefix of the rendering.
		sum := Summary(got.Text)
		if !bytes.HasPrefix(got.Text, sum) || hasLeafDelimiterLine(sum) || len(sum) >= len(got.Text) {
			t.Fatalf("summary is not the leaf-free prefix of the rendering:\n%q", sum)
		}
		assertEnvelopeGrammar(t, got.Text)
		// Only the size of the body is in the envelope, so a body one byte
		// longer must move the digest.
		if len(body) < 1024 {
			alt := in
			alt.Body = append(append([]byte(nil), body...), ' ')
			if r2, err := Render(alt); err == nil && r2.Digest() == got.Digest() {
				t.Fatal("a body one byte longer rendered to the same digest")
			}
		}
	})
}

// assertLogHostShown reads the fuzzed bytes as a log address: a request that
// renders shows the host of any address that parses.
func assertLogHostShown(t *testing.T, address []byte) {
	t.Helper()
	if !utf8.Valid(address) || len(address) > 128 {
		return
	}
	u, err := url.Parse(string(address))
	if err != nil || u.Host == "" {
		return
	}
	_, rest, _ := strings.Cut(string(address), "://")
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	rest = rest[strings.LastIndex(rest, "@")+1:]
	text, err := renderLogOption(t, "syslog-address", string(address))
	if err != nil {
		return
	}
	shown := func(host string) bool {
		q := strconv.QuoteToASCII(host)
		return strings.Contains(text, q[1:len(q)-1])
	}
	if !shown(u.Host) && !shown(rest) {
		t.Fatalf("%q: the rendering hides the host:\n%s", address, text)
	}
}

// envelopePrefixes are the only shapes a line before the leaf marker may take.
// A forged line would need a raw newline in a quoted value, and every value is
// escaped to ASCII, so none can appear.
var envelopePrefixes = []string{
	"sockguard approval request", "profile: ", "listener: ", "upstream: ", "principal: ", "source: ",
	"rule: ", "method: ", "path: ", "exec container (pinned id): ", "raw_path: ", "query:", "  ",
	"headers: none", "headers beyond the standard ones", "gates after approval: ", "warning: ownership runs",
	"body: ", "flags:", "flags: none", "leaves: ",
}

func assertEnvelopeGrammar(t *testing.T, text []byte) {
	t.Helper()
	head, _, ok := strings.Cut(string(text), "\n"+leavesMarker+"\n")
	if !ok {
		t.Fatalf("no leaf marker:\n%q", text)
	}
	for _, line := range strings.Split(strings.TrimSuffix(head, "\n"), "\n") {
		matched := false
		for _, p := range envelopePrefixes {
			if strings.HasPrefix(line, p) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("envelope line %q is not in the grammar:\n%q", line, text)
		}
	}
}

// hasLeafDelimiterLine reports whether text holds the leaf delimiter as a
// whole line, which is different from a quoted field that merely contains it.
func hasLeafDelimiterLine(text []byte) bool {
	for _, line := range bytes.Split(text, []byte("\n")) {
		if string(line) == leavesMarker {
			return true
		}
	}
	return false
}

// FuzzRenderEnvelope fuzzes every envelope string of a RenderInput, which
// FuzzRenderRequest leaves fixed. The invariants: printable ASCII output,
// exactly one leaf marker, only grammar lines before it, no header value, a
// deterministic result, and a refusal that is always a clean *RenderError.
func FuzzRenderEnvelope(f *testing.F) {
	f.Add("ci", "main", "0", "unix:1000", "unix:1000", "reason", "POST", "/containers/create", "/containers/create", "abc", "ownership", "X-Y")
	f.Add("", "", "", "", "", "", "", "", "", "", "", "")
	f.Add("p\n--- leaves ---\nforged", "l\r\x1b[2J", "\u202e", "\x00", "\xff", "r\nrule: 9", "M\n", "/a\n--- leaves ---", "/b\n", "id\n", "g\nflags:", "X\nY")

	f.Fuzz(func(t *testing.T, profile, listener, upstream, principal, source, reason, method, path, rawPath, execID, gate, header string) {
		in := RenderInput{
			Profile: profile, Listener: listener, Upstream: upstream, Principal: principal, Source: source,
			Rule: 1, Reason: reason, Method: method, Path: path, RawPath: rawPath, ExecContainerID: execID,
			Gates: []string{gate},
		}
		if header != "" {
			in.Header = http.Header{header: {"secret-value"}}
		}
		got, err := Render(in)
		if err != nil {
			var re *RenderError
			if !errors.Is(err, ErrNotRenderable) || !errors.As(err, &re) || got.Text != nil {
				t.Fatalf("refusal is not a clean *RenderError: %v", err)
			}
			return
		}
		assertSafeText(t, got.Text)
		if n := bytes.Count(got.Text, []byte("\n"+leavesMarker+"\n")); n != 1 {
			t.Fatalf("leaf marker appears %d times:\n%q", n, got.Text)
		}
		assertEnvelopeGrammar(t, got.Text)
		// A header value never reaches the rendering: swapping every value
		// must leave the output byte-identical.
		alt := in
		alt.Header = in.Header.Clone()
		for name := range alt.Header {
			alt.Header[name] = []string{"different-header-value"}
		}
		if other, err := Render(alt); err != nil || !bytes.Equal(other.Text, got.Text) {
			t.Fatalf("header values changed the rendering (err %v)", err)
		}
		again, err := Render(in)
		if err != nil || !bytes.Equal(again.Text, got.Text) {
			t.Fatalf("rendering is not deterministic (err %v)", err)
		}
	})
}

func listedLeavesFuzz(text []byte) []string {
	_, after, _ := strings.Cut(string(text), "\n"+leavesMarker+"\n")
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(after, "\n"), "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func renderText(t *testing.T, path, body string) (Rendering, string) {
	t.Helper()
	got, err := Render(renderInput(path, "", body))
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	return got, string(got.Text)
}

func hasFlag(flags []Flag, code string) bool {
	for _, f := range flags {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestRenderEmptyMaskedAndReadonlyPathsAreShownAndFlagged(t *testing.T) {
	for _, field := range []string{"MaskedPaths", "ReadonlyPaths"} {
		t.Run(field, func(t *testing.T) {
			got, text := renderText(t, "/v1.45/containers/create", `{"Image":"a","HostConfig":{"`+field+`":[]}}`)
			if !strings.Contains(text, "HostConfig."+field+" = []\n") {
				t.Fatalf("the empty list is not listed:\n%s", text)
			}
			if !hasFlag(got.Flags, FlagClearsPaths) {
				t.Fatalf("flags = %v", got.Flags)
			}
			want := Flag{Code: FlagClearsPaths, Detail: "an explicit empty " + field + " clears that field's defaults"}
			if !slices.Contains(got.Flags, want) {
				t.Fatalf("flags = %v, want %v", got.Flags, want)
			}
		})
	}
}

func TestRenderFlagsSystemPathListsThePolicyRefuses(t *testing.T) {
	const masked = `"/proc/asound","/proc/acpi","/proc/kcore","/proc/keys","/proc/latency_stats",` +
		`"/proc/timer_list","/proc/timer_stats","/proc/sched_debug","/proc/scsi","/sys/firmware"`
	const readonly = `"/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"`
	for name, tc := range map[string]struct{ host, want string }{
		"default lists":      {`"MaskedPaths":[` + masked + `],"ReadonlyPaths":[` + readonly + `]`, ""},
		"extra readonly":     {`"ReadonlyPaths":["/",` + readonly + `]`, `ReadonlyPaths has an entry that isn't a Docker default: "/"`},
		"null lists":         {`"MaskedPaths":null,"ReadonlyPaths":null`, ""},
		"masked dropped":     {`"MaskedPaths":["/proc/kcore"]`, "MaskedPaths is missing the default path /proc/asound"},
		"readonly dropped":   {`"ReadonlyPaths":["/proc/sys"]`, "ReadonlyPaths is missing the default path /proc/bus"},
		"custom masked path": {`"MaskedPaths":["/dev",` + masked + `]`, `MaskedPaths has an entry that isn't a Docker default: "/dev"`},
		"null masked entry":  {`"MaskedPaths":[null,` + masked + `]`, `MaskedPaths has an entry that isn't a Docker default: ""`},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := renderText(t, "/v1.45/containers/create", `{"HostConfig":{`+tc.host+`}}`)
			var details []string
			for _, f := range got.Flags {
				if f.Code == FlagClearsPaths {
					details = append(details, f.Detail)
				}
			}
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			if !slices.Equal(details, want) {
				t.Fatalf("details = %q, want %q", details, want)
			}
		})
	}
}

func TestRenderEmptyObjectEntriesKeepTheirKeys(t *testing.T) {
	got, text := renderText(t, "/v1.45/containers/create",
		`{"Volumes":{"/data":{},"/srv/host:/mnt":{}},"ExposedPorts":{"80/tcp":{}}}`)
	for _, want := range []string{`Volumes["/data"] = {}`, `Volumes["/srv/host:/mnt"] = {}`, `ExposedPorts["80/tcp"] = {}`} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("rendering lacks %s:\n%s", want, text)
		}
	}
	var binds, anon int
	for _, f := range got.Flags {
		switch {
		case f.Code == FlagBindMount && strings.Contains(f.Detail, `"/srv/host"`):
			binds++
		case f.Code == FlagVolumeMount && strings.Contains(f.Detail, "anonymous volume at \"/data\""):
			anon++
		}
	}
	if binds != 1 || anon != 1 {
		t.Fatalf("flags = %v", got.Flags)
	}
}

func TestRenderEnvRedactionFollowsShapeNotName(t *testing.T) {
	_, text := renderText(t, "/libpod/containers/create",
		`{"env":{"DB_PASSWORD":"hunter2","EMPTY":""},"labels":{"Env":"visible","team":"ops"}}`)
	for _, leak := range []string{"hunter2"} {
		if strings.Contains(text, leak) {
			t.Fatalf("rendering leaks %s:\n%s", leak, text)
		}
	}
	for _, want := range []string{`env.DB_PASSWORD = "<hidden>"`, `env.EMPTY = "<hidden>"`, `labels.Env = "visible"`, `labels.team = "ops"`} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("rendering lacks %s:\n%s", want, text)
		}
	}
}

func TestRenderEnvMapRedactsStringsBesideNull(t *testing.T) {
	_, text := renderText(t, "/libpod/containers/create", `{"env":{"SETTING":"fixture-private-value","EMPTY":null}}`)
	if strings.Contains(text, "fixture-private-value") || !strings.Contains(text, `env.SETTING = "<hidden>"`) {
		t.Fatal("rendering exposes an environment value next to a null entry")
	}
	if !strings.Contains(text, `env.EMPTY = null`) {
		t.Fatal("rendering omitted the explicit null entry")
	}
}

// A network or any other map entry named env is ordinary data. Hiding it would
// hide the Aliases, IPAM settings and the rest of what the operator approves.
func TestRenderEnvNamedKeysElsewhereAreShown(t *testing.T) {
	for _, name := range []string{"env", "Env", "ENV"} {
		t.Run("docker "+name, func(t *testing.T) {
			_, text := renderText(t, "/v1.45/containers/create",
				`{"Image":"a","Env":["K=v"],"NetworkingConfig":{"EndpointsConfig":{"`+name+`":{"Aliases":["db"],"IPAMConfig":{"IPv4Address":"10.0.0.5"}}}}}`)
			for _, want := range []string{`Env[0] = "K=<hidden>"`, `Aliases[0] = "db"`, `IPv4Address = "10.0.0.5"`} {
				if !strings.Contains(text, want) {
					t.Errorf("rendering lacks %s:\n%s", want, text)
				}
			}
			if strings.Count(text, "<hidden>") != 1 {
				t.Errorf("rendering hid more than the Env list:\n%s", text)
			}
		})
		t.Run("libpod "+name, func(t *testing.T) {
			_, text := renderText(t, "/libpod/containers/create",
				`{"env":{"SECRET":"hunter2"},"networks":{"`+name+`":{"aliases":["db"],"static_ips":["10.0.0.5"]}}}`)
			if strings.Contains(text, "hunter2") {
				t.Errorf("rendering leaks the env value:\n%s", text)
			}
			for _, want := range []string{`env.SECRET = "<hidden>"`, `"db"`, `"10.0.0.5"`} {
				if !strings.Contains(text, want) {
					t.Errorf("rendering lacks %s:\n%s", want, text)
				}
			}
		})
	}
}

func TestRenderEnvMapRedactsStringsWithMixedTypes(t *testing.T) {
	for _, tt := range []struct {
		path string
		body string
	}{
		{"/libpod/containers/create", `{"env":{"A":"fixture-private-value","B":3,"C":{"nested":"fixture-private-value"}}}`},
		{"/services/create", `{"TaskTemplate":{"ContainerSpec":{"Env":{"A":"fixture-private-value","B":3}}}}`},
	} {
		t.Run(tt.path, func(t *testing.T) {
			_, text := renderText(t, tt.path, tt.body)
			if strings.Contains(text, "fixture-private-value") || !strings.Contains(text, `A = "<hidden>"`) {
				t.Fatal("rendering exposes an environment value in a mixed-type map")
			}
			if !strings.Contains(text, "B = 3\n") {
				t.Fatal("rendering omitted the numeric entry")
			}
		})
	}
}

func TestRenderListsEveryArgvPositionAndExplicitZero(t *testing.T) {
	_, text := renderText(t, "/v1.45/containers/create",
		`{"Entrypoint":[""],"Cmd":["a","","b"],"HostConfig":{"PidsLimit":0,"Memory":0}}`)
	for _, want := range []string{`Entrypoint[0] = ""`, `Cmd[0] = "a"`, `Cmd[1] = ""`, `Cmd[2] = "b"`, `HostConfig.PidsLimit = 0`, `HostConfig.Memory = 0`} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("rendering lacks %s:\n%s", want, text)
		}
	}
	_, text = renderText(t, "/v1.45/containers/abc/update", `{"PidsLimit":0}`)
	if !strings.Contains(text, "PidsLimit = 0\n") {
		t.Fatalf("an explicit zero on update is not shown:\n%s", text)
	}
}

func TestRenderRefusesInvalidUTF8(t *testing.T) {
	_, err := Render(renderInput("/v1.45/containers/create", "", "{\"Image\":\"a\xffb\"}"))
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonInvalidUTF8 {
		t.Fatalf("err = %v, want %s", err, ReasonInvalidUTF8)
	}
}

func TestRenderExecRoutesGetExecFlags(t *testing.T) {
	for _, path := range []string{"/v1.45/containers/app/web/exec", "/libpod/containers/abc/exec", "/v5.0.0/libpod/containers/abc/exec"} {
		got, _ := renderText(t, path, `{"Privileged":true,"User":"root"}`)
		if !hasFlag(got.Flags, FlagPrivileged) || !hasFlag(got.Flags, FlagUser) {
			t.Errorf("%s: flags = %v", path, got.Flags)
		}
	}
}

func TestRenderFlagsALocalDriverVolumeThatBinds(t *testing.T) {
	tests := map[string]string{
		"o=bind":    `{"Type":"volume","Source":"v","Target":"/t","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/etc"}}}}`,
		"device":    `{"Type":"volume","Source":"v","Target":"/t","VolumeOptions":{"DriverConfig":{"Options":{"device":"/etc"}}}}`,
		"o=rbind,x": `{"Type":"volume","Source":"v","Target":"/t","VolumeOptions":{"DriverConfig":{"Options":{"o":"ro,rbind"}}}}`,
	}
	for name, mount := range tests {
		t.Run(name, func(t *testing.T) {
			got, _ := renderText(t, "/v1.45/containers/create", `{"HostConfig":{"Mounts":[`+mount+`]}}`)
			var found bool
			for _, f := range got.Flags {
				if f.Code == FlagBindMount && strings.Contains(f.Detail, "local driver") {
					found = true
				}
			}
			if !found {
				t.Fatalf("flags = %v", got.Flags)
			}
		})
	}
	got, _ := renderText(t, "/v1.45/containers/create",
		`{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/t","VolumeOptions":{"DriverConfig":{"Name":"nfs","Options":{"device":"x"}}}}]}}`)
	if hasFlag(got.Flags, FlagBindMount) {
		t.Fatalf("a non-local driver must not be flagged as a bind: %v", got.Flags)
	}
}

func TestRenderShowsTheOwnershipWarningAndPinnedExecContainer(t *testing.T) {
	in := renderInput("/v1.45/containers/web/exec", "", `{"Cmd":["id"]}`)
	in.ExecContainerID = "0123abcd"
	got, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got.Text)
	if !strings.Contains(text, "warning: ownership runs after approval") {
		t.Fatalf("ownership warning missing:\n%s", text)
	}
	if !strings.Contains(text, `exec container (pinned id): "0123abcd"`) {
		t.Fatalf("pinned exec container missing:\n%s", text)
	}
	in.Gates = nil
	got, _ = Render(in)
	if strings.Contains(string(got.Text), "warning: ownership") {
		t.Fatalf("warning shown without the ownership gate:\n%s", got.Text)
	}
}

func TestRenderBoundsTheRawQuery(t *testing.T) {
	_, err := Render(renderInput("/v1.45/images/create", "a="+strings.Repeat("x", MaxRenderBytes), ""))
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonValueTooLong {
		t.Fatalf("err = %v", err)
	}
}

func TestRenderAcceptsEncodedQuerySemicolon(t *testing.T) {
	got, err := Render(renderInput("/v1.45/containers/create", "name=job%3Bextra", ""))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got.Text), `"name" = "job;extra"`) {
		t.Fatalf("rendering did not preserve the decoded value:\n%s", got.Text)
	}
}

func TestRenderAppliesForwardingQueryLimit(t *testing.T) {
	t.Setenv("GODEBUG", "urlmaxqueryparams=4")
	if _, err := Render(renderInput("/containers/create", "name=job&&", "")); err != nil {
		t.Fatalf("query within the forwarding limit refused: %v", err)
	}
	_, err := Render(renderInput("/containers/create", "name=job&&&", ""))
	var re *RenderError
	if !errors.As(err, &re) || re.Reason != ReasonInvalidQuery {
		t.Fatalf("err = %v, want invalid query", err)
	}
}

func TestLibpodCreateFlagsAddedCapabilities(t *testing.T) {
	for body, want := range map[string]string{
		`{"image":"x","cap_add":["NET_ADMIN","SYS_TIME"]}`: `"NET_ADMIN", "SYS_TIME"`,
		`{"image":"x","CAP_ADD":["NET_ADMIN"]}`:            `"NET_ADMIN"`,
		`{"image":"x","cap_add":[]}`:                       "",
		`{"image":"x","HostConfig":{"CapAdd":["X"]}}`:      "",
	} {
		got, err := Render(RenderInput{Rule: 1, Method: "POST", Path: "/libpod/containers/create", Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		var detail string
		for _, flag := range got.Flags {
			if flag.Code != FlagCapAdd {
				t.Errorf("%s: unexpected flag %+v", body, flag)
			}
			detail = flag.Detail
		}
		if detail != want {
			t.Errorf("%s: cap_add = %q, want %q", body, detail, want)
		}
	}
}
