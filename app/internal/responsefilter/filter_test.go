package responsefilter

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	requestfilter "github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

type readFailAfterCloser struct {
	remaining []byte
	err       error
}

type closeTrackingBody struct {
	io.Reader
	closed bool
}

func (b *closeTrackingBody) Close() error {
	b.closed = true
	return nil
}

func (r *readFailAfterCloser) Read(p []byte) (int, error) {
	if len(r.remaining) > 0 {
		n := copy(p, r.remaining)
		r.remaining = r.remaining[n:]
		if len(r.remaining) == 0 {
			return n, r.err
		}
		return n, nil
	}
	return 0, r.err
}

func (r *readFailAfterCloser) Close() error {
	return nil
}

func newResponseForTest(t *testing.T, method, path, body string) *http.Response {
	t.Helper()

	req, err := http.NewRequest(method, "http://sockguard.test"+path, nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func decodeBodyForTest(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %s", err, string(body))
	}
	return got
}

func TestDockerNetworkMutationAcknowledgement(t *testing.T) {
	t.Parallel()

	filter := New(Options{RedactNetworkTopology: true})
	for _, action := range []string{"connect", "disconnect"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			path := "/v1.53/networks/team/backend/" + action
			resp := newResponseForTest(t, http.MethodPost, path, "")
			if err := filter.ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse() rejected the empty success acknowledgement: %v", err)
			}

			resp = newResponseForTest(t, http.MethodGet, path, `{"Containers":{"one":{"Name":"worker","IPv4Address":"192.0.2.10/24"}}}`)
			if err := filter.ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse() rejected network inspect: %v", err)
			}
			data, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte("192.0.2.10")) {
				t.Fatalf("network inspect exposed the address: %s", data)
			}
		})
	}
}

func TestFilterModifyResponse_RedactsContainerInspectResponse(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv: true,
		RedactMountPaths:   true,
	})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", `{
		"Config":{"Env":["SECRET_TOKEN=shh","PATH=/usr/bin"]},
		"HostConfig":{
			"Binds":["/srv/secrets:/run/secrets:ro","named-cache:/cache"],
			"Mounts":[
				{"Type":"bind","Source":"/srv/host-secrets","Target":"/run/secrets"}
			]
		},
		"Mounts":[
			{"Type":"bind","Source":"/srv/secrets","Destination":"/run/secrets"},
			{"Type":"volume","Name":"named-cache","Source":"/var/lib/docker/volumes/named-cache/_data","Destination":"/cache"}
		]
	}`)

	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}

	got := decodeBodyForTest(t, resp)

	config, _ := got["Config"].(map[string]any)
	env, _ := config["Env"].([]any)
	if len(env) != 0 {
		t.Fatalf("Config.Env = %#v, want empty redacted array", config["Env"])
	}

	hostConfig, _ := got["HostConfig"].(map[string]any)
	binds, _ := hostConfig["Binds"].([]any)
	if len(binds) != 2 {
		t.Fatalf("HostConfig.Binds len = %d, want 2", len(binds))
	}
	if gotBind, _ := binds[0].(string); gotBind != "<redacted>:/run/secrets:ro" {
		t.Fatalf("HostConfig.Binds[0] = %q, want %q", gotBind, "<redacted>:/run/secrets:ro")
	}
	if gotBind, _ := binds[1].(string); gotBind != "named-cache:/cache" {
		t.Fatalf("HostConfig.Binds[1] = %q, want named volume bind unchanged", gotBind)
	}

	// HostConfig.Mounts[*].Source (the structured --mount API) must be redacted
	// too — it is a distinct field from the top-level runtime Mounts list.
	hostMounts, _ := hostConfig["Mounts"].([]any)
	if len(hostMounts) != 1 {
		t.Fatalf("HostConfig.Mounts len = %d, want 1", len(hostMounts))
	}
	if hm, _ := hostMounts[0].(map[string]any); hm["Source"] != "<redacted>" {
		t.Fatalf("HostConfig.Mounts[0].Source = %v, want <redacted>", hm["Source"])
	}

	mounts, _ := got["Mounts"].([]any)
	if len(mounts) != 2 {
		t.Fatalf("Mounts len = %d, want 2", len(mounts))
	}
	for i, mountValue := range mounts {
		mount, _ := mountValue.(map[string]any)
		if gotSource, _ := mount["Source"].(string); gotSource != "<redacted>" {
			t.Fatalf("Mounts[%d].Source = %q, want %q", i, gotSource, "<redacted>")
		}
	}
}

func TestFilterModifyResponse_RedactsServicePreviousSpec(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv:  true,
		RedactMountPaths:    true,
		RedactSensitiveData: true,
	})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/services/svc-1", `{
		"Spec":{"TaskTemplate":{"ContainerSpec":{
			"Env":["NEW_TOKEN=now"],
			"Mounts":[{"Type":"bind","Source":"/srv/new","Target":"/data"}]
		}}},
		"PreviousSpec":{"TaskTemplate":{"ContainerSpec":{
			"Env":["OLD_TOKEN=before"],
			"Mounts":[{"Type":"bind","Source":"/srv/old-secrets","Target":"/data"}],
			"Secrets":[{"SecretID":"sec-old","SecretName":"db-password"}]
		}}}
	}`)

	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}

	got := decodeBodyForTest(t, resp)
	for _, specKey := range []string{"Spec", "PreviousSpec"} {
		spec, _ := got[specKey].(map[string]any)
		tt, _ := spec["TaskTemplate"].(map[string]any)
		cs, _ := tt["ContainerSpec"].(map[string]any)
		if env, _ := cs["Env"].([]any); len(env) != 0 {
			t.Fatalf("%s ContainerSpec.Env = %#v, want redacted empty", specKey, cs["Env"])
		}
		mounts, _ := cs["Mounts"].([]any)
		if len(mounts) != 1 {
			t.Fatalf("%s ContainerSpec.Mounts len = %d, want 1", specKey, len(mounts))
		}
		if m, _ := mounts[0].(map[string]any); m["Source"] != "<redacted>" {
			t.Fatalf("%s ContainerSpec.Mounts[0].Source = %v, want <redacted>", specKey, m["Source"])
		}
	}

	// The previous spec's secret references must be redacted, not left readable.
	prev, _ := got["PreviousSpec"].(map[string]any)
	tt, _ := prev["TaskTemplate"].(map[string]any)
	cs, _ := tt["ContainerSpec"].(map[string]any)
	secrets, _ := cs["Secrets"].([]any)
	if len(secrets) != 1 {
		t.Fatalf("PreviousSpec Secrets len = %d, want 1", len(secrets))
	}
	if s, _ := secrets[0].(map[string]any); s["SecretName"] != "<redacted>" {
		t.Fatalf("PreviousSpec Secrets[0].SecretName = %v, want <redacted>", s["SecretName"])
	}
}

func TestFilterModifyResponse_RedactsContainerListAndVolumes(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactMountPaths: true,
	})

	containerListResp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/json", `[
		{
			"Id":"abc123",
			"Mounts":[
				{"Type":"bind","Source":"/srv/secrets","Destination":"/run/secrets"},
				{"Type":"volume","Source":"/var/lib/docker/volumes/cache/_data","Destination":"/cache"}
			]
		}
	]`)

	if err := filter.ModifyResponse(containerListResp); err != nil {
		t.Fatalf("ModifyResponse(container list) error = %v, want nil", err)
	}

	containerListBody, err := io.ReadAll(containerListResp.Body)
	if err != nil {
		t.Fatalf("ReadAll(container list): %v", err)
	}

	var containers []map[string]any
	if err := json.Unmarshal(containerListBody, &containers); err != nil {
		t.Fatalf("json.Unmarshal(container list): %v\nbody: %s", err, string(containerListBody))
	}
	mounts, _ := containers[0]["Mounts"].([]any)
	for i, mountValue := range mounts {
		mount, _ := mountValue.(map[string]any)
		if gotSource, _ := mount["Source"].(string); gotSource != "<redacted>" {
			t.Fatalf("containers[0].Mounts[%d].Source = %q, want %q", i, gotSource, "<redacted>")
		}
	}

	volumesResp := newResponseForTest(t, http.MethodGet, "/v1.53/volumes", `{
		"Volumes":[
			{"Name":"cache","Mountpoint":"/var/lib/docker/volumes/cache/_data"},
			{"Name":"remote","Mountpoint":"nfs://storage.example/cache"}
		]
	}`)

	if err := filter.ModifyResponse(volumesResp); err != nil {
		t.Fatalf("ModifyResponse(volumes list) error = %v, want nil", err)
	}

	volumesBody := decodeBodyForTest(t, volumesResp)
	volumes, _ := volumesBody["Volumes"].([]any)
	for i, volumeValue := range volumes {
		volume, _ := volumeValue.(map[string]any)
		if gotMountpoint, _ := volume["Mountpoint"].(string); gotMountpoint != "<redacted>" {
			t.Fatalf("Volumes[%d].Mountpoint = %q, want %q", i, gotMountpoint, "<redacted>")
		}
	}
}

func TestFilterModifyResponse_RejectsMalformedProtectedJSON(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv: true,
	})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", `{"Config":`)

	err := filter.ModifyResponse(resp)
	if err == nil {
		t.Fatal("ModifyResponse() error = nil, want rejection error")
	}
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
	}
}

func TestFilterRejectsOversizedResponse(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv: true,
	})

	body := `{"Config":{"Env":["` + strings.Repeat("A", requestfilter.MaxResponseBodyBytes) + `"]}}`
	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", body)

	err := filter.ModifyResponse(resp)
	if err == nil {
		t.Fatal("ModifyResponse() error = nil, want rejection error")
	}
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
	}
	if !strings.Contains(err.Error(), "response body exceeds") {
		t.Fatalf("ModifyResponse() error = %v, want size-limit context", err)
	}
}

func TestFilterRejectsOversizedSwarmInspectResponse(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactSensitiveData: true,
	})

	body := `{"JoinTokens":{"Worker":"` + strings.Repeat("A", requestfilter.MaxResponseBodyBytes) + `"}}`
	resp := newResponseForTest(t, http.MethodGet, "/v1.53/swarm", body)

	err := filter.ModifyResponse(resp)
	if err == nil {
		t.Fatal("ModifyResponse() error = nil, want rejection error")
	}
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
	}
	if !strings.Contains(err.Error(), "response body exceeds") {
		t.Fatalf("ModifyResponse() error = %v, want size-limit context", err)
	}
}

func TestFilterHandlesChunkedEncoding(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv: true,
	})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", `{
		"Config":{"Env":["SECRET_TOKEN=shh"]}
	}`)
	resp.ContentLength = -1
	resp.TransferEncoding = []string{"chunked"}

	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}

	if resp.ContentLength <= 0 {
		t.Fatalf("ContentLength = %d, want rewritten positive length", resp.ContentLength)
	}
	if got := resp.Header.Get("Content-Length"); got == "" {
		t.Fatal("Content-Length header = empty, want rewritten length")
	}
	if resp.TransferEncoding != nil {
		t.Fatalf("TransferEncoding = %#v, want nil after rewrite", resp.TransferEncoding)
	}

	got := decodeBodyForTest(t, resp)
	config, _ := got["Config"].(map[string]any)
	env, _ := config["Env"].([]any)
	if len(env) != 0 {
		t.Fatalf("Config.Env = %#v, want empty redacted array", config["Env"])
	}
}

func TestFilterRejectsChunkedSwarmInspectReadFailure(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactSensitiveData: true,
	})

	readErr := errors.New("chunked upstream read failed")
	resp := newResponseForTest(t, http.MethodGet, "/v1.53/swarm", "")
	resp.Body = &readFailAfterCloser{
		remaining: []byte(`{"JoinTokens":{"Worker":"worker-token"}`),
		err:       readErr,
	}
	resp.ContentLength = -1
	resp.TransferEncoding = []string{"chunked"}

	err := filter.ModifyResponse(resp)
	if err == nil {
		t.Fatal("ModifyResponse() error = nil, want rejection error")
	}
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., readErr)", err)
	}
}

func TestStreamArrayResponseClosesOriginalUpstreamBody(t *testing.T) {
	t.Parallel()
	mutationErr := errors.New("mutation failed")
	tests := []struct {
		name    string
		mutate  func(map[string]any) error
		wantErr error
	}{
		{name: "successful rewrite", mutate: func(map[string]any) error { return nil }},
		{name: "rejected rewrite", mutate: func(map[string]any) error { return mutationErr }, wantErr: mutationErr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			upstream := &closeTrackingBody{Reader: strings.NewReader(`[{"Name":"example"}]`)}
			resp := &http.Response{Body: upstream, Header: make(http.Header)}
			err := streamArrayResponse(resp, tt.mutate)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("streamArrayResponse() error = %v, want %v", err, tt.wantErr)
			}
			if !upstream.closed {
				t.Fatal("streamArrayResponse() did not close the original upstream body")
			}
		})
	}
}

func TestResponseWritersUseCanonicalJSONEncoding(t *testing.T) {
	t.Parallel()

	const value = "<>&"
	objectResp := &http.Response{Header: make(http.Header)}
	if err := writeResponseBody(objectResp, map[string]any{"Value": value}); err != nil {
		t.Fatalf("writeResponseBody() error = %v, want nil", err)
	}
	arrayResp := newResponseForTest(t, http.MethodGet, "/containers/json", `[{"Value":"<>&"}]`)
	if err := streamArrayResponse(arrayResp, func(map[string]any) error { return nil }); err != nil {
		t.Fatalf("streamArrayResponse() error = %v, want nil", err)
	}

	objectBody, err := io.ReadAll(objectResp.Body)
	if err != nil {
		t.Fatalf("ReadAll(object response): %v", err)
	}
	arrayBody, err := io.ReadAll(arrayResp.Body)
	if err != nil {
		t.Fatalf("ReadAll(array response): %v", err)
	}
	arrayElement := arrayBody[1 : len(arrayBody)-1]
	if !bytes.Equal(objectBody, arrayElement) {
		t.Fatalf("response encodings diverged\nobject: %s\n array: %s", objectBody, arrayBody)
	}
	if got, want := string(objectBody), `{"Value":"<>&"}`; got != want {
		t.Fatalf("canonical object encoding = %s, want %s", got, want)
	}

	var objectDecoded map[string]string
	if err := json.Unmarshal(objectBody, &objectDecoded); err != nil {
		t.Fatalf("json.Unmarshal(object response): %v", err)
	}
	var arrayDecoded []map[string]string
	if err := json.Unmarshal(arrayBody, &arrayDecoded); err != nil {
		t.Fatalf("json.Unmarshal(array response): %v", err)
	}
	if got := objectDecoded["Value"]; got != value {
		t.Fatalf("decoded object value = %q, want %q", got, value)
	}
	if got := arrayDecoded[0]["Value"]; got != value {
		t.Fatalf("decoded array value = %q, want %q", got, value)
	}
}

// TestStreamArrayResponseSizeLimitBoundary pins the exact byte at which the
// streaming array path stops accepting a response: the LimitedReader is
// sized to MaxResponseBodyBytes+1 so a body of exactly the cap decodes
// cleanly, while one byte more trips the explicit post-loop size check.
func TestStreamArrayResponseSizeLimitBoundary(t *testing.T) {
	t.Parallel()
	max := requestfilter.MaxResponseBodyBytes
	// overhead is the exact byte count of `[{"p":""}]` (the array/object
	// punctuation around the single padded field), computed via len() so a
	// change in the literal below can't silently desync the pad length.
	overhead := len(`[{"p":""}]`)

	buildBody := func(totalLen int) string {
		pad := strings.Repeat("A", totalLen-overhead)
		return `[{"p":"` + pad + `"}]`
	}

	t.Run("exactly at cap succeeds", func(t *testing.T) {
		t.Parallel()
		body := buildBody(max)
		resp := &http.Response{Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
		if err := streamArrayResponse(resp, func(map[string]any) error { return nil }); err != nil {
			t.Fatalf("streamArrayResponse() error = %v, want nil for a body exactly at the %d byte cap", err, max)
		}
	})

	t.Run("one byte over cap is rejected", func(t *testing.T) {
		t.Parallel()
		body := buildBody(max + 1)
		resp := &http.Response{Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
		err := streamArrayResponse(resp, func(map[string]any) error { return nil })
		if err == nil {
			t.Fatal("streamArrayResponse() error = nil, want rejection for a body one byte over the cap")
		}
		if !errors.Is(err, ErrResponseRejected) {
			t.Fatalf("streamArrayResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
		}
		if !strings.Contains(err.Error(), "response body exceeds") {
			t.Fatalf("streamArrayResponse() error = %v, want size-limit context", err)
		}
	})
}

// smallChunkReader caps every Read call the JSON decoder makes to at most
// smallChunkReaderSize bytes, regardless of how large a buffer refill
// requests. This gives byte-exact control over where the LimitedReader's
// budget runs out relative to JSON element boundaries, which a plain
// strings.Reader does not: its Read calls are typically satisfied in large
// (megabyte-scale) chunks, so the decoder ends up with far more already
// buffered than the size cap should allow before the budget is ever checked
// mid-array. Capping reads still lands the LimitedReader's cutoff on the
// exact byte the test constructs for, because io.LimitedReader always caps
// the bytes it returns to its remaining budget regardless of how many bytes
// are requested or how many Read calls it takes to get there; a small chunk
// just keeps the decoder from ever reading past that budget in one shot. A
// single byte per call would prove the same point but costs ~8.4 million
// Read calls for an 8 MiB body, which is needlessly slow under -race.
const smallChunkReaderSize = 8192

type smallChunkReader struct {
	r io.Reader
}

func (s *smallChunkReader) Read(p []byte) (int, error) {
	if len(p) > smallChunkReaderSize {
		p = p[:smallChunkReaderSize]
	}
	return s.r.Read(p)
}

// TestStreamArrayResponseSizeLimitMidLoopBoundary pins the mid-loop size
// check that runs before decoding each element after the first. A two
// element array is sized so the budget is exhausted exactly at the point
// dec.More() confirms a second element is coming (having already buffered
// its opening brace), but before that element's body is decoded: the
// mid-loop check must fire there with the size-limit message rather than
// letting the decode attempt fail with a raw "unexpected EOF".
func TestStreamArrayResponseSizeLimitMidLoopBoundary(t *testing.T) {
	t.Parallel()
	max := requestfilter.MaxResponseBodyBytes
	fixedPrefixPart1 := `[{"a":"`
	fixedPrefixPart2 := `"},{`
	overhead := len(fixedPrefixPart1) + len(fixedPrefixPart2)
	padLen := (max + 1) - overhead
	prefix := fixedPrefixPart1 + strings.Repeat("A", padLen) + fixedPrefixPart2
	body := prefix + `"b":"z"}]`

	resp := &http.Response{Body: io.NopCloser(&smallChunkReader{r: strings.NewReader(body)}), Header: make(http.Header)}
	err := streamArrayResponse(resp, func(map[string]any) error { return nil })
	if err == nil {
		t.Fatal("streamArrayResponse() error = nil, want rejection for an over-budget multi-element array")
	}
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("streamArrayResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
	}
	if !strings.Contains(err.Error(), "response body exceeds") {
		t.Fatalf("streamArrayResponse() error = %v, want the mid-loop size-limit message, not a raw decode error", err)
	}
}

// TestStreamArrayResponseHandlesNilPooledBuffer pins the "out == nil"
// fallback: when the pool has nothing to give, streamArrayResponse must
// allocate its own buffer rather than dereferencing a nil one.
//
// This can't be tested by priming streamArrayBufferPool with a real buffer
// and checking whether the same object comes back out (a Put-then-Get
// round trip), because under -race, sync/pool.go's Put has a built-in 1-in-4
// chance of silently discarding whatever it's given ("Randomly drop x on
// floor") specifically to catch code that wrongly assumes Put/Get is
// reliable — no amount of GOMAXPROCS pinning, GC disabling, or pool
// isolation changes that. Get has no such randomness, so swapping New to
// deterministically return nil forces the exact branch under test without
// ever calling Put. streamArrayBufferPool itself can't be reassigned wholesale
// (sync.Pool embeds a noCopy lock), so only its New field is swapped; whatever
// this process's other tests already left resident in the pool is drained
// first so the swapped-in New actually gets reached.
func TestStreamArrayResponseHandlesNilPooledBuffer(t *testing.T) {
	origNew := streamArrayBufferPool.New
	defer func() { streamArrayBufferPool.New = origNew }()

	for range 8192 {
		streamArrayBufferPool.Get()
	}
	streamArrayBufferPool.New = func() any { return nil }

	resp := &http.Response{Body: io.NopCloser(strings.NewReader(`[{"a":1}]`)), Header: make(http.Header)}
	if err := streamArrayResponse(resp, func(map[string]any) error { return nil }); err != nil {
		t.Fatalf("streamArrayResponse() error = %v, want nil", err)
	}

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if want := `[{"a":1}]`; string(got) != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

// TestAcquireStreamArrayBufferHandlesUnusablePoolValues kills the
// CONDITIONALS_NEGATION mutant on acquirePooledBuffer's `if out == nil`
// (out == nil -> out != nil). That mutant drops the fallback allocation for
// every value a pool can hand back that is not a usable *bytes.Buffer, so
// Reset dereferences nil, and it swaps a pooled buffer for a fresh one on the
// path that is supposed to reuse it. The get parameter is the seam: it forces
// each of those returns directly, where draining streamArrayBufferPool cannot
// (sync.Pool's Put drops entries at random under -race).
func TestAcquireStreamArrayBufferHandlesUnusablePoolValues(t *testing.T) {
	t.Parallel()

	pooled := bytes.NewBufferString("left over from the last response")

	tests := []struct {
		name string
		get  func() any
		want *bytes.Buffer // nil means "any freshly allocated buffer"
	}{
		{name: "pool returns an untyped nil", get: func() any { return nil }},
		{name: "pool returns a typed nil buffer", get: func() any { return (*bytes.Buffer)(nil) }},
		{name: "pool returns some other type", get: func() any { return new(strings.Builder) }},
		{name: "pool returns a dirty buffer", get: func() any { return pooled }, want: pooled},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := acquirePooledBuffer(tt.get)
			if got == nil {
				t.Fatal("acquirePooledBuffer() = nil, want a usable buffer")
			}
			if tt.want != nil && got != tt.want {
				t.Fatalf("acquirePooledBuffer() allocated a new buffer, want the pooled one reused")
			}
			if got.Len() != 0 {
				t.Fatalf("acquirePooledBuffer() buffer holds %q, want it reset to empty", got.Bytes())
			}
		})
	}
}

// TestStreamArrayResponseTrimsExactlyOneTrailingNewline pins that the
// newline json.Encoder appends after every element is trimmed, so the
// rewritten array is byte-for-byte compact JSON with no embedded newlines
// between elements or before the closing bracket.
func TestStreamArrayResponseTrimsExactlyOneTrailingNewline(t *testing.T) {
	t.Parallel()
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(`[{"a":1},{"b":2}]`)), Header: make(http.Header)}
	if err := streamArrayResponse(resp, func(map[string]any) error { return nil }); err != nil {
		t.Fatalf("streamArrayResponse() error = %v, want nil", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	want := `[{"a":1},{"b":2}]`
	if string(got) != want {
		t.Fatalf("body = %q, want %q (no embedded newline left over from json.Encoder)", got, want)
	}
}

// TestStreamArrayResponseInitializesNilHeader pins that a response with a
// nil Header (never touched before reaching this filter) gets one
// allocated rather than panicking on the subsequent Header.Set call.
func TestStreamArrayResponseInitializesNilHeader(t *testing.T) {
	t.Parallel()
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(`[{"a":1}]`))}
	if resp.Header != nil {
		t.Fatal("test setup invariant broken: resp.Header must start nil")
	}
	if err := streamArrayResponse(resp, func(map[string]any) error { return nil }); err != nil {
		t.Fatalf("streamArrayResponse() error = %v, want nil", err)
	}
	if resp.Header == nil {
		t.Fatal("resp.Header = nil, want an allocated Header after streamArrayResponse")
	}
	if got := resp.Header.Get("Content-Length"); got == "" {
		t.Fatal("Content-Length header = empty, want it set on the newly allocated Header")
	}
}

func TestFilterRejectsMidStreamReadFailure(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv: true,
	})

	readErr := errors.New("upstream read failed")
	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", "")
	resp.Body = &readFailAfterCloser{
		remaining: []byte(`{"Config":{"Env":["SECRET_TOKEN=shh"]}`),
		err:       readErr,
	}
	resp.ContentLength = -1

	err := filter.ModifyResponse(resp)
	if err == nil {
		t.Fatal("ModifyResponse() error = nil, want rejection error")
	}
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., ErrResponseRejected)", err)
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("ModifyResponse() error = %v, want errors.Is(..., readErr)", err)
	}
}

func TestFilterModifyResponse_RedactsNetworkTopologyFromContainerAndNetworkReads(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactNetworkTopology: true,
	})

	containerInspectResp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", `{
		"HostConfig":{"NetworkMode":"bridge"},
		"NetworkSettings":{
			"IPAddress":"172.18.0.5",
			"Gateway":"172.18.0.1",
			"GlobalIPv6Address":"2001:db8::5",
			"MacAddress":"02:42:ac:12:00:05",
			"SandboxID":"sandbox-123",
			"SandboxKey":"/var/run/docker/netns/sandbox-123",
			"Networks":{
				"default":{
					"NetworkID":"network-123",
					"EndpointID":"endpoint-123",
					"Gateway":"172.18.0.1",
					"IPAddress":"172.18.0.5",
					"IPPrefixLen":16,
					"IPv6Gateway":"2001:db8::1",
					"GlobalIPv6Address":"2001:db8::5",
					"GlobalIPv6PrefixLen":64,
					"MacAddress":"02:42:ac:12:00:05"
				}
			}
		}
	}`)

	if err := filter.ModifyResponse(containerInspectResp); err != nil {
		t.Fatalf("ModifyResponse(container inspect) error = %v, want nil", err)
	}

	containerInspect := decodeBodyForTest(t, containerInspectResp)
	hostConfig, _ := containerInspect["HostConfig"].(map[string]any)
	if got, _ := hostConfig["NetworkMode"].(string); got != "bridge" {
		t.Fatalf("HostConfig.NetworkMode = %q, want %q", got, "bridge")
	}
	networkSettings, _ := containerInspect["NetworkSettings"].(map[string]any)
	if got, ok := networkSettings["IPAddress"].(string); !ok || got != "" {
		t.Fatalf("NetworkSettings.IPAddress = %q, want empty string", got)
	}
	if got, ok := networkSettings["Gateway"].(string); !ok || got != "" {
		t.Fatalf("NetworkSettings.Gateway = %q, want empty string", got)
	}
	networks, _ := networkSettings["Networks"].(map[string]any)
	defaultNetwork, _ := networks["default"].(map[string]any)
	if got, ok := defaultNetwork["IPAddress"].(string); !ok || got != "" {
		t.Fatalf("NetworkSettings.Networks.default.IPAddress = %q, want empty string", got)
	}
	if got, _ := defaultNetwork["NetworkID"].(string); got != "network-123" {
		t.Fatalf("NetworkSettings.Networks.default.NetworkID = %q, want %q", got, "network-123")
	}

	networkInspectResp := newResponseForTest(t, http.MethodGet, "/v1.53/networks/net-123", `{
		"Name":"default",
		"IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]},
		"Containers":{
			"abc123":{"Name":"app","EndpointID":"endpoint-123","MacAddress":"02:42:ac:12:00:05","IPv4Address":"172.18.0.5/16","IPv6Address":""}
		},
		"Peers":[{"Name":"peer-1","IP":"10.0.0.2"}]
	}`)

	if err := filter.ModifyResponse(networkInspectResp); err != nil {
		t.Fatalf("ModifyResponse(network inspect) error = %v, want nil", err)
	}

	networkInspect := decodeBodyForTest(t, networkInspectResp)
	ipam, _ := networkInspect["IPAM"].(map[string]any)
	if config, _ := ipam["Config"].([]any); len(config) != 0 {
		t.Fatalf("IPAM.Config = %#v, want empty redacted array", ipam["Config"])
	}
	containers, _ := networkInspect["Containers"].(map[string]any)
	if len(containers) != 0 {
		t.Fatalf("Containers = %#v, want empty redacted object", containers)
	}
	peers, _ := networkInspect["Peers"].([]any)
	if len(peers) != 0 {
		t.Fatalf("Peers = %#v, want empty redacted array", peers)
	}
}

func TestFilterModifyResponse_RedactsNetworkTopologyFromContainerListWithoutMountRedaction(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactNetworkTopology: true,
	})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/json", `[
		{
			"Id":"abc123",
			"NetworkSettings":{
				"Networks":{
					"default":{
						"NetworkID":"network-123",
						"IPAddress":"172.18.0.5"
					}
				}
			}
		}
	]`)

	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse(container list) error = %v, want nil", err)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(container list): %v", err)
	}

	var containers []map[string]any
	if err := json.Unmarshal(body, &containers); err != nil {
		t.Fatalf("json.Unmarshal(container list): %v\nbody: %s", err, string(body))
	}

	networkSettings, _ := containers[0]["NetworkSettings"].(map[string]any)
	networks, _ := networkSettings["Networks"].(map[string]any)
	defaultNetwork, _ := networks["default"].(map[string]any)
	if got, _ := defaultNetwork["NetworkID"].(string); got != "network-123" {
		t.Fatalf("NetworkSettings.Networks.default.NetworkID = %q, want %q", got, "network-123")
	}
	if got, ok := defaultNetwork["IPAddress"].(string); !ok || got != "" {
		t.Fatalf("NetworkSettings.Networks.default.IPAddress = %q, want empty string", got)
	}
}

func TestFilterModifyResponse_RedactsExpandedControlPlaneReads(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv:    true,
		RedactMountPaths:      true,
		RedactNetworkTopology: true,
		RedactSensitiveData:   true,
	})

	serviceResp := newResponseForTest(t, http.MethodGet, "/v1.53/services", `[
		{
			"ID":"service-1",
			"Spec":{
				"TaskTemplate":{
					"ContainerSpec":{
						"Env":["SECRET_TOKEN=shh"],
						"Mounts":[{"Type":"bind","Source":"/srv/services","Target":"/app"}],
						"Secrets":[{"SecretID":"sec-123","SecretName":"prod-db"}],
						"Configs":[{"ConfigID":"cfg-123","ConfigName":"nginx.conf"}]
					}
				}
			},
			"Endpoint":{
				"VirtualIPs":[{"NetworkID":"net-123","Addr":"10.0.0.2/24"}]
			}
		}
	]`)

	if err := filter.ModifyResponse(serviceResp); err != nil {
		t.Fatalf("ModifyResponse(service list) error = %v, want nil", err)
	}

	var services []map[string]any
	serviceBody, err := io.ReadAll(serviceResp.Body)
	if err != nil {
		t.Fatalf("ReadAll(service list): %v", err)
	}
	if err := json.Unmarshal(serviceBody, &services); err != nil {
		t.Fatalf("json.Unmarshal(service list): %v\nbody: %s", err, string(serviceBody))
	}

	containerSpec := nestedMapForTest(t, services[0], "Spec", "TaskTemplate", "ContainerSpec")
	if env, _ := containerSpec["Env"].([]any); len(env) != 0 {
		t.Fatalf("Service ContainerSpec.Env = %#v, want empty redacted array", containerSpec["Env"])
	}
	mounts, _ := containerSpec["Mounts"].([]any)
	firstMount, _ := mounts[0].(map[string]any)
	if got, _ := firstMount["Source"].(string); got != "<redacted>" {
		t.Fatalf("Service Mounts[0].Source = %q, want %q", got, "<redacted>")
	}
	secrets, _ := containerSpec["Secrets"].([]any)
	firstSecret, _ := secrets[0].(map[string]any)
	if got, _ := firstSecret["SecretID"].(string); got != "<redacted>" {
		t.Fatalf("Service Secrets[0].SecretID = %q, want %q", got, "<redacted>")
	}
	if got, _ := firstSecret["SecretName"].(string); got != "<redacted>" {
		t.Fatalf("Service Secrets[0].SecretName = %q, want %q", got, "<redacted>")
	}
	configs, _ := containerSpec["Configs"].([]any)
	firstConfig, _ := configs[0].(map[string]any)
	if got, _ := firstConfig["ConfigID"].(string); got != "<redacted>" {
		t.Fatalf("Service Configs[0].ConfigID = %q, want %q", got, "<redacted>")
	}
	if got, _ := firstConfig["ConfigName"].(string); got != "<redacted>" {
		t.Fatalf("Service Configs[0].ConfigName = %q, want %q", got, "<redacted>")
	}
	virtualIPs := nestedSliceForTest(t, services[0], "Endpoint", "VirtualIPs")
	firstVIP, _ := virtualIPs[0].(map[string]any)
	if got, _ := firstVIP["NetworkID"].(string); got != "net-123" {
		t.Fatalf("Service VirtualIPs[0].NetworkID = %q, want %q", got, "net-123")
	}
	if got, ok := firstVIP["Addr"].(string); !ok || got != "" {
		t.Fatalf("Service VirtualIPs[0].Addr = %q, want empty string", got)
	}

	taskResp := newResponseForTest(t, http.MethodGet, "/v1.53/tasks/task-1", `{
		"ID":"task-1",
		"ServiceID":"service-1",
		"NodeID":"node-1",
		"Spec":{
			"ContainerSpec":{
				"Env":["SECRET_TOKEN=shh"],
				"Mounts":[{"Type":"bind","Source":"/srv/tasks","Target":"/work"}]
			}
		},
		"Status":{
			"ContainerStatus":{"ContainerID":"ctr-123","PID":677}
		},
		"NetworksAttachments":[
			{
				"Addresses":["10.0.0.10/24"],
				"Network":{"ID":"net-123"}
			}
		]
	}`)

	if err := filter.ModifyResponse(taskResp); err != nil {
		t.Fatalf("ModifyResponse(task inspect) error = %v, want nil", err)
	}

	task := decodeBodyForTest(t, taskResp)
	taskContainerSpec := nestedMapForTest(t, task, "Spec", "ContainerSpec")
	if env, _ := taskContainerSpec["Env"].([]any); len(env) != 0 {
		t.Fatalf("Task ContainerSpec.Env = %#v, want empty redacted array", taskContainerSpec["Env"])
	}
	taskMounts, _ := taskContainerSpec["Mounts"].([]any)
	taskMount, _ := taskMounts[0].(map[string]any)
	if got, _ := taskMount["Source"].(string); got != "<redacted>" {
		t.Fatalf("Task Mounts[0].Source = %q, want %q", got, "<redacted>")
	}
	if got, _ := task["ServiceID"].(string); got != "service-1" {
		t.Fatalf("Task ServiceID = %q, want %q", got, "service-1")
	}
	if got, _ := task["NodeID"].(string); got != "node-1" {
		t.Fatalf("Task NodeID = %q, want %q", got, "node-1")
	}
	containerStatus := nestedMapForTest(t, task, "Status", "ContainerStatus")
	if got, _ := containerStatus["ContainerID"].(string); got != "ctr-123" {
		t.Fatalf("Task Status.ContainerStatus.ContainerID = %q, want %q", got, "ctr-123")
	}
	if got, _ := containerStatus["PID"].(float64); got != 0 {
		t.Fatalf("Task Status.ContainerStatus.PID = %v, want 0", got)
	}
	attachments, _ := task["NetworksAttachments"].([]any)
	firstAttachment, _ := attachments[0].(map[string]any)
	addresses, _ := firstAttachment["Addresses"].([]any)
	if len(addresses) != 0 {
		t.Fatalf("Task NetworksAttachments[0].Addresses = %#v, want empty redacted array", firstAttachment["Addresses"])
	}
	taskNetwork, _ := firstAttachment["Network"].(map[string]any)
	if got, _ := taskNetwork["ID"].(string); got != "net-123" {
		t.Fatalf("Task NetworksAttachments[0].Network.ID = %q, want %q", got, "net-123")
	}
}

func TestFilterModifyResponse_RedactsSensitivePlatformMetadata(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv:    true,
		RedactMountPaths:      true,
		RedactNetworkTopology: true,
		RedactSensitiveData:   true,
	})

	configResp := newResponseForTest(t, http.MethodGet, "/v1.53/configs/cfg-1", `{
		"ID":"cfg-1",
		"Spec":{"Data":"c2VjcmV0LWNvbmZpZw=="}
	}`)
	if err := filter.ModifyResponse(configResp); err != nil {
		t.Fatalf("ModifyResponse(config inspect) error = %v, want nil", err)
	}
	configPayload := decodeBodyForTest(t, configResp)
	spec, _ := configPayload["Spec"].(map[string]any)
	if got, _ := spec["Data"].(string); got != "" {
		t.Fatalf("Config Spec.Data = %q, want empty", got)
	}

	pluginResp := newResponseForTest(t, http.MethodGet, "/v1.53/plugins/example/json", `{
		"Settings":{
			"Env":["API_KEY=secret"],
			"Mounts":[{"Type":"bind","Source":"/var/lib/docker/plugins","Destination":"/mnt/state"}],
			"Devices":[{"Path":"/dev/fuse"}]
		},
		"Config":{
			"Env":[{"Name":"API_KEY","Value":"secret"}],
			"Mounts":[{"Type":"bind","Source":"/var/lib/docker/plugins","Destination":"/mnt/state"}],
			"PropagatedMount":"/var/lib/docker/plugins",
			"Linux":{"Devices":[{"Path":"/dev/fuse"}]}
		}
	}`)
	if err := filter.ModifyResponse(pluginResp); err != nil {
		t.Fatalf("ModifyResponse(plugin inspect) error = %v, want nil", err)
	}
	plugin := decodeBodyForTest(t, pluginResp)
	settings := nestedMapForTest(t, plugin, "Settings")
	settingsEnv, _ := settings["Env"].([]any)
	if got, _ := settingsEnv[0].(string); got != "API_KEY=<redacted>" {
		t.Fatalf("Plugin Settings.Env[0] = %q, want %q", got, "API_KEY=<redacted>")
	}
	settingsMounts, _ := settings["Mounts"].([]any)
	settingsMount, _ := settingsMounts[0].(map[string]any)
	if got, _ := settingsMount["Source"].(string); got != "<redacted>" {
		t.Fatalf("Plugin Settings.Mounts[0].Source = %q, want %q", got, "<redacted>")
	}
	settingsDevices, _ := settings["Devices"].([]any)
	settingsDevice, _ := settingsDevices[0].(map[string]any)
	if got, _ := settingsDevice["Path"].(string); got != "<redacted>" {
		t.Fatalf("Plugin Settings.Devices[0].Path = %q, want %q", got, "<redacted>")
	}
	configObj := nestedMapForTest(t, plugin, "Config")
	configEnv, _ := configObj["Env"].([]any)
	configEnvEntry, _ := configEnv[0].(map[string]any)
	if got, _ := configEnvEntry["Value"].(string); got != "<redacted>" {
		t.Fatalf("Plugin Config.Env[0].Value = %q, want %q", got, "<redacted>")
	}
	if got, _ := configObj["PropagatedMount"].(string); got != "<redacted>" {
		t.Fatalf("Plugin Config.PropagatedMount = %q, want %q", got, "<redacted>")
	}

	nodeResp := newResponseForTest(t, http.MethodGet, "/v1.53/nodes/node-1", `{
		"Status":{"Addr":"10.0.0.5"},
		"ManagerStatus":{"Addr":"10.0.0.5:2377"},
		"Description":{"TLSInfo":{"TrustRoot":"pem","CertIssuerSubject":"subject","CertIssuerPublicKey":"pub"}}
	}`)
	if err := filter.ModifyResponse(nodeResp); err != nil {
		t.Fatalf("ModifyResponse(node inspect) error = %v, want nil", err)
	}
	node := decodeBodyForTest(t, nodeResp)
	status := nestedMapForTest(t, node, "Status")
	if got, _ := status["Addr"].(string); got != "<redacted>" {
		t.Fatalf("Node Status.Addr = %q, want %q", got, "<redacted>")
	}
	managerStatus := nestedMapForTest(t, node, "ManagerStatus")
	if got, _ := managerStatus["Addr"].(string); got != "<redacted>" {
		t.Fatalf("Node ManagerStatus.Addr = %q, want %q", got, "<redacted>")
	}
	tlsInfo := nestedMapForTest(t, node, "Description", "TLSInfo")
	if got, _ := tlsInfo["TrustRoot"].(string); got != "<redacted>" {
		t.Fatalf("Node Description.TLSInfo.TrustRoot = %q, want %q", got, "<redacted>")
	}

	swarmResp := newResponseForTest(t, http.MethodGet, "/v1.53/swarm", `{
		"JoinTokens":{"Worker":"worker-token","Manager":"manager-token"},
		"TLSInfo":{"TrustRoot":"pem","CertIssuerSubject":"subject","CertIssuerPublicKey":"pub"},
		"DefaultAddrPool":["10.10.0.0/16"],
		"Spec":{
			"CAConfig":{
				"ExternalCAs":[{"URL":"https://ca.example.com","CACert":"pem"}],
				"SigningCACert":"pem-cert",
				"SigningCAKey":"pem-key"
			}
		}
	}`)
	if err := filter.ModifyResponse(swarmResp); err != nil {
		t.Fatalf("ModifyResponse(swarm inspect) error = %v, want nil", err)
	}
	swarm := decodeBodyForTest(t, swarmResp)
	joinTokens := nestedMapForTest(t, swarm, "JoinTokens")
	if got, _ := joinTokens["Worker"].(string); got != "<redacted>" {
		t.Fatalf("Swarm JoinTokens.Worker = %q, want %q", got, "<redacted>")
	}
	if got, _ := joinTokens["Manager"].(string); got != "<redacted>" {
		t.Fatalf("Swarm JoinTokens.Manager = %q, want %q", got, "<redacted>")
	}
	swarmTLS := nestedMapForTest(t, swarm, "TLSInfo")
	if got, _ := swarmTLS["TrustRoot"].(string); got != "<redacted>" {
		t.Fatalf("Swarm TLSInfo.TrustRoot = %q, want %q", got, "<redacted>")
	}
	if pools, _ := swarm["DefaultAddrPool"].([]any); len(pools) != 0 {
		t.Fatalf("Swarm DefaultAddrPool = %#v, want empty redacted array", swarm["DefaultAddrPool"])
	}

	unlockResp := newResponseForTest(t, http.MethodGet, "/v1.53/swarm/unlockkey", `{"UnlockKey":"SWMKEY-123"}`)
	if err := filter.ModifyResponse(unlockResp); err != nil {
		t.Fatalf("ModifyResponse(swarm unlockkey) error = %v, want nil", err)
	}
	unlock := decodeBodyForTest(t, unlockResp)
	if got, _ := unlock["UnlockKey"].(string); got != "<redacted>" {
		t.Fatalf("UnlockKey = %q, want %q", got, "<redacted>")
	}

	infoResp := newResponseForTest(t, http.MethodGet, "/v1.53/info", `{
		"Swarm":{
			"NodeID":"node-1",
			"NodeAddr":"10.0.0.5",
			"RemoteManagers":[{"NodeID":"node-2","Addr":"10.0.0.6:2377"}],
			"Cluster":{
				"TLSInfo":{"TrustRoot":"pem","CertIssuerSubject":"subject","CertIssuerPublicKey":"pub"},
				"DefaultAddrPool":["10.10.0.0/16"]
			}
		}
	}`)
	if err := filter.ModifyResponse(infoResp); err != nil {
		t.Fatalf("ModifyResponse(info) error = %v, want nil", err)
	}
	info := decodeBodyForTest(t, infoResp)
	swarmInfo := nestedMapForTest(t, info, "Swarm")
	if got, _ := swarmInfo["NodeID"].(string); got != "node-1" {
		t.Fatalf("Info Swarm.NodeID = %q, want %q", got, "node-1")
	}
	if got, _ := swarmInfo["NodeAddr"].(string); got != "<redacted>" {
		t.Fatalf("Info Swarm.NodeAddr = %q, want %q", got, "<redacted>")
	}
	if managers, _ := swarmInfo["RemoteManagers"].([]any); len(managers) != 0 {
		t.Fatalf("Info Swarm.RemoteManagers = %#v, want empty redacted array", swarmInfo["RemoteManagers"])
	}

	systemDFResp := newResponseForTest(t, http.MethodGet, "/v1.53/system/df", `{
		"ContainerUsage":{
			"Items":[
				{
					"Mounts":[{"Type":"bind","Source":"/srv/data","Destination":"/data"}],
					"NetworkSettings":{"Networks":{"bridge":{"NetworkID":"net-123","IPAddress":"172.18.0.5"}}}
				}
			]
		},
		"VolumeUsage":{
			"Items":[
				{"Mountpoint":"/var/lib/docker/volumes/cache/_data"}
			]
		}
	}`)
	if err := filter.ModifyResponse(systemDFResp); err != nil {
		t.Fatalf("ModifyResponse(system df) error = %v, want nil", err)
	}
	systemDF := decodeBodyForTest(t, systemDFResp)
	containerItems := nestedSliceForTest(t, systemDF, "ContainerUsage", "Items")
	firstContainer, _ := containerItems[0].(map[string]any)
	containerMounts, _ := firstContainer["Mounts"].([]any)
	containerMount, _ := containerMounts[0].(map[string]any)
	if got, _ := containerMount["Source"].(string); got != "<redacted>" {
		t.Fatalf("SystemDF ContainerUsage.Items[0].Mounts[0].Source = %q, want %q", got, "<redacted>")
	}
	containerNetworks := nestedMapForTest(t, firstContainer, "NetworkSettings", "Networks", "bridge")
	if got, _ := containerNetworks["NetworkID"].(string); got != "net-123" {
		t.Fatalf("SystemDF ContainerUsage.Items[0].NetworkSettings.Networks.bridge.NetworkID = %q, want %q", got, "net-123")
	}
	volumeItems := nestedSliceForTest(t, systemDF, "VolumeUsage", "Items")
	firstVolume, _ := volumeItems[0].(map[string]any)
	if got, _ := firstVolume["Mountpoint"].(string); got != "<redacted>" {
		t.Fatalf("SystemDF VolumeUsage.Items[0].Mountpoint = %q, want %q", got, "<redacted>")
	}
}

func TestFilterModifyResponse_PreservesLargeIntegerPrecision(t *testing.T) {
	t.Parallel()
	filter := New(Options{RedactMountPaths: true})

	// 9007199254740993 is 2^53 + 1, the smallest integer float64 cannot
	// represent exactly. Decoding this response through a plain
	// map[string]any (default float64 coercion) would silently round it to
	// 9007199254740992 on the way back out.
	const largeLayersSize = "9007199254740993"
	systemDFResp := newResponseForTest(t, http.MethodGet, "/system/df", `{
		"LayersSize":`+largeLayersSize+`,
		"ContainerUsage":{
			"Items":[
				{"Mounts":[{"Type":"bind","Source":"/srv/data","Destination":"/data"}]}
			]
		}
	}`)
	if err := filter.ModifyResponse(systemDFResp); err != nil {
		t.Fatalf("ModifyResponse(system df) error = %v, want nil", err)
	}

	body, err := io.ReadAll(systemDFResp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Contains(body, []byte(largeLayersSize)) {
		t.Fatalf("system df response body = %s, want it to contain LayersSize digits %s intact", body, largeLayersSize)
	}
}

// TestFilterModifyResponse_PreservesLargeIntegerPrecisionOnListPaths is the
// array-shaped counterpart of the test above, and it exists because the two
// were not equivalent. Consolidating the whole-body decode sites onto
// decodeJSONObject left streamArrayResponse constructing its own decoder
// without UseNumber, so every list endpoint kept coercing JSON numbers to
// float64 while every inspect endpoint stopped. Both now share
// newJSONDecoder.
//
// The assertion is on the exact bytes rather than on the digits appearing
// somewhere: the element's keys are already in the sorted order the re-encode
// emits, so the only intended difference between input and output is the
// redacted mount source.
func TestFilterModifyResponse_PreservesLargeIntegerPrecisionOnListPaths(t *testing.T) {
	t.Parallel()

	// 2^53 + 1. Decoded as a float64 it becomes 9007199254740992 and is
	// re-encoded with a different final digit.
	const beyondFloat64 = "9007199254740993"

	// Every list endpoint reaches the client through streamArrayResponse, so
	// one per dispatch route: the bespoke container-list case, the bespoke
	// network-list case, a responseTable entry, and the libpod arrays this
	// branch added.
	cases := []struct {
		name     string
		opts     Options
		path     string
		upstream string
		want     string
	}{
		{
			name:     "containers list",
			opts:     Options{RedactMountPaths: true},
			path:     "/v1.51/containers/json",
			upstream: `[{"Id":"c-a","Mounts":[{"Source":"/host/x"}],"SizeRootFs":` + beyondFloat64 + `}]`,
			want:     `[{"Id":"c-a","Mounts":[{"Source":"<redacted>"}],"SizeRootFs":` + beyondFloat64 + `}]`,
		},
		{
			name:     "nodes list",
			opts:     Options{RedactNetworkTopology: true},
			path:     "/v1.51/nodes",
			upstream: `[{"ID":"n-a","MemoryBytes":` + beyondFloat64 + `,"Status":{"Addr":"10.0.0.1"}}]`,
			want:     `[{"ID":"n-a","MemoryBytes":` + beyondFloat64 + `,"Status":{"Addr":"<redacted>"}}]`,
		},
		{
			name:     "libpod volumes list",
			opts:     Options{RedactMountPaths: true},
			path:     "/v5.8.1/libpod/volumes/json",
			upstream: `[{"Mountpoint":"/var/lib/containers/storage/volumes/v/_data","Name":"v","Size":` + beyondFloat64 + `}]`,
			want:     `[{"Mountpoint":"<redacted>","Name":"v","Size":` + beyondFloat64 + `}]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, tc.path, tc.upstream)
			if err := New(tc.opts).ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse(%s): %v", tc.path, err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if string(body) != tc.want {
				t.Fatalf("%s body mismatch\n got: %s\nwant: %s", tc.path, body, tc.want)
			}
		})
	}
}

// TestFilterModifyResponse_ListPathRejectsTrailingContent pins the second half
// of the decode asymmetry. json.Decoder stops at the end of the first value,
// so streamArrayResponse used to decode the array, ignore everything after the
// closing bracket, and forward the truncated result with no error — a filter
// silently deciding the client sees less than the daemon sent. decodeJSONObject
// has rejected the equivalent since the whole-body sites were consolidated.
func TestFilterModifyResponse_ListPathRejectsTrailingContent(t *testing.T) {
	t.Parallel()

	rejected := []struct{ name, upstream string }{
		{"second array", `[{"Id":"c-a"}][{"Id":"c-b"}]`},
		{"second object", `[{"Id":"c-a"}]{"Id":"c-b"}`},
		{"bare null", `[{"Id":"c-a"}]null`},
		{"stray byte", `[{"Id":"c-a"}] x`},
		{"unbalanced close", `[{"Id":"c-a"}}`},
		// Truncation already failed closed before the trailing guard existed
		// (dec.More reports true and the next Decode returns the EOF). Kept
		// here so the guard cannot be "fixed" in a way that swallows these.
		{"truncated mid array", `[{"Id":"c-a"},{"Id":"c-b"}`},
		{"truncated mid object", `[{"Id":"c-a"`},
		{"open bracket only", `[`},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, "/v1.51/containers/json", tc.upstream)
			if err := New(Options{RedactMountPaths: true}).ModifyResponse(resp); err == nil {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected rejection for %q, got nil and body %s", tc.upstream, body)
			}
		})
	}

	t.Run("trailing whitespace is still accepted", func(t *testing.T) {
		t.Parallel()
		resp := newResponseForTest(t, http.MethodGet, "/v1.51/containers/json", "[{\"Id\":\"c-a\"}]  \n\t")
		if err := New(Options{RedactMountPaths: true}).ModifyResponse(resp); err != nil {
			t.Fatalf("ModifyResponse: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(body) != `[{"Id":"c-a"}]` {
			t.Fatalf("body = %s, want [{\"Id\":\"c-a\"}]", body)
		}
	})
}

func TestFilterModifyResponse_RedactsHostTopology(t *testing.T) {
	t.Parallel()
	filter := New(Options{RedactHostTopology: true})

	infoResp := newResponseForTest(t, http.MethodGet, "/v1.55/info", `{
		"ID":"host-id",
		"Containerd":{"Address":"/run/containerd/containerd.sock"},
		"FirewallBackend":{"Driver":"nftables","Info":[["a","b"]]},
		"DiscoveredDevices":[{"Source":"cdi","ID":"nvidia.com/gpu=0"}],
		"NRI":{"Enabled":true}
	}`)
	if err := filter.ModifyResponse(infoResp); err != nil {
		t.Fatalf("ModifyResponse(info) error = %v, want nil", err)
	}
	info := decodeBodyForTest(t, infoResp)

	containerd, _ := info["Containerd"].(map[string]any)
	if len(containerd) != 0 {
		t.Fatalf("Containerd = %#v, want empty object", info["Containerd"])
	}
	firewall, _ := info["FirewallBackend"].(map[string]any)
	if len(firewall) != 0 {
		t.Fatalf("FirewallBackend = %#v, want empty object", info["FirewallBackend"])
	}
	if devices, _ := info["DiscoveredDevices"].([]any); len(devices) != 0 {
		t.Fatalf("DiscoveredDevices = %#v, want empty array", info["DiscoveredDevices"])
	}
	nri, _ := info["NRI"].(map[string]any)
	if len(nri) != 0 {
		t.Fatalf("NRI = %#v, want empty object", info["NRI"])
	}
	// ID is unaffected — RedactHostTopology only covers the four named fields.
	if got, _ := info["ID"].(string); got != "host-id" {
		t.Fatalf("ID = %q, want unmodified %q", got, "host-id")
	}
}

func TestFilterModifyResponse_RedactHostTopologyDisabledByDefault(t *testing.T) {
	t.Parallel()
	filter := New(Options{RedactSensitiveData: true})

	infoResp := newResponseForTest(t, http.MethodGet, "/v1.55/info", `{"Containerd":{"Address":"/run/containerd/containerd.sock"}}`)
	if err := filter.ModifyResponse(infoResp); err != nil {
		t.Fatalf("ModifyResponse(info) error = %v, want nil", err)
	}
	info := decodeBodyForTest(t, infoResp)
	containerd, ok := info["Containerd"].(map[string]any)
	if !ok || containerd["Address"] != "/run/containerd/containerd.sock" {
		t.Fatalf("Containerd = %#v, want unmodified (RedactHostTopology not enabled)", info["Containerd"])
	}
}

func TestFilterModifyResponse_RedactsHostTopologyWithNoOtherOptionsEnabled(t *testing.T) {
	// RedactHostTopology alone (no other Options set) must still activate the
	// filter — it participates in Enabled() like every other redact_* flag.
	t.Parallel()
	filter := New(Options{RedactHostTopology: true})
	if !filter.Enabled() {
		t.Fatal("Enabled() = false, want true when RedactHostTopology is set")
	}
}

func TestFilterModifyResponse_DeniesAttestationStatementByDefault(t *testing.T) {
	t.Parallel()
	// AllowAttestationStatements defaults to false even with the whole filter
	// otherwise disabled (no other Options set) — attestation gating is
	// unconditional, not folded into Enabled().
	filter := New(Options{})

	resp := newResponseForTest(t, http.MethodGet, "/v1.55/images/alpine/attestations?statement=true", `{"manifests":[]}`)
	err := filter.ModifyResponse(resp)
	if !errors.Is(err, ErrResponseRejected) {
		t.Fatalf("ModifyResponse() error = %v, want ErrResponseRejected", err)
	}
}

func TestFilterModifyResponse_ParsesAttestationStatementLikeDocker(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"1", "yes", "TRUE", "arbitrary"} {
		value := value
		t.Run("true_"+value, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, "/v1.55/images/alpine/attestations?statement="+value, `{"manifests":[]}`)
			if err := New(Options{}).ModifyResponse(resp); !errors.Is(err, ErrResponseRejected) {
				t.Fatalf("ModifyResponse(statement=%q) error = %v, want ErrResponseRejected", value, err)
			}
		})
	}
	for _, value := range []string{"", "0", "no", "false", "none", "NO", "False", "NONE"} {
		value := value
		t.Run("false_"+value, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, "/v1.55/images/alpine/attestations?statement="+value, `{"manifests":[]}`)
			if err := New(Options{}).ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse(statement=%q) error = %v, want nil", value, err)
			}
		})
	}
}

func TestFilterModifyResponse_AllowsAttestationStatementWhenConfigured(t *testing.T) {
	t.Parallel()
	filter := New(Options{AllowAttestationStatements: true})

	resp := newResponseForTest(t, http.MethodGet, "/v1.55/images/alpine/attestations?statement=true", `{"manifests":[]}`)
	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}
}

func TestFilterModifyResponse_AllowsAttestationListingWithoutStatementParam(t *testing.T) {
	// A request without ?statement=true (just listing available attestation
	// manifests, not fetching full statement content) is not gated.
	t.Parallel()
	filter := New(Options{})

	resp := newResponseForTest(t, http.MethodGet, "/v1.55/images/alpine/attestations", `{"manifests":[]}`)
	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}
}

func TestIsImageAttestationsPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/images/alpine/attestations", true},
		{"/images/ghcr.io/acme/app/attestations", true},
		{"/images/alpine/json", false},
		{"/images/attestations", false}, // no identifier before the segment
		{"/images/alpine/attestations/extra", false},
		{"/containers/alpine/attestations", false},
		// rest == "/attestations" after TrimPrefix: idx == 0 (the slash is
		// the first byte, not "not found"), so the identifier is still
		// empty. Pins the idx <= 0 boundary distinctly from idx == -1.
		{"/images//attestations", false},
	}
	for _, tt := range tests {
		if got := isImageAttestationsPath(tt.path); got != tt.want {
			t.Errorf("isImageAttestationsPath(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestIsImageInspectPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/images/alpine/json", true},
		{"/images/ghcr.io/acme/app/json", true},
		{"/images/alpine/attestations", false},
		{"/images/json", false}, // no identifier before the segment; this is the list route
		{"/images/alpine/json/extra", false},
		{"/containers/alpine/json", false},
		// rest == "/json" after TrimPrefix: idx == 0 (the slash is the first
		// byte, not "not found"), so the identifier is still empty. Pins the
		// idx <= 0 boundary distinctly from idx == -1, mirroring
		// TestIsImageAttestationsPath's equivalent case.
		{"/images//json", false},
	}
	for _, tt := range tests {
		if got := pathRoute(tt.path).is(route.KindImage, "json"); got != tt.want {
			t.Errorf("image inspect route (%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// imageInspectUpstream is a realistic GET /images/{name}/json body
// (types.ImageInspect): Config.Env carries build-time secrets baked in with
// Dockerfile ENV or --build-arg, and GraphDriver.Data carries the storage
// driver's host filesystem paths for the image's layers — the same two
// leaks container inspect closes, on a shape with none of container
// inspect's other fields (no Mounts, HostConfig, or NetworkSettings).
const imageInspectUpstream = `{
	"Id": "sha256:abc123",
	"RepoTags": ["myapp:latest"],
	"RepoDigests": ["myapp@sha256:def456"],
	"Parent": "",
	"Comment": "",
	"Created": "2026-01-01T00:00:00Z",
	"Config": {
		"Env": ["PATH=/usr/bin", "DB_PASSWORD=build-time-secret"],
		"Cmd": ["/bin/sh"],
		"Labels": {"maintainer": "team-a"}
	},
	"Architecture": "amd64",
	"Os": "linux",
	"Size": 12345678,
	"GraphDriver": {
		"Name": "overlay2",
		"Data": {
			"MergedDir": "/var/lib/docker/overlay2/abc123/merged",
			"UpperDir": "/var/lib/docker/overlay2/abc123/diff",
			"WorkDir": "/var/lib/docker/overlay2/abc123/work"
		}
	},
	"RootFS": {
		"Type": "layers",
		"Layers": ["sha256:layer1", "sha256:layer2"]
	},
	"Metadata": {"LastTagTime": "2026-01-01T00:00:00Z"}
}`

func TestFilterModifyResponse_RedactsImageInspectResponse(t *testing.T) {
	t.Parallel()
	filter := New(Options{
		RedactContainerEnv: true,
		RedactMountPaths:   true,
	})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/images/myapp/json", imageInspectUpstream)
	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}

	got := decodeBodyForTest(t, resp)

	config, _ := got["Config"].(map[string]any)
	env, _ := config["Env"].([]any)
	if len(env) != 0 {
		t.Fatalf("Config.Env = %#v, want empty redacted array", config["Env"])
	}

	graphDriver, _ := got["GraphDriver"].(map[string]any)
	data, _ := graphDriver["Data"].(map[string]any)
	for key, value := range data {
		if value != redactedValue {
			t.Fatalf("GraphDriver.Data[%q] = %v, want %q", key, value, redactedValue)
		}
	}

	// Nothing else on the shape should change: identity, tags, digests, and
	// the fields the redaction options don't cover survive untouched.
	if got["Id"] != "sha256:abc123" {
		t.Fatalf("Id = %v, want unchanged", got["Id"])
	}
	repoTags, _ := got["RepoTags"].([]any)
	if len(repoTags) != 1 || repoTags[0] != "myapp:latest" {
		t.Fatalf("RepoTags = %#v, want unchanged", got["RepoTags"])
	}
	if graphDriver["Name"] != "overlay2" {
		t.Fatalf("GraphDriver.Name = %v, want unchanged", graphDriver["Name"])
	}
	if cmd, _ := config["Cmd"].([]any); len(cmd) != 1 || cmd[0] != "/bin/sh" {
		t.Fatalf("Config.Cmd = %#v, want unchanged", config["Cmd"])
	}
	labels, _ := config["Labels"].(map[string]any)
	if labels["maintainer"] != "team-a" {
		t.Fatalf("Config.Labels = %#v, want unchanged", config["Labels"])
	}
	rootFS, _ := got["RootFS"].(map[string]any)
	if rootFS["Type"] != "layers" {
		t.Fatalf("RootFS.Type = %v, want unchanged", rootFS["Type"])
	}
}

func TestFilterModifyResponse_ImageInspectPassthroughWhenDisabled(t *testing.T) {
	t.Parallel()
	filter := New(Options{})

	resp := newResponseForTest(t, http.MethodGet, "/v1.53/images/myapp/json", imageInspectUpstream)
	if err := filter.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(body) != imageInspectUpstream {
		t.Fatalf("body = %s, want byte-identical passthrough", body)
	}
}

func nestedMapForTest(t *testing.T, payload map[string]any, keys ...string) map[string]any {
	t.Helper()

	current := payload
	for _, key := range keys {
		next, ok := current[key].(map[string]any)
		if !ok {
			t.Fatalf("payload[%q] = %#v, want object", key, current[key])
		}
		current = next
	}
	return current
}

func nestedSliceForTest(t *testing.T, payload map[string]any, keys ...string) []any {
	t.Helper()

	if len(keys) == 0 {
		t.Fatal("nestedSliceForTest requires at least one key")
	}
	current := payload
	for _, key := range keys[:len(keys)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			t.Fatalf("payload[%q] = %#v, want object", key, current[key])
		}
		current = next
	}
	values, ok := current[keys[len(keys)-1]].([]any)
	if !ok {
		t.Fatalf("payload[%q] = %#v, want array", keys[len(keys)-1], current[keys[len(keys)-1]])
	}
	return values
}

// TestDecodeJSONObjectRejectsTrailingContent pins the one behavior
// json.Decoder does not share with json.Unmarshal: Decode stops at the end of
// the first value and ignores whatever follows. This filter decides what a
// client sees from a response body, so a second document hiding behind the
// first must be an error, not a silent truncation. The error text is
// json.Unmarshal's, because rejectResponse surfaces it.
func TestDecodeJSONObjectRejectsTrailingContent(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "second document", body: `{"a":1} {"b":2}`, wantErr: `invalid character '{' after top-level value`},
		{name: "bare garbage", body: `{"a":1}x`, wantErr: `invalid character 'x' after top-level value`},
		{name: "trailing whitespace is fine", body: "{\"a\":1}\n  \t", wantErr: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeJSONObject([]byte(tc.body))

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("decodeJSONObject(%q) error = %v, want nil", tc.body, err)
				}
				if got == nil {
					t.Fatalf("decodeJSONObject(%q) payload = nil, want the decoded object", tc.body)
				}
				return
			}

			if err == nil {
				t.Fatalf("decodeJSONObject(%q) error = nil, want %q", tc.body, tc.wantErr)
			}
			if err.Error() != tc.wantErr {
				t.Fatalf("decodeJSONObject(%q) error = %q, want %q", tc.body, err, tc.wantErr)
			}

			// The rejection has to match what json.Unmarshal did before this
			// helper existed, or the change is a behavior change in disguise.
			var discard map[string]any
			if unmarshalErr := json.Unmarshal([]byte(tc.body), &discard); unmarshalErr == nil {
				t.Fatalf("json.Unmarshal(%q) accepted the body; this test is asserting a rejection that was never there", tc.body)
			} else if unmarshalErr.Error() != tc.wantErr {
				t.Fatalf("json.Unmarshal(%q) error = %q, want the same %q the helper reports", tc.body, unmarshalErr, tc.wantErr)
			}
		})
	}
}

// dockerContainerInspectHostStorageUpstream is a GET /containers/{id}/json
// body carrying the two host-path families redact_mount_paths used to miss.
// LogPath and GraphDriver.Data are the daemon's own storage layout rather than
// anything the caller configured, and both are absolute paths under the graph
// root: one inspect discloses the storage driver, the graph root, and whether
// the daemon runs rootful, to a caller the operator has already decided may
// not see Mounts[].Source.
const dockerContainerInspectHostStorageUpstream = `{
	"Id":"abc123",
	"Name":"/team-a-web",
	"LogPath":"/var/lib/docker/containers/abc123/abc123-json.log",
	"ResolvConfPath":"/var/lib/docker/containers/abc123/resolv.conf",
	"GraphDriver":{
		"Name":"overlay2",
		"Data":{
			"LowerDir":"/var/lib/docker/overlay2/l/LOWERONE:/var/lib/docker/overlay2/l/LOWERTWO",
			"MergedDir":"/var/lib/docker/overlay2/abc123/merged",
			"UpperDir":"/var/lib/docker/overlay2/abc123/diff",
			"WorkDir":"/var/lib/docker/overlay2/abc123/work"
		}
	},
	"Mounts":[{"Type":"bind","Source":"/srv/secrets","Destination":"/run/secrets"}]
}`

func TestContainerInspectRedactsLogPathAndGraphDriverData(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
	}{
		{name: "docker", path: "/v1.53/containers/abc123/json"},
		{name: "libpod", path: "/v5.8.1/libpod/containers/abc123/json"},
		// dockerd's {name:.*} routes a legacy-link alias such as /A/x to the
		// linked container's inspect, so its body is redacted the same.
		{name: "docker slash-bearing name", path: "/v1.53/containers/A/x/json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, tt.path, dockerContainerInspectHostStorageUpstream)
			if err := New(Options{RedactMountPaths: true}).ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse() error = %v, want nil", err)
			}
			got := decodeBodyForTest(t, resp)

			if logPath, _ := got["LogPath"].(string); logPath != redactedValue {
				t.Errorf("LogPath = %q, want %q", logPath, redactedValue)
			}

			graphDriver, ok := got["GraphDriver"].(map[string]any)
			if !ok {
				t.Fatalf("GraphDriver = %#v, want an object", got["GraphDriver"])
			}
			if name, _ := graphDriver["Name"].(string); name != "overlay2" {
				t.Errorf("GraphDriver.Name = %q, want overlay2 kept (it names the driver, not a path)", name)
			}
			data, ok := graphDriver["Data"].(map[string]any)
			if !ok {
				t.Fatalf("GraphDriver.Data = %#v, want an object", graphDriver["Data"])
			}
			if len(data) != 4 {
				t.Errorf("GraphDriver.Data has %d keys, want 4 (shape preserved, values masked)", len(data))
			}
			for key, value := range data {
				if value != redactedValue {
					t.Errorf("GraphDriver.Data[%q] = %v, want %q", key, value, redactedValue)
				}
			}

			body, err := json.Marshal(got)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			for _, sentinel := range []string{
				"/var/lib/docker/containers/abc123/abc123-json.log",
				"/var/lib/docker/overlay2/l/LOWERONE",
				"/var/lib/docker/overlay2/abc123/merged",
				"/var/lib/docker/overlay2/abc123/diff",
				"/var/lib/docker/overlay2/abc123/work",
			} {
				if strings.Contains(string(body), sentinel) {
					t.Errorf("%q survived redaction in %s", sentinel, body)
				}
			}
			if !strings.Contains(string(body), `"Id":"abc123"`) {
				t.Errorf("Id was removed but should survive; got %s", body)
			}
		})
	}
}

// TestContainerInspectHostStorageSurvivesWithoutRedactMountPaths is the
// anti-vacuity leg: both fields are governed by redact_mount_paths, so a
// deployment that turned it off still gets them.
func TestContainerInspectHostStorageSurvivesWithoutRedactMountPaths(t *testing.T) {
	t.Parallel()
	resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc123/json", dockerContainerInspectHostStorageUpstream)
	if err := New(Options{RedactContainerEnv: true}).ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() error = %v, want nil", err)
	}
	got := decodeBodyForTest(t, resp)

	if logPath, _ := got["LogPath"].(string); logPath != "/var/lib/docker/containers/abc123/abc123-json.log" {
		t.Errorf("LogPath = %q, want the upstream value untouched", logPath)
	}
	graphDriver, _ := got["GraphDriver"].(map[string]any)
	data, _ := graphDriver["Data"].(map[string]any)
	if merged, _ := data["MergedDir"].(string); merged != "/var/lib/docker/overlay2/abc123/merged" {
		t.Errorf("GraphDriver.Data.MergedDir = %q, want the upstream value untouched", merged)
	}
}

// TestContainerInspectGraphDriverShapeVariants covers the shapes a daemon can
// legitimately answer with, plus the two that are not objects. An absent or
// null GraphDriver (or a null Data) is a no-op; a GraphDriver or Data of the
// wrong type is refused rather than passed through, matching every other
// unexpected-type branch in this file.
func TestContainerInspectGraphDriverShapeVariants(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		upstream string
		wantErr  bool
	}{
		{name: "absent", upstream: `{"Id":"abc"}`},
		{name: "null graph driver", upstream: `{"Id":"abc","GraphDriver":null}`},
		{name: "null data", upstream: `{"Id":"abc","GraphDriver":{"Name":"vfs","Data":null}}`},
		{name: "empty data", upstream: `{"Id":"abc","GraphDriver":{"Name":"btrfs","Data":{}}}`},
		{name: "zfs data", upstream: `{"Id":"abc","GraphDriver":{"Name":"zfs","Data":{"Dataset":"tank/ctr","Mountpoint":"/tank/ctr"}}}`},
		{name: "graph driver not an object", upstream: `{"Id":"abc","GraphDriver":"overlay2"}`, wantErr: true},
		{name: "data not an object", upstream: `{"Id":"abc","GraphDriver":{"Data":["/var/lib/docker/overlay2/abc/merged"]}}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, "/v1.53/containers/abc/json", tt.upstream)
			err := New(Options{RedactMountPaths: true}).ModifyResponse(resp)
			if tt.wantErr {
				if !errors.Is(err, ErrResponseRejected) {
					t.Fatalf("ModifyResponse() error = %v, want ErrResponseRejected", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ModifyResponse() error = %v, want nil", err)
			}
			body, readErr := io.ReadAll(resp.Body)
			if readErr != nil {
				t.Fatalf("read body: %v", readErr)
			}
			for _, sentinel := range []string{"tank/ctr", "/tank/ctr"} {
				if strings.Contains(string(body), sentinel) {
					t.Errorf("%q survived redaction in %s", sentinel, body)
				}
			}
		})
	}
}
