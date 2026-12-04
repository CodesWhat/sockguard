package cmd

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

// TestCredentialCanaryChunkedTrailerThroughBodyMatch sends the credential as a
// chunked request trailer to a route whose rule matches on the body. Body
// matching reads the request to EOF, which is when net/http fills the shared
// trailer map, so the credential can appear there after the carrier layer ran
// and before the proxy clones the request. The daemon must still never see the
// header name or value, whether the trailer was declared or arrived undeclared.
func TestCredentialCanaryChunkedTrailerThroughBodyMatch(t *testing.T) {
	socketPath := shortSocketPath(t, "canary-trailer")
	up := startCanaryUpstream(t, socketPath)

	cfg := config.Defaults()
	cfg.Upstream.Socket = socketPath
	cfg.Health.Enabled = false
	cfg.Response.DenyVerbosity = "verbose"
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/create", Body: map[string][]string{"Image": {"alpine"}}}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny", Reason: "canary deny"},
	}
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	h := buildServeHandler(t, &cfg, newDiscardLogger(), nil, rules, newServeTestDeps())
	addr, _ := startProxyChainServer(t, h)

	wire := canaryCredential().Wire()
	body := `{"Image":"alpine"}`
	chunked := func(body, declare, trailer string) string {
		var b strings.Builder
		b.WriteString("POST /v1.45/containers/create HTTP/1.1\r\nHost: sockguard.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nContent-Type: application/json\r\n")
		b.WriteString(declare)
		b.WriteString("\r\n")
		fmt.Fprintf(&b, "%x\r\n%s\r\n0\r\n", len(body), body)
		b.WriteString(trailer)
		b.WriteString("\r\n")
		return b.String()
	}
	cases := map[string]string{
		"declared trailer":   chunked(body, "Trailer: "+headercredential.HeaderName+"\r\n", headercredential.HeaderName+": "+wire+"\r\n"),
		"declared lowercase": chunked(body, "Trailer: x-sockguard-credential\r\n", "x-sockguard-credential: "+wire+"\r\n"),
		"undeclared trailer": chunked(body, "", headercredential.HeaderName+": "+wire+"\r\n"),
		"malformed trailer":  chunked(body, "Trailer: "+headercredential.HeaderName+"\r\n", headercredential.HeaderName+": "+canaryMalformed+"\r\n"),
	}
	for name, raw := range cases {
		resp := canaryExchange(t, addr, raw)
		assertCanaryAbsent(t, "response to "+name, resp)
		if !strings.HasPrefix(resp, "HTTP/1.1 200 ") {
			t.Errorf("%s: response = %q, want 200 from the daemon", name, resp)
		}
	}

	if up.hitCount("POST /v1.45/containers/create") != len(cases) {
		t.Fatalf("daemon saw %d creates, want %d; the absence check is vacuous otherwise (hits: %v)", up.hitCount("POST /v1.45/containers/create"), len(cases), up.hits)
	}
	resp := canaryExchange(t, addr, chunked(`{"Image":"busybox"}`, "", ""))
	if !strings.HasPrefix(resp, "HTTP/1.1 403 ") || !strings.Contains(resp, "canary deny") {
		t.Errorf("nonmatching image: response = %q, want rule denial", resp)
	}
	if up.hitCount("POST /v1.45/containers/create") != len(cases) {
		t.Fatal("nonmatching image reached the daemon")
	}
	got := up.String()
	assertCanaryAbsent(t, "upstream bytes", got)
	if strings.Contains(strings.ToLower(got), strings.ToLower(headercredential.HeaderName)) {
		t.Errorf("upstream received the %s header name:\n%s", headercredential.HeaderName, got)
	}
}
