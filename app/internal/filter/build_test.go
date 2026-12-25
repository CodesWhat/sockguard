package filter

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMiddlewareDeniesRemoteBuildContextByDefault(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected remote build context to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/build?remote=https%3A%2F%2Fgithub.com%2Facme%2Fapp.git", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "remote") {
		t.Fatalf("reason = %q, want remote-context denial", body.Reason)
	}
}

func TestMiddlewareDeniesBuildWithHostNetworkByDefault(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected host-network build to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/build?networkmode=host", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "host network") {
		t.Fatalf("reason = %q, want host-network denial", body.Reason)
	}
}

func TestMiddlewareAllowsBuildWithHostNetworkWhenConfigured(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Build: BuildOptions{
				AllowHostNetwork: true,
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := boundedRequest(t, http.MethodPost, "/build?networkmode=host", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestMiddlewareDeniesBuildWithRunInstructionByDefault(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected build to be denied")
	}))

	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", "FROM busybox\nRUN id\n")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "RUN") {
		t.Fatalf("reason = %q, want RUN denial", body.Reason)
	}
}

func TestMiddlewareInspectsNativeLibpodBuildRequests(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}

	tests := []struct {
		name       string
		path       string
		dockerfile string
		headers    http.Header
		wantReason string
	}{
		{
			name:       "host network",
			path:       "/libpod/build?networkmode=host",
			dockerfile: "FROM busybox\nCOPY . /app\n",
			wantReason: "host network",
		},
		{
			name:       "version-prefixed remote context",
			path:       "/v5.0.0/libpod/build?remote=https%3A%2F%2Fgithub.com%2Facme%2Fapp.git",
			wantReason: "remote build context",
		},
		{
			name:       "malformed registry authentication header",
			path:       "/libpod/build",
			dockerfile: "FROM busybox\nCOPY . /app\n",
			headers: http.Header{
				"X-Registry-Config": []string{"not-valid-base64!!!"},
			},
			wantReason: "X-Registry-Config header is not valid base64",
		},
		{
			name:       "version-prefixed Dockerfile RUN",
			path:       "/v5.0.0/libpod/build",
			dockerfile: "FROM busybox\nRUN id\n",
			wantReason: "RUN instructions",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body io.Reader
			if tt.dockerfile != "" {
				body = bytes.NewReader(mustBuildContextTar(t, "Dockerfile", tt.dockerfile))
			}
			req := boundedRequest(t, http.MethodPost, tt.path, body)
			for name, values := range tt.headers {
				req.Header[name] = append([]string(nil), values...)
			}
			rec := httptest.NewRecorder()
			upstreamCalls := 0
			handler := verboseMiddleware([]*CompiledRule{allowed, denied}, testLogger())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusNoContent)
			}))

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if upstreamCalls != 0 {
				t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
			}
			var response DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(response.Reason, tt.wantReason) {
				t.Fatalf("reason = %q, want substring %q", response.Reason, tt.wantReason)
			}
		})
	}
}

func TestMiddlewareDeniesUnsafeNativeLibpodBuildQueryControls(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}

	tests := []struct {
		name       string
		target     string
		headers    http.Header
		wantReason string
	}{
		{
			name:       "additional URL context",
			target:     "/libpod/build?additionalbuildcontexts=docs%3Durl%3Ahttps%3A%2F%2Fexample.com%2Fdocs.tar",
			wantReason: "remote additional build context",
		},
		{
			name:       "version-prefixed additional image context",
			target:     "/v5.6.0/libpod/build?additionalbuildcontexts=base%3Dimage%3Adocker.io%2Flibrary%2Falpine%3A3.22",
			wantReason: "remote additional build context",
		},
		{
			name:       "mixed-case additional URL context",
			target:     "/libpod/build?AdditionalBuildContexts=docs%3Durl%3Ahttps%3A%2F%2Fexample.com%2Fdocs.tar",
			wantReason: "ambiguous additionalbuildcontexts query parameter",
		},
		{
			name:       "legacy JSON additional URL context",
			target:     "/libpod/build?additionalbuildcontexts=%7B%22docs%22%3A%7B%22IsURL%22%3Atrue%2C%22IsImage%22%3Afalse%2C%22Value%22%3A%22https%3A%2F%2Fexample.com%2Fdocs.tar%22%2C%22DownloadedCache%22%3A%22%22%7D%7D",
			wantReason: "remote additional build context",
		},
		{
			name:       "later remote value cannot hide behind first local value",
			target:     "/v5.6.0/libpod/build?additionalbuildcontexts=base%3Dimage%3Aalpine%3A3.22&additionalbuildcontexts=docs%3Durl%3Ahttps%3A%2F%2Fexample.com%2Fdocs.tar",
			wantReason: "remote additional build context",
		},
		{
			name:       "later primary remote context cannot hide behind empty first value",
			target:     "/libpod/build?remote=&remote=https%3A%2F%2Fexample.com%2Fcontext.tar",
			wantReason: "ambiguous remote query parameter",
		},
		{
			name:       "mixed-case primary remote context",
			target:     "/libpod/build?Remote=https%3A%2F%2Fexample.com%2Fcontext.tar",
			wantReason: "ambiguous remote query parameter",
		},
		{
			name:       "later host network cannot hide behind bridge first value",
			target:     "/libpod/build?networkmode=bridge&networkmode=host",
			wantReason: "ambiguous networkmode query parameter",
		},
		{
			name:       "mixed-case host network",
			target:     "/libpod/build?NetworkMode=host",
			wantReason: "ambiguous networkmode query parameter",
		},
		{
			name:       "malformed additional context",
			target:     "/libpod/build?additionalbuildcontexts=missing-name-value-separator",
			wantReason: "additional build context",
		},
		{
			name:       "malformed legacy JSON additional context",
			target:     "/libpod/build?additionalbuildcontexts=%7B%22docs%22%3A",
			wantReason: "additional build context",
		},
		{
			name:       "duplicate additional context name",
			target:     "/libpod/build?additionalbuildcontexts=docs%3Dimage%3Aalpine%3A3.22&additionalbuildcontexts=docs%3Durl%3Ahttps%3A%2F%2Fexample.com%2Fdocs.tar",
			wantReason: "additional build context",
		},
		{
			name:       "singular volume host mount",
			target:     "/libpod/build?volume=%2Fsrv%2Fsecrets%3A%2Frun%2Fsecrets%3Aro",
			wantReason: "host volume",
		},
		{
			name:       "mixed-case volume host mount",
			target:     "/libpod/build?Volume=%2Fsrv%2Fsecrets%3A%2Frun%2Fsecrets%3Aro",
			wantReason: "host volume",
		},
		{
			name:       "plural volumes host mount",
			target:     "/v5.6.0/libpod/build?volumes=%2Fsrv%2Fsecrets%3A%2Frun%2Fsecrets%3Aro",
			wantReason: "host volume",
		},
		{
			name:       "transient run mount",
			target:     "/libpod/build?transientRunMounts=type%3Dbind%2Csrc%3D%2Fsrv%2Fsecrets%2Ctarget%3D%2Frun%2Fsecrets",
			wantReason: "host volume",
		},
		{
			name:       "mixed-case transient run mount",
			target:     "/libpod/build?TransientRunMounts=type%3Dbind%2Csrc%3D%2Fsrv%2Fsecrets%2Ctarget%3D%2Frun%2Fsecrets",
			wantReason: "host volume",
		},
		{
			name:       "resource usage log file",
			target:     "/libpod/build?rusage=true&rusagelogfile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "resource usage log",
		},
		{
			name:       "version-prefixed resource usage log with uppercase boolean",
			target:     "/v5.6.0/libpod/build?rusage=TRUE&rusagelogfile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "resource usage log",
		},
		{
			name:       "standalone resource usage log file",
			target:     "/libpod/build?rusagelogfile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "resource usage log",
		},
		{
			name:       "mixed-case resource usage log file",
			target:     "/libpod/build?RusageLogFile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "ambiguous rusagelogfile query parameter",
		},
		{
			name:       "disabled resource usage still cannot expose a log file",
			target:     "/libpod/build?rusage=False&rusagelogfile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "resource usage log",
		},
		{
			name:       "earlier resource usage log cannot hide behind final empty value",
			target:     "/libpod/build?rusagelogfile=%2Fetc%2Fsockguard-build-rusage&rusagelogfile=",
			wantReason: "ambiguous rusagelogfile query parameter",
		},
		{
			name:       "later resource usage log cannot hide behind first empty value",
			target:     "/libpod/build?rusagelogfile=&rusagelogfile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "ambiguous rusagelogfile query parameter",
		},
		{
			name:       "malformed mixed-case resource usage boolean",
			target:     "/libpod/build?rusage=TrUe",
			wantReason: "malformed rusage",
		},
		{
			name:       "version-prefixed malformed uppercase on resource usage boolean",
			target:     "/v5.6.0/libpod/build?rusage=ON",
			wantReason: "malformed rusage",
		},
		{
			name:       "empty resource usage boolean",
			target:     "/libpod/build?rusage=",
			wantReason: "malformed rusage",
		},
		{
			name:       "malformed repeated resource usage boolean cannot hide behind valid final value",
			target:     "/libpod/build?rusage=invalid&rusage=true",
			wantReason: "malformed rusage",
		},
		{
			name:       "malformed final resource usage boolean cannot hide behind valid first value",
			target:     "/libpod/build?rusage=true&rusage=invalid",
			wantReason: "malformed rusage",
		},
		{
			name:   "multipart additional local context",
			target: "/libpod/build",
			headers: http.Header{
				"Content-Type": []string{"multipart/form-data; boundary=sockguard-test"},
			},
			wantReason: "multipart build context",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
			req := httptest.NewRequest(http.MethodPost, tt.target, bytes.NewReader(payload))
			for name, values := range tt.headers {
				req.Header[name] = append([]string(nil), values...)
			}
			rec := httptest.NewRecorder()
			upstreamCalls := 0
			handler := verboseMiddleware([]*CompiledRule{allowed, denied}, testLogger())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusNoContent)
			}))

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if upstreamCalls != 0 {
				t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
			}
			var response DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(response.Reason, tt.wantReason) {
				t.Fatalf("reason = %q, want substring %q", response.Reason, tt.wantReason)
			}
		})
	}
}

// TestMiddlewareDeniesPodmanBuildControlsOnTheCompatPath pins that the
// Podman-only build controls are gated on the Docker-compat POST /build as
// well as on POST /libpod/build. Podman serves both from one handler
// (compat.BuildImage), so on a Podman upstream the compat path honors volume
// host mounts, url:/image: additional contexts and the rusagelogfile
// daemon-host write. Those were gated only on the /libpod/ prefix, so a build
// sent to /build slipped them past the proxy. moby's POST /build reads none of
// these query parameters (confirmed against moby 29.5.2), so no Docker client
// sends them and gating them on the compat path narrows nothing legitimate.
func TestMiddlewareDeniesPodmanBuildControlsOnTheCompatPath(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}

	tests := []struct {
		name       string
		target     string
		wantReason string
	}{
		{
			name:       "volume host mount",
			target:     "/build?volume=%2Fsrv%2Fsecrets%3A%2Frun%2Fsecrets%3Aro",
			wantReason: "host volume",
		},
		{
			name:       "version-prefixed volume host mount",
			target:     "/v1.45/build?volume=%2F%3A%2Fhost",
			wantReason: "host volume",
		},
		{
			name:       "mixed-case volume host mount",
			target:     "/build?Volume=%2Fsrv%3A%2Frun",
			wantReason: "host volume",
		},
		{
			name:       "transient run mount",
			target:     "/build?transientRunMounts=type%3Dbind%2Csrc%3D%2Fsrv%2Csrc%3D%2Frun",
			wantReason: "host volume",
		},
		{
			name:       "url additional build context",
			target:     "/build?additionalbuildcontexts=docs%3Durl%3Ahttps%3A%2F%2Fexample.com%2Fdocs.tar",
			wantReason: "remote additional build context",
		},
		{
			name:       "resource usage log file",
			target:     "/build?rusage=true&rusagelogfile=%2Fetc%2Fsockguard-build-rusage",
			wantReason: "resource usage log",
		},
		{
			name:       "standalone resource usage log file",
			target:     "/v1.45/build?rusagelogfile=%2Fetc%2Fcron.d%2Fsgprobe",
			wantReason: "resource usage log",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
			req := httptest.NewRequest(http.MethodPost, tt.target, bytes.NewReader(payload))
			rec := httptest.NewRecorder()
			upstreamCalls := 0
			handler := verboseMiddleware([]*CompiledRule{allowed, denied}, testLogger())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusNoContent)
			}))

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if upstreamCalls != 0 {
				t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
			}
			var response DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(response.Reason, tt.wantReason) {
				t.Fatalf("reason = %q, want substring %q", response.Reason, tt.wantReason)
			}
		})
	}
}

// TestMiddlewareAllowsPlainCompatBuild is the positive control for the gate
// above: a compat build with none of the Podman-only controls still reaches
// the daemon, so the new check does not deny ordinary Docker builds.
func TestMiddlewareAllowsPlainCompatBuild(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}

	payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
	req := boundedRequest(t, http.MethodPost, "/v1.45/build?t=mine%2Fapp%3Av1&networkmode=bridge", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	upstreamCalls := 0
	handler := verboseMiddleware([]*CompiledRule{allowed, denied}, testLogger())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls++
		w.WriteHeader(http.StatusNoContent)
	}))

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if upstreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls)
	}
}

func TestMiddlewareAppliesNativeLibpodBuildControlAcknowledgements(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}

	tests := []struct {
		name    string
		target  string
		headers http.Header
		options BuildOptions
	}{
		{
			name:    "additional URL context uses remote context acknowledgement",
			target:  "/libpod/build?additionalbuildcontexts=docs%3Durl%3Ahttps%3A%2F%2Fexample.com%2Fdocs.tar",
			options: BuildOptions{AllowRemoteContext: true},
		},
		{
			name:    "legacy JSON image context uses remote context acknowledgement",
			target:  "/v5.5.2/libpod/build?additionalbuildcontexts=%7B%22base%22%3A%7B%22IsURL%22%3Afalse%2C%22IsImage%22%3Atrue%2C%22Value%22%3A%22alpine%3A3.22%22%2C%22DownloadedCache%22%3A%22%22%7D%7D",
			options: BuildOptions{AllowRemoteContext: true},
		},
		{
			name:    "volume uses blind-write acknowledgement",
			target:  "/libpod/build?volume=%2Fsrv%2Fcache%3A%2Fcache",
			options: BuildOptions{AllowBlindWrites: true},
		},
		{
			name:    "local path additional context uses blind-write acknowledgement",
			target:  "/libpod/build?additionalbuildcontexts=docs%3Dlocalpath%3A%2Fsrv%2Fdocs",
			options: BuildOptions{AllowBlindWrites: true},
		},
		{
			name:    "resource usage log uses blind-write acknowledgement",
			target:  "/libpod/build?rusage=True&rusagelogfile=%2Fvar%2Flog%2Fsockguard-build-rusage",
			options: BuildOptions{AllowBlindWrites: true},
		},
		{
			name:    "standalone resource usage log uses blind-write acknowledgement",
			target:  "/v5.6.0/libpod/build?rusagelogfile=%2Fvar%2Flog%2Fsockguard-build-rusage",
			options: BuildOptions{AllowBlindWrites: true},
		},
		{
			name:    "all repeated resource usage values are accepted when valid",
			target:  "/libpod/build?rusage=on&rusage=T&rusage=1&rusage=FALSE&rusage=F&rusage=0",
			options: BuildOptions{},
		},
		{
			name:   "multipart additional context uses blind-write acknowledgement",
			target: "/libpod/build",
			headers: http.Header{
				"Content-Type": []string{"multipart/form-data; boundary=sockguard-test"},
			},
			options: BuildOptions{AllowBlindWrites: true, AllowRunInstructions: true, AllowHostNetwork: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
			req := boundedRequest(t, http.MethodPost, tt.target, bytes.NewReader(payload))
			for name, values := range tt.headers {
				req.Header[name] = append([]string(nil), values...)
			}
			rec := httptest.NewRecorder()
			upstreamCalls := 0
			handler := MiddlewareWithOptions([]*CompiledRule{allowed, denied}, testLogger(), Options{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					Build:                 tt.options,
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusNoContent)
			}))

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
			}
			if upstreamCalls != 1 {
				t.Fatalf("upstream calls = %d, want 1", upstreamCalls)
			}
		})
	}
}

// TestMiddlewareDeniesLocalAdditionalBuildContextsWithoutBlindWrites pins the
// deny for Podman localpath: additional contexts (native and compat build
// routes, plus the legacy JSON form) when insecure_allow_body_blind_writes is
// off. The acknowledged-allow counterpart is in
// TestMiddlewareAppliesNativeLibpodBuildControlAcknowledgements.
func TestMiddlewareDeniesLocalAdditionalBuildContextsWithoutBlindWrites(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/**", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}

	const wantReason = "uninspectable additional build context requires insecure_allow_body_blind_writes"
	tests := []struct {
		name   string
		target string
	}{
		{"native libpod localpath", "/libpod/build?additionalbuildcontexts=docs%3Dlocalpath%3A%2Fsrv%2Fdocs"},
		{"version-prefixed native libpod localpath", "/v5.5.2/libpod/build?additionalbuildcontexts=docs%3Dlocalpath%3A%2Fsrv%2Fdocs"},
		{"compat build localpath", "/build?additionalbuildcontexts=docs%3Dlocalpath%3A%2Fsrv%2Fdocs"},
		{"version-prefixed compat build localpath", "/v1.45/build?additionalbuildcontexts=docs%3Dlocalpath%3A%2Fsrv%2Fdocs"},
		{"legacy JSON local context", "/libpod/build?additionalbuildcontexts=%7B%22base%22%3A%7B%22IsURL%22%3Afalse%2C%22IsImage%22%3Afalse%2C%22Value%22%3A%22%2Fsrv%2Fbase%22%2C%22DownloadedCache%22%3A%22%22%7D%7D"},
		{"legacy JSON local context on compat build", "/build?additionalbuildcontexts=%7B%22base%22%3A%7B%22IsURL%22%3Afalse%2C%22IsImage%22%3Afalse%2C%22Value%22%3A%22%2Fsrv%2Fbase%22%2C%22DownloadedCache%22%3A%22%22%7D%7D"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
			req := httptest.NewRequest(http.MethodPost, tt.target, bytes.NewReader(payload))
			rec := httptest.NewRecorder()
			upstreamCalls := 0
			handler := MiddlewareWithOptions([]*CompiledRule{allowed}, testLogger(), Options{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					// Remote contexts are acknowledged so only the blind-write
					// requirement can be the cause of the denial.
					Build: BuildOptions{AllowRemoteContext: true, AllowBlindWrites: false},
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusNoContent)
			}))

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if upstreamCalls != 0 {
				t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
			}
			var response DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(response.Reason, wantReason) {
				t.Fatalf("reason = %q, want substring %q", response.Reason, wantReason)
			}
		})
	}
}

func TestMiddlewareRejectsMalformedLibpodAdditionalContextDespiteAcknowledgements(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}
	handler := MiddlewareWithOptions([]*CompiledRule{allowed, denied}, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Build: BuildOptions{
				AllowRemoteContext:   true,
				AllowRunInstructions: true,
				AllowBlindWrites:     true,
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("malformed additional build context reached upstream")
	}))

	req := httptest.NewRequest(http.MethodPost, "/libpod/build?additionalbuildcontexts=docs%3Durl%3A", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

func TestMiddlewareRejectsMalformedLibpodRusageDespiteAcknowledgements(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}
	handler := MiddlewareWithOptions([]*CompiledRule{allowed, denied}, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Build: BuildOptions{
				AllowRemoteContext:   true,
				AllowHostNetwork:     true,
				AllowRunInstructions: true,
				AllowBlindWrites:     true,
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("malformed rusage value reached upstream")
	}))

	req := httptest.NewRequest(http.MethodPost, "/libpod/build?rusage=true&rusage=TrUe&rusagelogfile=%2Ftmp%2Frusage", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	var response DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(response.Reason, "malformed rusage") {
		t.Fatalf("reason = %q, want malformed rusage denial", response.Reason)
	}
}

func TestMiddlewareBlindWriteAcknowledgementDoesNotBypassLibpodBuildRestrictions(t *testing.T) {
	allowed, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/build", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile allow rule: %v", err)
	}
	denied, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	if err != nil {
		t.Fatalf("compile deny rule: %v", err)
	}
	handler := MiddlewareWithOptions([]*CompiledRule{allowed, denied}, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Build: BuildOptions{
				AllowRunInstructions: true,
				AllowBlindWrites:     true,
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("restricted Podman build reached upstream")
	}))

	req := httptest.NewRequest(http.MethodPost, "/libpod/build?rusage=true&rusagelogfile=%2Ftmp%2Frusage&networkmode=host", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	var response DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(response.Reason, "host network") {
		t.Fatalf("reason = %q, want host network denial", response.Reason)
	}
}

func TestMiddlewareAllowsBuildWithoutRunInstructionsAndPreservesBody(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
	wantDigest := sha256.Sum256(payload)

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if gotDigest := sha256.Sum256(body); gotDigest != wantDigest {
			t.Fatalf("body sha256 = %s, want %s", hex.EncodeToString(gotDigest[:]), hex.EncodeToString(wantDigest[:]))
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

// TestMiddlewareDeniesBuildWithDuplicateDockerfileTarEntry guards against a
// tar context carrying two entries at the requested Dockerfile path: standard
// tar/archive extraction is last-entry-wins, so scanning (and approving on)
// only the first, benign entry would let a later, RUN-carrying entry reach
// the daemon unmodified and unscanned. The request must be denied rather
// than approved on the first entry's content.
func TestMiddlewareDeniesBuildWithDuplicateDockerfileTarEntry(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected build to be denied")
	}))

	payload := mustBuildContextTarDuplicateDockerfile(t, "FROM busybox\nCOPY . /app\n", "FROM busybox\nRUN id\n")
	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "unable to inspect") {
		t.Fatalf("reason = %q, want an uninspectable-context denial", body.Reason)
	}
}

func TestBuildContextStreaming(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	payload := mustBuildContextTar(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
	wantDigest := sha256.Sum256(payload)
	downstreamResult := make(chan error, 1)

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			downstreamResult <- fmt.Errorf("read body: %w", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if gotDigest := sha256.Sum256(body); gotDigest != wantDigest {
			downstreamResult <- fmt.Errorf(
				"body sha256 = %s, want %s",
				hex.EncodeToString(gotDigest[:]),
				hex.EncodeToString(wantDigest[:]),
			)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.ContentLength != int64(len(payload)) {
			downstreamResult <- fmt.Errorf("content length = %d, want %d", r.ContentLength, len(payload))
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		downstreamResult <- nil
		w.WriteHeader(http.StatusNoContent)
	}))

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	if _, err := fmt.Fprintf(
		conn,
		"POST /build HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-tar\r\nConnection: close\r\n\r\n",
		strings.TrimPrefix(server.URL, "http://"),
	); err != nil {
		t.Fatalf("write request headers: %v", err)
	}

	const chunkSize = 37
	for offset := 0; offset < len(payload); offset += chunkSize {
		end := offset + chunkSize
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[offset:end]
		if _, err := fmt.Fprintf(conn, "%x\r\n", len(chunk)); err != nil {
			t.Fatalf("write chunk size: %v", err)
		}
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("write chunk body: %v", err)
		}
		if _, err := io.WriteString(conn, "\r\n"); err != nil {
			t.Fatalf("write chunk trailer: %v", err)
		}
	}
	if _, err := io.WriteString(conn, "0\r\n\r\n"); err != nil {
		t.Fatalf("write terminal chunk: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, http.StatusNoContent, body)
	}

	select {
	case err := <-downstreamResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for downstream build handler")
	}
}

func TestMiddlewareAllowsRunInstructionsWhenConfigured(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Build: BuildOptions{
				AllowRunInstructions: true,
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", "FROM busybox\nRUN id\n")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestBuildGzipTruncationDenial(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	payload := mustBuildContextGzipTarSeed(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")
	truncated := payload[:len(payload)-8]

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected truncated gzip build context to be denied")
	}))

	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(truncated))
	req.Header.Set("Content-Type", "application/gzip")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Reason != "unable to inspect build request" {
		t.Fatalf("reason = %q, want %q", body.Reason, "unable to inspect build request")
	}
}

func TestMiddlewareDeniesOversizedBuildContext(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected oversized build context to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/build", nil)
	req.Body = io.NopCloser(&repeatingByteReader{remaining: maxBuildContextBytes + 1, value: 'A'})
	req.ContentLength = maxBuildContextBytes + 1
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// An oversized request entity is 413, not a 403 policy denial — matching
	// every other body-limited inspector (service, swarm, exec, container).
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "exceeds") {
		t.Fatalf("reason = %q, want body-limit denial", body.Reason)
	}
}

func TestSpoolRequestBodyToTempFileWrapsCopyError(t *testing.T) {
	sentinel := errors.New("close failed")
	req := httptest.NewRequest(http.MethodPost, "/build", nil)
	req.Body = &erroringReadCloser{
		Reader:   strings.NewReader("FROM busybox\n"),
		closeErr: sentinel,
	}

	spool, size, err := defaultIODeps().spoolRequestBodyToTempFile(req, "sockguard-build-test-", 1024)
	if err == nil {
		t.Fatal("expected spoolRequestBodyToTempFile() to fail")
	}
	if spool != nil {
		t.Fatalf("spool = %#v, want nil", spool)
	}
	if size != 0 {
		t.Fatalf("size = %d, want 0", size)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(err, sentinel) = false, err = %v", err)
	}
	if !strings.Contains(err.Error(), "spool build body") {
		t.Fatalf("err = %q, want wrapped spool context", err)
	}
}

func TestSpoolRequestBodyToTempFileCreateTempError(t *testing.T) {
	sentinel := errors.New("create temp failed")
	iod := defaultIODeps()
	iod.CreateTempFile = func(string, string) (*os.File, error) { return nil, sentinel }

	req := httptest.NewRequest(http.MethodPost, "/build", strings.NewReader("FROM busybox\n"))
	_, _, err := iod.spoolRequestBodyToTempFile(req, "sockguard-build-test-", 1024)
	if !errors.Is(err, sentinel) {
		t.Fatalf("spoolRequestBodyToTempFile() error = %v, want %v", err, sentinel)
	}
}

func TestSpoolRequestBodyToTempFileRewindError(t *testing.T) {
	sentinel := errors.New("seek failed")
	iod := defaultIODeps()
	iod.SeekToStart = func(*os.File) error { return sentinel }

	req := httptest.NewRequest(http.MethodPost, "/build", strings.NewReader("FROM busybox\n"))
	_, _, err := iod.spoolRequestBodyToTempFile(req, "sockguard-build-test-", 1024)
	if !errors.Is(err, sentinel) {
		t.Fatalf("spoolRequestBodyToTempFile() error = %v, want %v", err, sentinel)
	}
	// The body is already on disk, so the request still carries it.
	t.Cleanup(func() { _ = req.Body.Close() })
	if got, err := io.ReadAll(req.Body); err != nil || string(got) != "FROM busybox\n" {
		t.Fatalf("body after rewind error = %q, %v; want the client's body", got, err)
	}
}

func TestInspectBuildContextWrapsTooLargeError(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		payload     []byte
	}{
		{
			name:        "raw dockerfile",
			contentType: "text/plain",
			payload:     bytes.Repeat([]byte("A"), maxBuildDockerfileBytes+1),
		},
		{
			name:        "tar dockerfile",
			contentType: "application/x-tar",
			payload:     mustBuildContextTar(t, "Dockerfile", strings.Repeat("A", maxBuildDockerfileBytes+1)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := os.CreateTemp("", "sockguard-build-dockerfile-*")
			if err != nil {
				t.Fatalf("CreateTemp: %v", err)
			}
			t.Cleanup(func() {
				_ = file.Close()
				_ = os.Remove(file.Name())
			})

			if _, err := file.Write(tt.payload); err != nil {
				t.Fatalf("Write: %v", err)
			}

			_, err = defaultIODeps().inspectBuildContext(boundedCtx(t), file, tt.contentType, []string{"Dockerfile"})
			if err == nil {
				t.Fatal("expected inspectBuildContext() to fail")
			}
			if !errors.Is(err, errBuildDockerfileTooLarge) {
				t.Fatalf("errors.Is(err, errBuildDockerfileTooLarge) = false, err = %v", err)
			}
			if !strings.Contains(err.Error(), "dockerfile exceeds") {
				t.Fatalf("err = %q, want dockerfile limit context", err)
			}
		})
	}
}

// TestInspectBuildContextAcceptsExactLimit pins the strict `>` boundary on
// the raw Dockerfile read (`len(raw) > maxBuildDockerfileBytes`). A
// CONDITIONALS_BOUNDARY mutation to `>=` would reject a Dockerfile at exactly
// the limit, even though the existing too-large test only proves rejection at
// limit+1. We pad to a deterministic FROM line followed by 'A's filling the
// remainder so the dockerfile-detection heuristic still classifies it.
func TestInspectBuildContextAcceptsExactLimit(t *testing.T) {
	const prefix = "FROM busybox\n"
	payload := make([]byte, maxBuildDockerfileBytes)
	copy(payload, prefix)
	for i := len(prefix); i < len(payload); i++ {
		payload[i] = 'A'
	}

	file, err := os.CreateTemp("", "sockguard-build-dockerfile-exact-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContext at exact limit: err = %v, want nil — mutant `>=` would reject this size", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want none — Dockerfile at exact limit must be accepted", reason)
	}
}

func TestBuildPolicyInspectReadsRawDockerfileShorterThanAGzipHeader(t *testing.T) {
	tests := []struct {
		body string
		want string
	}{
		{body: "FROM a\n", want: ""},
		{body: "RUN id", want: `build denied: RUN instructions are not allowed`},
	}
	for _, tt := range tests {
		t.Run(tt.body, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "build-context-*")
			if err != nil {
				t.Fatalf("CreateTemp: %v", err)
			}
			t.Cleanup(func() { _ = file.Close() })
			if _, err := file.WriteString(tt.body); err != nil {
				t.Fatalf("Write: %v", err)
			}
			reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
			if err != nil {
				t.Fatalf("inspectBuildContext: %v", err)
			}
			if !strings.HasPrefix(reason, tt.want) || (tt.want == "") != (reason == "") {
				t.Fatalf("reason = %q, want prefix %q", reason, tt.want)
			}
		})
	}
}

func TestBuildPolicyInspectRefusesCompressedBodyThatIsNotAGzipTar(t *testing.T) {
	var gzipped bytes.Buffer
	gzw := gzip.NewWriter(&gzipped)
	if _, err := gzw.Write([]byte("FROM busybox\nRUN id\n")); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	tests := []struct {
		name string
		body []byte
	}{
		// The engines decompress it before looking for a tar, so its bytes
		// can't be scanned as instructions.
		{name: "gzipped raw Dockerfile", body: gzipped.Bytes()},
		{name: "bzip2", body: append([]byte("BZh91AY&SY"), bytes.Repeat([]byte{0x01}, 64)...)},
		{name: "xz", body: append([]byte{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, bytes.Repeat([]byte{0x01}, 64)...)},
		{name: "zstd", body: append([]byte{0x28, 0xB5, 0x2F, 0xFD}, bytes.Repeat([]byte{0x01}, 64)...)},
		{name: "empty zstd skippable frame", body: []byte{0x5A, 0x2A, 0x4D, 0x18, 0, 0, 0, 0}},
		{name: "zstd skippable frame", body: append([]byte{0x5A, 0x2A, 0x4D, 0x18, 0x04, 0x00, 0x00, 0x00}, bytes.Repeat([]byte{0x01}, 64)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "build-context-*")
			if err != nil {
				t.Fatalf("CreateTemp: %v", err)
			}
			t.Cleanup(func() { _ = file.Close() })
			if _, err := file.Write(tt.body); err != nil {
				t.Fatalf("Write: %v", err)
			}
			reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
			if err != nil {
				t.Fatalf("inspectBuildContext: %v", err)
			}
			if want := `build denied: unable to inspect Dockerfile "Dockerfile"`; reason != want {
				t.Fatalf("reason = %q, want %q", reason, want)
			}
		})
	}
}

func TestBuildContextUndecodableArchiveRefusedUnlessNothingToScan(t *testing.T) {
	bodies := []struct {
		name string
		body []byte
	}{
		{name: "bzip2", body: append([]byte("BZh91AY&SY"), bytes.Repeat([]byte{0x01}, 64)...)},
		{name: "xz", body: append([]byte{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, bytes.Repeat([]byte{0x01}, 64)...)},
	}
	tests := []struct {
		name         string
		runAllowed   bool
		requireInter bool
		allowRemote  bool
		wantDenied   bool
	}{
		// Nothing is left to scan, so an undecodable context isn't refused.
		{name: "run allowed, remote allowed", runAllowed: true, allowRemote: true, wantDenied: false},
		// The ADD <url> scan can't read the context, so it fails closed.
		{name: "run allowed, remote refused", runAllowed: true, wantDenied: true},
		{name: "run restricted", runAllowed: false, wantDenied: true},
		{name: "require internal networks", runAllowed: true, requireInter: true, wantDenied: true},
	}
	for _, body := range bodies {
		for _, tt := range tests {
			t.Run(body.name+"/"+tt.name, func(t *testing.T) {
				file, err := os.CreateTemp(t.TempDir(), "build-context-*")
				if err != nil {
					t.Fatalf("CreateTemp: %v", err)
				}
				t.Cleanup(func() { _ = file.Close() })
				if _, err := file.Write(body.body); err != nil {
					t.Fatalf("Write: %v", err)
				}
				io_ := defaultIODeps()
				io_.runAllowed = tt.runAllowed
				io_.requireInternalNetworks = tt.requireInter
				io_.allowRemoteContext = tt.allowRemote
				reason, err := io_.inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
				if err != nil {
					t.Fatalf("inspectBuildContext: %v", err)
				}
				if (reason != "") != tt.wantDenied {
					t.Fatalf("reason = %q, wantDenied = %v", reason, tt.wantDenied)
				}
			})
		}
	}
}

func TestLooksLikeDockerfile(t *testing.T) {
	tests := []struct {
		name        string
		raw         []byte
		contentType string
		want        bool
	}{
		{
			name:        "text/plain content type",
			raw:         []byte("some content"),
			contentType: "text/plain; charset=utf-8",
			want:        true,
		},
		{
			name:        "text/plain uppercase",
			raw:         []byte("some content"),
			contentType: "TEXT/PLAIN",
			want:        true,
		},
		{
			name:        "empty bytes",
			raw:         []byte("   \n  "),
			contentType: "",
			want:        false,
		},
		{
			name:        "FROM instruction",
			raw:         []byte("FROM ubuntu:22.04\n"),
			contentType: "",
			want:        true,
		},
		{
			name:        "RUN instruction",
			raw:         []byte("# comment\nFROM busybox\nRUN echo hi\n"),
			contentType: "",
			want:        true,
		},
		{
			name:        "COPY instruction",
			raw:         []byte("COPY . /app\n"),
			contentType: "",
			want:        true,
		},
		{
			name:        "unknown first instruction",
			raw:         []byte("NOTADOCKERFILE arg\n"),
			contentType: "",
			want:        false,
		},
		{
			name:        "only comments",
			raw:         []byte("# this is a comment\n# another comment\n"),
			contentType: "",
			want:        false,
		},
		{
			name:        "ARG instruction",
			raw:         []byte("ARG VERSION=1.0\n"),
			contentType: "",
			want:        true,
		},
		{
			name:        "ENV instruction",
			raw:         []byte("ENV PATH=/usr/local/bin\n"),
			contentType: "",
			want:        true,
		},
		{
			name:        "WORKDIR instruction",
			raw:         []byte("WORKDIR /app\n"),
			contentType: "",
			want:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := looksLikeDockerfile(tt.raw, tt.contentType)
			if got != tt.want {
				t.Fatalf("looksLikeDockerfile(%q, %q) = %v, want %v", tt.raw, tt.contentType, got, tt.want)
			}
		})
	}
}

func TestDockerfileInstruction(t *testing.T) {
	tests := []struct {
		name string
		line string
		want string
	}{
		{name: "empty line", line: "", want: ""},
		{name: "comment line", line: "# this is a comment", want: ""},
		{name: "FROM instruction", line: "FROM ubuntu:22.04", want: "FROM"},
		{name: "run instruction lowercase", line: "run id", want: "RUN"},
		{name: "onbuild run", line: "ONBUILD RUN id", want: "ONBUILD RUN"},
		// Boundary case: exactly 2 fields so `len(fields) < 2` differs from
		// `len(fields) <= 2`. The mutation would early-return "ONBUILD" and
		// hide the inner instruction.
		{name: "onbuild run no args", line: "ONBUILD RUN", want: "ONBUILD RUN"},
		{name: "onbuild without second word", line: "ONBUILD", want: "ONBUILD"},
		{name: "whitespace only line", line: "   ", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dockerfileInstruction(tt.line)
			if got != tt.want {
				t.Fatalf("dockerfileInstruction(%q) = %q, want %q", tt.line, got, tt.want)
			}
		})
	}
}

func TestDockerfileContainsRunInstructionContinuation(t *testing.T) {
	// Exercises the continuation-line (\) branch.
	dockerfile := []byte("FROM busybox\nRUN echo \\\n    hello\n")
	if !dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("expected dockerfileContainsRunInstruction to detect RUN across continuation lines")
	}
}

func TestDockerfileContainsRunInstructionOnbuildRun(t *testing.T) {
	dockerfile := []byte("FROM busybox\nONBUILD RUN echo hi\n")
	if !dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("expected dockerfileContainsRunInstruction to detect ONBUILD RUN")
	}
}

func TestDockerfileContainsRunInstructionTrailingLogical(t *testing.T) {
	// Exercises lines 337-341: the tail-logical block after the loop.
	// A continuation line (\) followed by an empty final line → logical is non-empty
	// when the loop ends, triggering the post-loop instruction check.
	dockerfile := []byte("FROM busybox\nRUN id\\\n")
	if !dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("expected dockerfileContainsRunInstruction to detect trailing RUN continuation")
	}
}

// TestDockerfileContainsRunInstructionTrailingLogicalNotRun covers the
// post-loop branch with a non-RUN instruction so a CONDITIONALS_NEGATION
// flipping the final `instruction == "RUN" || instruction == "ONBUILD RUN"`
// check would incorrectly report a Dockerfile that ends mid-COPY as
// containing RUN.
func TestDockerfileContainsRunInstructionTrailingLogicalNotRun(t *testing.T) {
	dockerfile := []byte("FROM busybox\nCOPY . /app\\\n")
	if dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("trailing non-RUN logical should not be reported as RUN")
	}
}

func TestDockerfileContainsRunInstructionCommentSkipped(t *testing.T) {
	// Exercises lines 315-316: comment lines are skipped when logical is empty.
	dockerfile := []byte("# This is a comment\nFROM busybox\nCOPY . /app\n")
	if dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("expected false when Dockerfile has only comment + FROM + COPY")
	}
}

// TestDockerfileContainsRunInstructionCommentInsideContinuation pins how a
// comment line inside an open continuation is read. BuildKit drops it and
// joins the next line onto the open instruction, so here "RUN id" becomes
// arguments of the FROM and no RUN exists. Appending the comment instead and
// closing the FROM there would read the next line as its own instruction,
// which is how a keyword split around a comment (R, escape, #, UN) went
// unseen. The split-keyword side is covered in the dockerfileinspect tests.
func TestDockerfileContainsRunInstructionCommentInsideContinuation(t *testing.T) {
	dockerfile := []byte("FROM busybox \\\n# inline comment\nRUN id\n")
	if dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("a line joined onto an open FROM across a comment is not a RUN instruction")
	}
	split := []byte("FROM busybox\nR\\\n# inline comment\nUN id\n")
	if !dockerfileContainsRunInstruction(split) {
		t.Fatal("expected a RUN keyword split around a comment line to be detected")
	}
}

func TestDockerfileContainsRunInstructionNegative(t *testing.T) {
	dockerfile := []byte("FROM busybox\nCOPY . /app\n")
	if dockerfileContainsRunInstruction(dockerfile) {
		t.Fatal("expected dockerfileContainsRunInstruction to return false when no RUN")
	}
}

func TestBuildInstructionFiles(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		value      string
		want       []string
		wantReason string
	}{
		{name: "compat default", path: "/build", want: []string{"Dockerfile", "dockerfile"}},
		{name: "libpod default", path: "/libpod/build", want: []string{"Containerfile", "Dockerfile"}},
		{name: "compat named Dockerfile", path: "/build", value: "build/Dockerfile", want: []string{"build/Dockerfile", "build/dockerfile"}},
		{name: "compat named file", path: "/build", value: "build/Containerfile", want: []string{"build/Containerfile"}},
		{name: "libpod named Dockerfile", path: "/libpod/build", value: "build/Dockerfile", want: []string{"build/Dockerfile"}},
		{name: "relative path cleaned", path: "/libpod/build", value: "./build//Containerfile", want: []string{"build/Containerfile"}},
		{name: "dot-dot inside the context", path: "/libpod/build", value: "build/../Containerfile", want: []string{"Containerfile"}},
		{
			// Neither engine trims the value, so neither does the filter.
			name:  "whitespace is part of the name",
			path:  "/libpod/build",
			value: " Containerfile",
			want:  []string{" Containerfile"},
		},
		{name: "whitespace only is a name", path: "/libpod/build", value: "   ", want: []string{"   "}},
		{name: "libpod JSON array", path: "/libpod/build", value: `["Containerfile.a","build/Containerfile.b"]`, want: []string{"Containerfile.a", "build/Containerfile.b"}},
		{name: "libpod JSON array repeats a file", path: "/libpod/build", value: `["Containerfile","Containerfile"]`, want: []string{"Containerfile"}},
		{
			// dockerd reads the whole value as one path.
			name:  "compat JSON array",
			path:  "/build",
			value: `["Containerfile"]`,
			want:  []string{"Containerfile", `["Containerfile"]`},
		},
		{name: "empty JSON array", path: "/libpod/build", value: `[]`, wantReason: "names no Dockerfile"},
		{name: "JSON null", path: "/libpod/build", value: `null`, wantReason: "names no Dockerfile"},
		{name: "empty JSON array on compat", path: "/build", value: `[]`, want: []string{"[]"}},
		{name: "empty name in a JSON array", path: "/libpod/build", value: `[""]`, want: []string{"."}},
		{name: "JSON string is one path", path: "/libpod/build", value: `"Containerfile"`, want: []string{`"Containerfile"`}},
		{name: "JSON array of mixed types is one path", path: "/libpod/build", value: `["Containerfile",1]`, want: []string{`["Containerfile",1]`}},
		{name: "remote https Dockerfile", path: "/libpod/build", value: "https://example.com/Containerfile", wantReason: "remote Dockerfile"},
		{name: "remote http Dockerfile in an array", path: "/libpod/build", value: `["Containerfile","http://example.com/Containerfile"]`, wantReason: "remote Dockerfile"},
		{name: "remote Dockerfile on compat", path: "/build", value: "https://example.com/Dockerfile", wantReason: "remote Dockerfile"},
		{name: "uppercase scheme is a path", path: "/libpod/build", value: "HTTPS://example.com/Containerfile", want: []string{"HTTPS:/example.com/Containerfile"}},
		{name: "absolute path", path: "/libpod/build", value: "/home/user/app/Containerfile", wantReason: "absolute path"},
		{name: "absolute path on compat", path: "/build", value: "/Dockerfile", wantReason: "absolute path"},
		{name: "podman-remote out-of-context file", path: "/libpod/build", value: `["/home/user/other/Containerfile"]`, wantReason: "absolute path"},
		{name: "parent directory", path: "/libpod/build", value: "../Containerfile", wantReason: "outside the build context"},
		{name: "parent directory after cleaning", path: "/build", value: "build/../../Dockerfile", wantReason: "outside the build context"},
		{name: "preprocessed file", path: "/libpod/build", value: "Containerfile.in", wantReason: "C preprocessor"},
		{name: "preprocessed file on compat", path: "/build", value: `["Containerfile","build/Containerfile.in"]`, wantReason: "C preprocessor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := buildInstructionFiles(tt.path, tt.value)
			if tt.wantReason != "" {
				if !strings.Contains(reason, tt.wantReason) {
					t.Fatalf("buildInstructionFiles(%q, %q) reason = %q, want substring %q", tt.path, tt.value, reason, tt.wantReason)
				}
				return
			}
			if reason != "" {
				t.Fatalf("buildInstructionFiles(%q, %q) reason = %q, want none", tt.path, tt.value, reason)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("buildInstructionFiles(%q, %q) = %q, want %q", tt.path, tt.value, got, tt.want)
			}
		})
	}
}

func TestBuildContextEntryName(t *testing.T) {
	tests := []struct{ in, want string }{
		{in: "Dockerfile", want: "Dockerfile"},
		{in: "./Dockerfile", want: "Dockerfile"},
		{in: "/Dockerfile", want: "Dockerfile"},
		{in: "//Dockerfile", want: "Dockerfile"},
		{in: "Dockerfile/", want: "Dockerfile"},
		{in: "build//./Containerfile", want: "build/Containerfile"},
		{in: "build/../Dockerfile", want: "Dockerfile"},
		{in: "../Dockerfile", want: "Dockerfile"},
		{in: " Dockerfile", want: " Dockerfile"},
		{in: "dockerfile", want: "dockerfile"},
		{in: "", want: ""},
		{in: ".", want: ""},
		{in: "./", want: ""},
		{in: "/", want: ""},
	}
	for _, tt := range tests {
		if got := buildContextEntryName(tt.in); got != tt.want {
			t.Errorf("buildContextEntryName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// buildContextTarEntry is one entry of a tar written by
// mustBuildContextTarEntries: a regular file unless typeflag says otherwise.
type buildContextTarEntry struct {
	name     string
	typeflag byte
	body     string
	linkname string
}

func mustBuildContextTarEntries(t testing.TB, entries ...buildContextTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.typeflag, Linkname: entry.linkname, Mode: 0o644}
		if header.Typeflag == tar.TypeXGlobalHeader {
			header = &tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "global"}}
		}
		if header.Typeflag == 0 {
			header.Typeflag = tar.TypeReg
		}
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(entry.body))
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write tar header %q: %v", entry.name, err)
		}
		if header.Size > 0 {
			if _, err := tw.Write([]byte(entry.body)); err != nil {
				t.Fatalf("write tar body %q: %v", entry.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

// TestInspectBuildContextTarFollowsWhatExtractionLeavesOnDisk covers the ways a
// later tar entry changes what the engine reads at a name an earlier entry
// wrote. Both engines unpack the context before reading a Dockerfile from it,
// replace a path with the next entry for it, and write through a symlink an
// earlier entry left on the path (go.podman.io/storage 1.62.0
// pkg/archive/archive.go Unpack and extractTarFileEntry; moby/go-archive
// 0.3.3 Unpack).
func TestInspectBuildContextTarFollowsWhatExtractionLeavesOnDisk(t *testing.T) {
	const (
		harmless = "FROM busybox\nCOPY . /app\n"
		runs     = "FROM busybox\nRUN id\n"
	)
	file := func(name, body string) buildContextTarEntry {
		return buildContextTarEntry{name: name, body: body}
	}
	symlink := func(name, target string) buildContextTarEntry {
		return buildContextTarEntry{name: name, typeflag: tar.TypeSymlink, linkname: target}
	}
	hardlink := func(name, target string) buildContextTarEntry {
		return buildContextTarEntry{name: name, typeflag: tar.TypeLink, linkname: target}
	}
	dir := func(name string) buildContextTarEntry {
		return buildContextTarEntry{name: name, typeflag: tar.TypeDir}
	}
	tests := []struct {
		name       string
		files      []string
		entries    []buildContextTarEntry
		wantReason string
	}{
		{name: "harmless Dockerfile", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{dir("./"), file("Dockerfile", harmless)}},
		{name: "Dockerfile with RUN", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", runs)}, wantReason: `RUN instructions are not allowed in "Dockerfile"`},
		{name: "symlinks elsewhere in the context", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{symlink("node_modules/.bin/tool", "../tool/cli.js"), file("Dockerfile", harmless), file("app/Dockerfile", runs)}},
		{name: "global header", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{{typeflag: tar.TypeXGlobalHeader}, file("Dockerfile", harmless)}},
		{name: "either candidate with RUN", files: []string{"Containerfile", "Dockerfile"}, entries: []buildContextTarEntry{file("Containerfile", harmless), file("Dockerfile", runs)}, wantReason: `RUN instructions are not allowed in "Dockerfile"`},
		{name: "one candidate present", files: []string{"Containerfile", "Dockerfile"}, entries: []buildContextTarEntry{file("Containerfile", harmless)}},
		{name: "no candidate present", files: []string{"Containerfile", "Dockerfile"}, entries: []buildContextTarEntry{file("app.go", "package main")}, wantReason: `unable to inspect Dockerfile "Containerfile" or "Dockerfile"`},
		{name: "same name spelled with leading slashes", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), file("//Dockerfile", runs)}, wantReason: `unable to inspect Dockerfile "Dockerfile"`},
		{name: "regular file replaced by a symlink", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), file("steps", runs), symlink("Dockerfile", "steps")}, wantReason: `unable to inspect Dockerfile "Dockerfile"`},
		{name: "regular file replaced by a hard link", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("steps", runs), file("Dockerfile", harmless), {name: "Dockerfile", typeflag: tar.TypeLink, linkname: "steps"}}, wantReason: `unable to inspect Dockerfile "Dockerfile"`},
		{name: "Dockerfile is a symlink", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("steps", runs), symlink("Dockerfile", "steps")}, wantReason: `unable to inspect Dockerfile "Dockerfile"`},
		{name: "Containerfile is a dangling symlink", files: []string{"Containerfile", "Dockerfile"}, entries: []buildContextTarEntry{symlink("Containerfile", "missing"), file("Dockerfile", harmless)}, wantReason: `unable to inspect Dockerfile "Containerfile"`},
		{name: "Dockerfile is a directory", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{dir("Dockerfile/")}, wantReason: `unable to inspect Dockerfile "Dockerfile"`},
		{name: "written through a symlinked directory", files: []string{"Containerfile", "Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("here", "."), file("here/Containerfile", runs)}, wantReason: `unable to inspect build context: tar entry "here/Containerfile" is written through a symlink`},
		{name: "written through an absolute symlink", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("a/root", "/"), file("a/root/Dockerfile", runs)}, wantReason: "is written through a symlink"},
		{name: "symlink chained through a symlink", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("a", "."), symlink("a/b", "."), file("b/Dockerfile", runs)}, wantReason: `tar entry "a/b" is written through a symlink`},
		{name: "written through a hard link to a symlink", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("a", "."), hardlink("b", "a"), file("b/Dockerfile", runs)}, wantReason: `tar entry "b/Dockerfile" is written through a symlink`},
		{name: "written through a chain of hard links", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("a", "."), hardlink("b", "a"), hardlink("c", "./x/../b"), file("c/Dockerfile", runs)}, wantReason: `tar entry "c/Dockerfile" is written through a symlink`},
		{name: "hard link to a symlink named through another", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("a", "."), hardlink("b", "a/a"), file("b/Dockerfile", runs)}, wantReason: `tar entry "b/Dockerfile" is written through a symlink`},
		{name: "hard link to a symlink made through a symlink", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink("a", "."), hardlink("a/b", "a"), file("b/Dockerfile", runs)}, wantReason: `tar entry "a/b" is written through a symlink`},
		{name: "hard link to a regular file", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), file("dir/a", harmless), hardlink("dir/b", "dir/a"), file("dir/Dockerfile", runs)}},
		{name: "directory on the path replaced by a symlink", files: []string{"build/Containerfile"}, entries: []buildContextTarEntry{file("build/Containerfile", harmless), file("other/Containerfile", runs), symlink("build", "other")}, wantReason: `tar entry "build" replaces a directory on the path to a Dockerfile`},
		{name: "context root replaced", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{file("Dockerfile", harmless), symlink(".", "elsewhere")}, wantReason: "replaces the build context root"},
		{name: "context root directory entry", files: []string{"Dockerfile"}, entries: []buildContextTarEntry{dir("."), dir("/"), file("Dockerfile", harmless)}},
		{name: "case differs", files: []string{"Containerfile", "Dockerfile"}, entries: []buildContextTarEntry{file("containerfile", runs), file("Dockerfile", harmless)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := mustBuildContextTarEntries(t, tt.entries...)
			isTar, reason, err := defaultIODeps().inspectBuildContextTar(tar.NewReader(bytes.NewReader(payload)), tt.files)
			if err != nil {
				t.Fatalf("inspectBuildContextTar() error = %v", err)
			}
			if !isTar {
				t.Fatal("inspectBuildContextTar() isTar = false, want true")
			}
			if tt.wantReason == "" {
				if reason != "" {
					t.Fatalf("reason = %q, want none", reason)
				}
				return
			}
			if !strings.Contains(reason, tt.wantReason) {
				t.Fatalf("reason = %q, want substring %q", reason, tt.wantReason)
			}
		})
	}
}

// TestInspectBuildContextTarBoundsTheSymlinksItTracks fills the symlink set,
// then sends a Dockerfile under a symlink the scan no longer has room to
// remember. It is refused, and one at the context root still is not.
func TestInspectBuildContextTarBoundsTheSymlinksItTracks(t *testing.T) {
	entries := make([]buildContextTarEntry, 0, maxTrackedBuildContextLinks+3)
	for i := range maxTrackedBuildContextLinks {
		entries = append(entries, buildContextTarEntry{name: fmt.Sprintf("l/%d", i), typeflag: tar.TypeSymlink, linkname: "."})
	}
	entries = append(entries,
		buildContextTarEntry{name: "here", typeflag: tar.TypeSymlink, linkname: "."},
		buildContextTarEntry{name: "Dockerfile", body: "FROM busybox\n"},
	)
	payload := mustBuildContextTarEntries(t, entries...)
	_, reason, err := defaultIODeps().inspectBuildContextTar(tar.NewReader(bytes.NewReader(payload)), []string{"Dockerfile"})
	if err != nil || reason != "" {
		t.Fatalf("root Dockerfile after the cap: reason = %q, err = %v, want neither", reason, err)
	}

	payload = mustBuildContextTarEntries(t, append(entries, buildContextTarEntry{name: "here/Dockerfile", body: "FROM busybox\nRUN id\n"})...)
	_, reason, err = defaultIODeps().inspectBuildContextTar(tar.NewReader(bytes.NewReader(payload)), []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContextTar() error = %v", err)
	}
	if !strings.Contains(reason, "may be written through one of more than") {
		t.Fatalf("reason = %q, want the symlink cap refusal", reason)
	}
}

// TestInspectBuildContextReadsAShortRawDockerfile covers a raw Dockerfile
// shorter than one tar block. The tar probe used to fail on it with an
// unexpected EOF, which refused the build as uninspectable.
func TestInspectBuildContextReadsAShortRawDockerfile(t *testing.T) {
	for _, tt := range []struct {
		body, wantReason string
	}{
		{body: "FROM busybox\nCOPY . /app\n"},
		{body: "FROM busybox\nRUN id\n", wantReason: "build denied: RUN instructions are not allowed"},
	} {
		file, err := os.CreateTemp("", "sockguard-build-short-*")
		if err != nil {
			t.Fatalf("CreateTemp: %v", err)
		}
		t.Cleanup(func() {
			_ = file.Close()
			_ = os.Remove(file.Name())
		})
		if _, err := file.WriteString(tt.body); err != nil {
			t.Fatalf("Write: %v", err)
		}
		reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
		if err != nil {
			t.Fatalf("inspectBuildContext(%q) error = %v", tt.body, err)
		}
		if reason != tt.wantReason {
			t.Fatalf("inspectBuildContext(%q) reason = %q, want %q", tt.body, reason, tt.wantReason)
		}
	}
}

func TestInspectBuildContextFromGzipTar(t *testing.T) {
	// A gzip tar whose Dockerfile has no RUN passes.
	payload := mustBuildContextGzipTarSeed(t, "Dockerfile", "FROM busybox:latest\nCOPY . /app\n")
	file, err := os.CreateTemp("", "sockguard-build-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "application/gzip", []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContext() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("inspectBuildContext() reason = %q, want none", reason)
	}
}

func TestInspectBuildContextFromTarWithoutTheDockerfile(t *testing.T) {
	// A tar that does NOT contain a "Dockerfile" entry is refused, and is not
	// read again as a raw Dockerfile.
	payload := mustBuildContextTar(t, "OtherFile", "FROM busybox\n")
	file, err := os.CreateTemp("", "sockguard-build-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContext() error = %v, want nil", err)
	}
	if want := `build denied: unable to inspect Dockerfile "Dockerfile"`; reason != want {
		t.Fatalf("inspectBuildContext() reason = %q, want %q", reason, want)
	}
}

func TestInspectBuildContextInitialRewindError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-build-rewind-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(name) })

	_, err = defaultIODeps().inspectBuildContext(context.Background(), file, "text/plain", []string{"Dockerfile"})
	if err == nil || !strings.Contains(err.Error(), "rewind build context reader") {
		t.Fatalf("inspectBuildContext() error = %v, want rewind build context reader failure", err)
	}
}

func TestInspectBuildContextRewindAfterGzipProbeError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-build-rewind-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(mustBuildContextTar(t, "Dockerfile", "FROM busybox\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	iod := defaultIODeps()
	realSeekToStart := iod.SeekToStart
	var seekCalls int
	sentinel := errors.New("second rewind failed")
	iod.SeekToStart = func(file *os.File) error {
		seekCalls++
		if seekCalls == 2 {
			return sentinel
		}
		return realSeekToStart(file)
	}

	_, err = iod.inspectBuildContext(boundedCtx(t), file, "application/x-tar", []string{"Dockerfile"})
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectBuildContext() error = %v, want %v", err, sentinel)
	}
}

func TestInspectBuildContextRewindAfterTarProbeError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-build-rewind-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(bytes.Repeat([]byte("A"), 512)); err != nil {
		t.Fatalf("Write: %v", err)
	}

	iod := defaultIODeps()
	realSeekToStart := iod.SeekToStart
	var seekCalls int
	sentinel := errors.New("third rewind failed")
	iod.SeekToStart = func(file *os.File) error {
		seekCalls++
		if seekCalls == 3 {
			return sentinel
		}
		return realSeekToStart(file)
	}

	_, err = iod.inspectBuildContext(boundedCtx(t), file, "", []string{"Dockerfile"})
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectBuildContext() error = %v, want %v", err, sentinel)
	}
}

func TestInspectBuildContextRawReadError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-build-raw-read-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(bytes.Repeat([]byte("A"), 512)); err != nil {
		t.Fatalf("Write: %v", err)
	}

	sentinel := errors.New("raw read failed")
	iod := defaultIODeps()
	iod.ReadAllLimited = func(io.Reader, int64) ([]byte, error) { return nil, sentinel }

	_, err = iod.inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectBuildContext() error = %v, want %v", err, sentinel)
	}
}

func TestTempFileBodyCloseRemovesFile(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-tempclose-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	name := file.Name()

	body := &tempFileBody{file: file, path: name, io: defaultIODeps()}
	if err := body.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Fatalf("expected file %q to be removed after Close(), got err = %v", name, err)
	}
}

func TestTempFileBodyCloseIdempotentOnAlreadyRemoved(t *testing.T) {
	// If the file was already removed the second Close should not return an error.
	file, err := os.CreateTemp("", "sockguard-tempclose2-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	name := file.Name()
	if err := os.Remove(name); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	body := &tempFileBody{file: file, path: name, io: defaultIODeps()}
	// Close will fail on the file descriptor (already closed? no, we didn't
	// close it yet) but Remove should return IsNotExist which is ignored.
	_ = body.Close() // tolerate either outcome; just must not panic
}

func TestTempFileBodyCloseReturnsRemoveError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-tempclose-error-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	sentinel := errors.New("remove failed")
	iod := defaultIODeps()
	iod.RemoveFilePath = func(string) error { return sentinel }
	t.Cleanup(func() { _ = file.Close() })

	body := &tempFileBody{file: file, path: file.Name(), io: iod}
	if err := body.Close(); !errors.Is(err, sentinel) {
		t.Fatalf("Close() error = %v, want %v", err, sentinel)
	}
}

func TestTempFileBodyCloseReturnsCloseError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-tempclose-closeerr-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	body := &tempFileBody{file: file, path: file.Name(), io: defaultIODeps()}
	if err := body.Close(); err == nil {
		t.Fatal("Close() error = nil, want file close error")
	}
}

func TestSpoolRequestBodyToTempFileHandlesTooLargeBody(t *testing.T) {
	// Body that is exactly maxBytes+1 bytes → tooLarge = true.
	const max = 16
	payload := bytes.Repeat([]byte("x"), max+1)
	req := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(payload))

	original := &trackingReadCloser{reader: bytes.NewReader(append(payload, "tail"...))}
	req.Body = original
	req.ContentLength = -1

	spool, size, err := defaultIODeps().spoolRequestBodyToTempFile(req, "sockguard-test-", max)
	if err != nil {
		t.Fatalf("spoolRequestBodyToTempFile() error = %v", err)
	}
	if spool == nil {
		t.Fatal("spool = nil, want non-nil")
		return
	}
	if !spool.tooLarge {
		t.Fatal("spool.tooLarge = false, want true")
	}
	if size != max+1 {
		t.Fatalf("size = %d, want %d", size, max+1)
	}
	// The spooled part and the unread rest read back as the one body, and the
	// original stays open until that body is closed.
	if original.closed {
		t.Fatal("original body closed while it still has bytes to forward")
	}
	if got, err := io.ReadAll(req.Body); err != nil || string(got) != string(payload)+"tail" {
		t.Fatalf("body = %q, %v; want %q", got, err, string(payload)+"tail")
	}
	if req.ContentLength != -1 {
		t.Fatalf("ContentLength = %d, want the client's -1 left alone", req.ContentLength)
	}
	if err := req.Body.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !original.closed {
		t.Fatal("closing the spooled body did not close the original")
	}
}

func TestBuildPolicyAllowsRemoteContextWhenRunInstructionsAllowed(t *testing.T) {
	// Remote context + allowRunInstructions = pass-through (no body inspection).
	p := buildPolicy{allowRemoteContext: true, allowRunInstructions: true}
	req := httptest.NewRequest(http.MethodPost, "/build?remote=https://github.com/acme/app", nil)
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}
}

func TestBuildPolicyDeniesRemoteContextWithHostNetwork(t *testing.T) {
	p := buildPolicy{allowRemoteContext: true, allowRunInstructions: true}
	req := httptest.NewRequest(http.MethodPost, "/build?remote=https://github.com/acme/app&networkmode=host", nil)
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "host network") {
		t.Fatalf("reason = %q, want host-network denial", reason)
	}
}

func TestBuildPolicyDeniesHostNetworkCaseInsensitive(t *testing.T) {
	p := buildPolicy{allowRunInstructions: true}

	for _, networkMode := range []string{"HOST", "Host"} {
		t.Run(networkMode, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/build?networkmode="+networkMode, nil)
			reason, err := p.inspect(nil, req, "/build")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if !strings.Contains(reason, "host network") {
				t.Fatalf("reason = %q, want host-network denial", reason)
			}
		})
	}
}

func TestBuildPolicyDeniesHostNetworkBeforeDisallowedRemoteContext(t *testing.T) {
	p := buildPolicy{allowRemoteContext: false, allowRunInstructions: true}
	req := httptest.NewRequest(http.MethodPost, "/build?remote=https://github.com/acme/app&networkmode=host", nil)
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if !strings.Contains(reason, "host network") {
		t.Fatalf("reason = %q, want host-network denial", reason)
	}
	if strings.Contains(reason, "remote build context") {
		t.Fatalf("reason = %q, want host-network denial to take precedence over remote-context denial", reason)
	}
}

func TestBuildPolicyDeniesRemoteContextWithRunRestriction(t *testing.T) {
	// Remote context + allowRemoteContext=true but allowRunInstructions=false.
	p := buildPolicy{allowRemoteContext: true, allowRunInstructions: false}
	req := httptest.NewRequest(http.MethodPost, "/build?remote=https://github.com/acme/app", nil)
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial when remote context + run restriction")
	}
}

func TestBuildPolicyNilBodyAllowsWhenRunAllowed(t *testing.T) {
	p := buildPolicy{allowRunInstructions: true}
	req := httptest.NewRequest(http.MethodPost, "/build", nil)
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want allow", reason)
	}
}

func TestBuildPolicyInspectEarlyReturnOnNonBuildPath(t *testing.T) {
	// Exercises lines 44-46: r.Method != POST → early return.
	p := buildPolicy{}
	req := httptest.NewRequest(http.MethodGet, "/build", nil)
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestBuildPolicyInspectNilRequestReturnsEmpty(t *testing.T) {
	// Exercises lines 44-46: r == nil → early return.
	p := buildPolicy{}
	reason, err := p.inspect(nil, nil, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestBuildPolicyInspectEmptyBodyReturnsEmpty(t *testing.T) {
	// Exercises lines 75-78: size == 0 after spool.
	p := buildPolicy{}
	req := httptest.NewRequest(http.MethodPost, "/build", strings.NewReader(""))
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty for empty body", reason)
	}
}

func TestBuildPolicyInspectSpoolBodyError(t *testing.T) {
	// Exercises lines 68-70: spoolRequestBodyToTempFile error propagates.
	p := buildPolicy{}
	req := httptest.NewRequest(http.MethodPost, "/build", nil)
	req.Body = &erroringReadCloser{Reader: strings.NewReader("data"), closeErr: io.ErrClosedPipe}
	_, err := p.inspect(nil, req, "/build")
	if err == nil {
		t.Fatal("expected spool error to propagate")
	}
}

func TestBuildPolicyInspectNotADockerfileDenied(t *testing.T) {
	// Exercises lines 86-89: extractBuildDockerfile ok=false → denial.
	// A plain tar without a Dockerfile and no text/plain content-type → not a Dockerfile.
	p := buildPolicy{}
	payload := mustBuildContextTar(t, "app.go", "package main")
	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(payload))
	req.ContentLength = int64(len(payload))
	reason, err := p.inspect(nil, req, "/build")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial when build context has no recognizable Dockerfile")
	}
}

func TestInspectBuildContextTarSkipsUnrelatedDirectory(t *testing.T) {
	// A directory entry that is not on the Dockerfile's path is skipped, and
	// the Dockerfile after it is read.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	// Directory entry (skipped).
	_ = tw.WriteHeader(&tar.Header{Name: "subdir/", Typeflag: tar.TypeDir})
	// Dockerfile entry (found).
	body := "FROM busybox\nRUN id\n"
	_ = tw.WriteHeader(&tar.Header{Name: "Dockerfile", Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o644})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()

	isTar, reason, err := defaultIODeps().inspectBuildContextTar(tar.NewReader(&buf), []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContextTar() error = %v", err)
	}
	if !isTar {
		t.Fatal("inspectBuildContextTar() isTar = false, want true")
	}
	if want := `build denied: RUN instructions are not allowed in "Dockerfile"`; reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
}

func TestInspectBuildContextTarDeniesDuplicateEntry(t *testing.T) {
	// A second tar entry at the same Dockerfile path must not be silently
	// resolved to the first (or last) match: the context is refused as
	// uninspectable.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, body := range []string{"FROM busybox\n", "FROM busybox\nRUN id\n"} {
		_ = tw.WriteHeader(&tar.Header{Name: "Dockerfile", Typeflag: tar.TypeReg, Size: int64(len(body)), Mode: 0o644})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()

	_, reason, err := defaultIODeps().inspectBuildContextTar(tar.NewReader(&buf), []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContextTar() error = %v", err)
	}
	if want := `build denied: unable to inspect Dockerfile "Dockerfile"`; reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
}

func TestInspectBuildContextRawDockerfile(t *testing.T) {
	// A body that is neither gzip nor a tar is read as the Dockerfile itself.
	// 512 'A' bytes fail the tar probe's first header (bad checksum), and with
	// content-type "text/plain" looksLikeDockerfile accepts any content.
	raw := bytes.Repeat([]byte("A"), 512)
	file, err := os.CreateTemp("", "sockguard-build-raw-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(raw); err != nil {
		t.Fatalf("Write: %v", err)
	}

	reason, err := defaultIODeps().inspectBuildContext(boundedCtx(t), file, "text/plain", []string{"Dockerfile"})
	if err != nil {
		t.Fatalf("inspectBuildContext() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("inspectBuildContext() reason = %q, want none for raw content with text/plain", reason)
	}
}

func TestInspectGzipBuildContextCloseError(t *testing.T) {
	file, err := os.CreateTemp("", "sockguard-build-gzip-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	})
	if _, err := file.Write(mustBuildContextGzipTarSeed(t, "Dockerfile", "FROM busybox\nCOPY . /app\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}

	sentinel := errors.New("gzip close failed")
	iod := defaultIODeps()
	iod.CloseReadCloser = func(io.Closer) error { return sentinel }

	_, _, err = iod.inspectGzipBuildContext(boundedCtx(t), file, []string{"Dockerfile"})
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectGzipBuildContext() error = %v, want %v", err, sentinel)
	}
}

func TestInspectBuildContextTarReadError(t *testing.T) {
	sentinel := errors.New("tar read failed")
	iod := defaultIODeps()
	iod.ReadAllLimited = func(io.Reader, int64) ([]byte, error) { return nil, sentinel }

	_, _, err := iod.inspectBuildContextTar(tar.NewReader(bytes.NewReader(mustBuildContextTar(t, "Dockerfile", "FROM busybox\n"))), []string{"Dockerfile"})
	if !errors.Is(err, sentinel) {
		t.Fatalf("inspectBuildContextTar() error = %v, want %v", err, sentinel)
	}
}

func TestDockerfileSyntaxFrontend(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"no directive", "FROM busybox\n", ""},
		{"standard frontend", "# syntax=docker/dockerfile:1\nFROM busybox\n", "docker/dockerfile:1"},
		{"custom frontend", "# syntax=evil/frontend:latest\nFROM busybox\n", "evil/frontend:latest"},
		{"case-insensitive key with spaces", "#   SYNTAX = ghcr.io/x/y:1 \nFROM busybox\n", "ghcr.io/x/y:1"},
		{"escape before syntax still detected", "# escape=`\n# syntax=evil/frontend\nFROM busybox\n", "evil/frontend"},
		{"syntax after blank line is a comment", "\n# syntax=evil/frontend\nFROM busybox\n", ""},
		{"syntax after instruction ignored", "FROM busybox\n# syntax=evil/frontend\n", ""},
		{"syntax after plain comment ignored", "# hello\n# syntax=evil/frontend\nFROM busybox\n", ""},
		{"empty syntax value ignored", "# syntax=\nFROM busybox\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dockerfileSyntaxFrontend([]byte(tt.in)); got != tt.want {
				t.Fatalf("dockerfileSyntaxFrontend(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestMiddlewareDeniesBuildWithSyntaxFrontendByDefault(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected build with a syntax frontend to be denied")
	}))

	// No literal RUN: the parser directive is the bypass vector, since BuildKit
	// delegates parsing to the (attacker-named) frontend image.
	dockerfile := "# syntax=evil/frontend:latest\nFROM busybox\nCOPY . /app\n"
	req := boundedRequest(t, http.MethodPost, "/build", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", dockerfile)))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	var resp DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(resp.Reason, "syntax frontend") {
		t.Fatalf("reason = %q, want syntax-frontend denial", resp.Reason)
	}
}

// readAllBounded is io.ReadAll that gives up after maxStalls consecutive reads
// returning no bytes and no error. A reader that stops making progress without
// signaling EOF or an error would otherwise spin io.ReadAll forever, so a
// broken limitedReader fails the test instead of hanging the package.
func readAllBounded(t *testing.T, r io.Reader) ([]byte, error) {
	t.Helper()
	const maxStalls = 1000
	var out []byte
	buf := make([]byte, 64)
	for stalls := 0; stalls < maxStalls; {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if n == 0 {
			stalls++
		} else {
			stalls = 0
		}
	}
	t.Fatalf("reader made no progress for %d reads and never returned an error or EOF", maxStalls)
	return nil, nil
}

func TestLimitedReaderFailsLoudPastCap(t *testing.T) {
	// More bytes than the cap → loud sentinel error (gzip-bomb guard).
	lr := &limitedReader{r: bytes.NewReader(bytes.Repeat([]byte("A"), 100)), remaining: 10}
	if _, err := readAllBounded(t, lr); !errors.Is(err, errBuildContextDecompressedTooLarge) {
		t.Fatalf("err = %v, want errBuildContextDecompressedTooLarge", err)
	}

	// Exactly the cap → read cleanly, no false positive.
	lr = &limitedReader{r: bytes.NewReader(bytes.Repeat([]byte("B"), 10)), remaining: 10}
	got, err := readAllBounded(t, lr)
	if err != nil {
		t.Fatalf("unexpected err = %v", err)
	}
	if len(got) != 10 {
		t.Fatalf("read %d bytes, want 10", len(got))
	}
}

func TestLimitedReaderHonorsCustomSentinel(t *testing.T) {
	// A non-nil tooLarge sentinel lets each decompression path surface its own
	// deny message (e.g. image-load vs build) instead of the build default.
	sentinel := errors.New("image-load specific too large")
	lr := &limitedReader{r: bytes.NewReader(bytes.Repeat([]byte("A"), 100)), remaining: 10, tooLarge: sentinel}
	if _, err := readAllBounded(t, lr); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want custom sentinel %v", err, sentinel)
	}

	// A nil tooLarge still defaults to the build sentinel (back-compat).
	lr = &limitedReader{r: bytes.NewReader(bytes.Repeat([]byte("A"), 100)), remaining: 10}
	if _, err := readAllBounded(t, lr); !errors.Is(err, errBuildContextDecompressedTooLarge) {
		t.Fatalf("err = %v, want default build sentinel", err)
	}
}

func mustBuildContextTar(t *testing.T, dockerfilePath string, dockerfile string) []byte {
	t.Helper()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, file := range []struct {
		name string
		body string
	}{
		{name: dockerfilePath, body: dockerfile},
		{name: "app.txt", body: "hello"},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Name: file.name,
			Mode: 0o644,
			Size: int64(len(file.body)),
		}); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write([]byte(file.body)); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

// mustBuildContextTarDuplicateDockerfile builds a tar with two entries named
// "Dockerfile" — first, then second — to exercise the last-entry-wins
// ambiguity a real tar/archive extractor resolves but sockguard's inspection
// must not silently trust either side of.
func mustBuildContextTarDuplicateDockerfile(t *testing.T, first, second string) []byte {
	t.Helper()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, body := range []string{first, second} {
		if err := tw.WriteHeader(&tar.Header{
			Name: "Dockerfile",
			Mode: 0o644,
			Size: int64(len(body)),
		}); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func TestMiddlewareDeniesBuildWithMalformedRegistryConfigHeader(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected malformed X-Registry-Config to be denied before reaching upstream")
	}))

	req := httptest.NewRequest(http.MethodPost, "/build", strings.NewReader(""))
	req.Header.Set("X-Registry-Config", "not-valid-base64!!!")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

type repeatingByteReader struct {
	remaining int64
	value     byte
}

func (r *repeatingByteReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	for i := range p {
		p[i] = r.value
	}
	r.remaining -= int64(len(p))
	return len(p), nil
}
