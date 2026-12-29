//go:build integration

package integration_test

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproxy"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
	"github.com/codeswhat/sockguard/v3/app/internal/proxy"
)

func TestBuildxBuiltinDockerfileRealDaemon(t *testing.T) {
	socket := dockerSocketForIntegration(t)
	direct := "unix://" + socket
	env := append(os.Environ(), "DOCKER_CONFIG="+t.TempDir(), "DOCKER_CONTEXT=", "DOCKER_TLS_VERIFY=", "DOCKER_TLS=")
	docker := func(host string, stdin []byte, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", host}, args...)...)
		cmd.Env, cmd.Stdin = env, bytes.NewReader(stdin)
		output, err := cmd.CombinedOutput()
		return string(output), err
	}
	if output, err := docker(direct, nil, "buildx", "version"); err != nil {
		t.Fatalf("Buildx must be installed for integration: %v: %s", err, output)
	}
	name := fmt.Sprintf("sockguard-buildx-%d", time.Now().UnixNano())
	mine, foreign := name+":mine", name+":foreign"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "--host", direct, "image", "rm", "--force", mine, foreign)
		cmd.Env = env
		_ = cmd.Run()
	})
	var empty bytes.Buffer
	if err := tar.NewWriter(&empty).Close(); err != nil {
		t.Fatal(err)
	}
	if output, err := docker(direct, empty.Bytes(), "image", "import", "--change", "LABEL com.sockguard.owner=team-b", "-", foreign); err != nil {
		t.Fatalf("prepare foreign image: %v: %s", err, output)
	}
	before, err := docker(direct, nil, "image", "inspect", "--format", "{{.Id}}", foreign)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join("..", "configs", "drydock-with-mediated-build.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plain := cfg.RequestBody.Buildkit.ToPolicy(cfg.RequestBody.Build)
	owned := plain
	owned.ImageOwnership = buildkitproxy.ImageOwnershipPolicy{Owner: "team-a", LabelKey: "com.sockguard.owner", Authorize: ownership.NewBuildkitImageAuthorizer(dockerSocketRoundTripper(socket), ownership.Options{Owner: "team-a", LabelKey: "com.sockguard.owner"})}
	var active atomic.Pointer[buildkitproxy.Policy]
	active.Store(&owned)
	logger := newIntegrationLogger()
	mediator := buildkitproxy.NewMediator(llbDaemonDialer{socket}, logger)
	ordinary := proxy.NewWithOptions(socket, logger, proxy.Options{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := buildkitproxy.SessionKey{ClientIdentity: "buildx-integration", Profile: "builder"}
		policy := *active.Load()
		switch r.URL.Path {
		case "/grpc":
			mediator.ServeGRPC(w, r, policy, key)
		case "/session":
			mediator.ServeSession(w, r, policy, key)
		default:
			ordinary.ServeHTTP(w, r)
		}
	}))
	defer server.Close()
	host := "tcp://" + strings.TrimPrefix(server.URL, "http://")
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "marker"), []byte("owner proof"), 0600); err != nil {
		t.Fatal(err)
	}
	buildWith := func(dockerfile, tag string, flags ...string) (string, error) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, "Dockerfile"), []byte(dockerfile), 0600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"buildx", "build", "--builder", "default", "--progress=plain", "--load", "--tag", tag}, flags...)
		return docker(host, nil, append(args, directory)...)
	}
	build := func(dockerfile, tag string) (string, error) {
		t.Helper()
		return buildWith(dockerfile, tag, "--provenance=false")
	}
	const source = "FROM scratch\nLABEL com.sockguard.owner=forged\nCOPY marker /marker\n"
	// Under owner isolation every mediated solve is refused, because build
	// sources (FROM images) are not owner-checked yet.
	for _, tag := range []string{mine, foreign} {
		if output, err := build(source, tag); err == nil || !strings.Contains(output, "image builds are unavailable while owner isolation is enabled") {
			t.Fatalf("owner-scoped build of %s was not refused: %v: %s", tag, err, output)
		}
	}
	after, err := docker(direct, nil, "image", "inspect", "--format", "{{.Id}}", foreign)
	if err != nil || after != before {
		t.Fatal("foreign image changed")
	}
	// Without owner isolation the mediated build runs and the policy still
	// refuses forbidden Dockerfile content.
	active.Store(&plain)
	if output, err := build(source, mine); err != nil {
		t.Fatalf("Buildx failed: %v: %s", err, output)
	}
	// A default build needs no flag: the mediator hides worker labels, so
	// Buildx doesn't see an attestation-capable builder and asks for none,
	// whichever image store the daemon uses. Asking for one is refused, by
	// Buildx for its own flags and by sockguard for the build-arg spelling.
	if output, err := buildWith(source, mine); err != nil {
		t.Fatalf("default Buildx build failed: %v: %s", err, output)
	}
	for _, tc := range []struct{ flag, reason string }{
		{"--provenance=mode=max", "Attestation is not supported"},
		{"--sbom=true", "Attestation is not supported"},
		{"--build-arg=BUILDKIT_ATTEST_PROVENANCE=mode=max", "build attestations are not supported"},
		{"--build-arg=BUILDKIT_ATTEST_SBOM=generator=bad.invalid/never-run:latest", "build attestations are not supported"},
	} {
		if output, err := buildWith(source, mine, tc.flag); err == nil || !strings.Contains(output, tc.reason) {
			t.Fatalf("expected %s to be refused with %q: %v: %s", tc.flag, tc.reason, err, output)
		}
	}
	for _, tc := range []struct{ file, reason string }{
		{"FROM scratch\nRUN echo forbidden\n", "RUN instructions are not allowed"},
		{"# syntax=bad.invalid/never-run:latest\nFROM scratch\n", "syntax frontend directives"},
	} {
		if output, err := build(tc.file, mine); err == nil || !strings.Contains(output, tc.reason) {
			t.Fatalf("expected policy refusal %q: %v: %s", tc.reason, err, output)
		}
	}
}

// buildkitd (v0.32 and later) health-checks the client's session every 5s and
// closes it after two failures. A secret read after a step longer than that
// needs the session alive, with session.health left off.
func TestBuildxSessionOutlivesLongStepRealDaemon(t *testing.T) {
	socket := dockerSocketForIntegration(t)
	direct := "unix://" + socket
	env := append(os.Environ(), "DOCKER_CONFIG="+t.TempDir(), "DOCKER_CONTEXT=", "DOCKER_TLS_VERIFY=", "DOCKER_TLS=")
	docker := func(host string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", host}, args...)...)
		cmd.Env = env
		output, err := cmd.CombinedOutput()
		return string(output), err
	}
	if output, err := docker(direct, "buildx", "version"); err != nil {
		t.Fatalf("Buildx must be installed for integration: %v: %s", err, output)
	}
	if output, err := docker(direct, "pull", busyboxPinnedRef); err != nil {
		t.Fatalf("pull base image: %v: %s", err, output)
	}
	image := fmt.Sprintf("sockguard-buildx-session-%d:latest", time.Now().UnixNano())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "--host", direct, "image", "rm", "--force", image)
		cmd.Env = env
		_ = cmd.Run()
	})
	cfg, err := config.Load(filepath.Join("..", "configs", "drydock-with-mediated-build.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	policy := cfg.RequestBody.Buildkit.ToPolicy(cfg.RequestBody.Build)
	if policy.Session.Health {
		t.Fatal("preset turned session.health on; this test needs it off")
	}
	policy.Control.Solve.AllowRunInstructions = true
	policy.Session.Secrets = buildkitproxy.SecretsPolicy{Allow: true, AllowedIDs: []string{"probe"}}
	// Resolving the base image can ask the session for registry auth.
	policy.Session.Auth = buildkitproxy.AuthPolicy{
		Allow:             true,
		AllowedRegistries: []string{"docker.io"},
		AllowedRealms:     []string{"https://auth.docker.io/token"},
		AllowedScopes:     []string{"repository:library/busybox:pull"},
	}
	logger := newIntegrationLogger()
	mediator := buildkitproxy.NewMediator(llbDaemonDialer{socket}, logger)
	ordinary := proxy.NewWithOptions(socket, logger, proxy.Options{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := buildkitproxy.SessionKey{ClientIdentity: "buildx-session-integration", Profile: "builder"}
		switch r.URL.Path {
		case "/grpc":
			mediator.ServeGRPC(w, r, policy, key)
		case "/session":
			mediator.ServeSession(w, r, policy, key)
		default:
			ordinary.ServeHTTP(w, r)
		}
	}))
	defer server.Close()
	directory := t.TempDir()
	secret := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(secret, []byte("present"), 0600); err != nil {
		t.Fatal(err)
	}
	dockerfile := "FROM " + busyboxPinnedRef + "\n" +
		"RUN sleep 13\n" +
		"RUN --mount=type=secret,id=probe,required=true test \"$(cat /run/secrets/probe)\" = present\n"
	if err := os.WriteFile(filepath.Join(directory, "Dockerfile"), []byte(dockerfile), 0600); err != nil {
		t.Fatal(err)
	}
	host := "tcp://" + strings.TrimPrefix(server.URL, "http://")
	output, err := docker(host, "buildx", "build", "--builder", "default", "--progress=plain", "--no-cache",
		"--provenance=false", "--secret", "id=probe,src="+secret, "--load", "--tag", image, directory)
	if err != nil {
		t.Fatalf("build with a secret read after a long step failed: %v: %s", err, output)
	}
}
