package filter

import (
	"archive/tar"
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	testHostArchive = "oci-archive:/x/img.tar"
	testHostStore   = "containers-storage:[vfs@/x+/y]name"
)

func hostImageTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestBuildPolicyRefusesHostImages runs builds with every other build option
// open, so only the host image check can refuse them.
func TestBuildPolicyRefusesHostImages(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, target string
		files        map[string]string
		raw          []byte
		docker       bool
		blind        bool
		refused      bool
	}{
		{name: "FROM archive", target: "/libpod/build", files: map[string]string{"Containerfile": "FROM " + testHostArchive + "\n"}, refused: true},
		{name: "FROM archive on the compat path", target: "/build", files: map[string]string{"Dockerfile": "FROM " + testHostArchive + "\n"}, refused: true},
		{name: "COPY from a store", target: "/libpod/build", files: map[string]string{"Dockerfile": "FROM alpine\nCOPY --from=" + testHostStore + " /a /b\n"}, refused: true},
		{name: "build argument", target: "/libpod/build?buildargs=%7B%22X%22:%22" + testHostArchive + "%22%7D", files: map[string]string{"Dockerfile": "ARG X=alpine\nFROM $X\n"}, refused: true},
		{name: "ARG from an earlier file", target: "/libpod/build?dockerfile=%5B%22a%22,%22b%22%5D", files: map[string]string{"a": "ARG X=" + testHostArchive + "\nFROM alpine AS a\n", "b": "FROM ${X:-alpine}\n"}, refused: true},
		{name: "stage ARG from an earlier file", target: "/libpod/build?dockerfile=%5B%22a%22,%22b%22%5D", files: map[string]string{"a": "FROM alpine\nARG X=" + testHostArchive + "\n", "b": "COPY --from=$X /a /b\n"}, refused: true},
		{name: "from parameter", target: "/libpod/build?from=" + testHostArchive, files: map[string]string{"Dockerfile": "FROM alpine\n"}, refused: true},
		{name: "from parameter in another case", target: "/libpod/build?From=" + testHostArchive, files: map[string]string{"Dockerfile": "FROM alpine\n"}, refused: true},
		{name: "from parameter with a variable", target: "/libpod/build?from=$X", files: map[string]string{"Dockerfile": "ARG X=" + testHostArchive + "\nFROM alpine\n"}, refused: true},
		{name: "uppercase platform", target: "/libpod/build?platform=OCI/amd64", files: map[string]string{"Dockerfile": "FROM ${TARGETOS}:/x\n"}, refused: true},
		{name: "platform with a version", target: "/libpod/build?platform=" + url.QueryEscape("foo(1)/amd64"), files: map[string]string{"Dockerfile": "FROM ${TARGETOS/foo/oci-archive:}/x\n"}, refused: true},
		{name: "same file listed again", target: "/libpod/build?dockerfile=" + url.QueryEscape(`["a","s1","app","s2","./app","s3","app","z"]`), files: map[string]string{"a": "FROM alpine\n", "s1": "ENV C=d\n", "s2": "ENV C=i\n", "s3": "ENV C=r:\n", "app": "ENV P=${P}${C}\n", "z": "COPY --from=${P}/etc / /x\n"}, refused: true},
		{name: "sbom scanner image", target: "/libpod/build?sbom-scanner-image=oci-archive:/x", files: map[string]string{"Dockerfile": "FROM alpine\n"}, refused: true},
		{name: "long s in setenv", target: "/libpod/build?%C5%BFetenv=P%3Doci-archive:/x", files: map[string]string{"Dockerfile": "FROM alpine\nCOPY --from=$P / /x\n"}, refused: true},
		{name: "context image with a variable", target: "/libpod/build?additionalbuildcontexts=base%3Dimage:oci-archive$Z:/x", files: map[string]string{"Dockerfile": "FROM base\n"}, refused: true},
		{name: "legacy context image with quotes", target: "/libpod/build?additionalbuildcontexts=" + url.QueryEscape(`{"base":{"IsImage":true,"Value":"o''ci-archive:/x"}}`), files: map[string]string{"Dockerfile": "FROM base\n"}, refused: true},
		{name: "platform variant", target: "/libpod/build?platform=linux/arm/docker-daemon:app:1", files: map[string]string{"Dockerfile": "FROM $TARGETVARIANT\n"}, refused: true},
		{name: "additional image context", target: "/libpod/build?additionalbuildcontexts=a=image:" + testHostArchive, files: map[string]string{"Dockerfile": "FROM alpine\n"}, refused: true},
		{name: "legacy additional image context", target: "/libpod/build?additionalbuildcontexts=%7B%22a%22:%7B%22IsImage%22:true,%22Value%22:%22" + testHostArchive + "%22%7D%7D", files: map[string]string{"Dockerfile": "FROM alpine\n"}, refused: true},
		{name: "remote context", target: "/libpod/build?remote=https://example.com/a.tar", refused: true},
		{name: "remote Dockerfile", target: "/libpod/build?dockerfile=https://example.com/Dockerfile", files: map[string]string{"a": "x"}, refused: true},
		{name: "body that can't be read", target: "/libpod/build", raw: []byte("\x28\xb5\x2f\xfd rest"), refused: true},

		{name: "ordinary build", target: "/libpod/build", files: map[string]string{"Dockerfile": "ARG V\nFROM alpine:$V AS b\nARG TARGETARCH\nRUN --mount=type=cache,id=$TARGETARCH,target=/c true\nFROM scratch\nCOPY --from=b /a /b\n"}},
		{name: "from parameter naming a registry", target: "/libpod/build?from=alpine:3", files: map[string]string{"Dockerfile": "FROM alpine\n"}},
		{name: "additional registry context", target: "/libpod/build?additionalbuildcontexts=a=image:docker://alpine", files: map[string]string{"Dockerfile": "FROM alpine\n"}},
		{name: "acknowledged", target: "/libpod/build?from=" + testHostArchive, files: map[string]string{"Dockerfile": "FROM " + testHostArchive + "\n"}, blind: true},
		{name: "dockerd remote context", target: "/build?remote=https://example.com/a.tar", docker: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := tc.raw
			if tc.files != nil {
				body = hostImageTar(t, tc.files)
			}
			policy := newBuildPolicy(BuildOptions{
				PodmanUpstream: !tc.docker, AllowRemoteContext: true, AllowHostNetwork: true,
				AllowRunInstructions: true, AllowBlindWrites: tc.blind, AllowedPodmanControls: []string{"from"},
			})
			req := httptest.NewRequest(http.MethodPost, tc.target, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/x-tar")
			reason, err := policy.inspect(nil, req, req.URL.Path)
			if err != nil {
				t.Fatal(err)
			}
			if (reason != "") != tc.refused {
				t.Fatalf("reason = %q, want refused %v", reason, tc.refused)
			}
			if !tc.refused && !tc.blind && !tc.docker {
				forwarded, err := io.ReadAll(req.Body)
				if err != nil || !bytes.Equal(forwarded, body) {
					t.Fatalf("forwarded %d bytes, %v; want the %d sent", len(forwarded), err, len(body))
				}
			}
		})
	}
}

func TestCreateBodiesRefuseHostImages(t *testing.T) {
	t.Parallel()
	infra := LibpodPodCreateOptions{}
	cases := []struct {
		name, path, body, want string
	}{
		{"compat image", "/containers/create", `{"Image":"` + testHostStore + `"}`, "image store"},
		{"compat image mount", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"image","Source":"` + testHostStore + `","Target":"/m"}]}}`, "image store"},
		{"libpod image", "/libpod/containers/create", `{"image":"` + testHostStore + `"}`, "image store"},
		{"libpod image volume", "/libpod/containers/create", `{"image":"alpine","image_volumes":[{"source":"` + testHostStore + `","Destination":"/m"}]}`, "image store"},
		{"pod infra store", "/libpod/pods/create", `{"infra_image":"` + testHostStore + `"}`, "image store"},
		{"pod infra archive", "/libpod/pods/create", `{"infra_image":"` + testHostArchive + `"}`, "daemon host"},
		{"pod image volume", "/libpod/pods/create", `{"image_volumes":[{"Source":"` + testHostStore + `"}]}`, "image store"},
		{"compat store beside a legacy field", "/containers/create", `{"Image":"` + testHostStore + `","Privileged":true}`, "image store"},
		{"libpod store in a body that doesn't decode", "/libpod/containers/create", `{"image":"` + testHostStore + `","image_volumes":5}`, "image store"},
		{"pod store in a body that doesn't decode", "/libpod/pods/create", `{"infra_image":"` + testHostStore + `","image_volumes":5}`, "image store"},
		{"command text", "/containers/create", `{"Image":"alpine","Cmd":["skopeo","` + testHostStore + `"]}`, ""},
		{"pod infra", "/libpod/pods/create", `{"infra_image":"localhost/podman-pause:5"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			var reason string
			var err error
			switch tc.path {
			case "/containers/create":
				reason, err = newContainerCreatePolicy(ContainerCreateOptions{}).inspect(nil, req, tc.path)
			case "/libpod/containers/create":
				reason, err = newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{}).inspect(nil, req, tc.path)
			default:
				infra := infra
				infra.AllowedInfraImageRegistries = []string{"localhost"}
				reason, err = newLibpodPodCreatePolicy(infra).inspect(nil, req, tc.path)
			}
			if rejection, ok := requestRejectionFromError(err); ok && rejection.hard {
				reason = rejection.reason
			} else if err != nil {
				t.Fatal(err)
			} else if strings.Contains(tc.want, "image store") {
				t.Errorf("reason %q can be let through by a rollout mode", reason)
			}
			if tc.want == "" && strings.Contains(reason, "image store") || tc.want != "" && !strings.Contains(reason, tc.want) {
				t.Errorf("reason = %q, want %q in it", reason, tc.want)
			}
		})
	}
}

func TestManifestPolicyRefusesHostImages(t *testing.T) {
	t.Parallel()
	const list = "/libpod/manifests/app"
	form := func(first, artifact string) (string, string) {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for i, content := range []string{first, artifact} {
			part, err := w.CreateFormFile("f", []string{"body", "file"}[i])
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(part, content)
		}
		_ = w.Close()
		return buf.String(), w.FormDataContentType()
	}
	big := strings.Repeat("a", 3<<20)
	badForm, badType := form(`{"operation":"update","images":["`+testHostArchive+`"]}`, "x")
	goodForm, goodType := form(`{"operation":"update"}`, big)
	cases := []struct {
		name, method, target, body, contentType string
		blind, refused                          bool
	}{
		{name: "update", method: http.MethodPut, target: list, body: `{"operation":"update","images":["` + testHostArchive + `"]}`, refused: true},
		{name: "key in another case", method: http.MethodPut, target: list, body: `{"Images":["` + testHostArchive + `"]}`, refused: true},
		{name: "older add route", method: http.MethodPost, target: list + "/add", body: `{"images":["` + testHostArchive + `"]}`, refused: true},
		{name: "create body", method: http.MethodPost, target: list, body: `{"images":["` + testHostArchive + `"]}`, refused: true},
		{name: "multipart type on a JSON route", method: http.MethodPost, target: list + "/add", contentType: "multipart/form-data; boundary=x", body: `{"images":["` + testHostArchive + `"]}` + "\r\n--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n{}\r\n--x--\r\n", refused: true},
		{name: "nested name ending in push", method: http.MethodPost, target: "/libpod/manifests/a/b/push", body: `{"images":["` + testHostArchive + `"]}`, refused: true},
		{name: "create query", method: http.MethodPost, target: "/libpod/manifests/create?name=a&images=" + testHostArchive, refused: true},
		{name: "subject", method: http.MethodPut, target: list, body: `{"subject":"` + testHostArchive + `"}`, refused: true},
		{name: "artifact subject", method: http.MethodPut, target: list, body: `{"artifact_subject":"` + testHostArchive + `"}`, refused: true},
		{name: "artifact file by path", method: http.MethodPut, target: list, body: `{"artifact_files":["/etc/shadow"]}`, refused: true},
		{name: "multipart", method: http.MethodPut, target: list, body: badForm, contentType: badType, refused: true},
		{name: "not JSON", method: http.MethodPut, target: list, body: `{"images":`, refused: true},
		{name: "store when acknowledged", method: http.MethodPut, target: list, body: `{"images":["` + testHostStore + `"]}`, blind: true, refused: true},

		{name: "archive when acknowledged", method: http.MethodPut, target: list, body: `{"images":["` + testHostArchive + `"]}`, blind: true},
		{name: "registry image", method: http.MethodPut, target: list, body: `{"operation":"update","images":["docker://example.com/a:1"],"annotations":{"a":"` + testHostArchive + `"}}`},
		{name: "create with no body", method: http.MethodPost, target: list},
		{name: "uploaded artifact", method: http.MethodPut, target: list, body: goodForm, contentType: goodType},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			reason, err := newLibpodManifestPolicy(tc.blind).inspect(nil, req, req.URL.Path)
			if rejection, ok := requestRejectionFromError(err); ok && rejection.hard {
				reason = rejection.reason
			} else if err != nil {
				t.Fatal(err)
			}
			if (reason != "") != tc.refused {
				t.Fatalf("reason = %q, want refused %v", reason, tc.refused)
			}
			if forwarded, err := io.ReadAll(req.Body); err != nil || string(forwarded) != tc.body {
				t.Fatalf("forwarded %d bytes, %v; want the %d sent", len(forwarded), err, len(tc.body))
			}
		})
	}
}

// Rollout modes let a policy denial through, but not an image store path.
func TestImageStoreBodiesRefusedInWarnMode(t *testing.T) {
	t.Parallel()
	rule, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/containers/create", `{"Image":"` + testHostStore + `"}`},
		{http.MethodPost, "/libpod/containers/create", `{"image":"` + testHostStore + `"}`},
		{http.MethodPost, "/libpod/pods/create", `{"infra_image":"` + testHostStore + `"}`},
		{http.MethodPut, "/libpod/manifests/app", `{"images":["` + testHostStore + `"]}`},
		{http.MethodPut, "/libpod/manifests/a/push", `{"images":["` + testHostStore + `"]}`},
		{http.MethodPost, "/libpod/manifests/a/b/push", `{"images":["` + testHostStore + `"]}`},
	} {
		reached := false
		next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })
		h := MiddlewareWithOptions([]*CompiledRule{rule}, testLogger(), Options{})(next)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		h.ServeHTTP(w, r.WithContext(logging.WithMeta(r.Context(), &logging.RequestMeta{RolloutMode: "warn"})))
		if reached || w.Code != http.StatusForbidden {
			t.Errorf("%s %s: reached upstream = %v, status = %d", tc.method, tc.path, reached, w.Code)
		}
	}
}

// A deny rule skips the body inspectors, and warn and audit forward the request.
func TestImageStoreBodiesRefusedOnPassThrough(t *testing.T) {
	t.Parallel()
	deny, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path, body string
		refused                  bool
	}{
		{"compat", http.MethodPost, "/containers/create", `{"Image":"` + testHostStore + `"}`, true},
		{"compat image mount", http.MethodPost, "/containers/create", `{"Image":"a","HostConfig":{"Mounts":[{"Type":"image","Source":"` + testHostStore + `"}]}}`, true},
		{"libpod", http.MethodPost, "/libpod/containers/create", `{"image":"` + testHostStore + `"}`, true},
		{"pod", http.MethodPost, "/libpod/pods/create", `{"infra_image":"` + testHostStore + `"}`, true},
		{"manifest", http.MethodPut, "/libpod/manifests/app", `{"images":["` + testHostStore + `"]}`, true},
		{"manifest named push", http.MethodPost, "/libpod/manifests/a/b/push", `{"images":["` + testHostStore + `"]}`, true},
		{"body that doesn't decode", http.MethodPost, "/libpod/containers/create", `{"image":"` + testHostStore + `","image_volumes":5}`, true},
		{"key in two cases", http.MethodPost, "/containers/create", `{"Image":"a","image":"` + testHostStore + `"}`, true},
		{"manifest key in two cases", http.MethodPut, "/libpod/manifests/app", `{"images":["a"],"Images":["` + testHostStore + `"]}`, true},
		{"text after the body", http.MethodPost, "/libpod/containers/create", `{"image":"` + testHostStore + `"} x`, true},
		{"text after a manifest", http.MethodPut, "/libpod/manifests/app", `{"images":["` + testHostStore + `"]} x`, true},
		{"harmless manifest key in two cases", http.MethodPut, "/libpod/manifests/app", `{"images":["alpine"],"Images":["busybox"]}`, false},
		{"harmless key in two cases", http.MethodPost, "/containers/create", `{"Image":"a","image":"b"}`, false},
		{"command text", http.MethodPost, "/containers/create", `{"Image":"a","Cmd":["` + testHostStore + `"]}`, false},
		{"ordinary image", http.MethodPost, "/containers/create", `{"Image":"alpine"}`, false},
		{"no body", http.MethodPost, "/libpod/manifests/app", "", false},
	} {
		for _, mode := range []string{"warn", "audit"} {
			t.Run(tc.name+" "+mode, func(t *testing.T) {
				t.Parallel()
				forwarded := "nothing"
				next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					forwarded = string(body)
				})
				h := MiddlewareWithOptions([]*CompiledRule{deny}, testLogger(), Options{})(next)
				w := httptest.NewRecorder()
				r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				h.ServeHTTP(w, r.WithContext(logging.WithMeta(r.Context(), &logging.RequestMeta{RolloutMode: mode})))
				if tc.refused && (forwarded != "nothing" || w.Code != http.StatusForbidden) {
					t.Errorf("forwarded %q, status = %d", forwarded, w.Code)
				}
				if !tc.refused && forwarded != tc.body {
					t.Errorf("forwarded %q, want the body unchanged", forwarded)
				}
			})
		}
	}
}

// An image trust setup error comes before the image names are read.
func TestImageStoreBodyRefusedAfterTrustError(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/containers/create", "/libpod/containers/create"} {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"Image":"`+testHostStore+`"}`))
		if rejection := passThroughStoreRejection(testLogger(), httptest.NewRecorder(), r, path); rejection == nil || rejection.reasonCode != reasonCodeImageStoreReference {
			t.Errorf("%s: rejection = %+v", path, rejection)
		}
	}
}

// Podman reads only the first part of a manifest's multipart body, so it can act
// on one that's cut off.
func TestMultipartManifestOnPassThrough(t *testing.T) {
	t.Parallel()
	const path = "/libpod/manifests/app"
	for name, tc := range map[string]struct {
		body string
		code string
	}{
		"cut off":    {"--b\r\n\r\n" + `{"images":["` + testHostStore + `"]}`, reasonCodeRequestBodyInspectionFailed},
		"no parts":   {"nothing", reasonCodeRequestBodyInspectionFailed},
		"store path": {"--b\r\n\r\n" + `{"images":["` + testHostStore + `"]}` + "\r\n--b--\r\n", reasonCodeImageStoreReference},
		"ordinary":   {"--b\r\n\r\n" + `{"images":["alpine"]}` + "\r\n--b--\r\n", ""},
	} {
		r := httptest.NewRequest(http.MethodPut, path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		rejection := passThroughStoreRejection(testLogger(), httptest.NewRecorder(), r, path)
		switch {
		case tc.code == "" && rejection != nil:
			t.Errorf("%s: rejection = %v", name, rejection)
		case tc.code != "" && (rejection == nil || rejection.reasonCode != tc.code):
			t.Errorf("%s: rejection = %+v, want %s", name, rejection, tc.code)
		}
		if left, _ := io.ReadAll(r.Body); string(left) != tc.body {
			t.Errorf("%s: body changed to %q", name, left)
		}
	}
}
