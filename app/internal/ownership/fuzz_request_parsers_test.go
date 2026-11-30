package ownership

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The targets in this file cover the image reference and route predicates and
// the pull progress scanner. Each asserts an oracle that does not restate the
// implementation: a reference grammar, a superset property, or chunk
// invariance.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzPullStreamScan$' -fuzztime=20s ./internal/ownership/

var imagePushTagOracle = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

var imageDigestOracle = regexp.MustCompile(`^(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$`)

type pullScanResult struct {
	images    []string
	failed    bool
	unparsed  bool
	succeeded bool
	body      string
}

func scanPullStream(t *testing.T, status int, chunks ...[]byte) pullScanResult {
	t.Helper()
	rec := httptest.NewRecorder()
	w := &pullStreamWriter{ResponseWriter: rec}
	w.WriteHeader(status)
	for _, chunk := range chunks {
		if n, err := w.Write(chunk); err != nil || n != len(chunk) {
			t.Fatalf("Write = (%d, %v), want %d", n, err, len(chunk))
		}
		if len(w.pending) > pullStreamLineLimit {
			t.Fatalf("pending line grew to %d bytes, limit %d", len(w.pending), pullStreamLineLimit)
		}
	}
	w.finish()
	if len(w.images) > maxPulledImageIDs {
		t.Fatalf("kept %d image IDs, limit %d", len(w.images), maxPulledImageIDs)
	}
	seen := map[string]struct{}{}
	for _, id := range w.images {
		if id == "" {
			t.Fatal("empty image ID kept")
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate image ID %q", id)
		}
		seen[id] = struct{}{}
	}
	return pullScanResult{
		images:    slices.Clone(w.images),
		failed:    w.failed,
		unparsed:  w.unparsed,
		succeeded: w.succeeded(),
		body:      rec.Body.String(),
	}
}

func FuzzPullStreamScan(f *testing.F) {
	f.Add([]byte(`{"status":"Pulling from library/alpine","id":"3.20"}`+"\n"+`{"status":"Download complete","id":"abc"}`+"\n"), 10)
	f.Add([]byte(`{"images":["image-a","image-b"],"id":"image-a"}`), 5)
	f.Add([]byte(`{"error":"pull failed"}`+"\n"), 3)
	f.Add([]byte(`{"errorDetail":{"message":"denied"}}`+"\n"), 0)
	f.Add([]byte(`{"status":"error"}`+"\n"), 7)
	f.Add([]byte(`{"images":`), 4)
	f.Add([]byte("\n\n  \n"), 1)
	f.Add([]byte(`not json`+"\n"+`{"id":"x"}`), 2)
	f.Add([]byte(`{"id":"a"}`+"\r\n"+`{"id":"a"}`+"\n"), 9)

	f.Fuzz(func(t *testing.T, data []byte, split int) {
		if len(data) > 1<<16 {
			t.Skip()
		}
		if split < 0 {
			split = -split
			if split < 0 {
				split = 0
			}
		}
		split %= len(data) + 1

		whole := scanPullStream(t, http.StatusOK, data)
		parts := scanPullStream(t, http.StatusOK, data[:split], data[split:])

		// The stream is passed through untouched, however it is chunked.
		if whole.body != string(data) || parts.body != string(data) {
			t.Fatal("progress stream was altered")
		}
		// Where the daemon's writes happen to split must not change the verdict.
		if !slices.Equal(whole.images, parts.images) || whole.failed != parts.failed || whole.unparsed != parts.unparsed || whole.succeeded != parts.succeeded {
			t.Fatalf("chunking changed the result: whole=%+v split=%+v", whole, parts)
		}
		if whole.succeeded && (whole.failed || whole.unparsed) {
			t.Fatalf("succeeded with failed=%v unparsed=%v", whole.failed, whole.unparsed)
		}

		// A non-2xx status never succeeds, whatever the body says.
		if bad := scanPullStream(t, http.StatusBadGateway, data); bad.succeeded {
			t.Fatal("5xx pull reported success")
		}

		// A failure or an unreadable line in a finished stream cannot be
		// cleared by more output after it.
		closed := append(slices.Clone(data), '\n')
		base := scanPullStream(t, http.StatusOK, closed)
		extended := scanPullStream(t, http.StatusOK, closed, data[split:], []byte(`{"id":"late"}`+"\n"))
		if base.failed && !extended.failed {
			t.Fatal("failed flag cleared by later output")
		}
		if base.unparsed && !extended.unparsed {
			t.Fatal("unparsed flag cleared by later output")
		}
		if !base.succeeded && extended.succeeded {
			t.Fatal("unsuccessful pull flipped to success on a superset stream")
		}
	})
}

func FuzzImagePushTag(f *testing.F) {
	for _, seed := range []string{
		"", "a", "latest", "v1.2.3", "_a", ".a", "-a", "a.", "a-", "a b", "a:b", "a/b",
		"v1@sha256:abc", "é", "a\x00", strings.Repeat("a", 128), strings.Repeat("a", 129),
		strings.Repeat("a", 127) + ".",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, tag string) {
		got := isImagePushTag(tag)
		if want := imagePushTagOracle.MatchString(tag); got != want {
			t.Fatalf("isImagePushTag(%q) = %v, grammar says %v", tag, got, want)
		}
		// A tag never carries the characters that separate it from a name or digest.
		if got && strings.ContainsAny(tag, ":@/ \t\r\n\x00") {
			t.Fatalf("accepted tag %q with a separator", tag)
		}
		// Appending a rejected byte to an accepted tag must reject it.
		if got && isImagePushTag(tag+"@") {
			t.Fatalf("tag %q accepted with a digest separator appended", tag)
		}
	})
}

func FuzzQuotesBalanced(f *testing.F) {
	for _, seed := range []string{
		"", `LABEL a=b`, `LABEL "a"="b"`, `LABEL 'a'='b'`, `LABEL "a`, `LABEL 'a`, `LABEL \"a`,
		`ENV K="it's"`, `ENV K='say "hi"'`, `\`, `\\`, `"\"`, `'\'`, `"'"'`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		balanced := quotesBalanced(s)
		if !strings.ContainsAny(s, `"'`) && !balanced {
			t.Fatalf("quote-free %q reported unbalanced", s)
		}
		// Whatever state s ends in, a space is consumed or ignored, so a
		// closed quoted word after it leaves a balanced string balanced.
		if balanced && !quotesBalanced(s+` "x" 'y'`) {
			t.Fatalf("balanced %q became unbalanced after closed quotes", s)
		}
		// An open quote is not closed by plain text.
		if !balanced && quotesBalanced(s+" x") {
			t.Fatalf("unbalanced %q became balanced after plain text", s)
		}
	})
}

func FuzzImageImportChangeRefusal(f *testing.F) {
	for _, seed := range []string{
		"", "ENV A=b", "LABEL a=b", "ONBUILD RUN x", "RUN <<EOF", "# comment", "CMD x\\",
		`LABEL "unterminated`, "LABEL ${K}=x", "LABEL 'io.sockguard.owner'='x'", "A\nB",
	} {
		f.Add(seed, "io.sockguard.owner")
	}
	f.Fuzz(func(t *testing.T, change, labelKey string) {
		refusal := imageImportChangeRefusal(change, labelKey)
		// A line break, a heredoc opener and a trailing backslash are refused
		// however the rest of the instruction reads.
		if imageImportChangeRefusal(change+"\n", labelKey) == "" {
			t.Fatalf("%q with a line break appended was allowed", change)
		}
		if imageImportChangeRefusal(change+"<<", labelKey) == "" {
			t.Fatalf("%q with a heredoc opener appended was allowed", change)
		}
		if strings.ContainsAny(change, "\r\n") && refusal == "" {
			t.Fatalf("%q holds a line break and was allowed", change)
		}
		if strings.Contains(strings.TrimSpace(change), "<<") && refusal == "" {
			t.Fatalf("%q holds a heredoc opener and was allowed", change)
		}
		if refusal == "" && !quotesBalanced(strings.TrimSpace(change)) {
			t.Fatalf("%q allowed with an unterminated quote", change)
		}
	})
}

func FuzzImageDestination(f *testing.F) {
	f.Add("app", "", 0)
	f.Add("app:v1", "", 1)
	f.Add("app", "v1", 2)
	f.Add("registry.example:5000/team/app", "latest", 0)
	f.Add("localhost:5000", "", 1)
	f.Add("app@sha256:"+strings.Repeat("a", 64), "", 0)
	f.Add("Upper/app", "v1", 2)
	f.Add("sha256", "abc", 1)
	f.Add("app:v1", "v2", 0)
	f.Add("app", ".bad", 0)
	f.Add("app", "sha256:"+strings.Repeat("a", 64), 1)

	f.Fuzz(func(t *testing.T, repo, tag string, mode int) {
		naming := [...]imageTagNaming{imageTagNamedAsSpelled, imageTagNamedAsStored, imageTagNamedEitherWay}[((mode%3)+3)%3]
		dest, problem := imageDestinationFor(repo, tag, naming)
		again, againProblem := imageDestinationFor(repo, tag, naming)
		if dest != again || problem != againProblem {
			t.Fatal("imageDestinationFor is not deterministic")
		}
		if problem != imageDestinationReadable {
			if dest != (imageDestination{}) {
				t.Fatalf("refused destination carries a target: %+v", dest)
			}
			return
		}
		if dest.target == "" {
			t.Fatalf("readable destination has no target for %q %q", repo, tag)
		}
		if strings.Contains(repo, "@") {
			t.Fatalf("repo %q with a digest was readable", repo)
		}
		for _, target := range []string{dest.target, dest.storedTarget} {
			if target == "" {
				continue
			}
			name, gotTag, ok := splitNameTag(target)
			if !ok {
				t.Fatalf("target %q does not split into name:tag", target)
			}
			if !imageTagRepoName.MatchString(name) {
				t.Fatalf("target name %q is outside the reference grammar", name)
			}
			if !isImagePushTag(gotTag) {
				t.Fatalf("target tag %q is not a valid tag", gotTag)
			}
			if name == "sha256" || name == "sha384" || name == "sha512" {
				t.Fatalf("target %q names a digest algorithm", target)
			}
			if len(name) > imageTagRepoMaxLen {
				t.Fatalf("target name %q exceeds %d bytes", name, imageTagRepoMaxLen)
			}
		}
		if naming == imageTagNamedAsSpelled && dest.storedTarget != "" {
			t.Fatal("dockerd naming produced a second name")
		}

		// A tag that is itself a digest is never a readable tag.
		if isImageDigest(tag) {
			t.Fatalf("digest %q accepted as a tag", tag)
		}
	})
}

func FuzzImageDigestedDestination(f *testing.F) {
	f.Add("app", "sha256:"+strings.Repeat("a", 64), 0)
	f.Add("registry.example:5000/app", "sha512:"+strings.Repeat("0", 128), 2)
	f.Add("app:v1", "sha256:"+strings.Repeat("a", 64), 1)
	f.Add("app", "sha256:"+strings.Repeat("A", 64), 0)
	f.Add("app", "md5:abc", 0)
	f.Add("app", "", 0)

	f.Fuzz(func(t *testing.T, repo, digest string, mode int) {
		if got, want := isImageDigest(digest), imageDigestOracle.MatchString(digest); got != want {
			t.Fatalf("isImageDigest(%q) = %v, grammar says %v", digest, got, want)
		}
		naming := [...]imageTagNaming{imageTagNamedAsSpelled, imageTagNamedAsStored, imageTagNamedEitherWay}[((mode%3)+3)%3]
		dest, problem := imageDigestedDestinationFor(repo, digest, naming)
		if problem != imageDestinationReadable {
			if dest != (imageDestination{}) {
				t.Fatalf("refused destination carries a target: %+v", dest)
			}
			return
		}
		if !isImageDigest(digest) {
			t.Fatalf("digest %q was readable", digest)
		}
		for _, target := range []string{dest.target, dest.storedTarget} {
			if target != "" && !strings.HasSuffix(target, "@"+digest) {
				t.Fatalf("target %q does not end in @%s", target, digest)
			}
		}
		if dest.target == "" {
			t.Fatal("readable digest destination has no target")
		}
	})
}

func FuzzImageTagRequest(f *testing.F) {
	f.Add("repo=app&tag=v1", "/images/app/tag")
	f.Add("repo=app:v1", "/v1.45/images/app/tag")
	f.Add("repo=registry.example:5000/team/app&tag=latest", "/libpod/images/app/tag")
	f.Add("repo=a&repo=b", "/images/app/tag")
	f.Add("Repo=a", "/images/libpod/app/tag")
	f.Add("repo=&tag=x", "/images//tag")
	f.Add("repo=%zz", "/images/tag")
	f.Add("tag=v1", "/images/x/tag/")
	f.Add("repo=app%40sha256:abc", "/libpod/images/x/tag")

	f.Fuzz(func(t *testing.T, rawQuery, path string) {
		for _, naming := range []imageTagNaming{imageTagNamedAsSpelled, imageTagNamedAsStored, imageTagNamedEitherWay} {
			target, stored, deny := imageTagTarget(rawQuery, naming)
			if (target == "") != (deny != "") {
				t.Fatalf("target %q and deny %q disagree for %q", target, deny, rawQuery)
			}
			if deny != "" && stored != "" {
				t.Fatalf("refused request carries a stored target %q", stored)
			}
			if len(target) > len(rawQuery)+len("localhost/")+len(":"+imageTagDefaultTag) {
				t.Fatalf("target %q is longer than its query %q allows", target, rawQuery)
			}
			// Repeating a key makes the request ambiguous, so it can only be refused.
			if target != "" {
				if t2, _, d2 := imageTagTarget(rawQuery+"&repo=other", naming); t2 != "" || d2 == "" {
					t.Fatalf("repeated repo allowed: %q -> %q", rawQuery, t2)
				}
				if t2, _, d2 := imageTagTarget(rawQuery+"&tag=a&tag=b", naming); t2 != "" || d2 == "" {
					t.Fatalf("repeated tag allowed: %q -> %q", rawQuery, t2)
				}
			}
		}

		for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
			if isImageTagRoutePath(method, path) {
				t.Fatalf("%s %q matched the tag route", method, path)
			}
		}
		if isImageTagRoutePath(http.MethodPost, path) {
			var rest string
			var ok bool
			if rest, ok = strings.CutPrefix(path, "/images/"); !ok {
				rest, ok = strings.CutPrefix(path, "/libpod/images/")
			}
			if !ok || !strings.HasSuffix(rest, "/tag") || len(rest) <= len("/tag") {
				t.Fatalf("POST %q matched the tag route", path)
			}
		}

		u := &url.URL{Path: path}
		if compatPathReadAsLibpod(u) {
			pieces := strings.SplitN(u.EscapedPath(), "/", 4)
			if len(pieces) < 3 || pieces[2] != "libpod" {
				t.Fatalf("%q read as libpod without a libpod third piece", path)
			}
		}
		// The request reader must hold up on any path and query.
		req, err := http.NewRequest(http.MethodPost, "http://docker/", io.NopCloser(strings.NewReader("")))
		if err != nil {
			t.Skip()
		}
		req.URL.Path = path
		req.URL.RawQuery = rawQuery
		refs := imageTagOwnershipReferences(req, path, "")
		if refs == nil || refs.imageTag == nil {
			t.Fatal("no tag reference captured")
		}
		if refs.imageTag.denyReason == "" && refs.imageTag.target == "" {
			t.Fatal("tag reference neither denied nor targeted")
		}
	})
}
