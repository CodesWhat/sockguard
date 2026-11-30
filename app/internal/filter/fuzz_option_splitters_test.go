package filter

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"testing"
)

// The targets in this file cover option-string splitters and the libpod kube
// play inspection. Each one pins an oracle that is written differently from
// the code it checks: a re-encoding round trip, an independent tokenizer, or
// a superset property where a denial cannot turn into an allow.
//
// Run with:
//
//	go test -run='^$' -fuzz='^FuzzSplitOverlayDirList$' -fuzztime=20s ./internal/filter/

// encodeOverlayDir escapes d the way splitOverlayDirList reads it back.
func encodeOverlayDir(d string) string {
	d = strings.ReplaceAll(d, `\`, `\\`)
	return strings.ReplaceAll(d, ":", `\:`)
}

func FuzzSplitOverlayDirList(f *testing.F) {
	for _, seed := range []string{
		"", "/a", "/a:/b", `/a\:b`, `/a\\:/b`, `/a\`, `\`, `\\`, ":", "::", "/a::/b", `\:\:`, "/a:/b:/c",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		dirs := splitOverlayDirList(value)
		if len(dirs) == 0 {
			t.Fatal("no entries: an empty list still has one empty entry")
		}

		// Independent count of separators: a colon the previous byte does not escape.
		separators := 0
		escaped := false
		for i := 0; i < len(value); i++ {
			switch {
			case escaped:
				escaped = false
			case value[i] == '\\':
				escaped = true
			case value[i] == ':':
				separators++
			}
		}
		if len(dirs) != separators+1 {
			t.Fatalf("%q split into %d entries, want %d", value, len(dirs), separators+1)
		}

		total := 0
		for _, d := range dirs {
			total += len(d)
		}
		// Unescaping only removes bytes, a trailing lone backslash is kept.
		if total > len(value) {
			t.Fatalf("entries hold %d bytes from a %d byte value", total, len(value))
		}

		encoded := make([]string, len(dirs))
		for i, d := range dirs {
			encoded[i] = encodeOverlayDir(d)
		}
		if again := splitOverlayDirList(strings.Join(encoded, ":")); !slices.Equal(again, dirs) {
			t.Fatalf("round trip of %q: %q then %q", value, dirs, again)
		}
	})
}

// overlayTokens splits the options of a bind spec the way denyBindOverlayReason
// documents it reads them: everything after the second colon, split on : and ,.
func overlayTokens(bind string) (source string, tokens []string) {
	source, rest, ok := strings.Cut(bind, ":")
	if !ok {
		return source, nil
	}
	_, options, ok := strings.Cut(rest, ":")
	if !ok {
		return source, nil
	}
	return source, strings.FieldsFunc(options, func(r rune) bool { return r == ':' || r == ',' })
}

func FuzzOverlayDirOptions(f *testing.F) {
	f.Add("/srv/data:/d:O", "/srv", "upperdir=/srv/up")
	f.Add("myvol:/d:O,upperdir=/etc,workdir=/mnt", "/srv", "workdir=/mnt")
	f.Add("/srv/a,lowerdir=/etc:/d:O", "/srv", "upperdir")
	f.Add("/srv/a:/d:ro", "/srv", "")
	f.Add(`/srv/a\b:/d:O`, "/", "upperdir=")
	f.Add("/srv/a:/d:O,upperdir=relative", "/srv", "upperdir=relative")
	f.Add("/srv/a:/d:O,upperdir=/srv/../etc", "/srv", "upperdir=/srv/../etc")
	f.Add("a:b", "/srv", "workdirx=/srv")
	f.Add("", "", "")

	f.Fuzz(func(t *testing.T, bind, allowed, option string) {
		const subject = "container create"
		allowedList := []string{allowed}

		got := denyBindOverlayReason(bind, allowedList, subject)
		none := denyBindOverlayReason(bind, nil, subject)

		// Allowing more directories can only remove a denial, never add one.
		if none == "" && got != "" {
			t.Fatalf("%q allowed with no mounts but denied with %q allowed: %s", bind, allowed, got)
		}

		source, tokens := overlayTokens(bind)
		for _, token := range tokens {
			// With nothing allowlisted, every upper or work directory is refused.
			if isOverlayDirOption(token) && none == "" {
				t.Fatalf("%q allowed an overlay directory option %q with no allowed mounts", bind, token)
			}
		}
		if slices.Contains(tokens, "O") && hasOverlayOptionMetacharacter(source) && got == "" {
			t.Fatalf("%q mounts a source with an option separator as an overlay lowerdir", bind)
		}

		// The single-option gate agrees with the prefix test Podman applies.
		reason := denyOverlayDirOptionReason(option, allowedList, subject)
		if !isOverlayDirOption(option) {
			if reason != "" {
				t.Fatalf("non-overlay option %q denied: %s", option, reason)
			}
		} else if denyOverlayDirOptionReason(option, nil, subject) == "" {
			t.Fatalf("overlay option %q allowed with no allowed mounts", option)
		}
		if reason == "" {
			if _, dir, _ := strings.Cut(option, "="); isOverlayDirOption(option) && (!path.IsAbs(dir) || hasOverlayOptionMetacharacter(dir)) {
				t.Fatalf("overlay option %q allowed with directory %q", option, dir)
			}
		}

		// A list is denied when any single option in it is.
		list := []string{"ro", option, "rw"}
		if denyOverlayDirOptionReason(option, allowedList, subject) != "" && denyOverlayDirOptionsReason(list, allowedList, subject) == "" {
			t.Fatalf("option %q denied alone but allowed inside a list", option)
		}
	})
}

func FuzzTmpfsPosture(f *testing.F) {
	for _, seed := range []string{
		"", "noexec,nosuid,nodev", "exec", "suid=1", "suid=", "noexec=0", "exec=0", "EXEC", " dev",
		"noexec,exec", "exec,noexec", "nosuid,suid=off", "size=64m,mode=1777", ",,,",
	} {
		f.Add(seed, "/tmp")
	}
	f.Add("noexec", "/dev")
	f.Add("noexec,nodev,nosuid", "dev/")
	f.Add("noexec", "/./dev")

	f.Fuzz(func(t *testing.T, list, dest string) {
		posture := tmpfsPostureOfList(list)
		if got := tmpfsPostureOfList(list); got != posture {
			t.Fatal("not deterministic")
		}

		// One list and its comma-separated halves read the same.
		if half := len(list) / 2; half > 0 {
			if a, b := list[:half], list[half:]; tmpfsPostureOfList(a+","+b) != tmpfsPostureOfList(a, b) {
				t.Fatalf("joining %q and %q changed the posture", a, b)
			}
		}

		// An option nothing reads leaves the posture alone.
		if tmpfsPostureOfList(list+",zzz-unknown=1") != posture {
			t.Fatalf("an unrelated option changed the posture of %q", list)
		}

		// Last wins: a trailing restriction clears any enabled flag, and a
		// trailing enable cannot be hidden by what came before.
		restricted := tmpfsPostureOfList(list + ",noexec,nodev,nosuid")
		if !restricted.fullyRestricted() || restricted.enablesPrivilege() || !restricted.execBare {
			t.Fatalf("trailing noexec,nodev,nosuid left %q at %+v", list, restricted)
		}
		if !tmpfsPostureOfList(list + ",exec").enablesPrivilege() {
			t.Fatalf("trailing exec did not enable privilege for %q", list)
		}
		if !tmpfsPostureOfList(list + ",suid").enablesPrivilege() {
			t.Fatalf("trailing suid did not enable privilege for %q", list)
		}

		// A Podman /dev tmpfs is safe only with every flag restricted.
		for _, d := range []string{"/dev", "dev", "/dev/", "/./dev", "/x/../dev"} {
			if posture.podmanSafe(d) && !posture.fullyRestricted() {
				t.Fatalf("%q safe at %q without all three flags restricted", list, d)
			}
		}
		if posture.podmanSafe(dest) && (posture.exec != tmpfsFlagRestricted || !posture.execBare) {
			t.Fatalf("%q safe at %q without a bare noexec", list, dest)
		}
		if reason := tmpfsPodmanRefusal(dest, "key"); reason == "" {
			t.Fatal("refusal text is empty")
		}
	})
}

func FuzzTmpfsStructuredOptions(f *testing.F) {
	f.Add("exec", "", 1)
	f.Add("noexec", "", 1)
	f.Add("size", "64m", 2)
	f.Add("suid", "0", 2)
	f.Add("nosuid", "0", 2)
	f.Add("", "", 1)
	f.Add("  ", "x", 2)
	f.Add("dev", "", 0)
	f.Add("a", "b", 3)

	f.Fuzz(func(t *testing.T, key, value string, count int) {
		var option []string
		switch ((count % 4) + 4) % 4 {
		case 1:
			option = []string{key}
		case 2:
			option = []string{key, value}
		case 3:
			option = []string{key, value, "extra"}
		}
		verdict, name := checkStructuredTmpfsOptions([][]string{option})

		malformed := len(option) == 0 || len(option) > 2 || strings.TrimSpace(option[0]) == ""
		if (verdict == tmpfsStructuredMalformed) != malformed {
			t.Fatalf("%q malformed=%v but verdict %d", option, malformed, verdict)
		}
		if !malformed {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "exec", "dev", "suid":
				if verdict != tmpfsStructuredPrivileged || name != key {
					t.Fatalf("%q read as verdict %d name %q", option, verdict, name)
				}
			}
		}
		if verdict != tmpfsStructuredPrivileged && name != "" {
			t.Fatalf("verdict %d carries name %q", verdict, name)
		}

		// A list is as strict as its strictest entry, whatever follows it.
		verdictList, _ := checkStructuredTmpfsOptions([][]string{option, {"noexec"}, {"size", "1m"}})
		if verdict != tmpfsStructuredOK && verdictList == tmpfsStructuredOK {
			t.Fatalf("%q refused alone but allowed inside a list", option)
		}
		if verdict != tmpfsStructuredOK {
			if again, _ := checkStructuredTmpfsOptions([][]string{{"noexec"}, option}); again == tmpfsStructuredOK {
				t.Fatalf("%q refused alone but allowed after a noexec entry", option)
			}
		}
	})
}

func FuzzLibpodPlayKubeQuery(f *testing.F) {
	f.Add("logDriver=json-file", "/libpod/play/kube", []byte("apiVersion: v1\nkind: Pod\n"))
	f.Add("logDriver=journald", "/libpod/kube/play", []byte("kind: Pod"))
	f.Add("LOGDRIVER=evil&logDriver=json-file", "/libpod/play/kube", []byte("{}"))
	f.Add("logOptions=driver=evil", "/libpod/play/kube", []byte("---\n"))
	f.Add("logOptions=path=/etc/passwd", "/libpod/play/kube", []byte(""))
	f.Add("logOptions=max-size=1m", "/libpod/play/kube", []byte("a: &x [*x]"))
	f.Add("a=%zz", "/libpod/play/kube", []byte("\x00\xff"))
	f.Add("x=1;y=2", "/libpod/kube/play", []byte("kind: Deployment"))
	f.Add("", "/containers/json", []byte("kind: Pod"))

	enabled := newLibpodPlayKubePolicy(LibpodPlayKubeOptions{
		AllowedLogDrivers:         []string{"json-file"},
		AllowedLogEndpointOptions: []string{"max-size"},
	})
	disabled := newLibpodPlayKubePolicy(LibpodPlayKubeOptions{})

	run := func(p libpodPlayKubePolicy, rawQuery, normalized string, body []byte) (string, []byte, error) {
		req := httptest.NewRequest(http.MethodPost, "http://docker/libpod/play/kube", io.NopCloser(bytes.NewReader(body)))
		req.URL.RawQuery = rawQuery
		reason, err := p.inspect(nil, req, normalized)
		rest, _ := io.ReadAll(req.Body)
		return reason, rest, err
	}
	denied := func(reason string, err error) bool { return reason != "" || err != nil }

	f.Fuzz(func(t *testing.T, rawQuery, normalized string, body []byte) {
		if len(body) > 1<<16 || len(rawQuery) > 1<<12 {
			t.Skip()
		}
		reason, rest, err := run(enabled, rawQuery, normalized, body)
		if !bytes.Equal(rest, body) {
			t.Fatal("the YAML body was consumed or changed")
		}
		if !isLibpodPlayKubeCreatePath(normalized) {
			if denied(reason, err) {
				t.Fatalf("path %q is not a kube play route but was denied", normalized)
			}
			return
		}

		// A policy with no allowed drivers enforces nothing.
		if r, _, e := run(disabled, rawQuery, normalized, body); denied(r, e) {
			t.Fatalf("disabled policy denied %q", rawQuery)
		}

		// Appending a driver that is not allowed, or an unrelated key, cannot
		// turn a denial into an allow.
		for _, extra := range []string{"&logDriver=zz-not-allowed", "&LOGDRIVER=zz-not-allowed", "&logOptions=driver%3Dzz-not-allowed"} {
			if r, _, e := run(enabled, rawQuery+extra, normalized, body); !denied(r, e) {
				t.Fatalf("%q%s was allowed", rawQuery, extra)
			}
		}
		if denied(reason, err) {
			if r, _, e := run(enabled, rawQuery+"&unrelated=1", normalized, body); !denied(r, e) {
				t.Fatalf("an unrelated key turned a denial into an allow for %q", rawQuery)
			}
		}
	})
}
