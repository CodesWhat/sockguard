package dockerfileinspect

import "testing"

// FuzzSyntaxFrontendMatchesBuildkit is a differential check against BuildKit's
// own directive detection (vendored in buildkit_directives_test.go).
// SyntaxFrontend gates a network-egress control, so a directive BuildKit
// honors that we miss would delegate the build to an attacker frontend.
// Reporting more than BuildKit is safe (over-blocking) and is only logged.
func FuzzSyntaxFrontendMatchesBuildkit(f *testing.F) {
	for _, seed := range []string{
		"# syntax=docker/dockerfile:1\nFROM alpine\n",
		"#   syntax  =  docker/dockerfile:1  \nFROM alpine\n",
		"# escape=`\n# syntax=docker/dockerfile:1\nFROM alpine\n",
		"# check=skip=all\n# syntax=x/y\n",
		"# syntax=docker/dockerfile:1\n# escape=`\nFROM alpine\n",
		"// syntax=example.com/frontend\nFROM scratch\n",
		"// check=skip=all\n// syntax=example.com/frontend\n",
		`{"syntax":"evil/frontend"}`,
		`{"SYNTAX":"evil/frontend"}`,
		`{"syntax":"a","syntax":"b"}`,
		`{"syntax":"evil/frontend","x":1e999}`,
		"{\n  \"syntax\": \"evil/frontend\"\n}\n",
		"\xef\xbb\xbf# syntax=x\n",
		"\xef\xbb\xbf\xef\xbb\xbf# syntax=x\n",
		"\xef\xbb\xbf#!/bin/sh\n# syntax=x\n",
		"#!/bin/sh\n# syntax=x\n",
		"#!/bin/sh\r\n# syntax=x\r\n",
		"#!/bin/sh\n{\"syntax\":\"x\"}",
		"# syntax=x\r\nFROM scratch\r\n",
		"# syntax=x y z\n",
		"# syntax=x\ty\n",
		"# syntax=x\n",
		"# syntax=x\n",
		"# syntax =x\n",
		"# SyNtAx=x\n",
		"\n# syntax=x\n",
		"# comment\n# syntax=x\n",
		"FROM scratch\n# syntax=x\n",
		"# foo=bar\n# syntax=x\n",
		"# syntax=\n# syntax=x\n",
		"# syntax=x\n# syntax=y\n",
		"# escape=`\n# escape=`\n# syntax=x\n",
		"//syntax=x\n",
		"#syntax=x\n",
		"# syntax=x",
		"\r# syntax=x\n",
		"# check=skip=all\n// syntax=x\n",
		"",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		want, _, _, ok := bkDetectSyntax(raw)
		got := SyntaxFrontend(raw)
		if ok && want != "" && got == "" {
			t.Fatalf("SyntaxFrontend missed a frontend BuildKit selects: buildkit=%q input=%q", want, raw)
		}
		if got != "" && (!ok || want == "") {
			t.Logf("superset: SyntaxFrontend=%q, BuildKit found none, input=%q", got, raw)
		}
	})
}
