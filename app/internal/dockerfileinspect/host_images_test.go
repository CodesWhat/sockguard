package dockerfileinspect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const hostArchive = "oci-archive:/x/img.tar"

func TestHostImageRefusal(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file string
		args       map[string]string
		first      string
		env        []string
		builtIns   []string
		repeats    int
		refused    bool
	}{
		{name: "archive", file: "FROM " + hostArchive, refused: true},
		{name: "store", file: "FROM containers-storage:[vfs@/x+/y]name", refused: true},
		{name: "tarball", file: "FROM tarball:/x/plain.tar", refused: true},
		{name: "sif", file: "FROM sif:/x/a.sif", refused: true},
		{name: "directory", file: "FROM --platform=linux/amd64 dir:/x AS a", refused: true},
		{name: "docker daemon", file: "FROM docker-daemon:app:1", refused: true},
		{name: "quoted", file: `FROM "` + hostArchive + `"`, refused: true},
		{name: "quoted inside", file: `FROM oci-arch"iv"e:/x/img.tar`, refused: true},
		{name: "escaped", file: `FROM oci-archive\:/x/img.tar`, refused: true},
		{name: "continued line", file: "FROM \\\n  " + hostArchive, refused: true},
		{name: "second stage", file: "FROM alpine\nFROM " + hostArchive, refused: true},
		{name: "ARG default", file: "ARG X=" + hostArchive + "\nFROM $X", refused: true},
		{name: "ARG quoted default", file: "ARG X=\"" + hostArchive + "\"\nFROM ${X}", refused: true},
		{name: "build argument", file: "ARG X=alpine\nFROM $X", args: map[string]string{"X": hostArchive}, refused: true},
		{name: "expansion default", file: "FROM ${X:-" + hostArchive + "}", refused: true},
		{name: "joined variables", file: "ARG A=oci\nARG B=-archive\nFROM $A$B:/x/img.tar", refused: true},
		{name: "prefix strip", file: "ARG X=zz" + hostArchive + "\nFROM ${X#zz}", refused: true},
		{name: "built-in overridden", file: "FROM $TARGETARCH", args: map[string]string{"TARGETARCH": hostArchive}, refused: true},
		{name: "variable from another file", file: "FROM ${X:-alpine}", first: "FROM alpine\nARG X=" + hostArchive + "\n", refused: true},
		{name: "COPY", file: "FROM alpine\nCOPY --from=" + hostArchive + " /a /b", refused: true},
		{name: "COPY after a flag", file: "FROM alpine\nCOPY --link --from=" + hostArchive + " /a /b", refused: true},
		{name: "COPY quoted", file: "FROM alpine\nCOPY --from=\"" + hostArchive + "\" /a /b", refused: true},
		{name: "COPY stage ARG", file: "FROM alpine\nARG X=" + hostArchive + "\nCOPY --from=$X /a /b", refused: true},
		{name: "COPY inherited ARG", file: "ARG X=" + hostArchive + "\nFROM alpine\nARG X\nCOPY --from=$X /a /b", refused: true},
		{name: "COPY stage ARG from the request", file: "FROM alpine\nARG X=a\nCOPY --from=$X /a /b", args: map[string]string{"X": hostArchive}, refused: true},
		{name: "built-in with a default", file: "ARG TARGETARCH=" + hostArchive + "\nFROM $TARGETARCH", refused: true},
		{name: "built-in overridden in a stage", file: "FROM alpine\nCOPY --from=$TARGETARCH /a /b", args: map[string]string{"TARGETARCH": hostArchive}, refused: true},
		{name: "stage ARG from another file", file: "FROM alpine\nARG X\nCOPY --from=$X /a /b", first: "FROM alpine\nARG X=" + hostArchive + "\n", refused: true},
		{name: "RUN mount ENV", file: "FROM alpine\nENV P=" + hostArchive + "\nRUN --mount=type=bind,from=$P,target=/m ls", refused: true},
		{name: "ENV in the old form", file: "FROM alpine\nENV P " + hostArchive + "\nRUN --mount=type=bind,from=$P,target=/m ls", refused: true},
		{name: "COPY ENV over ARG", file: "FROM alpine\nARG P=alpine\nENV P=" + hostArchive + "\nCOPY --from=$P / /x", refused: true},
		{name: "one variable with two values", file: "FROM alpine\nARG A=oci\nENV P=$A\nARG A=-archive:/x\nCOPY --from=$P$A / /x", refused: true},
		{name: "variable in the flag name", file: "FROM alpine\nCOPY --${E}from=" + hostArchive + " / /x", refused: true},
		{name: "variable in the mount flag name", file: "FROM alpine\nRUN --${E}mount=type=bind,from=" + hostArchive + ",target=/m ls", refused: true},
		{name: "quoted flag name", file: "FROM alpine\nCOPY --fr\"om\"=" + hostArchive + " / /x", refused: true},
		{name: "ARG from a parent stage", file: "FROM alpine AS a\nARG P=" + hostArchive + "\nFROM a\nCOPY --from=$P / /x", refused: true},
		{name: "ARG passed on unexpanded", file: "FROM scratch AS st\nARG A=$A\nFROM st\nCOPY --from=${A:+" + hostArchive + "} /a /b", refused: true},
		{name: "ONBUILD ARG", file: "FROM alpine AS a\nONBUILD ARG P=" + hostArchive + "\nFROM a\nCOPY --from=$P / /x", refused: true},
		{name: "undeclared proxy argument", file: "FROM $HTTP_PROXY", args: map[string]string{"HTTP_PROXY": hostArchive}, refused: true},
		{name: "empty built-in", file: "FROM ${TARGETVARIANT:-" + hostArchive + "}", refused: true},
		{name: "empty BUILD name", file: "FROM ${BUILDX:+docker.io/}" + hostArchive, refused: true},
		{name: "platform variant", file: "FROM $TARGETVARIANT", builtIns: []string{"linux", "arm", "docker-daemon:app:1"}, refused: true},
		{name: "quotes after a variable", file: "FROM $V\"\"" + hostArchive, refused: true},
		{name: "backslash after a variable", file: "FROM $V\\" + hostArchive, refused: true},
		{name: "ARG declared again", file: "FROM alpine\nARG P=" + hostArchive + "\nARG P\nCOPY --from=$P / /x", refused: true},
		{name: "expanded twice", file: "FROM alpine\nARG P=" + hostArchive + "\nARG Q=\\$P\nCOPY --from=$Q / /x", refused: true},
		{name: "replaced text", file: "ARG P=ociXarchive:/x\nFROM ${P/X/-}", refused: true},
		{name: "byte order mark", file: "FROM \ufeff" + hostArchive, refused: true},
		{name: "quoted platform", file: "FROM --platform=\"linux/amd64 \" oci:/x", refused: true},
		{name: "store with only options", file: "FROM [overlay@:overlay.mount_program=/x]app", refused: true},
		{name: "variable set by the request", file: "FROM alpine\nCOPY --from=$P / /x", env: []string{"P=" + hostArchive}, refused: true},
		{name: "ARG name from a variable", file: "FROM alpine\nARG $N=x\nCOPY --from=$P / /x", refused: true},
		{name: "built-in edited in FROM", file: "FROM ${BUILDOS/linux/" + hostArchive + "}", refused: true},
		{name: "built-in edited in COPY", file: "FROM alpine\nARG TARGETOS\nCOPY --from=${TARGETOS/linux/" + hostArchive + "} / /x", refused: true},
		{name: "built-in edited through an ARG", file: "ARG A=$BUILDOS\nFROM ${A/linux/" + hostArchive + "}", refused: true},
		{name: "base image PATH", file: "FROM alpine\nRUN --mount=type=bind,from=${PATH:+" + hostArchive + "},target=/m ls", refused: true},
		{name: "base image PATH through ENV", file: "FROM alpine\nENV P=$PATH\nRUN --mount=type=bind,from=${P:+" + hostArchive + "},target=/m ls", refused: true},
		{name: "no-break space in FROM", file: "FROM ${E#\u00a0}" + hostArchive, refused: true},
		{name: "byte that reads as a space after a flag", file: "FROM --platform=\u00e0" + hostArchive, refused: true},
		{name: "byte order mark in a build argument", file: "FROM alpine\nARG P\nCOPY --from=$P / /x", args: map[string]string{"P": "\ufeff" + hostArchive}, refused: true},
		{name: "byte order mark in an ARG", file: "FROM alpine\nARG P=\ufeff" + hostArchive + "\nCOPY --from=$P / /x", refused: true},
		{name: "byte order mark in an ENV", file: "FROM alpine\nENV P=\ufeff" + hostArchive + "\nRUN --mount=type=bind,from=$P,target=/m ls", refused: true},
		{name: "byte order mark in an ENV name", file: "FROM alpine\nENV \ufeffP=" + hostArchive + "\nRUN --mount=type=bind,from=$P,target=/m ls", refused: true},
		{name: "mount field from a value", file: "FROM alpine\nENV A=x,from=" + hostArchive + "\nENV P=$A\nRUN --mount=type=bind,target=/m,id=$P ls", refused: true},
		{name: "mount field from the variant", file: "FROM alpine\nARG TARGETVARIANT\nRUN --mount=type=bind,target=/m,id=$TARGETVARIANT ls", builtIns: []string{"x,from=" + hostArchive}, refused: true},
		{name: "mount field in a default", file: "FROM alpine\nRUN --mount=type=bind,target=/m,id=${X:-a,from=" + hostArchive + "} ls", refused: true},
		{name: "same line again", file: "ARG P=ab" + hostArchive + "\nARG P=${P#?}\nARG P=${P#?}\nFROM $P", refused: true},
		{name: "ONBUILD edits a value again", file: "FROM alpine AS a\nENV P=ab" + hostArchive + "\nONBUILD ENV P=${P#?}\nFROM a AS b\nONBUILD RUN true\nFROM b\nRUN --mount=type=bind,from=$P,target=/m ls", refused: true},
		{name: "GOPATH that extends itself", file: "FROM golang\nENV GOPATH=/go:${GOPATH}\nRUN --mount=type=cache,target=$GOPATH/pkg go build"},
		{name: "FROM value that extends itself", file: "FROM alpine\nARG S=a\nENV S=$S-b\nCOPY --from=$S /a /b"},
		{name: "cache id of many variables", file: strings.Repeat("FROM alpine\nARG VERSION=1\nARG NAME=a\nARG VERSION=2\nARG NAME=b\nARG ARCH=c\nARG OS=d\nARG ARCH=e\nARG OS=f\nRUN --mount=type=cache,target=/c,id=$NAME-$VERSION-$OS-$ARCH true\n", 8)},
		{name: "registry with its slash cut", file: "ARG REGISTRY=docker.io/\nFROM ${REGISTRY%/}/library/alpine"},
		{name: "built-in in a stage name", file: "FROM alpine AS build-amd64\nFROM build-${TARGETARCH}"},
		{name: "built-in edited in a cache mount", file: "FROM alpine\nARG TARGETPLATFORM\nRUN --mount=type=cache,target=/c,id=${TARGETPLATFORM//\\//-} true"},
		{name: "from inside another flag", file: "FROM alpine\nCOPY --x--from=" + hostArchive + " / /x", refused: true},
		{name: "from inside another flag with a variable", file: "FROM alpine\nARG P=" + hostArchive + "\nCOPY --x--from=$P / /x", refused: true},
		{name: "request variable the builder expands", file: "FROM alpine\nCOPY --${F}=" + hostArchive + " / /x", env: []string{"F=fr${Z}om"}, refused: true},
		{name: "request variable in a mount key", file: "FROM alpine\nRUN --mount=type=bind,$K=" + hostArchive + ",target=/m ls", env: []string{"K=fr${Z}om"}, refused: true},
		{name: "request variable edited in every stage", file: "FROM alpine AS a\nFROM a AS b\nFROM b\nCOPY --from=$P / /x", env: []string{"P=${P#?}", "Q=1"}, args: map[string]string{"P": "xyz" + hostArchive}, refused: true},
		{name: "file joined again", file: "FROM alpine\nENV C=d\nENV C=i\nENV C=r:\nENV P=${P}${C}\nRUN --mount=type=bind,from=${P}/etc,target=/m ls", repeats: 3, refused: true},
		{name: "arch mapping in FROM", file: "FROM ${TARGETARCH/arm64/arm64v8}/alpine"},
		{name: "arch mapping of a stage", file: "FROM alpine AS x86-builder\nFROM ${TARGETARCH/amd64/x86}-builder"},
		{name: "arch mapped to a host image", file: "FROM ${TARGETARCH/s390x/" + hostArchive + "}", refused: true},
		{name: "platform edited to a host image", file: "FROM ${TARGETPLATFORM/linux/" + hostArchive + "}", refused: true},
		{name: "default without its end", file: "FROM alpine\nENV P=${P:-\nENV Q=\"${Q:-\"\nRUN true"},
		{name: "empty default", file: "FROM alpine\nENV P=${P:-}\nCOPY --from=$P /a /b"},
		{name: "long chain", file: "ARG A=$B\nARG B=$C\nARG C=$D\nARG D=$E\nARG E=$F\nARG F=$G\nARG G=$H\nARG H=$I\nARG I=$J\nARG J=" + hostArchive + "\nFROM $A", refused: true},
		{name: "COPY ARG reading a variable", file: "FROM alpine\nENV E=" + hostArchive + "\nARG X=$E\nCOPY --from=$X /a /b", refused: true},
		{name: "ONBUILD COPY", file: "FROM alpine\nONBUILD COPY --from=" + hostArchive + " /a /b", refused: true},
		{name: "RUN mount", file: "FROM alpine\nRUN --mount=type=bind,from=" + hostArchive + ",target=/m true", refused: true},
		{name: "RUN mount variable", file: "FROM alpine\nARG X=" + hostArchive + "\nRUN --mount=type=bind,from=$X,target=/m true", refused: true},
		{name: "RUN mount in a variable", file: "FROM alpine\nARG X=type=bind,from=" + hostArchive + "\nRUN --mount=$X true", refused: true},
		{name: "RUN mount quoted", file: "FROM alpine\nRUN --mount=type=bind,\"from=" + hostArchive + "\" true", refused: true},

		{name: "plain", file: "FROM alpine:3.20 AS build\nRUN true\nFROM scratch\nCOPY --from=build /a /b"},
		{name: "registry with a port", file: "FROM localhost:5000/dir/oci:1"},
		{name: "docker transport", file: "FROM docker://registry.example/app"},
		{name: "own store", file: "FROM containers-storage:localhost/app"},
		{name: "image ID", file: "FROM sha256:0123"},
		{name: "resolved ARG", file: "ARG BASE=alpine\nARG TAG=3\nFROM ${BASE}:${TAG}"},
		{name: "tag with no value", file: "ARG TAG\nFROM alpine:$TAG"},
		{name: "tag from another file", file: "FROM alpine:$TAG", first: "FROM alpine\nARG X=" + hostArchive + "\n"},
		{name: "platform in a stage name", file: "FROM alpine AS base-amd64\nFROM base-$TARGETARCH"},
		{name: "unsupported expansion after a name", file: "ARG V=v1\nFROM registry.example/app:${V#v}"},
		{name: "COPY stage by variable", file: "FROM alpine AS build\nFROM scratch\nARG STAGE=build\nCOPY --from=$STAGE /a /b"},
		{name: "COPY by index", file: "FROM alpine\nFROM scratch\nCOPY --from=0 /a /b"},
		{name: "secret mount quoted", file: "FROM alpine\nRUN --mount=type=secret,id=\"x\" cat /run/secrets/x"},
		{name: "cache mount with a variable", file: "FROM alpine\nARG D=/c\nRUN --mount=type=cache,target=$D true"},
		{name: "cache mount with an ENV", file: "FROM alpine\nENV D=/c\nRUN --mount=type=cache,target=$D true"},
		{name: "cache mount with a platform", file: "FROM alpine\nARG TARGETARCH\nRUN --mount=type=cache,id=go-$TARGETARCH,target=/c true"},
		{name: "cache mount in one of several files", file: "FROM alpine\nARG TARGETARCH\nRUN --mount=type=cache,id=go-$TARGETARCH,target=/c true", first: "FROM alpine\nARG X=" + hostArchive + "\n"},
		{name: "registry variable with a platform", file: "ARG REG=registry.example\nFROM ${REG}/app-${TARGETARCH}"},
		{name: "unsupported expansion after a resolved one", file: "ARG REG=registry.example\nARG V=v1\nFROM ${REG}/app:${V#v}"},
		{name: "platform first", file: "FROM ${TARGETARCH}-base"},
		{name: "ARG passed on by ENV", file: "FROM alpine\nARG V=1\nENV V=$V\nRUN --mount=type=cache,target=/c$V true"},
		{name: "quoted stage", file: "FROM alpine AS b\nFROM scratch\nCOPY --chown=\"1:1\" --from=\"b\" /a /a"},
		{name: "quoted cache mount", file: "FROM alpine\nRUN --mount=type=cache,target=\"/c\" pip install x && echo copied from cache"},
		{name: "PATH in a cache mount", file: "FROM golang\nENV GOPATH=/go\nENV PATH=$PATH:$GOPATH/bin\nRUN --mount=type=cache,target=$GOPATH/pkg go build"},
		{name: "IPv6 registry", file: "FROM [::1]:5000/app"},
		{name: "ENV with its own default", file: "FROM alpine\nARG V\nENV V=${V:-1}\nRUN --mount=type=cache,target=/c$V true"},
		{name: "ENV with a host default", file: "FROM alpine\nENV V=${V:-" + hostArchive + "}\nRUN --mount=type=bind,from=$V,target=/c true", refused: true},
		{name: "fixed prefix on a chain of values", file: "ARG A=$B\nARG B=$A\nFROM delve-${A}"},
		{name: "transport without its colon", file: "FROM alpine\nARG A=-archive:/x\nCOPY --from=oci$A /a /b", refused: true},
		{name: "text in a command", file: "FROM alpine\nRUN skopeo copy " + hostArchive + " dir:/y"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := HostImageBuild{Dockerfiles: [][]byte{[]byte(tc.first), []byte(tc.file + "\n")}, BuildArgs: tc.args, Env: tc.env, BuiltIns: tc.builtIns, Repeats: tc.repeats}.Refusal()
			if (got != "") != tc.refused {
				t.Errorf("HostImageRefusal = %q, want refused %v", got, tc.refused)
			}
		})
	}
}

// A pattern on a long value is slow to match, so the whole build has a limit.
func TestHostImageRefusalIsBounded(t *testing.T) {
	t.Parallel()
	file := "ARG P=" + strings.Repeat("a", 250) + "\nFROM x\n" + strings.Repeat("COPY --from=${P//a*a*a*a*a*b/$P} a b\n", 5000)
	start := time.Now()
	if (HostImageBuild{Dockerfiles: [][]byte{[]byte(file)}}).Refusal() == "" {
		t.Error("the build wasn't refused")
	}
	if took := time.Since(start); took > time.Minute {
		t.Errorf("the scan took %v", took)
	}
}

// Reading a variable with many values has a cost of its own.
func TestHostImageRefusalManyValues(t *testing.T) {
	t.Parallel()
	var file strings.Builder
	file.WriteString("FROM x\n")
	for i := range 1000 {
		fmt.Fprintf(&file, "ENV P=v%d\n", i)
	}
	file.WriteString("COPY --from=" + strings.Repeat("${P:+}", 2000) + " a b\n")
	build := HostImageBuild{Dockerfiles: [][]byte{[]byte(file.String())}}
	start := time.Now()
	if build.Refusal() == "" {
		t.Error("the build wasn't refused")
	}
	if took := time.Since(start); took > time.Minute {
		t.Errorf("the scan took %v", took)
	}
}

// Neither many mount fields nor a long platform list may multiply.
func TestHostImageRefusalManyFields(t *testing.T) {
	t.Parallel()
	build := HostImageBuild{
		Dockerfiles: [][]byte{[]byte("FROM x\nRUN --mount=" + strings.Repeat("a=$,", 200_000) + "x=1 true\n")},
		BuiltIns:    slices.Repeat([]string{"a"}, 200_000),
	}
	start := time.Now()
	build.Refusal()
	if took := time.Since(start); took > time.Minute {
		t.Errorf("the scan took %v", took)
	}
}
