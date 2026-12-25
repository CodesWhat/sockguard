package dockerfileinspect

import (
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
		platforms  []string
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
		{name: "platform variant", file: "FROM $TARGETVARIANT", platforms: []string{"linux", "arm", "docker-daemon:app:1"}, refused: true},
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
			got := HostImageBuild{Dockerfiles: [][]byte{[]byte(tc.first), []byte(tc.file + "\n")}, BuildArgs: tc.args, Env: tc.env, Platforms: tc.platforms}.Refusal()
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
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the scan took %v", took)
	}
}
