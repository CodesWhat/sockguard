import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { describe, it } from "node:test";

const repoRoot = resolve(import.meta.dirname, "..");
const chartPath = resolve(repoRoot, "chart/sockguard");

function renderChart(args = []) {
  const result = spawnSync("helm", ["template", "sockguard", chartPath, ...args], {
    cwd: repoRoot,
    encoding: "utf8",
  });

  assert.equal(
    result.error,
    undefined,
    `helm is required to test the rendered chart: ${result.error}`,
  );
  assert.equal(result.status, 0, result.stderr);

  const daemonSet = result.stdout
    .split(/^---\s*$/m)
    .find((document) => /^kind: DaemonSet$/m.test(document));
  assert.ok(daemonSet, "rendered chart must contain a DaemonSet");
  return daemonSet;
}

function indentedBlock(source, heading, indentation) {
  const prefix = " ".repeat(indentation);
  const startMarker = `${prefix}${heading}:`;
  const lines = source.split("\n");
  const start = lines.indexOf(startMarker);
  assert.notEqual(start, -1, `${heading} block at indentation ${indentation} not found`);

  const endOffset = lines
    .slice(start + 1)
    .findIndex(
      (line) => line.trim() !== "" && line.length - line.trimStart().length <= indentation,
    );
  const end = endOffset === -1 ? lines.length : start + 1 + endOffset;
  return lines.slice(start + 1, end).join("\n");
}

describe("rendered Helm security context", () => {
  it("pins a non-root identity and runtime-default seccomp profile", () => {
    const daemonSet = renderChart();
    const podSecurityContext = indentedBlock(daemonSet, "securityContext", 6);

    assert.match(podSecurityContext, /^ {8}runAsNonRoot: true$/m);
    assert.match(podSecurityContext, /^ {8}runAsUser: 65532$/m);
    assert.match(podSecurityContext, /^ {8}runAsGroup: 65532$/m);
    assert.match(podSecurityContext, /^ {8}seccompProfile:$/m);
    assert.match(podSecurityContext, /^ {10}type: RuntimeDefault$/m);
  });

  it("keeps the container filesystem, privilege, and capability restrictions", () => {
    const daemonSet = renderChart();
    const containerSecurityContext = indentedBlock(daemonSet, "securityContext", 10);

    assert.match(containerSecurityContext, /^ {12}readOnlyRootFilesystem: true$/m);
    assert.match(containerSecurityContext, /^ {12}allowPrivilegeEscalation: false$/m);
    assert.match(containerSecurityContext, /^ {12}capabilities:$/m);
    assert.match(containerSecurityContext, /^ {16}- ALL$/m);
  });

  it("retains the secure identity when the Docker socket group is added", () => {
    const daemonSet = renderChart(["--set", "podSecurityContext.supplementalGroups[0]=999"]);
    const podSecurityContext = indentedBlock(daemonSet, "securityContext", 6);

    assert.match(podSecurityContext, /^ {8}runAsNonRoot: true$/m);
    assert.match(podSecurityContext, /^ {8}runAsUser: 65532$/m);
    assert.match(podSecurityContext, /^ {8}runAsGroup: 65532$/m);
    assert.match(podSecurityContext, /^ {8}supplementalGroups:$/m);
    assert.match(podSecurityContext, /^ {8}- 999$/m);
  });
});

describe("Helm temporary storage", () => {
  it("mounts an unlimited emptyDir at /tmp by default", () => {
    const daemonSet = renderChart();

    assert.match(indentedBlock(daemonSet, "volumeMounts", 10), /name: tmp\s+mountPath: \/tmp$/mu);
    assert.match(indentedBlock(daemonSet, "volumes", 6), /name: tmp\s+emptyDir: \{\}$/mu);
    assert.doesNotMatch(daemonSet, /sizeLimit/u);
  });

  it("applies the size limit when one is set", () => {
    const daemonSet = renderChart(["--set", "tmpVolume.sizeLimit=4Gi"]);

    assert.match(
      indentedBlock(daemonSet, "volumes", 6),
      /name: tmp\s+emptyDir:\s+sizeLimit: "4Gi"$/mu,
    );
  });
});

describe("Helm listener TLS files", () => {
  it("leaves the default deployment without TLS Secret mounts", () => {
    const daemonSet = renderChart();
    assert.doesNotMatch(daemonSet, /name: listener-(tls|client-ca)/u);
    assert.doesNotMatch(daemonSet, /health-probe/u);
  });

  it("projects only the named certificate, key and client CA", () => {
    const daemonSet = renderChart([
      "--set-string",
      "probes.mode=tcp,listenerTLS.secretName=server-cert,listenerTLS.clientCASecretName=client-trust",
    ]);
    const mounts = indentedBlock(daemonSet, "volumeMounts", 10);
    const volumes = indentedBlock(daemonSet, "volumes", 6);

    assert.match(
      mounts,
      /name: listener-tls\s+mountPath: \/etc\/sockguard-listener-tls\s+readOnly: true/u,
    );
    assert.match(
      mounts,
      /name: listener-client-ca\s+mountPath: \/etc\/sockguard-client-ca\s+readOnly: true/u,
    );
    assert.match(
      volumes,
      /secretName: "server-cert"\s+items:\s+- key: tls.crt\s+path: tls.crt\s+- key: tls.key\s+path: tls.key/u,
    );
    assert.match(volumes, /secretName: "client-trust"\s+items:\s+- key: ca.crt\s+path: ca.crt/u);
    for (const probe of ["livenessProbe", "readinessProbe"]) {
      assert.match(indentedBlock(daemonSet, probe, 10), /tcpSocket:/u);
    }
  });

  it("runs HTTP probes on a separate pod port with listener TLS", () => {
    const daemonSet = renderChart([
      "--set-string",
      "probes.mode=dedicated,listenerTLS.secretName=server-cert,listenerTLS.clientCASecretName=client-trust,healthPath=/healthz",
    ]);
    assert.match(daemonSet, /- --health-probe-address=:9080/u);
    assert.match(daemonSet, /name: health-probe\s+containerPort: 9080/u);
    for (const probe of ["livenessProbe", "readinessProbe"]) {
      assert.match(
        indentedBlock(daemonSet, probe, 10),
        /httpGet:\s+path: \/healthz\s+port: health-probe/u,
      );
    }
  });

  it("rejects incomplete TLS mounts and plaintext probes on the TLS port", () => {
    const pairError =
      "listenerTLS.secretName and listenerTLS.clientCASecretName must be configured together";
    for (const [value, message] of [
      ["listenerTLS.secretName=server-cert", pairError],
      ["listenerTLS.clientCASecretName=client-trust", pairError],
      [
        "listenerTLS.secretName=server-cert,listenerTLS.clientCASecretName=client-trust",
        "listenerTLS.secretName requires probes.mode=tcp or probes.mode=dedicated",
      ],
    ]) {
      const result = spawnSync(
        "helm",
        ["template", "sockguard", chartPath, "--set-string", value],
        {
          cwd: repoRoot,
          encoding: "utf8",
        },
      );
      assert.equal(result.error, undefined);
      assert.notEqual(result.status, 0);
      assert.ok(result.stderr.includes(message), result.stderr);
    }
  });
});
