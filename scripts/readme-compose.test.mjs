import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
const quickStart = readme.match(/id="quick-start"[^\n]*\n([\s\S]*?)(?=<h2 )/u)?.[1] ?? "";
const services = [...quickStart.matchAll(/^```yaml\n([\s\S]*?)^```$/gmu)]
  .map(([, yaml]) => yaml.match(/^services:\n {2}sockguard:\n((?: {4}[^\n]*\n|\n)+)/mu)?.[1])
  .filter(Boolean);

for (const [mode, listener] of [
  ["plaintext TCP", /^\s*- SOCKGUARD_LISTEN_ADDRESS=:2375$/mu],
  ["mTLS TCP", /^\s*- SOCKGUARD_LISTEN_TLS_CERT_FILE=\S+$/mu],
  ["Unix socket", /^\s*- SOCKGUARD_LISTEN_SOCKET=\S+$/mu],
]) {
  test(`README ${mode} Compose example grants Sockguard the upstream socket group`, () => {
    const service = services.find((body) => listener.test(body));
    assert.ok(service, `Expected a Sockguard service for ${mode}`);
    assert.match(service, /^ {6}- \/var\/run\/docker\.sock:\/var\/run\/docker\.sock:ro$/mu);
    assert.match(service, /^ {4}group_add:\n {6}- ["']?\$\{DOCKER_SOCK_GID:\?[^}\n]+\}["']?$/mu);
  });
}

for (const [platform, command] of [
  [
    "Docker Engine on Linux",
    /DOCKER_SOCK_GID=\$\(stat -Lc ['"]?%g['"]? \/var\/run\/docker\.sock\)/u,
  ],
  [
    "Docker Desktop on macOS",
    /DOCKER_SOCK_GID=\$\(stat -Lf ['"]?%g['"]? \/var\/run\/docker\.sock\)/u,
  ],
]) {
  test(`README ${platform} socket GID command follows symlinks`, () => {
    const guidance = quickStart.split("\n").find((line) => line.includes(platform));
    assert.ok(guidance, `Expected socket guidance for ${platform}`);
    assert.match(guidance, command);
  });
}

test("README Docker Desktop for Linux reads the GID from the VM socket mount", () => {
  const guidance = quickStart.split("\n").find((line) => line.includes("Docker Desktop for Linux"));
  assert.ok(guidance, "Expected socket guidance for Docker Desktop for Linux");
  const command = guidance.match(/DOCKER_SOCK_GID=\$\(([^)]+)\)/u)?.[1];
  assert.ok(command, "Expected a GID lookup command");
  assert.match(command, /^docker --context desktop-linux run\b/u);
  assert.match(command, /(?:-v|--volume) \/var\/run\/docker\.sock:\/var\/run\/docker\.sock:ro\b/u);
  assert.match(command, /\bstat -L?c ['"]?%g['"]? \/var\/run\/docker\.sock$/u);
});
