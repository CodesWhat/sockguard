const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { io } = require("socket.io-client");

const project = process.env.CONFORMANCE_STACK;
const client = io("http://127.0.0.1:5001", {
  transports: ["polling"],
  timeout: 5000,
  reconnection: false,
});
const connected = new Promise((resolve, reject) => {
  client.once("connect", resolve);
  client.once("connect_error", reject);
});
async function request(name, ...args) {
  const reply = await client.timeout(35000).emitWithAck(name, ...args);
  assert.equal(reply.ok, true, reply.msg);
  return reply;
}

async function run() {
  const user = { username: "conformance", password: randomBytes(30).toString("hex") };
  await connected;
  await request("setup", user.username, user.password);
  await request("login", user);
  const compose = "services:\n  demo:\n    image: alpine:3.24\n    command: [sleep, '240']\n";
  await request("agent", "", "deployStack", project, compose, "", true);
  const res = await fetch("http://sockguard:2375/containers/json", {
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(res.status, 200);
  const workloads = await res.json();
  assert.ok(
    workloads.some(
      (entry) =>
        entry.Labels["com.docker.compose.project"] === project &&
        entry.Labels["com.sockguard.owner"] === "dockge" &&
        entry.State === "running",
    ),
    "running workload with the Dockge owner label",
  );
  await request("agent", "", "downStack", project);
  const after = await fetch("http://sockguard:2375/containers/json?all=true", {
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(after.status, 200);
  assert.ok(
    !(await after.json()).some((entry) => entry.Labels["com.docker.compose.project"] === project),
  );
  console.log("PASS: Dockge deployed and removed its owner-scoped Compose stack");
}

run()
  .catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  })
  .finally(() => client.close());
