const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { io } = require("/app/node_modules/socket.io-client");

const marker = process.env.KUMA_MARKER;
const client = io("http://127.0.0.1:3001", {
  transports: ["polling"],
  timeout: 5000,
  reconnection: false,
});
const connected = new Promise((resolve, reject) => {
  client.once("connect", resolve);
  client.once("connect_error", (error) => {
    reject(new Error(error.message, { cause: error.description }));
  });
});
const status = new Map();
client.on("heartbeat", (reading) => status.set(Number(reading.monitorID), reading));
async function request(name, ...args) {
  const reply = await client.timeout(8000).emitWithAck(name, ...args);
  assert.equal(reply.ok, true, name + ": " + reply.msg);
  return reply;
}

async function run() {
  const user = { username: "conformance", password: randomBytes(30).toString("hex") };
  await connected;
  await request("setup", user.username, user.password);
  await request("login", user);
  const host = { name: "Sockguard", dockerType: "tcp", dockerDaemon: "tcp://sockguard:2375" };
  const inspected = await request("testDockerHost", host);
  assert.match(inspected.msg, /Amount of containers: [1-9]/);
  const { id } = await request("addDockerHost", host, null);
  const { monitorID } = await request("add", {
    type: "docker",
    name: "Conformance marker",
    docker_host: id,
    docker_container: marker,
    interval: 20,
    retryInterval: 20,
    maxretries: 0,
    notificationIDList: {},
    accepted_statuscodes: ["200-299"],
    conditions: [],
    kafkaProducerBrokers: [],
    kafkaProducerSaslOptions: {},
    rabbitmqNodes: [],
    active: true,
  });
  for (let i = 0; i < 200; i++) {
    const reading = status.get(Number(monitorID));
    if (reading) {
      assert.equal(reading.status, 1, reading.msg);
      console.log("PASS: Uptime Kuma tested the Docker host and reported the marker UP");
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error("Timed out waiting for a monitor heartbeat");
}

run()
  .catch((error) => {
    console.error(error.message, error.cause ?? "");
    process.exitCode = 1;
  })
  .finally(() => client.close());
