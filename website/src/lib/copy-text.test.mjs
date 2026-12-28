import assert from "node:assert/strict";
import test from "node:test";
import { copyText, stripPrompt } from "./copy-text.ts";

test("the shell prompt is left out and other dollars are kept", () => {
  assert.equal(
    stripPrompt('$ docker run -d \\\n  --group-add "$DOCKER_SOCK_GID"'),
    'docker run -d \\\n  --group-add "$DOCKER_SOCK_GID"',
  );
});

test("copy reports success only after the write resolves", async () => {
  const written = [];
  let finish;
  const clipboard = {
    writeText: (text) => {
      written.push(text);
      return new Promise((resolve) => {
        finish = resolve;
      });
    },
  };
  let result;
  const pending = copyText("$ docker ps", clipboard).then((value) => {
    result = value;
  });
  await Promise.resolve();
  assert.equal(result, undefined);
  finish();
  await pending;
  assert.equal(result, "copied");
  assert.deepEqual(written, ["docker ps"]);
});

test("a refused or missing clipboard reports failure", async () => {
  const refused = { writeText: () => Promise.reject(new Error("denied")) };
  assert.equal(await copyText("x", refused), "failed");
  assert.equal(await copyText("x", null), "failed");
});
