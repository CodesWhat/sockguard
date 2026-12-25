import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

const workflowJob = (workflow, name) => {
  const lines = workflow.split("\n");
  const start = lines.indexOf(`  ${name}:`);
  assert.notEqual(start, -1, `workflow job ${name} must exist`);
  const relativeEnd = lines.slice(start + 1).findIndex((line) => /^ {2}[a-z0-9_-]+:$/.test(line));
  const end = relativeEnd === -1 ? lines.length : start + 1 + relativeEnd;
  return lines.slice(start, end).join("\n");
};

test("tag releases publish and verify the extracted changelog entry", () => {
  const config = read("app/.goreleaser.yaml");
  const workflow = read(".github/workflows/release-from-tag.yml");
  const goreleaser = workflowJob(workflow, "goreleaser");

  assert.match(config, /^changelog:\n(?: {2}.*\n)*? {2}disable: false\b/m);
  assert.match(goreleaser, /args: release --clean --release-notes=\.\.\/release-notes\.md/);
  assert.match(goreleaser, /^ {6}- name: Publish and verify release notes$/m);
  assert.match(goreleaser, /gh release edit "\$\{RELEASE_TAG\}" --notes-file release-notes\.md/);
  assert.match(goreleaser, /gh release view "\$\{RELEASE_TAG\}" --json body --jq '\.body'/);
  assert.match(goreleaser, /\[\[ "\$\{published_body\}" != "\$\{expected_body\}" \]\]/);
});

test("the release stays a draft until every asset is attached", () => {
  const config = read("app/.goreleaser.yaml");
  const workflow = read(".github/workflows/release-from-tag.yml");
  const goreleaser = workflowJob(workflow, "goreleaser");
  const release = workflowJob(workflow, "release");
  const publish = workflowJob(workflow, "publish-release");

  assert.match(config, /^release:\n(?: {2}.*\n)*? {2}draft: true$/m);
  assert.match(config, /^ {2}replace_existing_draft: true$/m);
  assert.doesNotMatch(config, /use_existing_draft/);

  // The guard has to run before anything is built or pushed.
  const guard =
    'publish-release.sh guard --tag "$' + '{RELEASE_TAG}" --latest "$' + '{RELEASE_LATEST}"';
  for (const [job, firstBuildStep] of [
    [goreleaser, "- name: Setup Go"],
    [release, "- name: Set up QEMU"],
  ]) {
    assert.ok(job.indexOf("- name: Checkout (final retry)") < job.indexOf(guard));
    assert.ok(job.indexOf(guard) !== -1 && job.indexOf(guard) < job.indexOf(firstBuildStep));
  }

  assert.match(publish, /^ {4}name: "Release: Publish GitHub Release"$/m);
  assert.match(publish, /^ {4}needs: \[verify-ci, goreleaser, release\]$/m);
  assert.match(publish, /^ {4}permissions:\n {6}contents: write.*\n\n {4}steps:$/m);
  assert.match(publish, /^ {10}persist-credentials: false$/m);
  assert.ok(publish.includes("RELEASE_LATEST: $" + "{{ needs.verify-ci.outputs.latest }}"));
  assert.ok(publish.includes("REQUIRE_IMMUTABLE: $" + "{{ vars.IMMUTABLE_RELEASES }}"));
  assert.ok(
    publish.includes(
      'publish-release.sh publish --tag "$' + '{RELEASE_TAG}" --latest "$' + '{RELEASE_LATEST}"',
    ),
  );
  for (const name of ["publish-chart", "verify-published"]) {
    assert.match(workflowJob(workflow, name), /^ {4}needs: \[.*publish-release\]$/m, name);
  }
  // The images are public before the release is, so their scan doesn't wait.
  const scan = workflowJob(workflow, "release-image-scan");
  assert.match(scan, /^ {4}needs: \[release\]$/m);
  assert.match(scan, /^ {4}if: .*!cancelled\(\) && needs\.release\.outputs\.digest != ''/m);
});

test("image provenance can persist its artifact metadata storage record", () => {
  const workflow = read(".github/workflows/release-from-tag.yml");
  const release = workflowJob(workflow, "release");

  assert.match(release, /^ {6}artifact-metadata: write$/m);
  assert.match(release, /^ {6}attestations: write$/m);
  assert.match(release, /^ {10}push-to-registry: true$/m);
});

test("the release guide includes the publication readback gates", () => {
  const releasing = read("RELEASING.md");

  assert.match(
    releasing,
    /reads the published body back and compares it to the extracted CHANGELOG entry/,
  );
  assert.match(releasing, /persists the GHCR image's linked artifact metadata/);
  assert.match(releasing, /GitHub release notes match the tagged CHANGELOG entry/);
});

test("the chart image pin lands on the development branch and never on main", () => {
  const workflow = read(".github/workflows/release-from-tag.yml");
  const release = workflowJob(workflow, "release");
  const pin = workflowJob(workflow, "pin-chart-digest");

  // main only advances through a promotion PR, so the pin commit has to go
  // to the branch renovate.json names. Every cut through v2.2.0 (#430, #492)
  // did this by hand afterwards.
  assert.match(pin, /^ {4}needs: \[release, verify-published, publish-release\]$/m);
  assert.ok(pin.includes("always() && !contains(github.ref_name, '-')"));
  assert.ok(
    pin.includes("needs.release.result == 'success' && needs.verify-published.result == 'success'"),
  );
  assert.ok(pin.includes("needs.publish-release.result == 'success'"));
  assert.match(pin, /^ {6}contents: write {2}# the pin commit/m);
  assert.match(pin, /bash scripts\/ci\/active-dev-branch\.sh renovate\.json/);
  // Neither branch kind takes a direct push: the dev/* and maintenance/*
  // rulesets are meant to require status checks, which a bot push of an
  // unchecked commit could never satisfy.
  assert.match(pin, /git push origin "HEAD:refs\/heads\/\$\{pin_branch\}"/);
  assert.doesNotMatch(pin, /git push origin "HEAD:refs\/heads\/\$\{TARGET_BRANCH\}"/);
  assert.match(pin, /gh pr create --repo "\$\{GITHUB_REPOSITORY\}" --base "\$\{TARGET_BRANCH\}"/);
  assert.doesNotMatch(pin, /github\.event\.repository\.default_branch \}\}"/);

  // The digest it writes has to be the one the publish job pushed, not
  // merely whatever the tag resolves to when this job runs.
  assert.match(
    release,
    /^ {4}outputs:\n(?: {6}#.*\n)* {6}digest: \$\{\{ steps\.digest\.outputs\.value \}\}$/m,
  );
  assert.match(pin, /BUILD_DIGEST: \$\{\{ needs\.release\.outputs\.digest \}\}/);
  assert.match(pin, /if \[ "\$\{digest\}" != "\$\{BUILD_DIGEST\}" \]; then/);
  assert.match(pin, /refusing to pin a digest this pipeline did not push/);

  assert.match(pin, /node scripts\/pin-chart-image-digest\.mjs \\/);
  assert.match(pin, /node --test scripts\/release-metadata\.test\.mjs/);
  assert.match(
    pin,
    /git commit -m "chore\(chart\): pin the \$\{RELEASE_VERSION\} image to its multi-arch digest"/,
  );
  assert.match(pin, /nothing to commit/);
});

test("a skipped chart pin fails the pin job instead of reporting already pinned", () => {
  const workflow = read(".github/workflows/release-from-tag.yml");
  const pin = workflowJob(workflow, "pin-chart-digest");
  const releasing = read("RELEASING.md");

  // The pin step's id is what the later steps read `skipped` from.
  assert.match(pin, /- name: Pin the chart image digest\n {8}id: pin\n/);
  // The commit step must not run (and so must not print "already pinned")
  // when the script skipped.
  assert.match(
    pin,
    /- name: Commit the pin\n {8}id: pin_commit\n {8}if: steps\.pin\.outputs\.skipped != 'true'/,
  );
  assert.match(
    pin,
    /- name: Fail when the pin was skipped\n {8}if: steps\.pin\.outputs\.skipped == 'true' && steps\.pin\.outputs\.reason == 'older'/,
  );
  // A dev branch already past the release has nothing to pin: notice only.
  assert.match(
    pin,
    /- name: Note that the development branch is past this release\n {8}if: steps\.pin\.outputs\.skipped == 'true' && steps\.pin\.outputs\.reason == 'newer'/,
  );
  assert.match(pin, /::notice::\$\{TARGET_BRANCH\} has already moved past/);
  assert.match(pin, /::error::The chart image pin for \$\{RELEASE_VERSION\} was NOT written/);
  assert.match(pin, /Sync main into \$\{TARGET_BRANCH\}, then rerun this job/);
  assert.match(pin, /PIN NOT WRITTEN/);
  // Nothing may depend on this job, or failing it would cascade.
  assert.doesNotMatch(workflow, /needs:.*pin-chart-digest/);
  assert.match(releasing, /sync `main` into the development branch/);
});

test("older supported maintenance releases cannot move global latest channels", () => {
  const workflow = read(".github/workflows/release-from-tag.yml");
  const release = workflowJob(workflow, "release");
  const goreleaser = workflowJob(workflow, "goreleaser");
  assert.match(release, /^ {4}needs: \[verify-ci, goreleaser\]$/m);
  assert.match(release, /^ {10}flavor: latest=false$/m);
  assert.ok(
    release.includes(
      "type=raw,value=latest,enable=$" + "{{ needs.verify-ci.outputs.latest == 'true' }}",
    ),
  );
  assert.ok(goreleaser.includes("RELEASE_LATEST: $" + "{{ needs.verify-ci.outputs.latest }}"));
  assert.ok(
    release.includes(
      "type=semver,pattern={{major}},enable=$" +
        "{{ needs.verify-ci.outputs.major_latest == 'true' }}",
    ),
  );
});
