#!/usr/bin/env python3
"""Regenerate app/testdata/docker-api/create-fields.json from the Engine swagger.

The snapshot pins the root JSON keys of the POST /containers/create body and
the HostConfig keys (Resources plus HostConfig's own), as the moby swagger
lists them. The Go drift tests in app/internal/filter read it:

    cd app && go test ./internal/filter/ -run CreateFields -count=1

Run this to refresh it, then classify every new field in
app/internal/filter/container_create_fields_test.go:

    python3 scripts/update-create-fields.py

The moby commit defaults to the one scripts/update-route-catalog.py pins, so the
two snapshots move together. SOCKGUARD_ENGINE_REV overrides it, which is how the
monthly API watch re-derives the list at the latest release.
"""

import datetime
import importlib.util
import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "app" / "testdata" / "docker-api" / "create-fields.json"

_spec = importlib.util.spec_from_file_location("update_route_catalog", ROOT / "scripts" / "update-route-catalog.py")
_catalog = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_catalog)

DESCRIPTION = (
    "Field names of the Docker Engine API container create body, taken from the moby swagger "
    "at moby_commit. root_fields are the keys of the POST /containers/create body root "
    "(ContainerConfig's properties, plus HostConfig and NetworkingConfig). host_config_fields "
    "are the keys of HostConfig (Resources' properties, plus HostConfig's own). Read by "
    "app/internal/filter/container_create_fields_test.go, which fails when a field here is in "
    "neither the create structs nor containerCreateInertFields, and by the monthly "
    "quality-api-version-watch.yml workflow, which re-derives it from upstream. Regenerate with "
    "scripts/update-create-fields.py."
)


def definition_block(lines, name):
    """Return the lines of one `definitions:` entry, without its header."""
    header = f"  {name}:"
    if header not in lines:
        raise ValueError(f"swagger has no definition named {name}")
    start = lines.index(header) + 1
    end = start
    while end < len(lines) and (lines[end].strip() == "" or lines[end].startswith("   ")):
        end += 1
    return lines[start:end]


def properties_of(lines, name):
    """Names under the shallowest `properties:` key of one definition."""
    block = definition_block(lines, name)
    indents = [len(line) - len(line.lstrip()) for line in block if line.strip() == "properties:"]
    if not indents:
        raise ValueError(f"definition {name} has no properties block")
    indent = min(indents)
    found = []
    inside = False
    for line in block:
        depth = len(line) - len(line.lstrip())
        if not inside:
            inside = line.strip() == "properties:" and depth == indent
            continue
        if line.strip() and depth <= indent:
            break
        match = re.fullmatch(" " * (indent + 2) + r"(\w+):", line)
        if match:
            found.append(match[1])
    if not found:
        raise ValueError(f"definition {name} lists no properties")
    return found


def create_body_extras(text):
    """Property names the create route adds next to ContainerConfig."""
    section = text.split("\n  /containers/create:\n", 1)[1]
    section = re.split(r"\n  /\S+:\n", section, maxsplit=1)[0]
    schema = section.split("schema:", 1)[1].split("example:", 1)[0]
    if "#/definitions/ContainerConfig" not in schema:
        raise ValueError("the create body no longer extends ContainerConfig")
    return re.findall(r"^\s{18}(\w+):\s*$", schema, flags=re.M)


def derive(text):
    lines = text.split("\n")
    version = re.search(r'(?m)^  version:\s*"([^"]+)"', text)
    if not version:
        raise ValueError("swagger has no info.version")
    root = properties_of(lines, "ContainerConfig") + create_body_extras(text)
    host = properties_of(lines, "Resources") + properties_of(lines, "HostConfig")
    for label, names in (("root", root), ("host_config", host)):
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate {label} field names: {sorted(names)}")
    return version[1], sorted(root), sorted(host)


def main():
    commit = os.environ.get("SOCKGUARD_ENGINE_REV") or _catalog.ENGINE_REV
    url = f"https://raw.githubusercontent.com/moby/moby/{commit}/api/swagger.yaml"
    api_version, root, host = derive(_catalog.fetch(url))

    recorded = None
    if OUTPUT.exists():
        previous = json.loads(OUTPUT.read_text())
        if previous.get("moby_commit") == commit:
            recorded = previous.get("recorded")
    if recorded is None:
        recorded = datetime.date.today().isoformat()

    snapshot = {
        "description": DESCRIPTION,
        "moby_commit": commit,
        "api_version": api_version,
        "recorded": recorded,
        "fetch": url,
        "root_fields": root,
        "host_config_fields": host,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(snapshot, indent=2) + "\n")
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(root)} root, {len(host)} HostConfig fields at {commit[:8]} (API {api_version})")


if __name__ == "__main__":
    sys.exit(main())
