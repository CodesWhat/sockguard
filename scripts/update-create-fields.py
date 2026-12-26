#!/usr/bin/env python3
"""Regenerate app/testdata/docker-api/create-fields.json from the Engine openapi.yaml.

The snapshot pins the root JSON keys of the POST /containers/create body and
the HostConfig keys (Resources plus HostConfig's own), as moby's
api/openapi.yaml lists them. That file is the source of truth upstream, and
api/swagger.yaml is generated from it. The Go drift tests in app/internal/filter read it:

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
    "Field names of the Docker Engine API container create body, taken from moby's api/openapi.yaml "
    "at moby_commit. root_fields are the keys of the POST /containers/create body root "
    "(ContainerConfig's properties, plus HostConfig and NetworkingConfig). host_config_fields "
    "are the keys of HostConfig (Resources' properties, plus HostConfig's own). Read by "
    "app/internal/filter/container_create_fields_test.go, which fails when a field here is in "
    "neither the create structs nor containerCreateInertFields, and by the monthly "
    "quality-api-version-watch.yml workflow, which re-derives it from upstream. Regenerate with "
    "scripts/update-create-fields.py."
)


def schema_block(lines, name):
    """Return the lines of one `components.schemas` entry, without its header."""
    try:
        start = lines.index("  schemas:", lines.index("components:")) + 1
    except ValueError:
        raise ValueError("openapi.yaml has no components.schemas") from None
    end = start
    while end < len(lines) and (lines[end].lstrip()[:1] in ("", "#") or lines[end].startswith("    ")):
        end += 1
    schemas = lines[start:end]

    header = f"    {name}:"
    if header not in schemas:
        raise ValueError(f"openapi.yaml has no schema named {name}")
    start = schemas.index(header) + 1
    end = start
    while end < len(schemas) and (schemas[end].lstrip()[:1] in ("", "#") or schemas[end].startswith("     ")):
        end += 1
    return schemas[start:end]


def properties_of(lines, name):
    """Names under the shallowest `properties:` keys of one schema."""
    block = [line for line in schema_block(lines, name) if line.lstrip()[:1] not in ("", "#")]
    indents = [len(line) - len(line.lstrip()) for line in block if line.strip() == "properties:"]
    if not indents:
        raise ValueError(f"schema {name} has no properties block")
    indent = min(indents)
    found = []
    inside = False
    for line in block:
        depth = len(line) - len(line.lstrip())
        if depth <= indent:
            inside = line.strip() == "properties:" and depth == indent
            continue
        match = re.fullmatch(" " * (indent + 2) + r"(\w+):", line)
        if inside and match:
            found.append(match[1])
    if not found:
        raise ValueError(f"schema {name} lists no properties")
    return found


def create_body_extras(text):
    """Property names the create route adds next to ContainerConfig."""
    parts = text.split("\n  /containers/create:\n", 1)
    if len(parts) != 2:
        raise ValueError("openapi.yaml has no /containers/create path")
    section = re.split(r"\n  /\S+:\n", parts[1], maxsplit=1)[0]
    body = section.split("\n      requestBody:\n", 1)
    if len(body) != 2 or "schema:" not in body[1]:
        raise ValueError("the create route has no requestBody schema")
    schema = body[1].split("schema:", 1)[1].split("example:", 1)[0]
    if "#/components/schemas/ContainerConfig" not in schema:
        raise ValueError("the create body no longer extends ContainerConfig")
    block = re.search(r"(?m)^( +)properties:\n", schema)
    found = re.findall(rf"(?m)^{block[1]}  (\w+):\s*$", schema[block.end() :]) if block else []
    if not found:
        raise ValueError("the create body adds no properties to ContainerConfig")
    return found


def derive(text):
    lines = text.split("\n")
    version = re.search(r'(?m)^  version:\s*"([^"]+)"', text)
    if not version:
        raise ValueError("openapi.yaml has no info.version")
    root = properties_of(lines, "ContainerConfig") + create_body_extras(text)
    host = properties_of(lines, "Resources") + properties_of(lines, "HostConfig")
    for label, names in (("root", root), ("host_config", host)):
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate {label} field names: {sorted(names)}")
    return version[1], sorted(root), sorted(host)


def main():
    commit = os.environ.get("SOCKGUARD_ENGINE_REV") or _catalog.ENGINE_REV
    url = f"https://raw.githubusercontent.com/moby/moby/{commit}/api/openapi.yaml"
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
