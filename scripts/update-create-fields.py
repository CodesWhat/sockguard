#!/usr/bin/env python3
"""Regenerate app/testdata/docker-api/create-fields.json from the Engine openapi.yaml.

The snapshot pins the root JSON keys of the POST /containers/create body and
the HostConfig keys (Resources plus HostConfig's own), as moby's
api/openapi.yaml lists them. That file is the source of truth upstream, and
api/swagger.yaml is generated from it. The Go drift tests in app/internal/filter read it:

    cd app && go test ./internal/filter/ -run CreateFields -count=1

Run this to refresh it, then classify every new field in
app/internal/filter/container_create_fields.go:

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


# Schema keywords that can add properties and are not read here.
UNREAD_KEYWORDS = {"anyOf", "oneOf", "dependentSchemas", "if", "then", "else", "<<"}


def schema_fields(block, label, follows):
    """Property names of one schema, its own and those of its allOf parts.

    follows is the one $ref the caller reads separately, or None. Any other
    schema-level $ref, or a missing follows, would hide fields, so both raise.
    A $ref inside a property's value is that property's business.
    """
    found, refs, parents = [], [], []
    for line in block:
        if line.lstrip()[:1] in ("", "#"):
            continue
        if line.strip() == "-":
            raise ValueError(f"{label} has a list item that is not read: a bare dash")
        item = re.match(r"( *)(- )?(.*)", line)
        depth = len(item[1]) + len(item[2] or "")
        while parents and parents[-1][0] >= depth:
            parents.pop()
        path = [key for _, key in parents]
        entry = re.match(r"""["']?([$\w<-]+)["']?:(?:\s+(.*))?$""", item[3])
        parents.append((depth, entry[1] if entry else ""))
        if path[-1:] == ["properties"] and set(path[:-1]) <= {"allOf"}:
            if not entry or entry[1] == "<<":
                raise ValueError(f"{label} has a property that is not read: {line.strip()}")
            found.append(entry[1])
            continue
        if set(path) - {"allOf"}:
            continue
        key, value = (entry[1], (entry[2] or "").strip()) if entry else ("", item[3])
        if key == "$ref":
            refs.append(value.strip("\"'"))
        elif key in UNREAD_KEYWORDS:
            raise ValueError(f"{label} uses {key}, which is not followed")
        elif value.startswith(("{", "[")) and key in ("", "allOf", "properties"):
            raise ValueError(f"{label} has an inline schema that is not read: {line.strip()}")
    for ref in refs:
        if ref != follows:
            raise ValueError(f"{label} references {ref}, which is not followed")
    if follows and follows not in refs:
        raise ValueError(f"{label} no longer references {follows}")
    if not found:
        raise ValueError(f"{label} lists no properties")
    return found


def properties_of(lines, name, follows=None):
    """Property names of one `components.schemas` entry."""
    return schema_fields(schema_block(lines, name), f"schema {name}", follows)


def create_body_extras(text):
    """Property names the create route adds next to ContainerConfig."""
    parts = text.split("\n  /containers/create:\n", 1)
    if len(parts) != 2:
        raise ValueError("openapi.yaml has no /containers/create path")
    section = re.split(r"\n  /\S+:\n", parts[1], maxsplit=1)[0]
    body = section.split("\n      requestBody:\n", 1)
    schema = re.search(r"(?m)^( +)schema:\n((?:\1 .*\n|[ \t]*(?:#.*)?\n)*)", body[1] + "\n") if len(body) == 2 else None
    if not schema:
        raise ValueError("the create route has no requestBody schema")
    return schema_fields(schema[2].split("\n"), "the create body", "#/components/schemas/ContainerConfig")


def derive(text):
    lines = text.split("\n")
    version = re.search(r'(?m)^  version:\s*"([^"]+)"', text)
    if not version:
        raise ValueError("openapi.yaml has no info.version")
    root = properties_of(lines, "ContainerConfig") + create_body_extras(text)
    host = properties_of(lines, "Resources") + properties_of(lines, "HostConfig", "#/components/schemas/Resources")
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
