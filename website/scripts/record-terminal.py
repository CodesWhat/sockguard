#!/usr/bin/env python3
"""Records the website's terminal scenes from a sockguard binary in a pseudo-terminal.

Writes website/src/app/data/terminal.ts and website/public/img/terminal-logo.svg.
Nothing in either file is typed by hand: rerun this instead of editing them.

    python3 website/scripts/record-terminal.py /path/to/sockguard v3.5.16

The binary must be built from the given tag with the version, commit and build
date set the way the Dockerfile sets them. The preset files are read from that
tag. Needs git, curl, jq and perl, and the tag in the local repository.
"""

import fcntl
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATA = REPO / "website/src/app/data/terminal.ts"
LOGO = REPO / "website/public/img/terminal-logo.svg"
LOGO_SRC = "/img/terminal-logo.svg"
STUB = REPO / "scripts/stub_upstream.py"
COLUMNS, ROWS = 100, 50

SGR = re.compile(r"\x1b\[([0-9;]*)m")
COLORS = {31: "red", 32: "green", 36: "cyan"}
LOGO_ROW = re.compile(r"^(?:\x1b\[[0-9;]*m|[ \u2580\u2584\u2588])*$")


class Terminal:
    """One pseudo-terminal that collects complete lines in arrival order."""

    def __init__(self, lines):
        self.master, self.slave = pty.openpty()
        size = struct.pack("HHHH", ROWS, COLUMNS, 0, 0)
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, size)
        self.pending = b""
        self.lines = lines

    def start(self, argv, cwd, env):
        return subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self.slave,
            stderr=self.slave,
            start_new_session=True,
        )

    def read(self):
        self.pending += os.read(self.master, 65536)
        *complete, self.pending = self.pending.split(b"\n")
        for raw in complete:
            self.lines.append(raw.decode().rstrip("\r"))

    def flush(self):
        if self.pending:
            self.lines.append(self.pending.decode().rstrip("\r"))
            self.pending = b""

    def close(self):
        os.close(self.master)
        os.close(self.slave)


def drain(terminals, quiet=0.8, until=None, timeout=15):
    """Read until `until()` holds and nothing has arrived for `quiet` seconds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([t.master for t in terminals], [], [], quiet)
        if not ready:
            if until is None or until():
                return
            continue
        for terminal in terminals:
            if terminal.master in ready:
                terminal.read()
    raise SystemExit("timed out waiting for output")


def stop(proc, terminal):
    """Stop a process, reading what it prints on the way out so it can't block."""
    proc.send_signal(signal.SIGTERM)
    while proc.poll() is None:
        if select.select([terminal.master], [], [], 0.1)[0]:
            os.read(terminal.master, 65536)
    terminal.close()


def serve(work, env):
    """Start the proxy and return it with its terminal and startup lines."""
    lines = []
    terminal = Terminal(lines)
    proc = terminal.start(["sockguard", "serve", "-c", "discovery.yaml"], work, env)
    try:
        drain(
            [terminal],
            quiet=1.5,
            until=lambda: any('"sockguard started"' in line for line in lines),
        )
    except BaseException:
        stop(proc, terminal)
        raise
    return proc, terminal, lines


def run(command, work, env, lines, server=None):
    """Run a client command in its own terminal, sharing one arrival-ordered list."""
    client = Terminal(lines)
    proc = client.start(["/bin/sh", "-c", command], work, env)
    watched = [client] + ([server] if server else [])
    try:
        drain(watched, until=lambda: proc.poll() is not None)
    except BaseException:
        stop(proc, client)
        raise
    client.flush()
    client.close()
    if proc.returncode != 0:
        raise SystemExit(f"{command!r} exited {proc.returncode}: {lines}")


def styled(line):
    """Split a printed line into its plain text and, if it has any, styled runs."""
    runs, bold, dim, color, last = [], False, False, None, 0

    def push(text):
        if not text:
            return
        names = [n for n, on in (("sgr-bold", bold), ("sgr-dim", dim)) if on]
        if color:
            names.append(f"sgr-{color}")
        runs.append({"t": text, "c": " ".join(names)} if names else {"t": text})

    for match in SGR.finditer(line):
        push(line[last : match.start()])
        last = match.end()
        for code in (int(c or 0) for c in match[1].split(";")):
            if code == 0:
                bold, dim, color = False, False, None
            elif code == 1:
                bold = True
            elif code == 2:
                dim = True
            elif code in (21, 22):
                bold, dim = False, False
            elif code in COLORS:
                color = COLORS[code]
            elif code == 39:
                color = None
            else:
                raise SystemExit(f"unhandled SGR code {code} in {line!r}")
    push(line[last:])
    text = "".join(run["t"] for run in runs)
    if "\x1b" in text:
        raise SystemExit(f"unhandled escape sequence in {line!r}")
    event = {"k": "out", "s": text}
    if any("c" in run for run in runs):
        event["runs"] = runs
    return event


def cells(row):
    """The (glyph, foreground, background) of each cell of a logo row."""
    fg = bg = None
    out = []
    for part in re.split(r"(\x1b\[[0-9;]*m)", row):
        match = SGR.fullmatch(part)
        if not match:
            out.extend((glyph, fg, bg) for glyph in part)
            continue
        codes = [int(c or 0) for c in match[1].split(";")]
        if codes[:2] == [38, 2]:
            fg = "#%02x%02x%02x" % tuple(codes[2:])
        elif codes[:2] == [48, 2]:
            bg = "#%02x%02x%02x" % tuple(codes[2:])
        elif codes == [39]:
            fg = None
        elif codes == [49]:
            bg = None
        elif codes == [0]:
            fg = bg = None
        else:
            raise SystemExit(f"unhandled SGR {match[1]} in the logo")
    return out


def logo_svg(rows):
    """One unit per half pixel. Default-color halves stay transparent."""
    width = len(cells(rows[0]))
    pixels = []
    for row in rows:
        line = cells(row)
        if len(line) != width:
            raise SystemExit("logo rows differ in width")
        halves = {
            " ": lambda fg, bg: (bg, bg),
            "\u2580": lambda fg, bg: (fg, bg),
            "\u2584": lambda fg, bg: (bg, fg),
            "\u2588": lambda fg, bg: (fg, fg),
        }
        pairs = [halves[glyph](fg, bg) for glyph, fg, bg in line]
        pixels += [[top for top, _ in pairs], [bottom for _, bottom in pairs]]
    paths = {}
    for y, line in enumerate(pixels):
        x = 0
        while x < width:
            color, start = line[x], x
            while x < width and line[x] == color:
                x += 1
            if color:
                paths.setdefault(color, []).append(f"M{start} {y}h{x - start}v1h-{x - start}z")
    body = "".join(f'<path fill="{c}" d="{"".join(d)}"/>\n' for c, d in paths.items())
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{len(pixels)}" '
        f'viewBox="0 0 {width} {len(pixels)}" shape-rendering="crispEdges">\n{body}</svg>\n'
    ), width


def events(lines):
    """Turn captured lines into events, lifting the logo block out into the SVG."""
    art = [i for i, l in enumerate(lines) if "\x1b[0m" in l and LOGO_ROW.match(l)]
    if not art:
        return [styled(line) for line in lines], None
    if art != list(range(art[0], art[0] + len(art))):
        raise SystemExit("the logo rows are not one block")
    block = [lines[i] for i in art]
    # Each printed row is the centering pad followed by the art. The art has its
    # own blank columns, so work the pad out from the row's full width.
    pad = COLUMNS - len(SGR.sub("", block[0]))
    if pad < 0 or any(row[:pad] != " " * pad for row in block):
        raise SystemExit(f"cannot find the centering pad: {pad}")
    svg, width = logo_svg([row[pad:] for row in block])
    if pad != (COLUMNS - width) // 2:
        raise SystemExit(f"logo is not centered: pad {pad}, width {width}")
    picture = {"k": "art", "src": LOGO_SRC, "cols": width, "rows": len(block)}
    before = [styled(line) for line in lines[: art[0]]]
    after = [styled(line) for line in lines[art[-1] + 1 :]]
    return before + [picture] + after, svg


def comparable(lines):
    """Startup output with times removed, to compare two starts."""
    return [re.sub(r'"time":"[^"]*"', '"time":""', line) for line in lines]


def command(text, client=False):
    event = {"k": "cmd", "s": text}
    if client:
        event["p"] = "client"
    return event


def ts(value, depth=0):
    """Serialize the way the repo's formatter writes TypeScript."""
    pad, inner = "  " * depth, "  " * (depth + 1)
    if isinstance(value, dict):
        body = "".join(f"{inner}{k}: {ts(v, depth + 1)},\n" for k, v in value.items())
        return f"{{\n{body}{pad}}}"
    if isinstance(value, list):
        body = "".join(f"{inner}{ts(v, depth + 1)},\n" for v in value)
        return f"[\n{body}{pad}]"
    text = json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and value.count('"') > value.count("'"):
        raw = text[1:-1].replace('\\"', '"').replace("'", "\\'")
        return f"'{raw}'"
    return text


HEADER = """\
// Real output recorded from the sockguard binary (see provenance on the page).
// Scenes replay in the "See it in action" terminal.
// Generated by website/scripts/record-terminal.py. Don't edit by hand.
type TerminalRun = { t: string; c?: string };
export type TerminalEvent =
  | { k: "cmd"; s: string; p?: string }
  | { k: "out"; s: string; runs?: TerminalRun[] }
  | { k: "note"; s: string }
  | { k: "art"; src: string; cols: number; rows: number };
export type TerminalScene = { id: string; title: string; events: TerminalEvent[] };
"""

TYPE = """\
as {
  product: string;
  version: string;
  commit: string;
  date: string;
  built: string;
  scenes: TerminalScene[];
};
"""


def record(binary, tag, root):
    work, bin_dir = root / "work", root / "bin"
    work.mkdir()
    bin_dir.mkdir()
    shutil.copy2(binary, bin_dir / "sockguard")
    jq = shutil.which("jq")
    if not jq:
        raise SystemExit("jq is required")
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin:{os.path.dirname(jq)}",
        "HOME": str(root),
        "LANG": "en_US.UTF-8",
        "TERM": "xterm-256color",
        "COLORTERM": "truecolor",
    }

    def preset(name):
        ref = f"{tag}:app/configs/{name}"
        return subprocess.check_output(["git", "-C", str(REPO), "show", ref], text=True)

    discovery = preset("discovery.yaml")
    for old, new in (
        ("/var/run/docker.sock", str(root / "docker.sock")),
        ("/var/run/sockguard-discovery.sock", str(work / "sockguard.sock")),
    ):
        if discovery.count(old) != 1:
            raise SystemExit(f"expected one {old} in discovery.yaml")
        discovery = discovery.replace(old, new)
    (work / "discovery.yaml").write_text(discovery)
    (work / "portwing.yaml").write_text(preset("portwing.yaml"))

    stub = subprocess.Popen([sys.executable, "-I", str(STUB), str(root / "docker.sock")])
    scenes, svg = [], None
    try:
        for _ in range(50):
            with socket.socket(socket.AF_UNIX) as probe:
                if probe.connect_ex(str(root / "docker.sock")) == 0:
                    break
            time.sleep(0.1)
        else:
            raise SystemExit("stub upstream did not start")

        # Scene 1: serve in audit mode, with a client in a second terminal.
        proxy, server, startup = serve(work, env)
        try:
            first_start = list(startup)
            shown, svg = events(first_start)
            if svg is None:
                raise SystemExit("no logo in the startup output")
            audit = [command("sockguard serve -c discovery.yaml"), *shown]
            curl = (
                'curl -s -o /dev/null -w "%{http_code}\\n" --unix-socket sockguard.sock '
                "-X "
            )
            stream = []
            for request in (
                "GET http://localhost/_ping",
                "GET http://localhost/v1.45/containers/json",
                "GET http://localhost/containers/abc123/json",
                "POST http://localhost/containers/abc123/exec",
                "DELETE http://localhost/images/sha256:abc",
            ):
                lines = []
                server.lines = lines
                run(curl + request, work, env, lines, server)
                stream += lines
                audit += [command(curl + request, client=True), *map(styled, lines)]
        finally:
            stop(proxy, server)
        scenes.append({"id": "audit", "title": "serve, audit mode", "events": audit})

        def scene(ident, title, commands):
            out = []
            for text in commands:
                lines = []
                run(text, work, env, lines)
                out += [command(text), *map(styled, lines)]
            scenes.append({"id": ident, "title": title, "events": out})

        (work / "audit.log").write_text(
            "".join(f"{line}\n" for line in stream if '"event_type"' in line)
        )
        scene(
            "harvest",
            "harvest with jq",
            [
                "jq -r 'select(.decision == \"would_deny\") | "
                '"\\(.method) \\(.normalized_path)"\' audit.log | sort -u'
            ],
        )
        scene(
            "match",
            "sockguard match",
            [
                f"sockguard match -c portwing.yaml -X {request}"
                for request in (
                    "GET --path /v1.45/containers/json",
                    "POST --path /containers/abc/exec",
                    "DELETE --path /images/sha256:abc",
                )
            ],
        )
        scene("validate", "sockguard validate", ["sockguard validate -c portwing.yaml"])

        # Scene 5: flip the preset to enforce and restart.
        flip = "perl -pi -e 's/mode: audit/mode: enforce/' discovery.yaml"
        run(flip, work, env, [])
        proxy, server, startup = serve(work, env)
        try:
            # The note below says the restart printed the same lines. Hold it to that.
            # Sorted, because a log line written while the banner prints can land
            # anywhere in it from one start to the next.
            if sorted(comparable(startup)) != sorted(comparable(first_start)):
                raise SystemExit(f"restart output differs: {comparable(startup)}")
            post = (
                "curl -si --unix-socket sockguard.sock -X POST "
                "http://localhost/containers/abc123/exec"
            )
            lines = []
            server.lines = lines
            run(post, work, env, lines, server)
        finally:
            stop(proxy, server)
        response = [styled(line) for line in lines]
        if not any(e["s"].startswith("HTTP/1.1 403") for e in response):
            raise SystemExit(f"enforce mode did not answer 403: {lines}")
        enforce = [
            command(flip),
            command("sockguard serve -c discovery.yaml"),
            {"k": "note", "s": "# startup banner and lines as before, omitted on the restart"},
            command(post, client=True),
            *response,
            {"k": "note", "s": "# The 403 means Sockguard blocked this request."},
        ]
        scenes.append({"id": "enforce", "title": "flip to enforce", "events": enforce})
    finally:
        stub.terminate()
        stub.wait()
    return scenes, svg


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    binary, tag = Path(sys.argv[1]).resolve(), sys.argv[2]
    # Under /tmp because unix socket paths are limited to 104 bytes on macOS.
    with tempfile.TemporaryDirectory(prefix="sg-", dir="/tmp") as root:
        scenes, svg = record(binary, tag, Path(root))

    startup = next(
        e["s"] for e in scenes[0]["events"] if e["k"] == "out" and "(commit " in e["s"]
    )
    found = re.search(r"sockguard (\S+)  \(commit (\w+), built (\d{4}-\d{2}-\d{2})T", startup)
    if not found or found[1] != tag.removeprefix("v"):
        raise SystemExit(f"binary does not report {tag}: {startup!r}")
    commit = subprocess.check_output(
        ["git", "-C", str(REPO), "rev-parse", f"{tag}^{{commit}}"], text=True
    )
    if not commit.startswith(found[2]):
        raise SystemExit(f"binary commit {found[2]} is not {tag}")

    data = {
        "product": "sockguard",
        "version": found[1],
        "commit": found[2],
        "date": datetime.now(timezone.utc).date().isoformat(),
        "built": found[3],
        "scenes": scenes,
    }
    text = f"{HEADER}export const TERMINAL = {ts(data)} {TYPE}"
    for private in (str(Path.home()), socket.gethostname()):
        if re.search(rf"(?<![\w-]){re.escape(private)}(?![\w-])", text):
            raise SystemExit(f"recording contains {private!r}")
    DATA.write_text(text)
    LOGO.write_text(svg)
    print(f"{DATA.relative_to(REPO)}: {DATA.stat().st_size} bytes")
    print(f"{LOGO.relative_to(REPO)}: {LOGO.stat().st_size} bytes")


if __name__ == "__main__":
    main()
