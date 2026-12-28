#!/usr/bin/env python3
"""A stand-in Docker daemon on a unix socket, for running sockguard without Docker.

Used by scripts/show-banner.sh and website/scripts/record-terminal.py.

    python3 scripts/stub_upstream.py /tmp/example/docker.sock
"""

import json
import re
import socketserver
import sys
from http.server import BaseHTTPRequestHandler

API_VERSION = "1.52"

VERSION = {
    "Version": "29.0.0",
    "ApiVersion": API_VERSION,
    "MinAPIVersion": "1.44",
    "Os": "linux",
    "Arch": "amd64",
    "Components": [{"Name": "Engine", "Version": "29.0.0"}],
}

BODIES = {
    "/version": VERSION,
    "/info": {"ServerVersion": "29.0.0", "OSType": "linux", "CgroupVersion": "2"},
    "/containers/json": [],
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        path = re.sub(r"^/v\d+(\.\d+)?/", "/", self.path.split("?", 1)[0])
        if path == "/_ping":
            body, kind = b"OK", "text/plain; charset=utf-8"
        else:
            body, kind = json.dumps(BODIES.get(path, {})).encode(), "application/json"
        self.send_response(200)
        self.send_header("Api-Version", API_VERSION)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = respond

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    with Server(sys.argv[1], Handler) as server:
        server.serve_forever()
