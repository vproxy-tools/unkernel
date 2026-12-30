#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""A loopback-only endpoint for kwnet coexistence tests."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import sys


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/control':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', '13')
        self.end_headers()
        self.wfile.write(b'management-ok')


with HTTPServer(('127.0.0.1', 0), Handler) as server:
    ready = Path(sys.argv[1]) / f'port-{os.getpid()}'
    temp = ready.with_suffix('.tmp')
    temp.write_text(str(server.server_port))
    temp.replace(ready)
    server.serve_forever()
