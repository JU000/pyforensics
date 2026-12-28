"""A small internal API service (cases A and F): stdlib http.server on 127.0.0.1.

GET /health, POST /api/login (reads the Authorization header). Runs until killed.
usage: python ir_service.py <name> <port>
"""

import http.server
import json
import sys

NAME, PORT = sys.argv[1], int(sys.argv[2])
STATS = {"requests": 0, "logins": 0}


class Handler(http.server.BaseHTTPRequestHandler):
    def _reply(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        STATS["requests"] += 1
        self._reply({"service": NAME, "status": "ok"})

    def do_POST(self):
        STATS["requests"] += 1
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ok = (self.headers.get("Authorization") or "").startswith("Bearer ")
        STATS["logins"] += ok
        self._reply({"login": ok})

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
