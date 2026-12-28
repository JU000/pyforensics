"""A small login service (case G and its control): stdlib http.server on 127.0.0.1.

POST /login {"user": ..., "password": ...} checks the password with hashlib.pbkdf2_hmac.
Loads the optional package ``reqmetrics`` when it is installed. Runs until killed.
usage: python ir_login.py <port>
"""

import hashlib
import hmac
import http.server
import json
import sys

try:
    import reqmetrics  # noqa: F401  (request metrics; only case G has it installed)
except ImportError:
    pass

SALT = b"pyfir-login-salt"
USERS = {}
STATS = {"logins": 0, "failed": 0}


def digest(password):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), SALT, 1000)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        proof = digest(req["password"])
        ok = hmac.compare_digest(USERS.setdefault(req["user"], proof), proof)  # first login registers the user
        STATS["logins" if ok else "failed"] += 1
        body = json.dumps({"login": ok}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
