"""Final sample image, Windows: the requests to the services of F and G. usage: python final_traffic.py <truth.json>"""

import json
import sys
import urllib.request

with open(sys.argv[1], encoding="utf-8") as f:
    truth = json.load(f)


def post(port, path, data, headers):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        assert json.load(r) == {"login": True}


for bearer in truth["F"]["bearer"]:
    for port in (8095, 8096):
        post(port, "/api/login", b"{}", {"Authorization": bearer})
for body in truth["G"]["logins"]:
    for port in (8097, 8098):
        post(port, "/login", json.dumps(body).encode(), {})
print("logins sent to F and G")
