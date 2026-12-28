"""Case C operator side: a loopback listener that sends a scripted session to the shell.

Stands in for the attacker's remote host (in a real incident it is not on the victim).
usage: python3 ir_c2_listener.py <truth.json> <log file>
Keeps the connection open afterwards so the shell stays blocked in recv().
"""

import json
import socket
import sys
import time

truth = json.load(open(sys.argv[1]))["C"]
srv = socket.create_server(("127.0.0.1", truth["port"]))
conn, _ = srv.accept()
conn.settimeout(1.0)
with open(sys.argv[2], "w") as log:
    for cmd in truth["commands"]:
        time.sleep(1.5)
        conn.sendall(cmd.encode() + b"\n")
        got = b""
        while True:
            try:
                part = conn.recv(65536)
            except socket.timeout:
                break
            if not part:
                break
            got += part
        log.write(json.dumps({"cmd": cmd, "reply_len": len(got)}) + "\n")
        log.flush()
del truth
while True:
    time.sleep(3600)
