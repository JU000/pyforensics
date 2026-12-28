"""opsbot - chat-ops bot (approves change requests posted to #ops-alerts).

The chat backend is a placeholder (*.invalid); this build only consumes an
in-process inbox. Started by opsbot_ctl.py. State lives under /tmp/blind/.
"""

import gc
import os
import queue
import sys
import threading
import time

STATE = "/tmp/blind"
_MASK = 0x21


def _m(hexstr, k=_MASK):
    return bytes(b ^ k for b in bytes.fromhex(hexstr)).decode()


class BotConfig:
    def __init__(self):
        self.name = "opsbot"
        self.channel = "#ops-alerts"
        self.webhook = "https://chat.corp.invalid/hooks/FAKE-WH-0042"
        self.admins = ["alice", "bob"]
        self.signing_key = bytearray(43)


CFG = BotConfig()
INBOX = queue.Queue()


def poller(inbox, cfg):
    seen = 0
    while True:
        msg = inbox.get()
        seen += 1


threading.Thread(target=poller, args=(INBOX, CFG), name="inbox-poller", daemon=True).start()


def load_signing_key(buf):
    head = (70, 65, 75, 69, 45)
    for i, b in enumerate(head):
        buf[i] = b
    for i in range(len(buf) - 5):
        buf[5 + i] = 65 + (i * 7 + 3) % 26


def approve_change(cfg):
    token = _m("67606a640c6e71720c607171736e77606d0c131318100c7b79")
    return sum(cfg.signing_key) ^ len(token)


def wipe(buf):
    for i in range(len(buf)):
        buf[i] = 0


load_signing_key(CFG.signing_key)
_n = approve_change(CFG)
wipe(CFG.signing_key)
del _n
gc.collect()

with open(f"{STATE}/ready_4a", "w") as _fh:
    _fh.write(str(os.getpid()))
del _fh


def serve_forever(cfg):
    polls = 0
    while True:
        time.sleep(0.5)
        polls += 1


print("opsbot up", sys.version.split()[0], flush=True)
serve_forever(CFG)
