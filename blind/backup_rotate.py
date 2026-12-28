"""backup_rotate - nightly backup rotation scheduler.

Keeps daily/weekly/monthly snapshots according to a policy. Paths and the
database are placeholders; this build only computes names and waits for the
next run. Logs go to /tmp/blind/.
"""

import dataclasses
import functools
import logging
import os
import sys
import threading
import time

STATE = "/tmp/blind"
logging.basicConfig(filename=f"{STATE}/backup.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("backup")


def _log_uncaught(exc_type, exc, tb):
    log.error("uncaught exception", exc_info=(exc_type, exc, tb))


sys.excepthook = _log_uncaught


@dataclasses.dataclass(slots=True)
class RotationPolicy:
    keep_daily: int = 7
    keep_weekly: int = 4
    keep_monthly: int = 6
    target: str = "/srv/backup/pg"


POLICY = RotationPolicy()
DB_DSN = "postgresql://backup:FAKE-BKP-DSN-PW-88@db01.corp.invalid:5432/app"


@functools.lru_cache(maxsize=128)
def snapshot_name(day):
    return f"pg-{day:04d}.tar.zst"


def iter_snapshots(policy):
    day = 0
    while True:
        day += 1
        yield snapshot_name(day)


SNAPS = iter_snapshots(POLICY)
next(SNAPS)
next(SNAPS)

TIMER_STOP = threading.Event()


def rotate_timer(policy, stop):
    pending = policy.keep_daily
    stop.wait()
    return pending


threading.Thread(target=rotate_timer, args=(POLICY, TIMER_STOP), name="rotate-timer", daemon=True).start()
log.info("backup rotation scheduled (keep %d daily)", POLICY.keep_daily)

with open(f"{STATE}/ready_5", "w") as _fh:
    _fh.write(str(os.getpid()))
del _fh


def wait_until(next_run):
    while time.time() < next_run:
        time.sleep(20)


print("backup_rotate up", sys.version.split()[0], flush=True)
wait_until(time.time() + 365 * 86400)
