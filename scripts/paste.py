#!/usr/bin/env python3
"""Read at most PASTE_LIMIT bytes of clipboard text within PASTE_TIMEOUT seconds.

BoundedPasswordField.qml runs this helper instead of letting Qt read the
Wayland clipboard itself. wl-paste runs under coreutils `timeout --signal=KILL`
in its own session/process group:

- On normal completion, overflow, timeout, or SIGTERM cancellation, Python's
  finally block sends SIGKILL to the entire process group immediately.
- On component unload/reload (when Quickshell kills this Python process with
  SIGKILL before cleanup can run), `timeout --signal=KILL` survives in its own
  session and kills wl-paste and any child helpers at HARD_TIMEOUT seconds, so
  a stalled clipboard provider cannot accumulate orphaned processes.
"""
import argparse
import os
import selectors
import signal
import subprocess
import sys
import time

PASTE_LIMIT = 1024
PASTE_TIMEOUT = 2.0
HARD_TIMEOUT = 3


def _on_term(signum, _frame):
    raise SystemExit(128 + signum)


def read_clipboard(selection: str) -> bytes | None:
    cmd = [
        "timeout",
        "--signal=KILL",
        str(HARD_TIMEOUT),
        "wl-paste",
        "--no-newline",
        "--type",
        "text",
    ]
    if selection == "primary":
        cmd.append("--primary")
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return None

    deadline = time.monotonic() + PASTE_TIMEOUT
    out = bytearray()
    ok = False
    try:
        fd = proc.stdout.fileno()
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                if not sel.select(left):
                    continue
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                out += chunk
                if len(out) > PASTE_LIMIT:
                    return None
        try:
            code = proc.wait(timeout=max(0.05, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            return None
        ok = code == 0
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    return bytes(out) if ok else None


def main() -> int:
    signal.signal(signal.SIGTERM, _on_term)
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("selection", choices=("clipboard", "primary"))
    args = parser.parse_args()
    data = read_clipboard(args.selection)
    if data is None:
        return 1
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
