#!/usr/bin/env python3
"""Bounded subprocess and system-info helper for Network Plus (Omarchy plugin).

Replaces unbounded shell strings, raw Process invocations, and temp-file scripts
with fixed-argv, wall-clock-bounded, memory-capped helpers:

- Every short-lived external command runs under `timeout` in its own
  session/process group, with bounded stdout/stderr reading as bytes arrive.
  Mutable network actions give delegated helpers a 3-second SIGTERM grace window
  for rollback before SIGKILL escalation; read-only probes terminate immediately
  with SIGKILL.
- `mobile-monitor` spawns `gdbus monitor` with Linux PR_SET_PDEATHSIG(SIGKILL)
  so it cannot outlive an abrupt SIGKILL of this helper, caps per-line memory
  to 8 KiB, and emits only a 6-byte `"event\\n"` token on matching ModemManager
  events.
- `status-verbose` performs passive local-only inspection by default; active
  ICMP ping probes (gateway + 1.1.1.1) run only when explicitly requested via
  `--ping`.
- Wi-Fi actions delegate to Omarchy 4.6+'s `omarchy-network-wifi` when present
  (passing passphrases only over stdin and never creating unverified 802.1X
  profiles or passing enterprise identities in argv). On Omarchy 4.5 where
  `omarchy-network-wifi` is absent, Panel.qml uses Quickshell.Networking's
  native D-Bus methods directly with zero custom profile mutation.
"""
import argparse
import ctypes
import ipaddress
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time

PR_SET_PDEATHSIG = 1
INTERNET_PROBE = "1.1.1.1"

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$")
MODEM_DEV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,63}$")
MODEM_UDI_RE = re.compile(r"^/org/freedesktop/ModemManager1/Modem/[A-Za-z0-9_]+$")

ALLOWED_DNS = frozenset({"DHCP", "Cloudflare", "Google", "AliDNS"})
ALLOWED_DNS_READ = ALLOWED_DNS | frozenset({"Custom"})
ALLOWED_REGIONS = frozenset({"global", "cn"})
ALLOWED_BANDS = frozenset({"auto", "2.4", "5", "6"})
ALLOWED_TOGGLE = frozenset({"on", "off"})

CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]+")
MONITOR_OBJ_RE = re.compile(
    r"ObjectManager\.Interfaces(?:Added|Removed) \(objectpath '/org/freedesktop/ModemManager1/Modem/"
)
MONITOR_OWNER_RE = re.compile(
    r"^The name org\.freedesktop\.ModemManager1 (?:is owned by|does not have an owner)"
)
MONITOR_PROP_RE = re.compile(
    r"'(?:State|SignalQuality|AccessTechnologies|OperatorName)'"
)
PING_TIME_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)")

MAX_STDIN_BYTES = 4096
MAX_VALUE_LEN = 256
MAX_OUTPUT_BYTES = 16384
MAX_MONITOR_LINE = 8192
MAX_PROFILES_SCAN = 64


def _on_term(signum, _frame):
    raise SystemExit(128 + signum)


def clean_value(value: str, max_len: int = MAX_VALUE_LEN) -> str:
    return CTRL_RE.sub("", str(value or "")).strip()[:max_len]


def sanitize_stderr(raw: bytes, max_len: int = 1024) -> bytes:
    """Visibly encode terminal control, C1, and Unicode bidi characters."""
    text = raw.decode("utf-8", "replace")
    out: list[str] = []
    total = 0
    for ch in text:
        cp = ord(ch)
        if ch == "\n":
            piece = "\n"
        elif cp < 0x20 or (0x7F <= cp <= 0x9F):
            piece = f"\\x{cp:02x}"
        elif (
            0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or cp in (0x200E, 0x200F, 0x061C, 0x2028, 0x2029)
        ):
            piece = f"\\u{cp:04x}"
        else:
            piece = ch
        if total + len(piece) > max_len:
            break
        out.append(piece)
        total += len(piece)
    return "".join(out).encode("utf-8")


def write_safe_stderr(raw: bytes) -> None:
    if raw:
        sys.stderr.buffer.write(sanitize_stderr(raw))
        sys.stderr.buffer.flush()


def c_env() -> dict[str, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    return env


def valid_iface(name: str) -> bool:
    return bool(name and IFACE_RE.match(name) and ".." not in name)


def valid_modem_dev(name: str) -> bool:
    return bool(name and MODEM_DEV_RE.match(name) and ".." not in name and not name.startswith("/"))


def _read_stdin_line(limit: int = MAX_STDIN_BYTES, timeout_s: float = 2.0) -> bytes | None:
    """Read one newline-terminated line from stdin without waiting for EOF."""
    fd = sys.stdin.fileno()
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                if not sel.select(left):
                    continue
                chunk = os.read(fd, 1)
                if not chunk:
                    break
                if chunk == b"\n":
                    break
                buf += chunk
                if len(buf) > limit:
                    return None
    except OSError:
        return None
    return bytes(buf)


def read_stdin_json(limit: int = MAX_STDIN_BYTES) -> dict | None:
    raw = _read_stdin_line(limit)
    if not raw:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def run_bounded(
    argv: list[str],
    deadline: float,
    *,
    max_stdout: int = 65536,
    max_stderr: int = 4096,
    stdin_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    graceful_term: bool = False,
    term_grace_s: float = 10.0,
) -> tuple[int, bytes, bytes]:
    """Run argv under `timeout` in its own session with capped IO.

    When `graceful_term` is True, cancellation/timeout sends SIGTERM first and
    allows up to `term_grace_s` seconds for the child's rollback handler before
    escalating to SIGKILL.
    """
    rem = deadline - time.monotonic()
    if rem <= 0:
        return (124, b"", b"timeout")
    hard_sec = max(1, int(math.ceil(rem)) + 1)
    grace_sec = max(1, int(math.ceil(term_grace_s)))
    if graceful_term:
        cmd = ["timeout", "--signal=TERM", f"--kill-after={grace_sec}", str(hard_sec), *argv]
    else:
        cmd = ["timeout", "--signal=KILL", str(hard_sec), *argv]
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=env,
        )
    except OSError as exc:
        return (127, b"", str(exc).encode("utf-8", "replace")[:max_stderr])

    out = bytearray()
    err = bytearray()
    code = 124
    overflow = False
    completed = False
    try:
        if stdin_bytes is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
            except OSError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        assert proc.stdout is not None and proc.stderr is not None
        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        with selectors.DefaultSelector() as sel:
            sel.register(out_fd, selectors.EVENT_READ, "out")
            sel.register(err_fd, selectors.EVENT_READ, "err")
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    return (124, bytes(out), bytes(err))
                events = sel.select(left)
                if not events:
                    continue
                for key, _ in events:
                    chunk = os.read(key.fd, 4096)
                    if not chunk:
                        sel.unregister(key.fd)
                        continue
                    if key.data == "out":
                        if len(out) + len(chunk) > max_stdout:
                            overflow = True
                            return (125, bytes(out), b"output limit exceeded")
                        out += chunk
                    else:
                        if len(err) < max_stderr:
                            err += chunk[: max_stderr - len(err)]
        left = deadline - time.monotonic()
        if left <= 0:
            return (124, bytes(out), bytes(err))
        try:
            code = proc.wait(timeout=max(0.05, left))
            completed = True
        except subprocess.TimeoutExpired:
            return (124, bytes(out), bytes(err))
    finally:
        if not completed and graceful_term and not overflow:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                proc.wait(timeout=term_grace_s)
            except subprocess.TimeoutExpired:
                pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    return (125 if overflow else code, bytes(out), bytes(err))


def emit_kv(pairs: list[tuple[str, str]]) -> int:
    seen: set[str] = set()
    lines: list[str] = []
    total = 0
    for key, raw_val in pairs:
        k = clean_value(key, 64)
        if not k or k in seen:
            continue
        seen.add(k)
        v = clean_value(raw_val)
        line = f"{k}\t{v}\n"
        encoded = line.encode("utf-8")
        if total + len(encoded) > MAX_OUTPUT_BYTES:
            break
        total += len(encoded)
        lines.append(line)
    sys.stdout.write("".join(lines))
    sys.stdout.flush()
    return 0


def read_sysfs_file(iface: str, *rel_parts: str, max_bytes: int = 4096) -> str | None:
    if not valid_iface(iface):
        return None
    base = os.path.join("/sys/class/net", iface)
    path = os.path.join(base, *rel_parts)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        data = os.read(fd, max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data.decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def cmd_capabilities() -> int:
    return emit_kv([("wifi_cli", "1" if shutil.which("omarchy-network-wifi") else "0")])


def cmd_mobile_probe() -> int:
    deadline = time.monotonic() + 6.0
    env = c_env()

    code, out, _ = run_bounded(["nmcli", "-e", "no", "-t", "-f", "DEVICE,TYPE", "dev"], deadline, env=env)
    if code != 0:
        return 1

    dev = ""
    for line in out.decode("utf-8", "replace").splitlines():
        parts = line.rsplit(":", 1)
        if len(parts) == 2 and parts[1] in ("gsm", "cdma"):
            candidate = clean_value(parts[0], 64)
            if valid_modem_dev(candidate):
                dev = candidate
                break
    if not dev:
        return 0

    code, show_out, _ = run_bounded(
        [
            "nmcli",
            "-e",
            "no",
            "-t",
            "-f",
            "GENERAL.STATE,GENERAL.CON-UUID,GENERAL.IP-IFACE,GENERAL.UDI",
            "dev",
            "show",
            dev,
        ],
        deadline,
        env=env,
    )
    if code != 0:
        return 1

    fields: dict[str, str] = {}
    for line in show_out.decode("utf-8", "replace").splitlines():
        if line.startswith("GENERAL.") and ":" in line:
            k, v = line.split(":", 1)
            short = k[len("GENERAL.") :]
            if short not in fields:
                fields[short] = clean_value(v)

    conn_code, conn_out, _ = run_bounded(
        ["nmcli", "-e", "no", "-g", "GENERAL.CONNECTION", "dev", "show", dev],
        deadline,
        env=env,
    )
    if conn_code != 0:
        return 1
    connection = clean_value(conn_out.decode("utf-8", "replace"))

    radio_code, radio_out, _ = run_bounded(["nmcli", "-t", "radio", "wwan"], deadline, env=env)
    if radio_code != 0:
        return 1
    radio = clean_value(radio_out.decode("utf-8", "replace"))
    if radio not in ("enabled", "disabled"):
        return 1

    udi = fields.get("UDI", "")
    mm_text = ""
    if MODEM_UDI_RE.match(udi) and shutil.which("mmcli"):
        mm_code, mm_out, _ = run_bounded(["mmcli", "-m", udi, "-K"], deadline, env=env)
        if mm_code == 0:
            mm_text = mm_out.decode("utf-8", "replace")
        elif radio == "enabled":
            return 1

    ports: set[str] = {dev}
    ip_iface = fields.get("IP-IFACE", "")
    if ip_iface and ip_iface != "--":
        ports.add(ip_iface)

    mm_kv: dict[str, str] = {}
    for line in mm_text.splitlines():
        m = re.split(r"\s*:\s*", line, maxsplit=1)
        if len(m) != 2:
            continue
        k, v = m[0].strip(), clean_value(m[1])
        if k.startswith("modem.generic.ports.value"):
            port_tok = v.split(" ", 1)[0]
            if port_tok:
                ports.add(port_tok)
        elif k in (
            "modem.3gpp.operator-name",
            "modem.generic.signal-quality.value",
            "modem.generic.access-technologies.value[1]",
            "modem.generic.state",
        ) and k not in mm_kv:
            mm_kv[k] = v

    uuid = fields.get("CON-UUID", "")
    if uuid == "--" or not UUID_RE.match(uuid):
        uuid = ""
    if not uuid:
        c_code, c_out, _ = run_bounded(["nmcli", "-e", "no", "-g", "UUID,TYPE", "con", "show"], deadline, env=env)
        if c_code != 0:
            return 1
        checked = 0
        unbound_uuid = ""
        for line in c_out.decode("utf-8", "replace").splitlines():
            parts = line.rsplit(":", 1)
            if len(parts) != 2 or parts[1] not in ("gsm", "cdma"):
                continue
            cand = clean_value(parts[0], 64)
            if not UUID_RE.match(cand):
                continue
            checked += 1
            if checked > MAX_PROFILES_SCAN:
                break
            b_code, b_out, _ = run_bounded(
                ["nmcli", "-e", "no", "-g", "connection.interface-name", "con", "show", "uuid", cand],
                deadline,
                env=env,
            )
            if b_code != 0:
                if time.monotonic() >= deadline:
                    break
                continue
            bound = clean_value(b_out.decode("utf-8", "replace"))
            if bound and bound in ports:
                uuid = cand
                break
            if not bound and not unbound_uuid:
                unbound_uuid = cand
        if not uuid:
            uuid = unbound_uuid

    profile_name = ""
    if uuid:
        p_code, p_out, _ = run_bounded(
            ["nmcli", "-e", "no", "-g", "connection.id", "con", "show", "uuid", uuid],
            deadline,
            env=env,
        )
        if p_code != 0:
            return 1
        profile_name = clean_value(p_out.decode("utf-8", "replace"))

    pairs: list[tuple[str, str]] = [
        ("device", dev),
        ("state", fields.get("STATE", "")),
        ("connection", connection),
        ("iface", ip_iface),
        ("radio", radio),
    ]
    if uuid:
        pairs.append(("profile_uuid", uuid))
        pairs.append(("profile", profile_name))
    if "modem.3gpp.operator-name" in mm_kv:
        pairs.append(("operator", mm_kv["modem.3gpp.operator-name"]))
    if "modem.generic.signal-quality.value" in mm_kv:
        pairs.append(("signal", mm_kv["modem.generic.signal-quality.value"]))
    if "modem.generic.access-technologies.value[1]" in mm_kv:
        pairs.append(("tech", mm_kv["modem.generic.access-technologies.value[1]"]))
    if "modem.generic.state" in mm_kv:
        pairs.append(("modem_state", mm_kv["modem.generic.state"]))

    return emit_kv(pairs)


def cmd_mobile_connect() -> int:
    payload = read_stdin_json(1024)
    if not payload:
        return 2
    uuid = str(payload.get("uuid") or "")
    device = str(payload.get("device") or "")
    if not UUID_RE.match(uuid) or not valid_modem_dev(device):
        return 2

    deadline = time.monotonic() + 52.0
    env = c_env()
    code, _, err = run_bounded(
        ["nmcli", "radio", "wwan", "on"],
        min(deadline, time.monotonic() + 8.0),
        env=env,
        graceful_term=True,
    )
    if code != 0:
        write_safe_stderr(err)
        return code

    code, _, err = run_bounded(
        ["nmcli", "--wait", "45", "connection", "up", "uuid", uuid, "ifname", device],
        deadline,
        env=env,
        graceful_term=True,
    )
    if code != 0:
        write_safe_stderr(err)
    return code


def cmd_mobile_disconnect() -> int:
    payload = read_stdin_json(512)
    if not payload:
        return 2
    device = str(payload.get("device") or "")
    if not valid_modem_dev(device):
        return 2

    deadline = time.monotonic() + 15.0
    code, _, err = run_bounded(
        ["nmcli", "device", "disconnect", device],
        deadline,
        env=c_env(),
        graceful_term=True,
    )
    if code != 0:
        write_safe_stderr(err)
    return code


def is_mobile_status_event(line: str) -> bool:
    if MONITOR_OBJ_RE.search(line):
        return True
    if MONITOR_OWNER_RE.search(line):
        return True
    if "org.freedesktop.ModemManager1.Modem.StateChanged" in line:
        return True
    if "PropertiesChanged ('org.freedesktop.ModemManager1.Modem" not in line:
        return False
    return bool(MONITOR_PROP_RE.search(line))


def _set_pdeathsig(parent_pid: int):
    def _preexec():
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            if libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
                os._exit(1)
        except OSError:
            os._exit(1)
        if os.getppid() != parent_pid:
            os._exit(1)

    return _preexec


def cmd_mobile_monitor() -> int:
    parent_pid = os.getpid()
    try:
        proc = subprocess.Popen(
            ["gdbus", "monitor", "--system", "--dest", "org.freedesktop.ModemManager1"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=c_env(),
            preexec_fn=_set_pdeathsig(parent_pid),
        )
    except OSError:
        return 127

    buf = bytearray()
    discarding = False
    try:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            start = 0
            while start < len(chunk):
                nl = chunk.find(b"\n", start)
                if nl == -1:
                    if not discarding:
                        rem = MAX_MONITOR_LINE - len(buf)
                        if len(chunk) - start > rem:
                            buf.clear()
                            discarding = True
                        else:
                            buf += chunk[start:]
                    break
                if discarding:
                    discarding = False
                else:
                    piece = chunk[start:nl]
                    if len(buf) + len(piece) <= MAX_MONITOR_LINE:
                        buf += piece
                        line = buf.decode("utf-8", "replace")
                        if is_mobile_status_event(line):
                            try:
                                sys.stdout.write("event\n")
                                sys.stdout.flush()
                            except BrokenPipeError:
                                return 0
                    buf.clear()
                start = nl + 1
        return proc.wait(timeout=1.0)
    except BrokenPipeError:
        return 0
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass


def _parse_ping_ms(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace")
    m = PING_TIME_RE.search(text)
    return m.group(1) if m else ""


def _valid_ip(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _run_pings_concurrent(gateway: str, deadline: float) -> tuple[str | None, str]:
    if not shutil.which("ping"):
        return (None, "")
    targets: list[tuple[str, str]] = []
    if _valid_ip(gateway):
        targets.append(("router", gateway))
    targets.append(("internet", INTERNET_PROBE))

    rem = deadline - time.monotonic()
    if rem <= 0.15:
        return ("" if _valid_ip(gateway) else None, "")
    hard_sec = max(1, min(3, int(math.ceil(rem)) + 1))

    procs: dict[str, subprocess.Popen] = {}
    outs: dict[str, bytearray] = {}
    env = c_env()
    try:
        for tag, host in targets:
            try:
                procs[tag] = subprocess.Popen(
                    ["timeout", "--signal=KILL", str(hard_sec), "ping", "-n", "-c", "1", "-W", "1", "--", host],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    env=env,
                )
                outs[tag] = bytearray()
            except OSError:
                pass

        with selectors.DefaultSelector() as sel:
            for tag, p in procs.items():
                assert p.stdout is not None
                sel.register(p.stdout.fileno(), selectors.EVENT_READ, tag)
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                events = sel.select(left)
                if not events:
                    continue
                for key, _ in events:
                    chunk = os.read(key.fd, 4096)
                    if not chunk:
                        sel.unregister(key.fd)
                        continue
                    buf = outs[key.data]
                    if len(buf) < 8192:
                        buf += chunk[: 8192 - len(buf)]
    finally:
        for p in procs.values():
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            if p.stdout is not None:
                try:
                    p.stdout.close()
                except OSError:
                    pass
            try:
                p.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass

    router_ms = _parse_ping_ms(bytes(outs["router"])) if "router" in outs else None
    internet_ms = _parse_ping_ms(bytes(outs["internet"])) if "internet" in outs else ""
    return (router_ms, internet_ms)


def cmd_status_verbose(enable_ping: bool) -> int:
    deadline = time.monotonic() + 4.0
    env = c_env()

    code, route_raw, _ = run_bounded(
        ["ip", "-j", "route", "get", INTERNET_PROBE],
        min(deadline, time.monotonic() + 1.5),
        env=env,
    )
    if code == 2:
        return 0
    if code != 0:
        return 1
    if not route_raw.strip():
        return 0

    try:
        routes = json.loads(route_raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return 1
    if not isinstance(routes, list) or not routes or not isinstance(routes[0], dict):
        return 0

    entry = routes[0]
    iface = clean_value(entry.get("dev", ""), 64)
    gw = clean_value(entry.get("gateway", ""), 64)
    src = clean_value(entry.get("prefsrc", ""), 64)
    if not valid_iface(iface):
        return 0

    prefix = ""
    a_code, addr_raw, _ = run_bounded(
        ["ip", "-j", "addr", "show", "dev", iface],
        min(deadline, time.monotonic() + 1.5),
        env=env,
    )
    if a_code == 0 and addr_raw.strip():
        try:
            addrs = json.loads(addr_raw.decode("utf-8", "replace"))
            if isinstance(addrs, list) and addrs and isinstance(addrs[0], dict):
                for info in addrs[0].get("addr_info") or []:
                    if isinstance(info, dict) and info.get("family") == "inet":
                        pl = info.get("prefixlen")
                        if pl is not None:
                            prefix = clean_value(str(pl), 8)
                            break
        except json.JSONDecodeError:
            pass

    pairs: list[tuple[str, str]] = [
        ("iface", iface),
        ("ip", src),
        ("prefix", prefix),
        ("gateway", gw),
    ]

    rx_bytes = read_sysfs_file(iface, "statistics", "rx_bytes")
    if rx_bytes is not None:
        pairs.append(("rx_bytes", rx_bytes))
    tx_bytes = read_sysfs_file(iface, "statistics", "tx_bytes")
    if tx_bytes is not None:
        pairs.append(("tx_bytes", tx_bytes))

    wireless_dir = os.path.join("/sys/class/net", iface, "wireless")
    uevent = read_sysfs_file(iface, "uevent") or ""
    is_mobile = any(line.strip() == "DEVTYPE=wwan" for line in uevent.splitlines())

    if os.path.isdir(wireless_dir):
        pairs.append(("type", "wifi"))
        if shutil.which("iw"):
            iw_code, iw_raw, _ = run_bounded(
                ["iw", "dev", iface, "link"],
                min(deadline, time.monotonic() + 1.5),
                max_stdout=16384,
                env=env,
            )
            if iw_code == 0 and iw_raw:
                ssid = signal_dbm = freq = bitrate = ""
                for line in iw_raw.decode("utf-8", "replace").splitlines():
                    stripped = line.strip()
                    if stripped.startswith("SSID:") and not ssid:
                        ssid = stripped[len("SSID:") :].lstrip(" ")
                    elif stripped.startswith("signal:") and not signal_dbm:
                        toks = stripped.split()
                        if len(toks) >= 2:
                            signal_dbm = toks[1]
                    elif stripped.startswith("freq:") and not freq:
                        toks = stripped.split()
                        if len(toks) >= 2:
                            freq = toks[1]
                    elif stripped.startswith("tx bitrate:") and not bitrate:
                        toks = stripped.split()
                        if len(toks) >= 4:
                            bitrate = f"{toks[2]} {toks[3]}"
                pairs.extend(
                    [
                        ("ssid", ssid),
                        ("signal_dbm", signal_dbm),
                        ("freq", freq),
                        ("bitrate", bitrate),
                    ]
                )
    elif is_mobile:
        pairs.append(("type", "mobile"))
    else:
        pairs.append(("type", "ethernet"))
        speed = read_sysfs_file(iface, "speed")
        if speed is not None:
            pairs.append(("speed", speed))
        duplex = read_sysfs_file(iface, "duplex")
        if duplex is not None:
            pairs.append(("duplex", duplex))

    if enable_ping:
        router_ms, internet_ms = _run_pings_concurrent(gw, deadline)
        if router_ms is not None:
            pairs.append(("router_ping_ms", router_ms))
        if shutil.which("ping"):
            pairs.append(("internet_ping_ms", internet_ms))

    return emit_kv(pairs)


def cmd_ap_signal() -> int:
    payload = read_stdin_json(256)
    if not payload:
        return 2
    iface = str(payload.get("iface") or "")
    if not valid_iface(iface):
        return 2
    deadline = time.monotonic() + 4.0
    code, out, _ = run_bounded(
        ["nmcli", "-t", "-f", "IN-USE,SIGNAL", "device", "wifi", "list", "ifname", iface, "--rescan", "no"],
        deadline,
        env=c_env(),
    )
    if code != 0:
        return code
    sys.stdout.buffer.write(out[:MAX_OUTPUT_BYTES])
    sys.stdout.buffer.flush()
    return 0


def cmd_dns_read() -> int:
    if not shutil.which("omarchy-dns"):
        return 127
    deadline = time.monotonic() + 4.0
    env = c_env()
    code, dns_out, _ = run_bounded(["omarchy-dns"], deadline, max_stdout=8192, env=env)
    if code != 0:
        return code
    provider = clean_value(dns_out.decode("utf-8", "replace").splitlines()[0] if dns_out else "", 64)
    if provider not in ALLOWED_DNS_READ:
        return 1
    pairs: list[tuple[str, str]] = [("provider", provider)]
    if shutil.which("omarchy-region"):
        reg_code, reg_out, _ = run_bounded(["omarchy-region"], deadline, max_stdout=8192, env=env)
        if reg_code == 0 and reg_out:
            region = clean_value(reg_out.decode("utf-8", "replace").splitlines()[0], 32)
            if region in ALLOWED_REGIONS:
                pairs.append(("region", region))
    return emit_kv(pairs)


def cmd_dns_set() -> int:
    payload = read_stdin_json(256)
    if not payload:
        return 2
    provider = str(payload.get("provider") or "")
    if provider not in ALLOWED_DNS:
        return 2
    if not shutil.which("omarchy-dns"):
        return 127
    # Generous 60 s budget so an interactive polkit/sudo prompt in omarchy-dns
    # completes cleanly without premature termination.
    deadline = time.monotonic() + 60.0
    code, _, err = run_bounded(["omarchy-dns", provider], deadline, max_stdout=8192, graceful_term=True)
    if code != 0:
        write_safe_stderr(err)
    return code


def _find_connected_wifi_device(deadline: float, env: dict[str, str], requested_iface: str = "") -> tuple[int, str]:
    d_code, d_out, _ = run_bounded(
        ["nmcli", "-e", "no", "-t", "-f", "DEVICE,TYPE,STATE", "dev"],
        min(deadline, time.monotonic() + 5.0),
        env=env,
    )
    if d_code != 0:
        return (d_code, "")
    for line in d_out.decode("utf-8", "replace").splitlines():
        parts = line.rsplit(":", 2)
        if len(parts) == 3 and parts[1] == "wifi" and parts[2] == "connected":
            cand = clean_value(parts[0], 64)
            if valid_iface(cand) and (not requested_iface or cand == requested_iface):
                return (0, cand)
    return (0, "")


def _active_wifi_identity(deadline: float, env: dict[str, str]) -> tuple[int, str, str]:
    d_code, device = _find_connected_wifi_device(deadline, env)
    if d_code != 0 or not device:
        return (d_code, "", "")
    u_code, u_out, _ = run_bounded(
        ["nmcli", "-e", "no", "-g", "GENERAL.CON-UUID", "dev", "show", device],
        min(deadline, time.monotonic() + 2.0),
        env=env,
    )
    if u_code != 0:
        return (u_code, "", "")
    uuid = clean_value(u_out.decode("utf-8", "replace"), 64)
    if not UUID_RE.match(uuid):
        return (1, "", "")
    return (0, device, uuid)


def cmd_band_read() -> int:
    if not shutil.which("omarchy-network-band"):
        return 0
    deadline = time.monotonic() + 5.0
    env = c_env()
    has_nmcli = bool(shutil.which("nmcli"))
    before_dev = ""
    before_uuid = ""
    if has_nmcli:
        id_code, before_dev, before_uuid = _active_wifi_identity(deadline, env)
        if id_code != 0:
            return id_code

    code, out, _ = run_bounded(["omarchy-network-band"], deadline, max_stdout=8192, env=env)
    if code != 0:
        return code
    text = out[:8192].decode("utf-8", "replace")
    if not text.strip():
        return 0

    extra: list[str] = []
    if has_nmcli:
        id_code2, after_dev, after_uuid = _active_wifi_identity(deadline, env)
        if id_code2 != 0 or not before_dev or not before_uuid or after_dev != before_dev or after_uuid != before_uuid:
            return 1
        extra.append(f"iface\t{after_dev}\n")
        extra.append(f"profile_uuid\t{after_uuid}\n")
    if extra and not text.endswith("\n"):
        text += "\n"
    sys.stdout.write((text + "".join(extra))[:MAX_OUTPUT_BYTES])
    sys.stdout.flush()
    return 0


NM_BAND_FOR = {"auto": "", "2.4": "bg", "5": "a", "6": "6GHz"}
BAND_FROM_NM = {"": "auto", "bg": "2.4", "a": "5", "6GHz": "6"}


def _parse_dev_state_uuid(raw: bytes) -> tuple[int | None, str | None]:
    fields: dict[str, str] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("GENERAL.") and ":" in line:
            k, v = line.split(":", 1)
            short = k[len("GENERAL.") :]
            if short not in fields:
                fields[short] = clean_value(v, 64)
    if "STATE" not in fields or "CON-UUID" not in fields:
        return (None, None)
    m = re.match(r"^(\d+)\b", fields["STATE"])
    if not m:
        return (None, None)
    return (int(m.group(1)), fields["CON-UUID"])


def _can_reconnect_after_restore(
    state_num: int | None, active_uuid: str | None, profile_uuid: str
) -> tuple[bool, str]:
    if state_num is None or active_uuid is None:
        return (False, "query_failed")
    if active_uuid == profile_uuid:
        if state_num == 100:
            return (True, "same_profile")
        if state_num in (10, 20):
            return (False, "device_unavailable")
        return (False, "device_busy")
    if active_uuid in ("", "--"):
        if state_num in (30, 120):
            return (True, "disconnected")
        if state_num in (10, 20):
            return (False, "device_unavailable")
        return (False, "device_busy")
    return (False, "other_profile")


def _rollback_band(
    device: str,
    profile_uuid: str,
    previous: str,
    nm_band: str,
    requested_label: str,
    previous_label: str,
    attempted_up: bool,
    env: dict[str, str],
    total_deadline: float,
) -> dict[str, str]:
    rb_deadline = min(total_deadline, time.monotonic() + 18.0)
    c_code, c_out, c_err = run_bounded(
        ["nmcli", "-e", "no", "-g", "802-11-wireless.band", "con", "show", "uuid", profile_uuid],
        min(rb_deadline, time.monotonic() + 4.0),
        env=env,
    )
    if c_code != 0:
        write_safe_stderr(
            f"band rollback unverified: could not read profile band (exit {c_code}); profile may still be modified\n".encode(
                "utf-8"
            )
        )
        if c_err:
            write_safe_stderr(c_err)
        return {
            "rollback": "unverified",
            "reconnect": "skipped_unverified",
            "requested": requested_label,
            "previous": previous_label,
        }

    current_band = clean_value(c_out.decode("utf-8", "replace"), 16)
    if current_band == "--":
        current_band = ""
    if current_band == previous:
        return {
            "rollback": "unchanged",
            "reconnect": "not_needed",
            "requested": requested_label,
            "previous": previous_label,
        }
    if current_band != nm_band:
        write_safe_stderr(b"band rollback skipped: profile band was changed concurrently\n")
        return {
            "rollback": "concurrent_change",
            "reconnect": "skipped_concurrent",
            "requested": requested_label,
            "previous": previous_label,
        }

    r_code, _, r_err = run_bounded(
        ["nmcli", "connection", "modify", "uuid", profile_uuid, "802-11-wireless.band", previous],
        min(rb_deadline, time.monotonic() + 4.0),
        env=env,
    )
    if r_code != 0:
        write_safe_stderr(
            f"band rollback failed: could not restore previous band (exit {r_code}); profile may still be modified\n".encode(
                "utf-8"
            )
        )
        if r_err:
            write_safe_stderr(r_err)
        return {
            "rollback": "restore_failed",
            "reconnect": "skipped_restore_failed",
            "requested": requested_label,
            "previous": previous_label,
        }

    v_code, v_out, v_err = run_bounded(
        ["nmcli", "-e", "no", "-g", "802-11-wireless.band", "con", "show", "uuid", profile_uuid],
        min(rb_deadline, time.monotonic() + 3.0),
        env=env,
    )
    verified_band = clean_value(v_out.decode("utf-8", "replace"), 16) if v_code == 0 else None
    if verified_band == "--":
        verified_band = ""
    if v_code != 0 or verified_band != previous:
        write_safe_stderr(
            b"band rollback failed: could not confirm previous band was restored; profile may still be modified\n"
        )
        if v_err:
            write_safe_stderr(v_err)
        return {
            "rollback": "restore_failed",
            "reconnect": "skipped_restore_unconfirmed",
            "requested": requested_label,
            "previous": previous_label,
        }

    dev_code, dev_out, dev_err = run_bounded(
        [
            "nmcli",
            "-e",
            "no",
            "-t",
            "-f",
            "GENERAL.STATE,GENERAL.CON-UUID",
            "dev",
            "show",
            device,
        ],
        min(rb_deadline, time.monotonic() + 3.0),
        env=env,
    )
    if dev_code != 0:
        write_safe_stderr(
            f"previous band restored, but device state query failed (exit {dev_code}); skipped reconnect\n".encode(
                "utf-8"
            )
        )
        if dev_err:
            write_safe_stderr(dev_err)
        return {
            "rollback": "restored",
            "reconnect": "skipped_query_failed",
            "requested": requested_label,
            "previous": previous_label,
        }

    state_num, active_uuid = _parse_dev_state_uuid(dev_out)
    can_reup, reason = _can_reconnect_after_restore(state_num, active_uuid, profile_uuid)
    if not can_reup:
        write_safe_stderr(f"previous band restored; skipped reconnect ({reason})\n".encode("utf-8"))
        return {
            "rollback": "restored",
            "reconnect": f"skipped_{reason}",
            "requested": requested_label,
            "previous": previous_label,
        }

    if not attempted_up and reason == "same_profile" and state_num == 100:
        return {
            "rollback": "restored",
            "reconnect": "not_needed",
            "requested": requested_label,
            "previous": previous_label,
        }

    reup_code, _, reup_err = run_bounded(
        ["nmcli", "--wait", "10", "connection", "up", "uuid", profile_uuid, "ifname", device],
        rb_deadline,
        env=env,
    )
    if reup_code != 0:
        write_safe_stderr(
            f"previous band restored, but reconnecting failed (exit {reup_code})\n".encode("utf-8")
        )
        if reup_err:
            write_safe_stderr(reup_err)
        return {
            "rollback": "restored",
            "reconnect": "failed",
            "requested": requested_label,
            "previous": previous_label,
        }

    return {
        "rollback": "restored",
        "reconnect": "ok",
        "requested": requested_label,
        "previous": previous_label,
    }


def cmd_band_set() -> int:
    """Cancellation-safe Wi-Fi band update with verified rollback."""
    payload = read_stdin_json(256)
    if not payload:
        return 2
    band = str(payload.get("band") or "")
    if band not in ALLOWED_BANDS:
        return 2
    requested_iface = str(payload.get("iface") or "")
    if requested_iface and not valid_iface(requested_iface):
        return 2
    requested_uuid = str(payload.get("profileUuid") or "")
    if requested_uuid and not UUID_RE.match(requested_uuid):
        return 2

    nm_band = NM_BAND_FOR[band]
    env = c_env()
    # Reserve the full rollback + child-cleanup budget inside one shared wall-clock
    # deadline (58 s total) so Panel.qml's 70 s watchdog never interrupts rollback.
    total_deadline = time.monotonic() + 58.0
    work_deadline = total_deadline - 22.0

    # Find the active connected Wi-Fi device (matching requested_iface if given) and its exact profile UUID.
    d_code, device = _find_connected_wifi_device(work_deadline, env, requested_iface)
    if d_code != 0:
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return d_code
    if not device:
        write_safe_stderr(b"no connected Wi-Fi device\n")
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return 1

    u_code, u_out, _ = run_bounded(
        ["nmcli", "-e", "no", "-g", "GENERAL.CON-UUID", "dev", "show", device],
        min(work_deadline, time.monotonic() + 4.0),
        env=env,
    )
    if u_code != 0:
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return u_code
    profile_uuid = clean_value(u_out.decode("utf-8", "replace"), 64)
    if not UUID_RE.match(profile_uuid):
        write_safe_stderr(b"no active Wi-Fi profile UUID\n")
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return 1
    if requested_uuid and profile_uuid != requested_uuid:
        write_safe_stderr(b"active Wi-Fi profile changed before band update\n")
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return 1

    p_code, p_out, _ = run_bounded(
        ["nmcli", "-e", "no", "-g", "802-11-wireless.band", "con", "show", "uuid", profile_uuid],
        min(work_deadline, time.monotonic() + 4.0),
        env=env,
    )
    if p_code != 0:
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return p_code
    previous = clean_value(p_out.decode("utf-8", "replace"), 16)
    if previous == "--":
        previous = ""
    if previous not in BAND_FROM_NM:
        write_safe_stderr(b"unsupported current Wi-Fi band value\n")
        emit_kv([("status", "failed"), ("rollback", "not_needed"), ("requested", band)])
        return 1
    prev_label = BAND_FROM_NM[previous]
    if previous == nm_band:
        emit_kv([("status", "ok"), ("band", band)])
        return 0

    committed = False
    mutated = False
    attempted_up = False
    fail_code = 1
    try:
        mutated = True
        m_code, _, m_err = run_bounded(
            ["nmcli", "connection", "modify", "uuid", profile_uuid, "802-11-wireless.band", nm_band],
            min(work_deadline, time.monotonic() + 4.0),
            env=env,
        )
        if m_code != 0:
            write_safe_stderr(m_err)
            fail_code = m_code
        else:
            attempted_up = True
            up_code, _, up_err = run_bounded(
                ["nmcli", "--wait", "22", "connection", "up", "uuid", profile_uuid, "ifname", device],
                min(work_deadline, time.monotonic() + 24.0),
                env=env,
                graceful_term=True,
                term_grace_s=3.0,
            )
            if up_code != 0:
                write_safe_stderr(up_err)
                fail_code = up_code
            else:
                committed = True
                emit_kv([("status", "ok"), ("band", band)])
                return 0
    finally:
        if mutated and not committed:
            rb_result = _rollback_band(
                device, profile_uuid, previous, nm_band, band, prev_label, attempted_up, env, total_deadline
            )
            emit_kv(
                [
                    ("status", "failed"),
                    ("rollback", rb_result["rollback"]),
                    ("reconnect", rb_result["reconnect"]),
                    ("requested", rb_result["requested"]),
                    ("previous", rb_result["previous"]),
                ]
            )
    return fail_code


def cmd_wifi_toggle() -> int:
    payload = read_stdin_json(256)
    if not payload:
        return 2
    state = str(payload.get("state") or "")
    if state not in ALLOWED_TOGGLE:
        return 2
    deadline = time.monotonic() + 10.0
    if shutil.which("omarchy-network-wifi"):
        cmd = ["omarchy-network-wifi", state]
    else:
        cmd = ["nmcli", "radio", "wifi", state]
    code, _, err = run_bounded(cmd, deadline, max_stdout=8192, graceful_term=True)
    if code != 0:
        write_safe_stderr(err)
    return code


def cmd_wifi_action() -> int:
    payload = read_stdin_json(2048)
    if not payload:
        return 2
    action = str(payload.get("action") or "")
    if action not in ("connect", "disconnect", "forget"):
        return 2

    if payload.get("identity"):
        write_safe_stderr(b"Enterprise Wi-Fi profiles must be configured with CA verification in NetworkManager\n")
        return 2

    if not shutil.which("omarchy-network-wifi"):
        return 127

    ssid = str(payload.get("ssid") or "")
    iface = str(payload.get("iface") or "")
    passphrase = str(payload.get("passphrase") or "")
    has_passphrase = bool(payload.get("hasPassphrase"))

    if iface and not valid_iface(iface):
        return 2
    if action in ("connect", "forget") and (not ssid or "\x00" in ssid or "\n" in ssid or "\r" in ssid or len(ssid) > 256):
        return 2
    if has_passphrase and ("\x00" in passphrase or "\n" in passphrase or "\r" in passphrase or len(passphrase) > 256):
        return 2

    deadline = time.monotonic() + (36.0 if action == "connect" else 15.0)
    if action == "connect":
        cmd = ["omarchy-network-wifi", "connect"]
        if iface:
            cmd += ["--interface", iface]
        if has_passphrase:
            cmd.append("--password-stdin")
        cmd += ["--", ssid]
        stdin_data = (passphrase + "\n").encode("utf-8") if has_passphrase else None
    elif action == "disconnect":
        cmd = ["omarchy-network-wifi", "disconnect"]
        if iface:
            cmd += ["--", iface]
        stdin_data = None
    else:
        cmd = ["omarchy-network-wifi", "forget", "--ssid", "--", ssid]
        stdin_data = None

    code, _, err = run_bounded(cmd, deadline, stdin_bytes=stdin_data, graceful_term=True)
    if code != 0 and err:
        write_safe_stderr(err)
    return code


def cmd_copy() -> int:
    payload = read_stdin_json(2048)
    if not payload:
        return 1
    text = payload.get("text")
    if not isinstance(text, str):
        return 1
    cleaned = text.replace("\x00", "").encode("utf-8")
    if not cleaned or len(cleaned) > 1024:
        return 1 if len(cleaned) > 1024 else 0
    if not shutil.which("wl-copy"):
        return 127
    try:
        proc = subprocess.Popen(
            ["timeout", "--foreground", "--signal=KILL", "3", "wl-copy", "--type", "text/plain;charset=utf-8"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        return 1
    started_ok = False
    try:
        assert proc.stdin is not None
        proc.stdin.write(cleaned)
        proc.stdin.flush()
        proc.stdin.close()
        rc = proc.wait(timeout=2.0)
        started_ok = rc == 0
        return rc
    except (OSError, subprocess.TimeoutExpired):
        return 1
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        if not started_ok:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                pass


def main() -> int:
    signal.signal(signal.SIGTERM, _on_term)
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "command",
        choices=(
            "capabilities",
            "mobile-probe",
            "mobile-connect",
            "mobile-disconnect",
            "mobile-monitor",
            "status-verbose",
            "ap-signal",
            "dns-read",
            "dns-set",
            "band-read",
            "band-set",
            "wifi-toggle",
            "wifi-action",
            "copy",
        ),
    )
    parser.add_argument("--ping", action="store_true")
    args = parser.parse_args()
    if args.command == "status-verbose":
        return cmd_status_verbose(args.ping)
    dispatch = {
        "capabilities": cmd_capabilities,
        "mobile-probe": cmd_mobile_probe,
        "mobile-connect": cmd_mobile_connect,
        "mobile-disconnect": cmd_mobile_disconnect,
        "mobile-monitor": cmd_mobile_monitor,
        "ap-signal": cmd_ap_signal,
        "dns-read": cmd_dns_read,
        "dns-set": cmd_dns_set,
        "band-read": cmd_band_read,
        "band-set": cmd_band_set,
        "wifi-toggle": cmd_wifi_toggle,
        "wifi-action": cmd_wifi_action,
        "copy": cmd_copy,
    }
    return dispatch[args.command]()


if __name__ == "__main__":
    sys.exit(main())
