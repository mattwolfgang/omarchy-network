import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PASTE_SCRIPT = ROOT / "scripts" / "paste.py"
HELPER_SCRIPT = ROOT / "scripts" / "network_helper.py"


def assert_pid_dead(tc: unittest.TestCase, pid: int, timeout: float = 1.5) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            stat_text = pathlib.Path(f"/proc/{pid}/stat").read_text()
        except FileNotFoundError:
            return
        rparen = stat_text.rfind(")")
        state = stat_text[rparen + 2 : rparen + 3] if rparen != -1 else ""
        if state == "Z":
            return
        time.sleep(0.05)
    tc.fail(f"Process {pid} is still alive")


def make_stub(bindir: pathlib.Path, name: str, body: str) -> pathlib.Path:
    p = bindir / name
    p.write_text("#!/bin/sh\n" + body + "\n")
    p.chmod(0o755)
    return p


def make_clean_bin(td: pathlib.Path, extra_tools: tuple[str, ...] = ()) -> pathlib.Path:
    clean_bin = td / "clean"
    clean_bin.mkdir(exist_ok=True)
    for tool in ("timeout", "stat", "cat", "sh", "sleep", *extra_tools):
        src = subprocess.check_output(["which", tool], text=True).strip()
        dst = clean_bin / tool
        if not dst.exists():
            os.symlink(src, dst)
    return clean_bin


class PasteHelperTests(unittest.TestCase):
    def test_clipboard_and_primary_reads(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            make_stub(
                bindir,
                "wl-paste",
                'for a in "$@"; do [ "$a" = "--primary" ] && { printf "prim-ok"; exit 0; }; done; printf "clip-ok"',
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            r1 = subprocess.run([sys.executable, "-I", str(PASTE_SCRIPT), "clipboard"], capture_output=True, env=env, timeout=5)
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r1.stdout, b"clip-ok")

            r2 = subprocess.run([sys.executable, "-I", str(PASTE_SCRIPT), "primary"], capture_output=True, env=env, timeout=5)
            self.assertEqual(r2.returncode, 0)
            self.assertEqual(r2.stdout, b"prim-ok")

    def test_oversize_clipboard_rejected_and_killed(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            make_stub(bindir, "wl-paste", "head -c 5000 /dev/zero | tr '\\0' 'A'")
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            res = subprocess.run([sys.executable, "-I", str(PASTE_SCRIPT), "clipboard"], capture_output=True, env=env, timeout=5)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout, b"")

    def test_sigterm_kills_stalled_wl_paste_group(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            pidfile = bindir / "child.pid"
            make_stub(bindir, "wl-paste", f"echo $$ > {pidfile}; exec sleep 30")
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            with subprocess.Popen([sys.executable, "-I", str(PASTE_SCRIPT), "clipboard"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
                for _ in range(50):
                    if pidfile.exists() and pidfile.read_text().strip():
                        break
                    time.sleep(0.05)
                child_pid = int(pidfile.read_text().strip())
                proc.terminate()
                proc.wait(timeout=3)
            assert_pid_dead(self, child_pid)


class NetworkHelperTests(unittest.TestCase):
    def test_mobile_probe_two_modem_isolation_and_control_char_sanitization(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            make_stub(
                bindir,
                "nmcli",
                """
case "$*" in
  *"DEVICE,TYPE dev")
    printf 'cdc-wdm0:gsm\\ncdc-wdm1:gsm\\n'
    ;;
  *"GENERAL.STATE,GENERAL.CON-UUID,GENERAL.IP-IFACE,GENERAL.UDI dev show cdc-wdm0")
    printf 'GENERAL.STATE:30 (disconnected)\\nGENERAL.CON-UUID:\\nGENERAL.IP-IFACE:wwan0\\nGENERAL.UDI:/org/freedesktop/ModemManager1/Modem/0\\n'
    ;;
  *"GENERAL.CONNECTION dev show cdc-wdm0")
    printf 'Work:LTE\\ndevice\\tevil\\n'
    ;;
  *"radio wwan")
    printf 'enabled\\n'
    ;;
  *"UUID,TYPE con show")
    printf 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa:gsm\\nbbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb:gsm\\n'
    ;;
  *"connection.interface-name con show uuid aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    printf 'cdc-wdm1\\n'
    ;;
  *"connection.interface-name con show uuid bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    printf 'wwan0\\n'
    ;;
  *"connection.id con show uuid bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    printf 'Carrier:Primary\\n'
    ;;
esac
""",
            )
            make_stub(
                bindir,
                "mmcli",
                """
printf 'modem.generic.ports.value[1] : wwan0 (net)\\n'
printf 'modem.3gpp.operator-name : TestTel\\n'
printf 'modem.generic.signal-quality.value : 65\\n'
printf 'modem.generic.access-technologies.value[1] : lte\\n'
printf 'modem.generic.state : registered\\n'
""",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "mobile-probe"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(res.returncode, 0)
            kv = dict(line.split("\t", 1) for line in res.stdout.splitlines() if "\t" in line)
            self.assertEqual(kv["device"], "cdc-wdm0")
            self.assertEqual(kv["profile_uuid"], "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
            self.assertEqual(kv["profile"], "Carrier:Primary")
            self.assertEqual(kv["connection"], "Work:LTEdeviceevil")
            self.assertEqual(kv["operator"], "TestTel")
            self.assertEqual(kv["signal"], "65")
            self.assertEqual(kv["tech"], "lte")

    def test_mobile_probe_rejects_partial_failures(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            # Fail on `radio wwan` while `dev` and `dev show` succeed.
            make_stub(
                bindir,
                "nmcli",
                """
case "$*" in
  *"DEVICE,TYPE dev")
    printf 'cdc-wdm0:gsm\\n'
    ;;
  *"GENERAL.STATE,GENERAL.CON-UUID,GENERAL.IP-IFACE,GENERAL.UDI dev show cdc-wdm0")
    printf 'GENERAL.STATE:30 (disconnected)\\nGENERAL.CON-UUID:\\nGENERAL.IP-IFACE:wwan0\\nGENERAL.UDI:\\n'
    ;;
  *"GENERAL.CONNECTION dev show cdc-wdm0")
    printf '\\n'
    ;;
  *"radio wwan")
    exit 1
    ;;
esac
""",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"
            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "mobile-probe"], capture_output=True, env=env, timeout=5)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout, b"")

    def test_mobile_connect_validates_inputs_and_reads_line_without_eof(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            log = bindir / "nmcli.log"
            make_stub(bindir, "nmcli", f'printf "%s\\n" "$*" >> {log}')
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            bad = subprocess.run(
                [sys.executable, "-I", str(HELPER_SCRIPT), "mobile-connect"],
                input=b'{"uuid":"not-a-uuid","device":"--help"}\n',
                capture_output=True,
                env=env,
                timeout=5,
            )
            self.assertEqual(bad.returncode, 2)
            self.assertFalse(log.exists())

            with subprocess.Popen(
                [sys.executable, "-I", str(HELPER_SCRIPT), "mobile-connect"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            ) as proc:
                assert proc.stdin is not None
                proc.stdin.write(b'{"uuid":"11111111-2222-3333-4444-555555555555","device":"cdc-wdm0"}\n')
                proc.stdin.flush()
                code = proc.wait(timeout=5)
                proc.stdin.close()
            self.assertEqual(code, 0)
            lines = log.read_text().splitlines()
            self.assertEqual(lines[0], "radio wwan on")
            self.assertEqual(lines[1], "--wait 45 connection up uuid 11111111-2222-3333-4444-555555555555 ifname cdc-wdm0")

    def test_mobile_monitor_filters_caps_lines_and_dies_on_sigkill(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            pidfile = bindir / "gdbus.pid"
            make_stub(
                bindir,
                "gdbus",
                f"""
echo $$ > {pidfile}
exec {sys.executable} -c '
import sys, time
sys.stdout.write("X" * 20000 + "\\n")
sys.stdout.write("/org/freedesktop/ModemManager1/Bearer/0: org.freedesktop.DBus.Properties.PropertiesChanged (\x27org.freedesktop.ModemManager1.Bearer\x27, {{\x27Stats\x27: 1}})\\n")
sys.stdout.write("/org/freedesktop/ModemManager1/Modem/0: org.freedesktop.ModemManager1.Modem.StateChanged (8, 11, 0)\\n")
sys.stdout.flush()
time.sleep(30)
'
""",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            with subprocess.Popen(
                [sys.executable, "-I", str(HELPER_SCRIPT), "mobile-monitor"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            ) as proc:
                assert proc.stdout is not None
                line = proc.stdout.readline()
                self.assertEqual(line, b"event\n")
                child_pid = int(pidfile.read_text().strip())
                proc.kill()
                proc.wait(timeout=3)
            assert_pid_dead(self, child_pid)

    def test_status_verbose_omits_ping_unless_opted_in(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            clean_bin = make_clean_bin(td_path)
            ping_log = td_path / "ping.called"
            make_stub(
                clean_bin,
                "ip",
                """
case "$*" in
  *"route get"*)
    printf '[{"dev":"lo","gateway":"192.0.2.1","prefsrc":"192.0.2.20"}]\\n'
    ;;
  *"addr show"*)
    printf '[{"addr_info":[{"family":"inet","prefixlen":24}]}]\\n'
    ;;
esac
""",
            )
            make_stub(clean_bin, "ping", f'printf "called\\n" > {ping_log}; printf "64 bytes: icmp_seq=1 ttl=64 time=12.5 ms\\n"')
            env = os.environ.copy()
            env["PATH"] = str(clean_bin)

            r_passive = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "status-verbose"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(r_passive.returncode, 0)
            self.assertFalse(ping_log.exists(), "passive status-verbose must not invoke ping")
            self.assertNotIn("internet_ping_ms", r_passive.stdout)

            r_ping = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "status-verbose", "--ping"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(r_ping.returncode, 0)
            self.assertTrue(ping_log.exists(), "explicit --ping must invoke ping")
            self.assertIn("internet_ping_ms\t12.5", r_ping.stdout)

    def test_wifi_action_rejects_enterprise_and_keeps_passphrase_off_argv(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            argv_log = bindir / "argv.log"
            stdin_log = bindir / "stdin.log"
            make_stub(bindir, "omarchy-network-wifi", f'printf "%s\\n" "$*" > {argv_log}; cat > {stdin_log}')
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            # Enterprise identity must be refused (no unverified PEAP or argv identity).
            eap = json.dumps(
                {
                    "action": "connect",
                    "ssid": "CorpNet",
                    "identity": "alice@corp.example",
                    "passphrase": "secret",
                    "hasPassphrase": True,
                }
            ).encode() + b"\n"
            r_eap = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "wifi-action"], input=eap, capture_output=True, env=env, timeout=5)
            self.assertEqual(r_eap.returncode, 2)
            self.assertFalse(argv_log.exists())

            payload = json.dumps(
                {
                    "action": "connect",
                    "ssid": "Cafe Wi-Fi",
                    "iface": "wlan0",
                    "passphrase": "super-secret-passphrase",
                    "hasPassphrase": True,
                }
            ).encode() + b"\n"
            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "wifi-action"], input=payload, capture_output=True, env=env, timeout=5)
            self.assertEqual(res.returncode, 0)
            self.assertNotIn("super-secret-passphrase", argv_log.read_text())
            self.assertEqual(stdin_log.read_text(), "super-secret-passphrase\n")

    def test_wifi_action_graceful_sigterm_allows_helper_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            cleanup_flag = bindir / "cleaned"
            started_flag = bindir / "started"
            make_stub(
                bindir,
                "omarchy-network-wifi",
                f"""
trap 'touch {cleanup_flag}; exit 143' TERM
touch {started_flag}
sleep 30 &
wait $!
""",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"
            payload = json.dumps({"action": "connect", "ssid": "SlowNet", "hasPassphrase": False}).encode() + b"\n"
            with subprocess.Popen([sys.executable, "-I", str(HELPER_SCRIPT), "wifi-action"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
                assert proc.stdin is not None
                proc.stdin.write(payload)
                proc.stdin.flush()
                for _ in range(50):
                    if started_flag.exists():
                        break
                    time.sleep(0.05)
                proc.terminate()
                proc.wait(timeout=5)
            self.assertTrue(cleanup_flag.exists(), "delegated helper SIGTERM cleanup handler must run on cancel")

    def test_capabilities_and_absent_wifi_cli_returns_127(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            clean_bin = make_clean_bin(td_path)
            env = os.environ.copy()
            env["PATH"] = str(clean_bin)

            cap = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "capabilities"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(cap.returncode, 0)
            self.assertEqual(cap.stdout.strip(), "wifi_cli\t0")

            payload = json.dumps({"action": "connect", "ssid": "Cafe", "hasPassphrase": False}).encode() + b"\n"
            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "wifi-action"], input=payload, capture_output=True, env=env, timeout=5)
            self.assertEqual(res.returncode, 127)

            make_stub(clean_bin, "omarchy-network-wifi", "exit 0")
            cap2 = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "capabilities"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(cap2.returncode, 0)
            self.assertEqual(cap2.stdout.strip(), "wifi_cli\t1")

    def test_dns_band_and_copy_validation_and_stalled_copy_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            out_log = bindir / "copy.out"
            make_stub(bindir, "wl-copy", f"cat > {out_log}")
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"

            bad_dns = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "dns-set"], input=b'{"provider":"Custom; id"}\n', capture_output=True, env=env, timeout=5)
            self.assertEqual(bad_dns.returncode, 2)

            bad_band = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "band-set"], input=b'{"band":"99"}\n', capture_output=True, env=env, timeout=5)
            self.assertEqual(bad_band.returncode, 2)

            ok_copy = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "copy"], input=b'{"text":"192.0.2.20"}\n', capture_output=True, env=env, timeout=5)
            self.assertEqual(ok_copy.returncode, 0)
            self.assertEqual(out_log.read_text(), "192.0.2.20")

            # Stalled wl-copy must be killed on SIGTERM.
            pidfile = bindir / "wlcopy.pid"
            make_stub(bindir, "wl-copy", f"echo $$ > {pidfile}; exec sleep 30")
            with subprocess.Popen([sys.executable, "-I", str(HELPER_SCRIPT), "copy"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
                assert proc.stdin is not None
                proc.stdin.write(b'{"text":"192.0.2.20"}\n')
                proc.stdin.flush()
                for _ in range(50):
                    if pidfile.exists() and pidfile.read_text().strip():
                        break
                    time.sleep(0.05)
                child_pid = int(pidfile.read_text().strip())
                proc.terminate()
                proc.wait(timeout=3)
            assert_pid_dead(self, child_pid)

    def test_band_set_rolls_back_only_when_profile_still_matches_write(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            clean_bin = make_clean_bin(td_path)
            log = td_path / "nmcli.log"
            cur_band = td_path / "band"
            cur_band.write_text("")
            make_stub(
                clean_bin,
                "nmcli",
                f"""
printf "%s\\n" "$*" >> {log}
case "$*" in
  *"DEVICE,TYPE,STATE dev")
    printf 'wlan0:wifi:connected\\n'
    ;;
  *"GENERAL.CON-UUID dev show wlan0")
    printf '11111111-2222-3333-4444-555555555555\\n'
    ;;
  *"802-11-wireless.band con show uuid 11111111-2222-3333-4444-555555555555")
    cat {cur_band}
    ;;
  *"connection modify uuid 11111111-2222-3333-4444-555555555555 802-11-wireless.band"*)
    printf "%s" "$6" > {cur_band}
    ;;
  *"connection up uuid 11111111-2222-3333-4444-555555555555"*)
    if [ "$(cat {cur_band})" = "a" ]; then
      exit 10
    fi
    ;;
esac
""",
            )
            env = os.environ.copy()
            env["PATH"] = str(clean_bin)

            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "band-set"], input=b'{"band":"5"}\n', capture_output=True, env=env, timeout=10)
            self.assertNotEqual(res.returncode, 0)
            # Reverted back to "" ("auto") after failed reassociation on "a".
            self.assertEqual(cur_band.read_text(), "")
            calls = log.read_text().splitlines()
            self.assertTrue(any("802-11-wireless.band a" in c for c in calls))
            self.assertTrue(any("802-11-wireless.band " in c and not c.endswith("a") for c in calls))

    def test_stderr_sanitizes_ansi_osc52_and_bidi_controls(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
            make_stub(
                bindir,
                "omarchy-network-wifi",
                "printf 'bad \\033]52;c;cHduZWQ=\\007 \\033[31mred\\033[0m \\xe2\\x80\\xaerlo\\n' >&2; exit 1",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"
            payload = json.dumps({"action": "connect", "ssid": "HostileAP", "hasPassphrase": False}).encode() + b"\n"
            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "wifi-action"], input=payload, capture_output=True, env=env, timeout=5)
            self.assertEqual(res.returncode, 1)
            self.assertNotIn(b"\x1b", res.stderr)
            self.assertNotIn(b"\x07", res.stderr)
            self.assertNotIn("\u202e".encode("utf-8"), res.stderr)
            self.assertIn(b"\\x1b]52;c;cHduZWQ=\\x07", res.stderr)
            self.assertIn(b"\\u202erlo", res.stderr)


if __name__ == "__main__":
    unittest.main()
