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

    def _run_band_set_scenario(
        self,
        *,
        initial_band: str = "",
        target_band: str = "5",
        fail_restore_modify: bool = False,
        silent_restore_noop: bool = False,
        fail_post_read: bool = False,
        fail_verify_read: bool = False,
        concurrent_band: str | None = None,
        dev_show_mode: str = "disconnected",
        fail_reup: bool = False,
        fail_initial_modify: bool = False,
    ) -> tuple[subprocess.CompletedProcess, dict[str, str], list[str], str]:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            clean_bin = make_clean_bin(td_path)
            log = td_path / "nmcli.log"
            cur_band = td_path / "band"
            cur_band.write_text(initial_band)
            reads = td_path / "reads"
            reads.write_text("0")
            modifies = td_path / "modifies"
            modifies.write_text("0")

            if dev_show_mode == "disconnected":
                dev_show_snippet = "printf 'GENERAL.STATE:30 (disconnected)\\nGENERAL.CON-UUID:--\\n'"
            elif dev_show_mode == "same_profile":
                dev_show_snippet = "printf 'GENERAL.STATE:100 (activated)\\nGENERAL.CON-UUID:11111111-2222-3333-4444-555555555555\\n'"
            elif dev_show_mode == "other_profile":
                dev_show_snippet = "printf 'GENERAL.STATE:100 (activated)\\nGENERAL.CON-UUID:99999999-8888-7777-6666-555555555555\\n'"
            elif dev_show_mode == "unavailable":
                dev_show_snippet = "printf 'GENERAL.STATE:20 (unavailable)\\nGENERAL.CON-UUID:--\\n'"
            elif dev_show_mode == "deactivating":
                dev_show_snippet = "printf 'GENERAL.STATE:110 (deactivating)\\nGENERAL.CON-UUID:11111111-2222-3333-4444-555555555555\\n'"
            elif dev_show_mode == "preparing":
                dev_show_snippet = "printf 'GENERAL.STATE:40 (prepare)\\nGENERAL.CON-UUID:11111111-2222-3333-4444-555555555555\\n'"
            elif dev_show_mode == "query_fail":
                dev_show_snippet = "printf 'nmcli dev show failed\\n' >&2; exit 10"
            elif dev_show_mode == "malformed":
                dev_show_snippet = "printf 'GARBAGE\\n'"
            else:
                raise ValueError(dev_show_mode)

            concurrent_snippet = (
                f'printf "{concurrent_band}" > {cur_band}' if concurrent_band is not None else ":"
            )

            make_stub(
                clean_bin,
                "nmcli",
                f"""
printf "%s\\n" "$*" >> {log}
case "$*" in
  *"DEVICE,TYPE,STATE dev")
    printf 'wlan0:wifi:connected\\n'
    ;;
  *"GENERAL.STATE,GENERAL.CON-UUID dev show wlan0")
    {dev_show_snippet}
    ;;
  *"GENERAL.CON-UUID dev show wlan0")
    printf '11111111-2222-3333-4444-555555555555\\n'
    ;;
  *"802-11-wireless.band con show uuid 11111111-2222-3333-4444-555555555555")
    n=$(cat {reads})
    n=$((n + 1))
    printf "%s" "$n" > {reads}
    if [ "$n" -eq 2 ] && [ "{int(fail_post_read)}" -eq 1 ]; then
      printf 'post read failed\\n' >&2
      exit 10
    fi
    if [ "$n" -eq 3 ] && [ "{int(fail_verify_read)}" -eq 1 ]; then
      printf 'verify read failed\\n' >&2
      exit 10
    fi
    cat {cur_band}
    ;;
  *"connection modify uuid 11111111-2222-3333-4444-555555555555 802-11-wireless.band"*)
    m=$(cat {modifies})
    m=$((m + 1))
    printf "%s" "$m" > {modifies}
    if [ "$m" -eq 1 ] && [ "{int(fail_initial_modify)}" -eq 1 ]; then
      printf 'initial modify failed\\n' >&2
      exit 10
    fi
    if [ "$m" -eq 2 ] && [ "{int(fail_restore_modify)}" -eq 1 ]; then
      printf 'restore modify failed\\n' >&2
      exit 10
    fi
    if [ "$m" -eq 2 ] && [ "{int(silent_restore_noop)}" -eq 1 ]; then
      exit 0
    fi
    printf "%s" "$6" > {cur_band}
    ;;
  *"connection up uuid 11111111-2222-3333-4444-555555555555"*)
    if [ "$(cat {cur_band})" = "a" ]; then
      {concurrent_snippet}
      printf 'activation failed on 5 GHz\\n' >&2
      exit 10
    fi
    if [ "{int(fail_reup)}" -eq 1 ]; then
      printf 'reconnect failed\\n' >&2
      exit 10
    fi
    ;;
esac
""",
            )
            env = os.environ.copy()
            env["PATH"] = str(clean_bin)

            res = subprocess.run(
                [sys.executable, "-I", str(HELPER_SCRIPT), "band-set"],
                input=json.dumps({"band": target_band}) + "\n",
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            kv = dict(line.split("\t", 1) for line in res.stdout.splitlines() if "\t" in line)
            calls = log.read_text().splitlines() if log.exists() else []
            return res, kv, calls, cur_band.read_text()

    def test_band_set_rolls_back_and_reconnects_when_confirmed_disconnected_or_same_profile(self):
        for mode in ("disconnected", "same_profile"):
            res, kv, calls, final_band = self._run_band_set_scenario(dev_show_mode=mode)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(final_band, "")
            self.assertEqual(kv.get("status"), "failed")
            self.assertEqual(kv.get("rollback"), "restored")
            self.assertEqual(kv.get("reconnect"), "ok")
            up_calls = [c for c in calls if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
            self.assertEqual(len(up_calls), 2, f"expected initial up + rollback up for mode={mode}")

    def test_band_set_does_not_reconnect_when_restore_fails_or_cannot_be_confirmed(self):
        # Restore modify returns non-zero -> must NOT reconnect and must report restore_failed.
        res, kv, calls, final_band = self._run_band_set_scenario(fail_restore_modify=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(final_band, "a")
        self.assertEqual(kv.get("rollback"), "restore_failed")
        self.assertEqual(kv.get("reconnect"), "skipped_restore_failed")
        self.assertIn("could not restore previous band", res.stderr)
        up_calls = [c for c in calls if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls), 1, "must not reconnect when restore modify failed")

        # Restore modify exits 0 without actually reverting -> verification read catches it and skips reconnect.
        res2, kv2, calls2, final_band2 = self._run_band_set_scenario(silent_restore_noop=True)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual(final_band2, "a")
        self.assertEqual(kv2.get("rollback"), "restore_failed")
        self.assertEqual(kv2.get("reconnect"), "skipped_restore_unconfirmed")
        self.assertIn("could not confirm previous band was restored", res2.stderr)
        up_calls2 = [c for c in calls2 if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls2), 1, "must not reconnect when restore was not confirmed")

        # Verification read fails -> must NOT reconnect and must report restore_failed.
        res3, kv3, calls3, _ = self._run_band_set_scenario(fail_verify_read=True)
        self.assertNotEqual(res3.returncode, 0)
        self.assertEqual(kv3.get("rollback"), "restore_failed")
        self.assertEqual(kv3.get("reconnect"), "skipped_restore_unconfirmed")
        up_calls3 = [c for c in calls3 if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls3), 1)

        # Post-failure inspection read fails -> must report unverified and skip modify/reconnect.
        res4, kv4, calls4, final_band4 = self._run_band_set_scenario(fail_post_read=True)
        self.assertNotEqual(res4.returncode, 0)
        self.assertEqual(final_band4, "a")
        self.assertEqual(kv4.get("rollback"), "unverified")
        self.assertIn("band rollback unverified", res4.stderr)
        up_calls4 = [c for c in calls4 if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls4), 1)

    def test_band_set_does_not_reconnect_on_failed_device_query_or_other_profile_or_unavailable(self):
        for mode, expected_reconnect in (
            ("query_fail", "skipped_query_failed"),
            ("malformed", "skipped_query_failed"),
            ("other_profile", "skipped_other_profile"),
            ("unavailable", "skipped_device_unavailable"),
            ("deactivating", "skipped_device_busy"),
            ("preparing", "skipped_device_busy"),
        ):
            res, kv, calls, final_band = self._run_band_set_scenario(dev_show_mode=mode)
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(final_band, "", f"prior band should still be restored for mode={mode}")
            self.assertEqual(kv.get("rollback"), "restored")
            self.assertEqual(kv.get("reconnect"), expected_reconnect)
            up_calls = [c for c in calls if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
            self.assertEqual(len(up_calls), 1, f"must not reconnect for mode={mode}")

    def test_band_set_skips_clobbering_concurrent_change_and_reports_reconnect_failure_and_unchanged(self):
        # Concurrent edit changed band to "bg" while activation failed -> do not overwrite or reconnect.
        res, kv, calls, final_band = self._run_band_set_scenario(concurrent_band="bg")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(final_band, "bg")
        self.assertEqual(kv.get("rollback"), "concurrent_change")
        up_calls = [c for c in calls if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls), 1)

        # Reconnect after confirmed restore fails -> reports rollback=restored, reconnect=failed.
        res2, kv2, calls2, final_band2 = self._run_band_set_scenario(fail_reup=True)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual(final_band2, "")
        self.assertEqual(kv2.get("rollback"), "restored")
        self.assertEqual(kv2.get("reconnect"), "failed")
        self.assertIn("reconnecting failed", res2.stderr)
        up_calls2 = [c for c in calls2 if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls2), 2)

        # Initial modify fails without changing profile -> reports rollback=unchanged, no up calls.
        res3, kv3, calls3, final_band3 = self._run_band_set_scenario(fail_initial_modify=True)
        self.assertNotEqual(res3.returncode, 0)
        self.assertEqual(final_band3, "")
        self.assertEqual(kv3.get("rollback"), "unchanged")
        self.assertEqual(kv3.get("reconnect"), "not_needed")
        up_calls3 = [c for c in calls3 if "connection up uuid 11111111-2222-3333-4444-555555555555" in c]
        self.assertEqual(len(up_calls3), 0)

    def test_dns_read_returns_keyed_fields_and_rejects_missing_dns_helper(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            clean_bin = make_clean_bin(td_path)
            make_stub(clean_bin, "omarchy-region", "printf 'cn\\n'")
            env = os.environ.copy()
            env["PATH"] = str(clean_bin)

            # Without omarchy-dns, dns-read must fail rather than emit region as provider.
            missing = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "dns-read"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(missing.returncode, 127)
            self.assertEqual(missing.stdout, "")

            make_stub(clean_bin, "omarchy-dns", "printf 'Cloudflare\\n'")
            make_stub(clean_bin, "omarchy-region", "printf 'partial'; exit 1")
            ok_no_reg = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "dns-read"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(ok_no_reg.returncode, 0)
            kv = dict(line.split("\t", 1) for line in ok_no_reg.stdout.splitlines() if "\t" in line)
            self.assertEqual(kv, {"provider": "Cloudflare"})

            make_stub(clean_bin, "omarchy-region", "printf 'cn\\n'")
            ok_both = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "dns-read"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(ok_both.returncode, 0)
            kv2 = dict(line.split("\t", 1) for line in ok_both.stdout.splitlines() if "\t" in line)
            self.assertEqual(kv2, {"provider": "Cloudflare", "region": "cn"})

            # Invalid provider fails; invalid region is ignored without corrupting state.
            make_stub(clean_bin, "omarchy-dns", "printf 'UnexpectedProvider\\n'")
            bad_prov = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "dns-read"], capture_output=True, text=True, env=env, timeout=5)
            self.assertNotEqual(bad_prov.returncode, 0)

            make_stub(clean_bin, "omarchy-dns", "printf 'Custom\\n'")
            make_stub(clean_bin, "omarchy-region", "printf 'mars\\n'")
            bad_reg = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "dns-read"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(bad_reg.returncode, 0)
            kv3 = dict(line.split("\t", 1) for line in bad_reg.stdout.splitlines() if "\t" in line)
            self.assertEqual(kv3, {"provider": "Custom"})

    def test_band_read_emits_identity_and_band_set_rejects_mismatched_profile_uuid(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            clean_bin = make_clean_bin(td_path)
            log = td_path / "nmcli.log"
            make_stub(clean_bin, "omarchy-network-band", "printf 'band\\t5\\navailable\\t2.4 5\\nselected\\tauto\\n'")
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
esac
""",
            )
            env = os.environ.copy()
            env["PATH"] = str(clean_bin)

            r = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "band-read"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(r.returncode, 0)
            kv = dict(line.split("\t", 1) for line in r.stdout.splitlines() if "\t" in line)
            self.assertEqual(kv.get("iface"), "wlan0")
            self.assertEqual(kv.get("profile_uuid"), "11111111-2222-3333-4444-555555555555")

            # Mismatched profileUuid must abort before calling connection modify.
            stale = subprocess.run(
                [sys.executable, "-I", str(HELPER_SCRIPT), "band-set"],
                input=json.dumps({"band": "5", "iface": "wlan0", "profileUuid": "99999999-8888-7777-6666-555555555555"}) + "\n",
                capture_output=True,
                text=True,
                env=env,
                timeout=5,
            )
            self.assertNotEqual(stale.returncode, 0)
            stale_kv = dict(line.split("\t", 1) for line in stale.stdout.splitlines() if "\t" in line)
            self.assertEqual(stale_kv.get("rollback"), "not_needed")
            self.assertNotIn("connection modify", log.read_text())

    def test_mobile_probe_prefers_device_bound_profile_over_unbound_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            bindir = pathlib.Path(td)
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
    printf 'enabled\\n'
    ;;
  *"UUID,TYPE con show")
    printf 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa:gsm\\nbbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb:gsm\\n'
    ;;
  *"connection.interface-name con show uuid aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    printf '\\n'
    ;;
  *"connection.interface-name con show uuid bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    printf 'cdc-wdm0\\n'
    ;;
  *"connection.id con show uuid bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    printf 'BoundCarrier\\342\\200\\256\\n'
    ;;
esac
""",
            )
            env = os.environ.copy()
            env["PATH"] = f"{bindir}:{env['PATH']}"
            res = subprocess.run([sys.executable, "-I", str(HELPER_SCRIPT), "mobile-probe"], capture_output=True, text=True, env=env, timeout=5)
            self.assertEqual(res.returncode, 0)
            kv = dict(line.split("\t", 1) for line in res.stdout.splitlines() if "\t" in line)
            self.assertEqual(kv["profile_uuid"], "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
            self.assertEqual(kv["profile"], "BoundCarrier")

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
