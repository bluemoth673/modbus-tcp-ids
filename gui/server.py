#!/usr/bin/env python3
"""
gui/server.py - web control room for the local (loopback) Modbus IDS lab.

Standard library only. It starts and stops the lab processes (PLC simulator,
HMI, IDS, attacker), polls the tank state over Modbus as a whitelisted
read-only client (127.0.0.30, FC01/FC03), tails the IDS JSON alert log and
serves everything to the browser page in gui/static/index.html.

    python3 gui/server.py            then open http://127.0.0.1:8050

The IDS needs root to sniff. Run via scripts/gui.sh, which caches your sudo
password first, or run this file with sudo.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
LOGS = os.path.join(ROOT, "logs")
STATIC = os.path.join(ROOT, "gui", "static")
sys.path.insert(0, SRC)
from attacker import SCENARIOS  # noqa: E402
from modbus_common import build_adu  # noqa: E402

PY = os.path.join(ROOT, ".venv", "bin", "python")
if not os.path.exists(PY):
    PY = sys.executable
PLC_HOST, PLC_PORT = "127.0.0.1", 5020
HMI_IP, ATTACKER_IP, MONITOR_IP = "127.0.0.20", "127.0.0.66", "127.0.0.30"
ALERTS = os.path.join(LOGS, "gui_alerts.jsonl")
CAPTURE = os.path.join(LOGS, "gui_capture.pcap")
IS_ROOT = os.geteuid() == 0

ATTACKS = [
    ("recon_read", "Reconnaissance read", "FC03 / FC01", "T0861", "Read every holding register and coil to map the process."),
    ("write_coil", "Emergency-stop toggle", "FC05", "T0855", "Force coil C2 (emergency_stop) ON then OFF."),
    ("write_crit_06", "Disable interlock", "FC06", "T0836", "Write HR12 interlock_enable = 0 (safety off)."),
    ("write_multi", "Safety limits wipe", "FC16", "T0836", "HR10..12 = 65535,100,0 and setpoint 1100."),
    ("write_coils", "Force coils", "FC15", "T0855", "Write coils C0..C2 = 1,1,0 in one request."),
    ("diagnostics", "Diagnostics probe", "FC08", "T0814", "FC08 echo sub-function (0x0004 would DoS the PLC)."),
    ("device_id", "Device fingerprint", "FC43/14", "T0888", "Read Device Identification: vendor, model, firmware."),
    ("server_id", "Server ID", "FC17", "T0888", "Report Server ID: another fingerprinting request."),
    ("umas", "Schneider UMAS", "FC90", "T0858", "UMAS READ_ID and STOP_PLC, as Triton/Industroyer-style tools use."),
    ("unknown_fc", "Fuzzing", "FC48", "-", "An undefined function code, as a fuzzer would send."),
    ("openplc_debug", "OpenPLC debugger", "FC65", "T0845", "OpenPLC private debug function code."),
    ("malformed", "Malformed MBAP", "MBAP", "T0814", "Bad protocol id, lying LEN field, LEN=1."),
    ("flood", "Request flood", "FC03 x300", "T0814", "300 requests as fast as possible on one connection."),
    ("overflow", "Tank overflow", "FC16 hold", "T0831", "Hold the safety registers wiped for 12 s and watch the tank overflow."),
]
assert {a[0] for a in ATTACKS} == set(SCENARIOS)


class Lab:
    def __init__(self):
        self.lock = threading.Lock()
        self.procs: dict[str, subprocess.Popen] = {}
        self.console = deque(maxlen=1500)
        self.console_seq = 0
        self.alerts: list[dict] = []
        self.history = deque(maxlen=240)
        self.tank: dict | None = None
        self.ids_ready = False
        self.ids_error = ""
        self.attack_running: str | None = None
        self.demo_running = False
        self.sudo_ok = IS_ROOT or self._sudo_check()
        os.makedirs(LOGS, exist_ok=True)
        self._own_file(ALERTS)
        self._own_file(CAPTURE)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _sudo_check() -> bool:
        return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0

    @staticmethod
    def _own_file(path):
        # Pre-create log files as the current user. A root IDS can still append to them,
        # but a root-created file could not be cleared or reused by the non-root replay.
        if os.path.exists(path) and not os.access(path, os.W_OK):
            os.remove(path)
        open(path, "a").close()

    def log(self, tag, line):
        with self.lock:
            self.console_seq += 1
            self.console.append({"seq": self.console_seq, "tag": tag, "t": time.time(), "line": line})

    def running(self, name) -> bool:
        p = self.procs.get(name)
        return p is not None and p.poll() is None

    def spawn(self, name, tag, args, sudo=False):
        cmd = [PY, "-u"] + args
        if sudo and not IS_ROOT:
            cmd = ["sudo", "-n"] + cmd
        self.log("SYS", "$ " + " ".join(cmd).replace(ROOT + "/", ""))
        p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, text=True, bufsize=1)
        self.procs[name] = p
        threading.Thread(target=self._pump, args=(name, tag, p), daemon=True).start()
        return p

    def _pump(self, name, tag, p):
        for line in p.stdout:
            line = line.rstrip()
            if not line:
                continue
            if name == "ids" and "sniffing on" in line:
                self.ids_ready = True
            if name == "ids" and ("a password is required" in line or "Need root" in line):
                self.ids_error = "sudo password not cached - restart with scripts/gui.sh"
            self.log(tag, line)
        code = p.wait()
        if name == "ids":
            self.ids_ready = False
        self.log("SYS", f"{name} exited (code {code})")
        if name == "attack":
            self.attack_running = None

    def stop(self, name):
        p = self.procs.get(name)
        if p is None or p.poll() is not None:
            return
        try:
            p.send_signal(signal.SIGTERM)
        except PermissionError:
            # p is the root-owned sudo process: ask sudo to deliver the signal for us
            subprocess.run(["sudo", "-n", "kill", "-TERM", str(p.pid)], capture_output=True)
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:
                p.kill()
            except PermissionError:
                subprocess.run(["sudo", "-n", "kill", "-KILL", str(p.pid)], capture_output=True)

    # ------------------------------------------------------------------ roles
    def start_plc(self):
        if self.running("plc"):
            return
        try:
            socket.create_connection((PLC_HOST, PLC_PORT), timeout=0.5).close()
            self.log("SYS", f"port {PLC_PORT} is already in use by another PLC (old demo run?). "
                            f"Stop it with:  pkill -f plc_sim.py   then press Start/Reset PLC")
            return
        except OSError:
            pass
        self.spawn("plc", "PLC", ["src/plc_sim.py", "--host", PLC_HOST, "--port", str(PLC_PORT)])

    def start_hmi(self):
        if not self.running("hmi"):
            self.spawn("hmi", "HMI", ["src/hmi_client.py", "--port", str(PLC_PORT), "--src", HMI_IP])

    def start_ids(self):
        if self.running("ids"):
            return True
        self.ids_error = ""
        if not IS_ROOT:
            self.sudo_ok = self._sudo_check()
            if not self.sudo_ok:
                self.ids_error = "sudo password not cached - restart with scripts/gui.sh"
                self.log("SYS", "IDS needs root: " + self.ids_error)
                return False
        self.spawn("ids", "IDS", ["src/modbus_ids.py", "-i", "lo", "--port", str(PLC_PORT),
                                  "-l", ALERTS, "-w", CAPTURE, "--no-color"], sudo=True)
        return True

    def attack(self, scenario):
        if self.attack_running or scenario not in SCENARIOS and scenario != "all":
            return False
        self.attack_running = scenario
        self.spawn("attack", "ATK", ["src/attacker.py", "--port", str(PLC_PORT), "--src", ATTACKER_IP,
                                     "--delay", "0.6", scenario])
        return True

    def replay(self, path):
        path = os.path.abspath(os.path.join(ROOT, path))
        if not os.path.isfile(path):
            self.log("SYS", f"replay: no such file {path}")
            return False
        self.spawn("replay", "IDS", ["src/modbus_ids.py", "--pcap", path, "--port", str(PLC_PORT),
                                     "-l", ALERTS, "--no-color"])
        return True

    def reset_plc(self):
        self.stop("plc")
        self.history.clear()
        self.start_plc()

    def clear_alerts(self):
        open(ALERTS, "w").close()
        with self.lock:
            self.alerts.clear()

    def run_demo(self):
        if self.demo_running:
            return
        self.demo_running = True

        def go():
            try:
                self.log("SYS", "=== full demo: PLC -> IDS -> HMI -> attacks ===")
                self.start_plc()
                time.sleep(1)
                if self.start_ids():
                    for _ in range(60):
                        if self.ids_ready:
                            break
                        time.sleep(0.25)
                    time.sleep(1)
                self.start_hmi()
                time.sleep(6)
                while self.attack_running:
                    time.sleep(0.5)
                self.attack("all")
            finally:
                self.demo_running = False
        threading.Thread(target=go, daemon=True).start()

    def operator_write(self, reg, value, src_ip):
        """One FC06 request from a chosen source IP, so the IDS sees who sent it."""
        frame = build_adu(0x06, struct.pack(">HH", reg, value & 0xFFFF), tid=int(time.time()) & 0xFFFF)
        who = {HMI_IP: "HMI", ATTACKER_IP: "attacker"}.get(src_ip, src_ip)
        try:
            with socket.create_connection((PLC_HOST, PLC_PORT), timeout=2, source_address=(src_ip, 0)) as s:
                s.sendall(frame)
                resp = s.recv(260)
            ok = len(resp) > 7 and not resp[7] & 0x80
            self.log("OPS", f"{who} {src_ip} FC06 HR{reg} = {value} -> {'ok' if ok else 'EXCEPTION'}")
            return ok
        except OSError as e:
            self.log("OPS", f"write failed: {e}")
            return False

    # ------------------------------------------------------------------ background loops
    def monitor_loop(self):
        sock = None
        tid = 0

        def ask(fc, start, count):
            nonlocal tid
            tid = (tid + 1) & 0xFFFF
            sock.sendall(build_adu(fc, struct.pack(">HH", start, count), tid=tid))
            resp = sock.recv(260)
            if len(resp) < 9 or resp[7] & 0x80:
                raise OSError("bad reply")
            return resp[9:9 + resp[8]]

        while True:
            try:
                if sock is None:
                    sock = socket.create_connection((PLC_HOST, PLC_PORT), timeout=1.5,
                                                    source_address=(MONITOR_IP, 0))
                regs = struct.unpack(">13H", ask(0x03, 0, 13))
                bits = ask(0x01, 0, 3)[0]
                coils = [bool(bits >> i & 1) for i in range(3)]
                level, sp, pump, valve = regs[0:4]
                trip, maxspd, interlock = regs[10:13]
                state = ("OVERFLOW" if level > 1000 else "E-STOP" if coils[2] else
                         "TRIPPED" if interlock and level >= trip else "NORMAL")
                self.tank = {"level": level, "setpoint": sp, "pump": pump, "valve": valve,
                             "trip": trip, "max_speed": maxspd, "interlock": interlock,
                             "coils": coils, "state": state, "hr": list(regs)}
                self.history.append([round(time.time(), 1), level])
            except OSError:
                if sock:
                    sock.close()
                sock = None
                self.tank = None
            time.sleep(1.0)

    def tail_loop(self):
        offset = 0
        buf = ""
        while True:
            try:
                size = os.path.getsize(ALERTS)
                if size < offset:
                    offset, buf = 0, ""
                if size > offset:
                    with open(ALERTS) as f:
                        f.seek(offset)
                        buf += f.read()
                        offset = f.tell()
                    *lines, buf = buf.split("\n")
                    new = []
                    for ln in lines:
                        try:
                            new.append(json.loads(ln))
                        except ValueError:
                            pass
                    with self.lock:
                        for a in new:
                            a["seq"] = len(self.alerts) + 1
                            self.alerts.append(a)
            except FileNotFoundError:
                offset = 0
            time.sleep(0.4)

    def sudo_keepalive(self):
        while not IS_ROOT:
            time.sleep(60)
            if self.sudo_ok:
                subprocess.run(["sudo", "-n", "-v"], capture_output=True)

    def state(self, alert_since, console_since):
        with self.lock:
            alerts = self.alerts[alert_since:]
            console = [c for c in self.console if c["seq"] > console_since]
            total = len(self.alerts)
        return {
            "procs": {n: self.running(n) for n in ("plc", "hmi", "ids")},
            "plc_external": not self.running("plc") and self.tank is not None,
            "ids_ready": self.ids_ready, "ids_error": self.ids_error,
            "sudo_ok": self.sudo_ok, "is_root": IS_ROOT,
            "attack_running": self.attack_running, "demo_running": self.demo_running,
            "replay_running": self.running("replay"),
            "tank": self.tank, "history": list(self.history)[-120:],
            "alerts": alerts, "alert_total": total, "console": console,
        }

    def shutdown(self):
        for n in ("attack", "replay", "hmi", "ids", "plc"):
            self.stop(n)


LAB: Lab


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif u.path == "/api/state":
            q = parse_qs(u.query)
            self.send_json(LAB.state(int(q.get("a", [0])[0]), int(q.get("c", [0])[0])))
        elif u.path == "/api/meta":
            with open(os.path.join(ROOT, "config", "ids_policy.json")) as f:
                policy = json.load(f)
            self.send_json({"attacks": [dict(zip(("id", "title", "fc", "mitre", "desc"), a)) for a in ATTACKS],
                            "policy": policy})
        else:
            self.send_error(404)

    def do_POST(self):
        # Reject cross-site requests: a page on another origin must not drive the attacker.
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            return self.send_error(403)
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        parts = urlparse(self.path).path.strip("/").split("/")[1:]
        ok = True
        match parts:
            case ["start", "plc"]: LAB.start_plc()
            case ["start", "hmi"]: LAB.start_hmi()
            case ["start", "ids"]: ok = LAB.start_ids()
            case ["stop", name] if name in ("plc", "hmi", "ids", "attack"): LAB.stop(name)
            case ["reset"]: LAB.reset_plc()
            case ["attack", name]: ok = LAB.attack(name)
            case ["demo"]: LAB.run_demo()
            case ["clear"]: LAB.clear_alerts()
            case ["replay"]: ok = LAB.replay(body.get("path", "logs/demo.pcap"))
            case ["write"]:
                src = {"hmi": HMI_IP, "attacker": ATTACKER_IP}.get(body.get("as"), HMI_IP)
                ok = LAB.operator_write(int(body["reg"]), int(body["value"]), src)
            case _: return self.send_error(404)
        self.send_json({"ok": ok})


def main():
    global LAB
    ap = argparse.ArgumentParser(description="Modbus IDS lab control room")
    ap.add_argument("--port", type=int, default=8050)
    ap.add_argument("--no-autostart", action="store_true", help="do not start the PLC on launch")
    a = ap.parse_args()
    LAB = Lab()
    for fn in (LAB.monitor_loop, LAB.tail_loop, LAB.sudo_keepalive):
        threading.Thread(target=fn, daemon=True).start()
    if not a.no_autostart:
        LAB.start_plc()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"[GUI] control room on http://127.0.0.1:{a.port}   (Ctrl+C to quit)")
    if not (IS_ROOT or LAB.sudo_ok):
        print("[GUI] warning: sudo not cached - the IDS button will not work. Use scripts/gui.sh")
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[GUI] stopping lab processes ...")
        LAB.shutdown()


if __name__ == "__main__":
    main()
