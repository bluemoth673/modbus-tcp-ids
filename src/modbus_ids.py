#!/usr/bin/env python3
"""
modbus_ids.py - Modbus/TCP unauthorized function-code IDS (Scapy).

Detection model = ALLOW-LIST (default deny), which suits ICS because the
legitimate traffic is small and predictable:

  R1 MALFORMED_MBAP          protocol id != 0, LEN field lies, truncated frame
  R2 UNEXPECTED_UNIT_ID      unit id not in the allowed list
  R3 UNAUTHORIZED_SOURCE     client IP is not an approved master (HMI/EWS)
  R4 UNKNOWN_FUNCTION_CODE   FC not defined by the Modbus spec (fuzzing?)
  R5 UNAUTHORIZED_FC         FC not on that client's whitelist
  R6 PROTECTED_WRITE         write touching a safety-critical register/coil
  R7 WRITE_OUTSIDE_ALLOWED   whitelisted client writes outside its address range
  R8 DANGEROUS_DIAGNOSTIC    FC08 sub-function 0x0004 (Force Listen Only = DoS)
  R9 REQUEST_FLOOD           > N requests per window from one source
  R10 PLC_EXCEPTION          PLC answered with an exception (probing evidence)

Usage:
  sudo python3 modbus_ids.py -i br-modbus              # live (docker lab)
  sudo python3 modbus_ids.py -i lo --port 5020          # live (local lab)
  python3 modbus_ids.py --pcap capture.pcap             # offline analysis
  sudo python3 modbus_ids.py -i lo --learn              # build a baseline
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from collections import Counter, OrderedDict, defaultdict, deque
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from modbus_common import (CATEGORY_SEVERITY, DIAG_SUBFUNCTIONS, FUNCTION_CODES,  # noqa: E402
                           WRITE_FCS, EXCEPTION_CODES, fc_category, fc_name, split_adus)

try:
    from scapy.all import IP, TCP, Raw, sniff, rdpcap, conf, PcapWriter  # noqa: E402
except ImportError:
    sys.exit("scapy missing:  pip install scapy")

MITRE = {
    "MALFORMED_MBAP": "T0814 Denial of Service / fuzzing",
    "UNEXPECTED_UNIT_ID": "T0846 Remote System Discovery",
    "UNAUTHORIZED_SOURCE": "T0886 Remote Services",
    "UNKNOWN_FUNCTION_CODE": "fuzzing",
    "UNAUTHORIZED_FC": "T0855 Unauthorized Command Message",
    "PROTECTED_WRITE": "T0836 Modify Parameter",
    "WRITE_OUTSIDE_ALLOWED": "T0836 Modify Parameter",
    "DANGEROUS_DIAGNOSTIC": "T0814 Denial of Service",
    "REQUEST_FLOOD": "T0814 Denial of Service",
    "PLC_EXCEPTION": "T0888 Remote System Information Discovery",
}
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
COLORS = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41;97m"}
RESET = "\033[0m"


def overlaps(start: int, count: int, ranges: list[list[int]]) -> bool:
    end = start + max(count, 1) - 1
    return any(start <= hi and end >= lo for lo, hi in ranges)


def inside(start: int, count: int, ranges: list[list[int]]) -> bool:
    end = start + max(count, 1) - 1
    return any(lo <= start and end <= hi for lo, hi in ranges)


class ModbusIDS:
    def __init__(self, policy: dict, log_path: str, quiet=False, color=True, min_sev="low"):
        self.p = policy
        self.port = policy["modbus_port"]
        self.clients = policy["allowed_clients"]
        self.log = open(log_path, "a", buffering=1) if log_path else None
        self.quiet, self.color = quiet, color and sys.stdout.isatty()
        self.min_sev = SEV_ORDER[min_sev]
        self.rate: dict[str, deque] = defaultdict(deque)
        self.last_flood_alert: dict[str, float] = {}
        self.stats = Counter()
        self.alert_counts = Counter()
        self.learned = defaultdict(lambda: {"fcs": set(), "writes": set(), "coils": set()})
        self.seen = OrderedDict()          # packet de-duplication (lo shows each packet twice)
        self.last_alert: dict[tuple, float] = {}
        self.suppressed = Counter()
        self.dedup_s = policy.get("alert_dedup_seconds", 10)

    # ------------------------------------------------------------------ output
    def alert(self, rule, severity, pkt_ts, src, sport, dst, dport, adu=None, detail=""):
        # Thresholding: the same rule+source+FC+detail inside dedup window is counted, not printed.
        # Without this a 300-packet flood would produce 600 identical alerts (alert fatigue).
        key = (rule, src, adu.fc if adu is not None else None, detail)
        if pkt_ts - self.last_alert.get(key, -1e9) < self.dedup_s:
            self.suppressed[rule] += 1
            return
        self.last_alert[key] = pkt_ts
        self.alert_counts[rule] += 1
        rec = {
            "timestamp": datetime.fromtimestamp(pkt_ts, timezone.utc).isoformat(timespec="milliseconds"),
            "rule": rule,
            "severity": severity,
            "src_ip": src, "src_port": sport, "dst_ip": dst, "dst_port": dport,
            "client_name": self.clients.get(src, {}).get("name", "UNKNOWN"),
        }
        if adu is not None:
            rec.update({"transaction_id": adu.tid, "protocol_id": adu.pid, "length": adu.length,
                        "unit_id": adu.uid, "function_code": adu.fc,
                        "function_name": fc_name(adu.fc) if adu.fc is not None else None,
                        "category": fc_category(adu.fc) if adu.fc is not None else None,
                        "raw_hex": adu.raw[:32].hex()})
        rec["detail"] = detail
        rec["mitre_ics"] = MITRE.get(rule, "")
        if self.log:
            self.log.write(json.dumps(rec) + "\n")
        if not self.quiet and SEV_ORDER[severity] >= self.min_sev:
            c, r = (COLORS[severity], RESET) if self.color else ("", "")
            fc = f"FC{adu.fc:<3}" if adu is not None and adu.fc is not None else "FC- "
            print(f"{rec['timestamp'][11:23]} {c}[{severity.upper():8}]{r} {rule:<22} "
                  f"{src}:{sport} -> {dst}:{dport} {fc} {detail}", flush=True)

    # ------------------------------------------------------------------ core
    def handle(self, pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        ip, tcp = pkt[IP], pkt[TCP]
        payload = bytes(pkt[Raw].load)
        ts = float(pkt.time)
        key = (ip.src, tcp.sport, ip.dst, tcp.dport, tcp.seq, len(payload))
        if key in self.seen:               # duplicate copy (loopback) or TCP retransmission
            return
        self.seen[key] = None
        if len(self.seen) > 5000:
            self.seen.popitem(last=False)
        self.stats["packets"] += 1
        if tcp.dport == self.port:
            self.inspect_request(ts, ip.src, tcp.sport, ip.dst, tcp.dport, payload)
        elif tcp.sport == self.port:
            self.inspect_response(ts, ip.src, tcp.sport, ip.dst, tcp.dport, payload)

    def inspect_request(self, ts, src, sport, dst, dport, payload):
        args = (ts, src, sport, dst, dport)
        self.check_flood(*args)
        for adu in split_adus(payload):
            self.stats["requests"] += 1
            # R1 malformed header - report and stop: the rest of the frame is untrustworthy
            if adu.problems:
                self.alert("MALFORMED_MBAP", "high", *args, adu, "; ".join(adu.problems))
                continue
            fc = adu.fc
            known = fc in FUNCTION_CODES
            cat = fc_category(fc)
            client = self.clients.get(src)
            if self.learning:
                self.learn(src, adu)

            # R2 unit id
            if adu.uid not in self.p["allowed_unit_ids"]:
                self.alert("UNEXPECTED_UNIT_ID", "low", *args, adu, f"unit id {adu.uid}")

            # R3 source policy
            if client is None:
                sev = "critical" if cat in ("write", "vendor", "diagnostic", "file") else "high"
                self.alert("UNAUTHORIZED_SOURCE", sev, *args, adu,
                           f"{src} is not an approved Modbus master ({fc_name(fc)})")

            # R4 / R5 function-code whitelist
            if not known:
                self.alert("UNKNOWN_FUNCTION_CODE", "high", *args, adu,
                           f"FC {fc} (0x{fc:02X}) is not a defined Modbus function")
            elif client is None or fc not in client["allowed_fcs"]:
                self.alert("UNAUTHORIZED_FC", CATEGORY_SEVERITY[cat], *args, adu,
                           f"{fc_name(fc)} [{cat}] not whitelisted for {src}")

            # R6 / R7 address policy for writes
            if fc in WRITE_FCS:
                self.check_write(args, adu, client)

            # R8 dangerous diagnostic sub-function
            if fc == 0x08 and len(adu.data) >= 2:
                sub = int.from_bytes(adu.data[:2], "big")
                if sub in (0x0001, 0x0004):
                    self.alert("DANGEROUS_DIAGNOSTIC", "critical", *args, adu,
                               f"FC08 sub 0x{sub:04X} {DIAG_SUBFUNCTIONS.get(sub, '')}")

    def check_write(self, args, adu, client):
        rng = adu.target_range()
        if rng is None:
            return
        start, count = rng
        is_coil = adu.fc in (0x05, 0x0F)
        crit = self.p["critical_coils"] if is_coil else self.p["critical_registers"]
        kind = "coil" if is_coil else "HR"
        vals = adu.write_values()
        vtxt = f" values={vals}" if vals else ""
        if overlaps(start, count, crit):
            self.alert("PROTECTED_WRITE", "critical", *args, adu,
                       f"write to safety-critical {kind}{start}..{start + count - 1}{vtxt}")
        elif client is not None and adu.fc in client["allowed_fcs"]:
            allowed = client["write_coils"] if is_coil else client["write_registers"]
            if not inside(start, count, allowed):
                self.alert("WRITE_OUTSIDE_ALLOWED", "high", *args, adu,
                           f"{kind}{start}..{start + count - 1} outside {client['name']} range {allowed}{vtxt}")

    def check_flood(self, ts, src, sport, dst, dport):
        cfg = self.p["flood"]
        q = self.rate[src]
        q.append(ts)
        while q and ts - q[0] > cfg["window_seconds"]:
            q.popleft()
        if len(q) > cfg["max_requests"]:
            if ts - self.last_flood_alert.get(src, 0) >= cfg["alert_cooldown_seconds"]:
                self.last_flood_alert[src] = ts
                self.alert("REQUEST_FLOOD", "high", ts, src, sport, dst, dport, None,
                           f"{len(q)} requests in {cfg['window_seconds']}s "
                           f"(limit {cfg['max_requests']})")

    def inspect_response(self, ts, src, sport, dst, dport, payload):
        if not self.p.get("alert_on_plc_exceptions", True):
            return
        for adu in split_adus(payload):
            if adu.fc is not None and adu.fc & 0x80 and not adu.problems:
                code = adu.data[0] if adu.data else 0
                self.alert("PLC_EXCEPTION", "low", ts, src, sport, dst, dport, adu,
                           f"PLC rejected {fc_name(adu.fc & 0x7F)}: exception {code} "
                           f"{EXCEPTION_CODES.get(code, '')}")

    # ------------------------------------------------------------------ learning mode
    learning = False

    def learn(self, src, adu):
        self.learned[src]["fcs"].add(adu.fc)
        if adu.fc in WRITE_FCS and adu.target_range():
            s, c = adu.target_range()
            self.learned[src]["coils" if adu.fc in (5, 15) else "writes"].add((s, s + c - 1))

    def learned_policy(self):
        return {src: {"name": "learned", "allowed_fcs": sorted(v["fcs"]),
                      "write_registers": sorted([list(r) for r in v["writes"]]),
                      "write_coils": sorted([list(r) for r in v["coils"]])}
                for src, v in self.learned.items()}

    def summary(self):
        print("\n==== Modbus IDS summary ====")
        print(f"packets with payload: {self.stats['packets']}   Modbus requests: {self.stats['requests']}")
        total = sum(self.alert_counts.values())
        print(f"alerts logged: {total}   (repeats suppressed: {sum(self.suppressed.values())})")
        for rule, n in self.alert_counts.most_common():
            sup = f"  (+{self.suppressed[rule]} repeats)" if self.suppressed[rule] else ""
            print(f"  {rule:<24} {n}{sup}")
        if self.learning:
            print("\nLearned allow-list (paste into allowed_clients):")
            print(json.dumps(self.learned_policy(), indent=2))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Modbus/TCP unauthorized function code IDS")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("-i", "--iface", help="interface to sniff (br-modbus, lo, eth0 ...)")
    src.add_argument("--pcap", help="analyse a pcap file instead of sniffing")
    ap.add_argument("-c", "--config", default=os.path.join(here, "..", "config", "ids_policy.json"))
    ap.add_argument("--port", type=int, help="override Modbus port (e.g. 5020)")
    ap.add_argument("-l", "--log", default=os.path.join(here, "..", "logs", "alerts.jsonl"))
    ap.add_argument("--learn", action="store_true", help="print a learned allow-list at exit")
    ap.add_argument("--min-severity", default="low", choices=list(SEV_ORDER))
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--timeout", type=int, help="stop sniffing after N seconds")
    ap.add_argument("-w", "--write-pcap", help="also save captured Modbus packets to this pcap")
    a = ap.parse_args()

    with open(a.config) as f:
        policy = json.load(f)
    if a.port:
        policy["modbus_port"] = a.port
    os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    ids = ModbusIDS(policy, a.log, a.quiet, not a.no_color, a.min_severity)
    ids.learning = a.learn
    # docker stop sends SIGTERM - turn it into Ctrl+C so the summary still prints
    def on_sigterm(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, on_sigterm)
    handler = ids.handle
    if a.write_pcap:
        writer = PcapWriter(a.write_pcap, append=False, sync=True)

        def handler(pkt):
            writer.write(pkt)
            ids.handle(pkt)
    bpf = f"tcp port {policy['modbus_port']}"
    print(f"[IDS] policy={os.path.abspath(a.config)}  log={os.path.abspath(a.log)}  filter='{bpf}'")
    try:
        if a.pcap:
            for pkt in rdpcap(a.pcap):
                ids.handle(pkt)
        else:
            conf.verb = 0
            print(f"[IDS] sniffing on {a.iface or conf.iface} ... Ctrl+C to stop")
            try:
                sniff(iface=a.iface, filter=bpf, prn=handler, store=False, timeout=a.timeout)
            except Exception as e:  # no libpcap -> kernel BPF unavailable, filter in Python
                if "libpcap" not in str(e) and "filter" not in str(e):
                    raise
                print("[IDS] libpcap not found, filtering in Python (apt install libpcap0.8 to fix)")
                port = policy["modbus_port"]
                sniff(iface=a.iface, store=False, timeout=a.timeout, prn=handler,
                      lfilter=lambda p: p.haslayer(TCP) and port in (p[TCP].sport, p[TCP].dport))
    except PermissionError:
        sys.exit("Need root for live capture:  sudo $(which python3) modbus_ids.py -i <iface>")
    except KeyboardInterrupt:
        pass
    ids.summary()


if __name__ == "__main__":
    main()
