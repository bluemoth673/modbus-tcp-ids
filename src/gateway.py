#!/usr/bin/env python3
"""
gateway.py - Inline Modbus/TCP enforcement gateway.

Traffic flow:  Client → Gateway (--listen) → PLC (--plc-host:--plc-port)

Each Modbus write request is evaluated against the IDS policy BEFORE being
forwarded.  Allowed requests pass through transparently.  Prohibited requests
get a Modbus ILLEGAL_FUNCTION exception response and are logged to
logs/blocked_events.jsonl for the AI agent to read.

The agent writes suspension decisions to logs/suspensions.json; the gateway
re-reads that file on every write request so active suspensions are enforced
within one poll cycle (no restart required).

Usage (local lab, PLC on 5020):
  python src/gateway.py --listen 5021 --plc-host 127.0.0.1 --plc-port 5020
  # Then point HMI and attacker at port 5021 instead of 5020.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import struct
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from modbus_common import (WRITE_FCS, fc_category, fc_name,  # noqa: E402
                           split_adus, CATEGORY_SEVERITY)

LOG = logging.getLogger("GW")

MITRE = {
    "SUSPENDED":           "agent-enforced suspension",
    "UNAUTHORIZED_SOURCE": "T0886 Remote Services",
    "UNAUTHORIZED_FC":     "T0855 Unauthorized Command Message",
    "PROTECTED_WRITE":     "T0836 Modify Parameter",
    "WRITE_OUTSIDE_ALLOWED": "T0836 Modify Parameter",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _overlaps(start: int, count: int, ranges: list) -> bool:
    end = start + max(count, 1) - 1
    return any(start <= hi and end >= lo for lo, hi in ranges)


def _inside(start: int, count: int, ranges: list) -> bool:
    end = start + max(count, 1) - 1
    return any(lo <= start and end <= hi for lo, hi in ranges)


class Gateway:
    def __init__(self, policy: dict, plc_host: str, plc_port: int, log_dir: Path):
        self.policy = policy
        self.plc_host = plc_host
        self.plc_port = plc_port
        self.log_dir = log_dir
        self.blocked_log = log_dir / "blocked_events.jsonl"
        self.suspensions_file = log_dir / "suspensions.json"
        self._suspensions: dict = {}
        self._suspensions_mtime: float = 0.0

    # ---------------------------------------------------------------- suspensions
    def _reload_suspensions(self):
        try:
            mtime = self.suspensions_file.stat().st_mtime
            if mtime != self._suspensions_mtime:
                self._suspensions = json.loads(self.suspensions_file.read_text())
                self._suspensions_mtime = mtime
        except (FileNotFoundError, json.JSONDecodeError):
            self._suspensions = {}

    def _is_suspended(self, src_ip: str) -> bool:
        self._reload_suspensions()
        entry = self._suspensions.get(src_ip)
        if not entry:
            return False
        try:
            until = datetime.fromisoformat(entry["suspended_until"])
            return datetime.now(timezone.utc) < until
        except (KeyError, ValueError):
            return False

    # ---------------------------------------------------------------- rule evaluation
    def evaluate(self, src_ip: str, adu) -> tuple[bool, str, str]:
        """
        Returns (allow, rule, detail).
        Reads are never blocked (non-destructive); only writes are enforced.
        """
        fc = adu.fc
        if fc not in WRITE_FCS:
            return True, "", ""

        client = self.policy["allowed_clients"].get(src_ip)

        # Agent-requested suspension
        if self._is_suspended(src_ip):
            return False, "SUSPENDED", f"{src_ip} write-suspended by AI agent"

        # Unknown source trying to write
        if client is None:
            return False, "UNAUTHORIZED_SOURCE", f"{src_ip} is not an approved Modbus master"

        # FC not on this client's whitelist
        if fc not in client["allowed_fcs"]:
            return False, "UNAUTHORIZED_FC", f"{fc_name(fc)} not whitelisted for {client['name']}"

        # Protected register / coil write
        rng = adu.target_range()
        if rng:
            start, count = rng
            is_coil = fc in (0x05, 0x0F)
            crit = self.policy["critical_coils"] if is_coil else self.policy["critical_registers"]
            kind = "coil" if is_coil else "HR"
            if _overlaps(start, count, crit):
                return False, "PROTECTED_WRITE", f"write to safety-critical {kind}{start}"
            # Write outside allowed address range
            allowed = client["write_coils"] if is_coil else client["write_registers"]
            if allowed and not _inside(start, count, allowed):
                return (False, "WRITE_OUTSIDE_ALLOWED",
                        f"{kind}{start} outside {client['name']} allowed range {allowed}")

        return True, "", ""

    # ---------------------------------------------------------------- logging
    def _log_blocked(self, src_ip, src_port, dst_ip, dst_port, adu, rule, detail) -> str:
        event_id = "GW-" + uuid.uuid4().hex[:8].upper()
        client = self.policy["allowed_clients"].get(src_ip, {})
        rec = {
            "event_id":    event_id,
            "timestamp":   _now(),
            "disposition": "BLOCKED",
            "rule":        rule,
            "severity":    CATEGORY_SEVERITY.get(fc_category(adu.fc), "high"),
            "src_ip":      src_ip,  "src_port": src_port,
            "dst_ip":      dst_ip,  "dst_port": dst_port,
            "client_name": client.get("name", "UNKNOWN"),
            "function_code":  adu.fc,
            "function_name":  fc_name(adu.fc) if adu.fc is not None else None,
            "detail":      detail,
            "mitre_ics":   MITRE.get(rule, ""),
        }
        with open(self.blocked_log, "a", buffering=1) as f:
            f.write(json.dumps(rec) + "\n")
        LOG.warning("BLOCKED  %-24s  %s:%d → %s  FC%s  %s",
                    rule, src_ip, src_port, dst_ip, adu.fc, detail)
        return event_id

    # ---------------------------------------------------------------- connection handler
    async def handle_client(self,
                            reader: asyncio.StreamReader,
                            writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        src_ip, src_port = peer[0], peer[1]
        LOG.info("connect  %s:%d", src_ip, src_port)
        try:
            plc_r, plc_w = await asyncio.open_connection(self.plc_host, self.plc_port)
        except OSError as e:
            LOG.error("cannot reach PLC %s:%d: %s", self.plc_host, self.plc_port, e)
            writer.close()
            return
        try:
            while True:
                # Read MBAP header (7 bytes)
                try:
                    mbap = await asyncio.wait_for(reader.readexactly(7), timeout=30)
                except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                    break
                _tid, _pid, length, _uid = struct.unpack(">HHHB", mbap)
                if length < 1:
                    break
                try:
                    rest = await asyncio.wait_for(reader.readexactly(length - 1), timeout=5)
                except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                    break
                frame = mbap + rest
                # Evaluate each ADU in the frame
                blocked = False
                for adu in split_adus(frame):
                    if adu.problems:
                        continue   # malformed — pass to PLC, IDS will catch it
                    allow, rule, detail = self.evaluate(src_ip, adu)
                    if not allow:
                        self._log_blocked(src_ip, src_port,
                                          self.plc_host, self.plc_port,
                                          adu, rule, detail)
                        # Send Modbus exception 0x01 (ILLEGAL FUNCTION) back to client
                        exc_pdu = bytes([adu.fc | 0x80, 0x01])
                        exc_resp = struct.pack(">HHHB", adu.tid, 0,
                                              len(exc_pdu) + 1, adu.uid) + exc_pdu
                        writer.write(exc_resp)
                        blocked = True
                if not blocked:
                    # Forward original frame to PLC and relay the reply
                    plc_w.write(frame)
                    await plc_w.drain()
                    try:
                        reply = await asyncio.wait_for(plc_r.read(260), timeout=3)
                        if reply:
                            writer.write(reply)
                    except asyncio.TimeoutError:
                        pass
                try:
                    await writer.drain()
                except ConnectionError:
                    break
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            plc_w.close()
            LOG.info("disconnect %s:%d", src_ip, src_port)


# -------------------------------------------------------------------- entry point
async def _run(args):
    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    with open(args.config) as f:
        policy = json.load(f)
    gw = Gateway(policy, args.plc_host, args.plc_port, log_dir)
    server = await asyncio.start_server(gw.handle_client, args.host, args.listen)
    LOG.info("Gateway  %s:%d  →  PLC %s:%d", args.host, args.listen, args.plc_host, args.plc_port)
    async with server:
        await server.serve_forever()


def main():
    here = Path(__file__).parent
    ap = argparse.ArgumentParser(description="Modbus/TCP inline enforcement gateway")
    ap.add_argument("--host",      default="0.0.0.0",   help="bind address")
    ap.add_argument("--listen",    type=int, default=5021, help="port to accept clients on")
    ap.add_argument("--plc-host",  default="127.0.0.1")
    ap.add_argument("--plc-port",  type=int, default=5020)
    ap.add_argument("-c", "--config",
                    default=str(here / ".." / "config" / "ids_policy.json"))
    ap.add_argument("--log-dir",   default=str(here / ".." / "logs"))
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [GW] %(message)s")
    try:
        asyncio.run(_run(a))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
