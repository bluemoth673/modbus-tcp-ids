#!/usr/bin/env python3
"""
plc_sim.py - software PLC (fallback when OpenPLC is not used).

A minimal Modbus/TCP server written with asyncio + struct (no pymodbus), so
it never breaks when a library changes its API, and so you can read exactly
how a PLC answers each function code.

It simulates a water tank. The register map is shared by the HMI, the
attacker and the IDS policy (see README.md):

Holding registers (FC03 read, FC06/FC16 write)
  HR0  tank_level        0..1200   process value (PLC writes it)
  HR1  level_setpoint    0..1000   the ONLY register the HMI may write
  HR2  pump_speed        0..100 %
  HR3  drain_valve       0..100 %
  HR10 high_level_trip   safety limit       (CRITICAL)
  HR11 max_pump_speed    safety limit       (CRITICAL)
  HR12 interlock_enable  1 = safety on      (CRITICAL)
Coils (FC01 read, FC05/FC15 write)
  C0 pump_run   C1 drain_valve_open   C2 emergency_stop (CRITICAL)

WHY simulate physics? So the attack has a visible *physical* effect:
disable the interlock + raise the trip limit and the tank overflows. That is
the whole point of cyber-physical security.
"""
import argparse
import asyncio
import logging
import struct

N = 100
hr = [0] * N
coils = [False] * N
hr[0], hr[1], hr[2], hr[3] = 400, 500, 0, 50
hr[10], hr[11], hr[12] = 900, 80, 1

ILLEGAL_FUNCTION, ILLEGAL_ADDRESS, ILLEGAL_VALUE = 1, 2, 3


def exc(fc, code):
    return bytes([fc | 0x80, code])


def handle_pdu(pdu: bytes) -> bytes:
    """Return the response PDU for one request PDU (the heart of a PLC)."""
    fc, d = pdu[0], pdu[1:]
    try:
        if fc in (0x01, 0x02):                                  # read coils / inputs
            start, cnt = struct.unpack(">HH", d[:4])
            if not 1 <= cnt <= 2000 or start + cnt > N:
                return exc(fc, ILLEGAL_ADDRESS)
            bits = coils[start:start + cnt]
            out = bytearray((cnt + 7) // 8)
            for i, b in enumerate(bits):
                out[i // 8] |= int(b) << (i % 8)
            return bytes([fc, len(out)]) + bytes(out)
        if fc in (0x03, 0x04):                                  # read registers
            start, cnt = struct.unpack(">HH", d[:4])
            if not 1 <= cnt <= 125 or start + cnt > N:
                return exc(fc, ILLEGAL_ADDRESS)
            return bytes([fc, cnt * 2]) + struct.pack(f">{cnt}H", *hr[start:start + cnt])
        if fc == 0x05:                                          # write single coil
            addr, val = struct.unpack(">HH", d[:4])
            if addr >= N:
                return exc(fc, ILLEGAL_ADDRESS)
            if val not in (0x0000, 0xFF00):
                return exc(fc, ILLEGAL_VALUE)
            coils[addr] = val == 0xFF00
            return pdu[:5]
        if fc == 0x06:                                          # write single register
            addr, val = struct.unpack(">HH", d[:4])
            if addr >= N:
                return exc(fc, ILLEGAL_ADDRESS)
            hr[addr] = val
            return pdu[:5]
        if fc == 0x0F:                                          # write multiple coils
            start, cnt, nbytes = struct.unpack(">HHB", d[:5])
            if start + cnt > N:
                return exc(fc, ILLEGAL_ADDRESS)
            for i in range(cnt):
                coils[start + i] = bool(d[5 + i // 8] >> (i % 8) & 1)
            return bytes([fc]) + d[:4]
        if fc == 0x10:                                          # write multiple registers
            start, cnt, nbytes = struct.unpack(">HHB", d[:5])
            if start + cnt > N or nbytes != cnt * 2:
                return exc(fc, ILLEGAL_ADDRESS)
            hr[start:start + cnt] = struct.unpack(f">{cnt}H", d[5:5 + nbytes])
            return bytes([fc]) + d[:4]
        if fc == 0x08:                                          # diagnostics
            sub = struct.unpack(">H", d[:2])[0]
            if sub == 0x0000:
                return pdu                                      # echo
            return exc(fc, ILLEGAL_FUNCTION)                    # we refuse listen-only etc.
        if fc == 0x11:                                          # report server id
            ident = b"SIM-PLC-TANK"
            return bytes([fc, len(ident) + 1]) + ident + b"\xff"
        if fc == 0x2B and d[:1] == b"\x0e":                     # read device identification
            objs = [b"LabVendor", b"TANK-PLC", b"v1.0"]
            body = bytes([0x0E, 0x01, 0x01, 0x00, 0x00, len(objs)])
            for i, o in enumerate(objs):
                body += bytes([i, len(o)]) + o
            return bytes([fc]) + body
    except (struct.error, IndexError):
        return exc(fc, ILLEGAL_VALUE)
    return exc(fc, ILLEGAL_FUNCTION)                            # everything else


async def client_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    logging.info("connection from %s:%d", *peer[:2])
    try:
        while True:
            mbap = await reader.readexactly(7)
            tid, pid, length, uid = struct.unpack(">HHHB", mbap)
            # A real stack drops the connection on a broken header - so do we
            if pid != 0 or not 2 <= length <= 254:
                logging.warning("bad MBAP from %s (pid=%d len=%d) -> closing", peer[0], pid, length)
                break
            pdu = await asyncio.wait_for(reader.readexactly(length - 1), timeout=3)
            resp = handle_pdu(pdu)
            writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, uid) + resp)
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()


async def process_loop(verbose: bool):
    """Tiny tank model, executed every 0.5 s like a PLC scan cycle."""
    last = None
    while True:
        level, setpoint, _, valve = hr[0:4]
        trip, max_speed, interlock = hr[10:13]
        estop = coils[2]
        pump_on = level < setpoint and not estop
        if interlock and level >= trip:                         # safety interlock
            pump_on = False
        speed = min(max_speed, 100) if pump_on else 0
        level = int(max(0, min(1200, level + speed * 0.5 - valve * 0.2)))
        hr[0], hr[2] = level, speed
        coils[0] = pump_on
        state = ("OVERFLOW!" if level > 1000 else
                 "E-STOP" if estop else
                 "TRIPPED" if interlock and level >= trip else "normal")
        snapshot = (state, setpoint, trip, max_speed, interlock, estop)
        if verbose or snapshot != last:
            logging.info("level=%4d setpoint=%4d pump=%3d%% trip=%5d interlock=%d estop=%d state=%s",
                         level, setpoint, speed, trip, interlock, int(estop), state)
            last = snapshot
        await asyncio.sleep(0.5)


async def main():
    ap = argparse.ArgumentParser(description="Modbus/TCP water-tank PLC simulator")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    ap.add_argument("-v", "--verbose", action="store_true", help="log every scan cycle")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [PLC] %(message)s")
    server = await asyncio.start_server(client_conn, a.host, a.port)
    logging.info("PLC simulator listening on %s:%d", a.host, a.port)
    asyncio.create_task(process_loop(a.verbose))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
