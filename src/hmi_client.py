#!/usr/bin/env python3
"""
hmi_client.py - the LEGITIMATE operator station.

It only ever does two things, which is what makes a whitelist IDS possible:
  * FC03  read HR0..HR3 every second (polling the process)
  * FC06  write HR1 (level setpoint) every N polls (operator adjusts setpoint)

WHY this matters: ICS traffic is boringly repetitive. The same client asks
the same PLC the same question every cycle. Anything outside that pattern
(new FC, new source, new register) is suspicious - far easier to detect than
in IT networks.
"""
import argparse
import logging
import random
import time

from pymodbus.client import ModbusTcpClient


def call(fn, *args, unit=1, **kw):
    """pymodbus renamed slave= to device_id= in 3.10 - support both."""
    try:
        return fn(*args, device_id=unit, **kw)
    except TypeError:
        return fn(*args, slave=unit, **kw)


def main():
    ap = argparse.ArgumentParser(description="Legitimate HMI polling client")
    ap.add_argument("--host", default="127.0.0.1", help="PLC address")
    ap.add_argument("--port", type=int, default=502)
    ap.add_argument("--src", default=None, help="source IP to bind (e.g. 127.0.0.20 for local lab)")
    ap.add_argument("--unit", type=int, default=1)
    ap.add_argument("--interval", type=float, default=1.0, help="poll period (s)")
    ap.add_argument("--write-every", type=int, default=10, help="FC06 setpoint write every N polls")
    ap.add_argument("--count", type=int, default=0, help="stop after N polls (0 = forever)")
    ap.add_argument("--setpoint-reg", type=int, default=1)
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [HMI] %(message)s")

    src = (a.src, 0) if a.src else None
    client = ModbusTcpClient(a.host, port=a.port, source_address=src, timeout=2)
    n = 0
    while a.count == 0 or n < a.count:
        if not client.connected and not client.connect():
            logging.warning("PLC %s:%d unreachable, retrying...", a.host, a.port)
            time.sleep(2)
            continue
        n += 1
        rr = call(client.read_holding_registers, 0, count=4, unit=a.unit)          # FC03
        if rr.isError():
            logging.error("FC03 error: %s", rr)
        else:
            lvl, sp, pump, valve = rr.registers
            logging.info("FC03 poll #%d  level=%d setpoint=%d pump=%d%% valve=%d%%", n, lvl, sp, pump, valve)
        if a.write_every and n % a.write_every == 0:
            new_sp = random.choice([450, 500, 550, 600])
            wr = call(client.write_register, a.setpoint_reg, new_sp, unit=a.unit)  # FC06
            logging.info("FC06 setpoint -> %d (%s)", new_sp, "ERR" if wr.isError() else "ok")
        time.sleep(a.interval)
    client.close()


if __name__ == "__main__":
    main()
