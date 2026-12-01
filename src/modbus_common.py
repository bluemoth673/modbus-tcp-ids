r"""
modbus_common.py - shared Modbus/TCP knowledge used by the IDS and the attacker.

WHY a hand-written parser instead of scapy.contrib.modbus?
  - Scapy's Modbus layer only auto-dissects port 502 and silently "fixes"
    some broken fields. An IDS must see the *raw* bytes, including broken ones,
    because malformed frames are themselves an attack signal.
  - Doing it by hand also shows exactly what an MBAP header is.

Modbus/TCP ADU layout (all fields big-endian):

   0      2      4      6     7     8 ...
   +------+------+------+-----+-----+---------------+
   | TID  | PID  | LEN  | UID | FC  | data ...      |
   +------+------+------+-----+-----+---------------+
   \________ MBAP header (7 bytes) _/\___ PDU ______/

   TID  transaction id  - client picks it, server echoes it
   PID  protocol id     - MUST be 0 for Modbus
   LEN  length          - number of bytes that FOLLOW: UID + PDU
   UID  unit id         - slave/device address (gateway routing)
   FC   function code   - what to do. FC | 0x80 in a reply = exception
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MBAP_LEN = 7          # TID(2) + PID(2) + LEN(2) + UID(1)
MAX_ADU = 260         # spec max: 7-byte MBAP + 253-byte PDU
MAX_LEN_FIELD = 254   # UID(1) + PDU(253)

# Function code -> (name, category).  Category drives default severity.
FUNCTION_CODES: dict[int, tuple[str, str]] = {
    0x01: ("Read Coils", "read"),
    0x02: ("Read Discrete Inputs", "read"),
    0x03: ("Read Holding Registers", "read"),
    0x04: ("Read Input Registers", "read"),
    0x05: ("Write Single Coil", "write"),
    0x06: ("Write Single Register", "write"),
    0x07: ("Read Exception Status", "diagnostic"),
    0x08: ("Diagnostics", "diagnostic"),
    0x0B: ("Get Comm Event Counter", "diagnostic"),
    0x0C: ("Get Comm Event Log", "diagnostic"),
    0x0F: ("Write Multiple Coils", "write"),
    0x10: ("Write Multiple Registers", "write"),
    0x11: ("Report Server ID", "recon"),
    0x14: ("Read File Record", "file"),
    0x15: ("Write File Record", "file"),
    0x16: ("Mask Write Register", "write"),
    0x17: ("Read/Write Multiple Registers", "write"),
    0x18: ("Read FIFO Queue", "read"),
    0x2B: ("Encapsulated Interface / Read Device ID", "recon"),
    0x41: ("OpenPLC debug: info", "vendor"),          # OpenPLC-specific!
    0x42: ("OpenPLC debug: set/force variable", "vendor"),
    0x43: ("OpenPLC debug: get trace", "vendor"),
    0x44: ("OpenPLC debug: get trace list", "vendor"),
    0x45: ("OpenPLC debug: get program MD5", "vendor"),
    0x5A: ("Vendor-specific 90 (Schneider UMAS)", "vendor"),
    0x5B: ("Vendor-specific 91", "vendor"),
    0x64: ("Vendor-specific 100", "vendor"),
    0x7D: ("Vendor-specific 125 (Schneider firmware)", "vendor"),
}

CATEGORY_SEVERITY = {
    "read": "medium",        # reading is recon if the source isn't allowed
    "write": "high",
    "diagnostic": "high",    # FC08 sub 04 = Force Listen Only => DoS
    "recon": "medium",
    "file": "high",
    "vendor": "critical",    # UMAS etc. can stop the PLC / upload logic
    "unknown": "high",
}

DIAG_SUBFUNCTIONS = {
    0x0000: "Return Query Data (echo)",
    0x0001: "Restart Communications Option",
    0x0004: "Force Listen Only Mode (DoS!)",
    0x000A: "Clear Counters and Diagnostic Register",
}

EXCEPTION_CODES = {
    1: "Illegal Function", 2: "Illegal Data Address", 3: "Illegal Data Value",
    4: "Server Device Failure", 5: "Acknowledge", 6: "Server Device Busy",
    8: "Memory Parity Error", 10: "Gateway Path Unavailable",
    11: "Gateway Target Failed to Respond",
}

WRITE_FCS = {0x05, 0x06, 0x0F, 0x10, 0x16, 0x17}


def fc_name(fc: int) -> str:
    base = fc & 0x7F
    name = FUNCTION_CODES.get(base, (f"Unknown FC {base}", "unknown"))[0]
    return f"EXCEPTION({name})" if fc & 0x80 else name


def fc_category(fc: int) -> str:
    return FUNCTION_CODES.get(fc & 0x7F, ("", "unknown"))[1]


@dataclass
class ModbusADU:
    tid: int
    pid: int
    length: int
    uid: int
    fc: int | None
    pdu: bytes                    # FC + data
    raw: bytes
    problems: list[str] = field(default_factory=list)

    @property
    def data(self) -> bytes:
        return self.pdu[1:]

    # ---- decode the target address range of read/write requests ----------
    def target_range(self) -> tuple[int, int] | None:
        """Return (start, count) of the register/coil range a request touches."""
        d = self.data
        try:
            if self.fc in (0x01, 0x02, 0x03, 0x04, 0x0F, 0x10):
                start, count = struct.unpack(">HH", d[:4])
                return start, count
            if self.fc in (0x05, 0x06, 0x16):
                (start,) = struct.unpack(">H", d[:2])
                return start, 1
            if self.fc == 0x17:  # read/write multiple: write part starts at byte 4
                wstart, wcount = struct.unpack(">HH", d[4:8])
                return wstart, wcount
        except struct.error:
            return None
        return None

    def write_values(self) -> list[int]:
        d = self.data
        try:
            if self.fc == 0x06:
                return [struct.unpack(">H", d[2:4])[0]]
            if self.fc == 0x05:
                return [struct.unpack(">H", d[2:4])[0]]
            if self.fc == 0x10:
                n = d[4]
                return list(struct.unpack(f">{n // 2}H", d[5:5 + n]))
        except (struct.error, IndexError):
            pass
        return []


def split_adus(payload: bytes) -> list[ModbusADU]:
    """
    Split one TCP payload into Modbus ADUs and validate each MBAP header.

    One TCP segment can carry several ADUs (pipelining) or a broken one.
    We trust the LEN field to find the next frame, which is exactly what a
    real PLC does - so a lying LEN field is worth flagging.
    """
    adus: list[ModbusADU] = []
    off = 0
    while off < len(payload):
        chunk = payload[off:]
        if len(chunk) < MBAP_LEN + 1:
            adus.append(ModbusADU(-1, -1, -1, -1, None, b"", chunk,
                                  [f"truncated frame: {len(chunk)} bytes < 8 (MBAP+FC)"]))
            break
        tid, pid, length, uid = struct.unpack(">HHHB", chunk[:MBAP_LEN])
        problems = []
        if pid != 0:
            problems.append(f"protocol id = {pid} (must be 0)")
        if length < 2:
            problems.append(f"length field = {length} (< 2, no room for FC)")
        if length > MAX_LEN_FIELD:
            problems.append(f"length field = {length} (> {MAX_LEN_FIELD} spec max)")
        available = len(chunk) - 6          # bytes after the LEN field
        if length > available:
            problems.append(f"length field says {length} bytes follow, only {available} present")
        frame_len = 6 + max(length, 2)
        frame = chunk[:frame_len]
        pdu = frame[MBAP_LEN:]
        fc = pdu[0] if pdu else None
        adus.append(ModbusADU(tid, pid, length, uid, fc, pdu, frame, problems))
        if length > available or length < 2:
            break  # can't trust LEN to locate the next frame - stop parsing
        off += frame_len
    return adus


def build_adu(fc: int, data: bytes = b"", tid: int = 1, uid: int = 1,
              pid: int = 0, length: int | None = None) -> bytes:
    """Build a Modbus/TCP frame. pid/length can be forced to craft malformed frames."""
    pdu = bytes([fc]) + data
    if length is None:
        length = len(pdu) + 1
    return struct.pack(">HHHB", tid, pid, length, uid) + pdu
