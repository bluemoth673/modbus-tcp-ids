# EXP.md: Project 6 explained

**Modbus/TCP Unauthorized Function Code Detection.** A real-time IDS in Python and Scapy that parses Modbus/TCP traffic and raises alerts when dangerous, administrative or unauthorized requests reach a PLC.

This document explains the whole project for the assessment: the background theory, the architecture, every file and its key code, how each detection works, the results, the limitations, and the questions you are likely to be asked. For commands, see [RUN.md](RUN.md).

---

## Contents

1. [The project in 60 seconds](#1-the-project-in-60-seconds)
2. [Background: ICS, PLCs and Modbus](#2-background-ics-plcs-and-modbus)
3. [Threat model and detection strategy](#3-threat-model-and-detection-strategy)
4. [Architecture](#4-architecture)
5. [Code walkthrough, file by file](#5-code-walkthrough-file-by-file)
6. [What each attack triggers](#6-what-each-attack-triggers)
7. [Results and evidence](#7-results-and-evidence)
8. [How the project meets the course brief](#8-how-the-project-meets-the-course-brief)
9. [Design decisions and why](#9-design-decisions-and-why)
10. [Limitations and future work](#10-limitations-and-future-work)
11. [Lessons learned](#11-lessons-learned)
12. [Likely assessment questions (with answers)](#12-likely-assessment-questions-with-answers)
13. [5-minute live demo script](#13-5-minute-live-demo-script)
14. [Glossary](#14-glossary)

---

## 1. The project in 60 seconds

- **Problem:** Modbus/TCP, the most common industrial protocol, has **no authentication, no encryption and no integrity checks**. Anyone who can reach TCP port 502 can read or write a PLC's memory, and so change the physical process.
- **Solution:** a passive IDS that sniffs every Modbus packet, **parses the MBAP header and the function code by hand**, and compares each request with an **allow-list policy**: who may talk to the PLC, which function codes each client may use, and which addresses each client may write. Anything outside the policy raises an alert, written as JSON and tagged with severity and a MITRE ATT&CK for ICS "Industrial Control System" technique.
- **Lab:** everything is software (the brief forbids hardware). There is a simulated water-tank PLC (Python, or the real OpenPLC runtime in Docker), a legitimate HMI that polls with FC03 and writes with FC06, an attacker with 14 scenarios, the IDS, and a web control room GUI.
- **Physical impact:** the attacker can disable the safety interlock and make the tank **overflow**. The IDS flags this as `PROTECTED_WRITE` (critical) the moment the first packet is sent.

---

## 2. Background: ICS, PLCs and Modbus

### 2.1 The players

| Term | Meaning | In this lab |
|---|---|---|
| **PLC** (Programmable Logic Controller) | Industrial computer that reads sensors and drives actuators in a fast scan loop | `plc_sim.py` or OpenPLC running `tank.st` |
| **HMI** (Human-Machine Interface) | The operator's screen. It polls the PLC and sends setpoints | `hmi_client.py` |
| **EWS** (Engineering Workstation) | Programs the PLC, so it legitimately uses more function codes | In the policy as `172.28.0.30` (Docker) |
| **SCADA/ICS** | The whole supervisory control system | The lab as a whole |
| **OT network** | The network these devices share (Purdue levels 0-2) | Docker bridge `br-modbus`, or loopback |

### 2.2 Modbus/TCP

Modbus dates from 1979 (Modicon, serial lines). Modbus/TCP wraps the same messages in TCP on **port 502**. It is a request/response protocol: the **client (master)** asks and the **server (slave, the PLC)** answers.

**PLC data model** (each table is addressed 0-65535):

| Table | Size | Access | Read FC | Write FC |
|---|---|---|---|---|
| Coils | 1 bit | read/write | 01 | 05 (single), 15 (multiple) |
| Discrete inputs | 1 bit | read-only | 02 | none |
| Input registers | 16 bit | read-only | 04 | none |
| **Holding registers** | 16 bit | read/write | **03** | **06** (single), **16** (multiple) |

### 2.3 The frame: MBAP header + PDU

Every Modbus/TCP message is an **ADU** (Application Data Unit) = a 7-byte **MBAP** header + the **PDU** (function code + data). All fields are big-endian.

```
 byte:  0    1    2    3    4    5    6    7    8 ...
      +---------+---------+---------+----+----+------------------+
      |   TID   |   PID   |   LEN   |UID | FC | data ...         |
      +---------+---------+---------+----+----+------------------+
      \______________ MBAP (7 bytes) ______/\_______ PDU ________/

 TID  Transaction ID  client picks it, the server echoes it back (matches replies to requests)
 PID  Protocol ID     MUST be 0 for Modbus. Anything else is malformed
 LEN  Length          number of bytes that FOLLOW this field = UID + PDU  (2..254)
 UID  Unit ID         slave address, used by serial gateways (0, 1 or 255 on TCP)
 FC   Function code   what to do. In a reply, FC | 0x80 means "exception"
```

**Worked example**, the attacker's "disable safety" write, taken from a real alert:

```
11 67 | 00 00 | 00 0d | 01 | 10 | 00 0a  00 03  06  ff ff  00 64  00 00
 TID     PID     LEN    UID  FC   start  count bytes  65535  100    0
                 =13         =16  =HR10  =3 regs      trip   speed  interlock
```

Read it as: "Write Multiple Registers (FC16) starting at HR10, 3 registers, 6 bytes: 65535, 100, 0". That sets the trip limit to its maximum, the pump speed to 100% and the interlock to off.

**Exception reply:** if the PLC rejects a request, it answers with `FC | 0x80` plus one exception code (1 Illegal Function, 2 Illegal Data Address, 3 Illegal Data Value ...). For example, UMAS FC 0x5A comes back as `0xDA 01`.

### 2.4 Why Modbus is dangerous

| Weakness | Consequence |
|---|---|
| No authentication | The PLC obeys any IP that can open a TCP connection |
| No authorization | No notion of "the HMI may only write HR1". Every client can write everything |
| No encryption | Process values and commands are readable on the wire |
| No integrity or replay protection | A man in the middle can change values, and captured writes can be replayed |
| Vendor-specific FCs | Schneider **UMAS (FC 90)** can stop the PLC or upload and download logic. OpenPLC adds debug FCs 0x41-0x45 that can force variables |
| Diagnostics | **FC08 sub-function 0x0004 (Force Listen Only)** silences a PLC until it is power-cycled: denial of service in one packet |

Real-world attacks that abused this class of protocol: **Stuxnet** (Siemens S7 protocol), **Industroyer/CrashOverride** (IEC-104, IEC-61850), **TRITON** (Triconex safety system), **FrostyGoop** (2024, Modbus/TCP used to cut heating in Lviv).

Because the protocol cannot protect itself, **network monitoring (an IDS) is the main compensating control**. This is IEC 62443 FR6, "Timely response to events".

---

## 3. Threat model and detection strategy

**Attacker:** has a foothold on the OT network (for example a compromised laptop or a remote-access path) and speaks raw Modbus. **Insider / compromised HMI:** uses a legitimate source but sends requests the HMI should never send.

**Strategy: allow-list (default deny), not signatures.**
ICS traffic is small, repetitive and predictable. The HMI asks the same PLC the same question every second. So instead of trying to list every bad thing, we list the few good things and alert on everything else:

1. **Who** may talk to the PLC? (source IP allow-list)
2. **What** may each client do? (function-code allow-list per client)
3. **Where** may each client write? (address ranges per client, plus globally protected safety registers)
4. **Is the frame well formed?** (MBAP validation)
5. **How much?** (rate limit / flood detection)

This catches **unknown (zero-day) attacks**, because anything new is outside the allow-list. A signature IDS would miss them. The cost is that the policy must be maintained. That is why the IDS has a `--learn` mode that builds a first draft of the policy from captured traffic.

---

## 4. Architecture

### 4.1 Local lab (loopback, used by the GUI and the demo script)

```
          127.0.0.0/8 on interface "lo" (Linux routes the whole /8 to loopback)

  +----------------------+   FC03 poll, FC06 setpoint    +-----------------------+
  | HMI       127.0.0.20 | ----------------------------> |  PLC simulator        |
  +----------------------+                               |  127.0.0.1 : 5020     |
  +----------------------+   FC01/FC03 read-only         |  water-tank model     |
  | GUI mon.  127.0.0.30 | ----------------------------> |  (0.5 s scan cycle)   |
  +----------------------+                               +-----------------------+
  +----------------------+   14 attack scenarios                    ^
  | Attacker  127.0.0.66 | -----------------------------------------+
  +----------------------+
            all of the above crosses "lo"
                     |
          +----------v-----------+      logs/alerts.jsonl  (JSON lines)
          | IDS (root, Scapy)    | ---> logs/*.pcap        (evidence)
          | sniff lo, port 5020  | ---> console / GUI
          +----------------------+
```

**Why each role binds its own 127.0.0.x address:** the IDS source-IP policy needs different source addresses. On Linux, every address in 127.0.0.0/8 is local, so a client can `bind()` to 127.0.0.66 and the PLC sees that as the peer address. **Why port 5020:** ports below 1024 need root, and we only want the IDS to run as root.

### 4.2 Docker lab (closest to the course brief)

```
                 172.28.0.0/24   Docker bridge "br-modbus"
 +-----------+     +------------------------+     +-------------+
 | HMI .20   |---->| OpenPLC v3 .10 :502    |<----| Attacker .66|
 +-----------+     | (or plc-sim .10)       |     +-------------+
                   +------------------------+
                             |  every frame crosses the bridge
                 +-----------v------------+
                 | IDS (network_mode:host,|
                 | cap NET_RAW/NET_ADMIN) |  sniffs br-modbus
                 +------------------------+
```

The IDS container uses `network_mode: host` so it can see the host's `br-modbus` interface, which carries every packet between the containers, like a SPAN/mirror port on a real switch.

### 4.3 The register map (the contract shared by all components)

| Address | Name | Default | Who may write | Meaning |
|---|---|---|---|---|
| HR0 | tank_level | 400 | PLC only | Process value 0-1200 (above 1000 = overflow) |
| HR1 | level_setpoint | 500 | **HMI (FC06)** | The only register the HMI may write |
| HR2 | pump_speed | 0 | PLC only | % |
| HR3 | drain_valve | 50 | PLC only | % |
| HR10 | high_level_trip | 900 | **nobody: critical** | Safety limit |
| HR11 | max_pump_speed | 80 | **nobody: critical** | Safety limit |
| HR12 | interlock_enable | 1 | **nobody: critical** | 1 = safety interlock on |
| C0 | pump_run | - | PLC only | Pump is on |
| C1 | drain_valve_open | - | PLC only | |
| C2 | emergency_stop | off | **nobody: critical** | E-stop |

### 4.4 The physical process

Every 0.5 s (one PLC scan), the controller does this:

```
pump_on = level < setpoint AND NOT estop                 # bang-bang level control
if interlock AND level >= trip:  pump_on = False         # SAFETY INTERLOCK
speed   = min(max_speed, 100) if pump_on else 0
level  += speed * 0.5  -  valve * 0.2                    # fill minus drain
```

- **Normal:** the level oscillates around the setpoint (about 500). The interlock would stop the pump at 900 even if the setpoint were set too high.
- **Attack:** set trip = 65535, max_speed = 100, interlock = 0, setpoint = 1100. The pump runs flat out (+40 per scan, about 80 per second), nothing stops it, and the level goes past 1000: **OVERFLOW**. The `overflow` scenario keeps rewriting these values every 0.5 s so the HMI cannot undo them.

This is the cyber-physical point: **a few bytes on the network produce a physical consequence**.

---

## 5. Code walkthrough, file by file

```
Project6_Modbus_IDS/
├── src/
│   ├── modbus_common.py   shared Modbus knowledge: FC table, MBAP parser, frame builder
│   ├── modbus_ids.py      THE IDS: sniffer + 10 detection rules + JSON logging
│   ├── plc_sim.py         software PLC (asyncio Modbus server + tank physics)
│   ├── hmi_client.py      legitimate HMI (pymodbus): FC03 polls, FC06 writes
│   └── attacker.py        14 attack scenarios with raw sockets
├── config/ids_policy.json the allow-list policy
├── gui/server.py          web control room backend (standard library only)
├── gui/static/index.html  web control room frontend (vanilla JS + SVG, no CDN)
├── openplc/tank.st        the same tank program in IEC 61131-3 Structured Text
├── openplc/deploy_program.py  uploads, compiles and starts tank.st on OpenPLC
├── docker-compose.yml     Docker lab (OpenPLC or sim profile)
├── docker/Dockerfile      one image for all Python roles
├── scripts/demo_local.sh  one-shot local demo
├── scripts/gui.sh         GUI launcher
└── tests/test_ids.py      12 offline unit tests
```

### 5.1 `src/modbus_common.py`: the Modbus knowledge base

**Function-code table.** Every known FC is mapped to a name and a **category**, and the category drives the default severity:

```python
FUNCTION_CODES = {
    0x01: ("Read Coils", "read"),          0x05: ("Write Single Coil", "write"),
    0x03: ("Read Holding Registers", "read"), 0x06: ("Write Single Register", "write"),
    0x08: ("Diagnostics", "diagnostic"),    0x10: ("Write Multiple Registers", "write"),
    0x11: ("Report Server ID", "recon"),    0x2B: ("Encapsulated Interface / Read Device ID", "recon"),
    0x41: ("OpenPLC debug: info", "vendor"), 0x5A: ("Vendor-specific 90 (Schneider UMAS)", "vendor"),
    ...
}
CATEGORY_SEVERITY = {"read": "medium", "write": "high", "diagnostic": "high",
                     "recon": "medium", "file": "high", "vendor": "critical", "unknown": "high"}
```

**`split_adus(payload)`: the MBAP parser.** This is the heart of "inspect MBAP headers" (course step 3). One TCP segment can hold **several** ADUs (pipelining) or a **broken** one, so the parser loops and validates every header:

```python
tid, pid, length, uid = struct.unpack(">HHHB", chunk[:7])   # big-endian: 2+2+2+1 bytes
if pid != 0:          problems.append("protocol id = ... (must be 0)")
if length < 2:        problems.append("length field = ... (< 2, no room for FC)")
if length > 254:      problems.append("... > 254 spec max")
if length > available: problems.append("length field says N bytes follow, only M present")
...
if length > available or length < 2:
    break            # can't trust LEN to find the next frame - stop parsing
off += 6 + length    # LEN counts the bytes after itself, so the next ADU starts here
```

Why it is hand-written instead of using `scapy.contrib.modbus`: Scapy's Modbus layer only dissects port 502 and quietly "repairs" broken fields. An IDS must see the **raw** bytes, because a malformed frame is itself an attack signal.

**`ModbusADU.target_range()`** decodes which addresses a request touches: `(start, count)` from bytes 0-3 for FC 1/2/3/4/15/16, `(addr, 1)` for FC 5/6/22, and the write half of FC23. **`write_values()`** extracts the values for FC 5, 6 and 16, so alerts can say `values=[65535, 100, 0]`.

**`build_adu(fc, data, pid=0, length=None)`** builds frames. `pid` and `length` can be forced to wrong values, which the attacker uses to craft malformed frames.

### 5.2 `src/modbus_ids.py`: the IDS

**Pipeline:**

```
sniff(iface, filter="tcp port 5020")      # BPF filter compiled by libpcap: runs in the kernel
      │
      ▼
handle(pkt)        IP+TCP+payload only; drop duplicates (lo shows every packet twice,
      │            and TCP retransmissions) using (src, sport, dst, dport, seq, len)
      ├── dport == modbus port ──► inspect_request()   (client → PLC)
      └── sport == modbus port ──► inspect_response()  (PLC → client)
```

**`inspect_request()` runs the rules on each ADU, in order:**

```python
self.check_flood(*args)                               # R9 per-source sliding window
for adu in split_adus(payload):
    if adu.problems:                                  # R1 malformed: report and stop,
        self.alert("MALFORMED_MBAP", "high", ...)     #    the rest is untrustworthy
        continue
    if adu.uid not in self.p["allowed_unit_ids"]:     # R2
        self.alert("UNEXPECTED_UNIT_ID", "low", ...)
    if client is None:                                # R3 source not allow-listed
        sev = "critical" if cat in ("write","vendor","diagnostic","file") else "high"
        self.alert("UNAUTHORIZED_SOURCE", sev, ...)
    if not known:                                     # R4 FC not in the Modbus spec
        self.alert("UNKNOWN_FUNCTION_CODE", "high", ...)
    elif client is None or fc not in client["allowed_fcs"]:   # R5 FC not allowed for this client
        self.alert("UNAUTHORIZED_FC", CATEGORY_SEVERITY[cat], ...)
    if fc in WRITE_FCS:                               # R6 / R7 address policy
        self.check_write(args, adu, client)
    if fc == 0x08 and sub in (0x0001, 0x0004):        # R8 restart / force listen-only
        self.alert("DANGEROUS_DIAGNOSTIC", "critical", ...)
```

**`check_write()`: address policy.** Two range helpers:
- `overlaps(start, count, ranges)`: does the write touch **any** protected address? Used for safety registers, where even one register is too many.
- `inside(start, count, ranges)`: is the write **entirely** inside the client's allowed range?

```python
if overlaps(start, count, critical):                       # R6 anyone, any FC
    alert("PROTECTED_WRITE", "critical", "write to safety-critical HR10..12 values=[...]")
elif client is not None and adu.fc in client["allowed_fcs"]:
    if not inside(start, count, client_allowed_range):     # R7 insider / compromised HMI
        alert("WRITE_OUTSIDE_ALLOWED", "high", ...)
```

R7 is what catches a compromised HMI. The source is legitimate and FC06 is allowed, but writing HR5 instead of HR1 is not.

**`check_flood()` (R9):** a `deque` of timestamps per source. Old entries are dropped from the left, and if more than `max_requests` (25) remain inside `window_seconds` (1.0), it alerts, with a 5 s cooldown so a flood gives one alert, not hundreds.

**`inspect_response()` (R10):** if the PLC replies with `FC | 0x80`, it raises `PLC_EXCEPTION` (low). A burst of exceptions is evidence that someone is **probing** for supported function codes.

**`alert()`: thresholding and output.** Identical alerts (same rule + source + FC + detail) inside `alert_dedup_seconds` (10 s) are **counted, not printed**. Without this, the 300-request flood would print about 600 identical lines. That is **alert fatigue**, the main reason operators ignore an IDS. The summary still shows the suppressed counts, so nothing is hidden.

Each alert is one JSON object per line ("JSON Lines"), ready for a SIEM (Wazuh, ELK, Splunk):

```json
{"timestamp": "2026-12-01T20:43:39.037+00:00", "rule": "PROTECTED_WRITE", "severity": "critical",
 "src_ip": "127.0.0.66", "src_port": 39061, "dst_ip": "127.0.0.1", "dst_port": 5020,
 "client_name": "UNKNOWN", "transaction_id": 4455, "protocol_id": 0, "length": 13, "unit_id": 1,
 "function_code": 16, "function_name": "Write Multiple Registers", "category": "write",
 "raw_hex": "11670000000d0110000a000306ffff00640000",
 "detail": "write to safety-critical HR10..12 values=[65535, 100, 0]",
 "mitre_ics": "T0836 Modify Parameter"}
```

**Learning mode (`--learn`).** While sniffing, it records, per source, every FC seen and every address range written, then prints a ready-to-paste `allowed_clients` block. That is how course step 2 (capture normal FC03/FC06 traffic) becomes a policy.

**Other details worth mentioning:**
- `--pcap file` analyses a saved capture offline, without root, using the same engine.
- `-w file.pcap` saves everything it sniffs, as evidence.
- `SIGTERM` is turned into `KeyboardInterrupt`, so `docker stop` still prints the summary.
- If libpcap is missing, it falls back to filtering in Python (`lfilter`). That is slower and drops packets under floods, which is why the docs install libpcap.

### 5.3 `config/ids_policy.json`: the policy

```json
"allowed_unit_ids": [0, 1, 255],
"allowed_clients": {
  "127.0.0.20": {"name": "HMI-1 (local lab)", "allowed_fcs": [3, 6], "write_registers": [[1, 1]], "write_coils": []},
  "127.0.0.30": {"name": "GUI monitor (local lab, read-only)", "allowed_fcs": [1, 3], "write_registers": [], "write_coils": []},
  "172.28.0.30": {"name": "Engineering WS", "allowed_fcs": [1, 3, 5, 6, 15, 16], "write_registers": [[0, 99]], "write_coils": [[0, 99]]}
},
"critical_registers": [[10, 19]],   "critical_coils": [[2, 2]],
"flood": {"window_seconds": 1.0, "max_requests": 25, "alert_cooldown_seconds": 5.0},
"alert_dedup_seconds": 10
```

Policy is data, not code: a site changes the JSON, not the Python. Note that even the Engineering WS gets `PROTECTED_WRITE` if it touches HR10-19, because safety limits should only change during a planned change window.

### 5.4 `src/plc_sim.py`: the software PLC

- A Modbus/TCP **server written with `asyncio` + `struct`**, without pymodbus, so you can see exactly how a PLC answers each FC.
- `handle_pdu()` implements FC 01, 02, 03, 04, 05, 06, 15, 16, 08 (echo only), 17 and 43/14. Anything else gets **exception 1 (Illegal Function)**. Out-of-range addresses get exception 2.
- `client_conn()` reads exactly 7 MBAP bytes, then `LEN - 1` PDU bytes. Like a real stack, it **closes the connection** on a bad protocol id or LEN. That is why the attacker sees "connection closed by PLC" for malformed frames.
- `process_loop()` is the tank physics from section 4.4, run every 0.5 s. It logs every state change (`state=normal / TRIPPED / E-STOP / OVERFLOW!`).

### 5.5 `src/hmi_client.py`: the legitimate operator

Uses **pymodbus** (a real library, the way a real HMI would). Once per second it sends **FC03** to read HR0-3, and every 10 polls it sends **FC06** to write a new setpoint (450-600) to HR1. It binds to 127.0.0.20 (or uses 172.28.0.20 in Docker). This boring, repetitive pattern is exactly what makes an allow-list workable. The small `call()` helper handles pymodbus renaming `slave=` to `device_id=` in version 3.10.

### 5.6 `src/attacker.py`: the adversary

Uses **raw sockets** on purpose: pymodbus refuses to build broken frames, and real attackers send whatever bytes they want. Each scenario maps to a MITRE ATT&CK for ICS technique:

| Scenario | Request(s) | Technique |
|---|---|---|
| `recon_read` | FC03 HR0-19, FC01 coils 0-15 | T0861 Point & Tag Identification |
| `write_coil` | FC05 C2 (E-stop) on, then off | T0855 Unauthorized Command Message |
| `write_crit_06` | FC06 HR12 = 0 (interlock off) | T0836 Modify Parameter |
| `write_multi` | FC16 HR10-12 = 65535,100,0 and HR1 = 1100 | T0836 Modify Parameter |
| `write_coils` | FC15 C0-C2 = 1,1,0 | T0855 |
| `diagnostics` | FC08 sub 0x0000 (or 0x0004 with `--diag-sub`) | T0814 Denial of Service |
| `device_id` | FC43/14 Read Device Identification | T0888 Remote System Info Discovery |
| `server_id` | FC17 Report Server ID | T0888 |
| `umas` | FC90 READ_ID and STOP_PLC | T0858 Change Operating Mode |
| `unknown_fc` | FC48 (undefined) | Fuzzing |
| `openplc_debug` | FC65 (OpenPLC debugger) | T0845 Program Upload |
| `malformed` | PID = 0x1234, LEN = 200, LEN = 1 | Protocol abuse / T0814 |
| `flood` | 300 × FC03 back to back | T0814 Denial of Service |
| `overflow` | FC16 safety wipe every 0.5 s for 12 s | T0831 Manipulation of Control |

### 5.7 OpenPLC: `openplc/tank.st`, `deploy_program.py`, Docker

- `tank.st` is the **same tank logic in IEC 61131-3 Structured Text**, the language real PLCs are programmed in. OpenPLC maps `%QWn` to holding register n and `%QX0.n` to coil n, so `level AT %QW0` makes the variable `level` visible as HR0 over Modbus. A 100 ms task runs the model every 5th tick (0.5 s).
- `deploy_program.py` automates the OpenPLC web UI with `requests`: log in, upload, compile, **Start PLC**. That makes the Docker lab fully hands-off.
- `docker-compose.yml` has two profiles (`openplc` and `sim`) on the same `172.28.0.0/24` bridge, named `br-modbus` so the IDS knows what to sniff. The IDS gets `NET_RAW`/`NET_ADMIN` capabilities instead of full root.

### 5.8 The web control room: `gui/server.py` + `gui/static/index.html`

**Backend (standard library only, no new dependencies):**

| Part | What it does |
|---|---|
| `Lab.spawn()` / `stop()` | Starts the PLC, HMI, IDS and attacker as subprocesses, and streams their output into a console ring buffer |
| `start_ids()` | Runs the IDS with `sudo -n` (non-interactive). `scripts/gui.sh` caches the password first, and a keep-alive thread refreshes it every 60 s. If sudo is not available, the GUI shows a banner instead of failing silently |
| `monitor_loop()` | Polls the tank every second as **127.0.0.30 with FC03/FC01 only**. This client is in the allow-list as read-only, so the GUI's own traffic stays silent. That is itself a demonstration of the policy |
| `tail_loop()` | Follows `logs/gui_alerts.jsonl` like `tail -f`, and handles the file being cleared |
| `operator_write()` | Sends one FC06 from a chosen source IP, to show that the same request is allowed from the HMI and an alert from the attacker |
| HTTP API | `GET /api/state` (incremental: only new alerts and console lines), `GET /api/meta`, and `POST /api/start|stop|attack|write|replay|reset|clear|demo` |
| Security | Binds to **127.0.0.1 only**, and rejects POSTs whose `Origin` header is not its own (stops a malicious web page from launching the attacker through your browser) |

**Frontend:** one HTML file with vanilla JS, an animated SVG tank, a canvas chart and no CDN, so it works offline. It polls `/api/state` every 0.7 s. All text from alerts is HTML-escaped before display.

### 5.9 `tests/test_ids.py`: unit tests

12 offline tests build packets with Scapy (`IP/TCP/Raw`) and feed them straight into `ModbusIDS.handle()`. They need no root and no network:

| Test | Proves |
|---|---|
| `test_hmi_normal_traffic_is_silent` | 20 polls + 1 setpoint write = **0 alerts** (no false positives) |
| `test_unauthorized_source` | Unknown IP → `UNAUTHORIZED_SOURCE` |
| `test_hmi_using_non_whitelisted_fc` | HMI + FC05 → `UNAUTHORIZED_FC` |
| `test_insider_write_outside_allowed_range` | HMI FC06 HR5 → `WRITE_OUTSIDE_ALLOWED` |
| `test_protected_register_write` | HMI FC06 HR12 → `PROTECTED_WRITE` |
| `test_unknown_fc` | FC 0x30 → `UNKNOWN_FUNCTION_CODE` |
| `test_force_listen_only` | FC08/0x0004 → `DANGEROUS_DIAGNOSTIC` |
| `test_malformed_protocol_id` / `_length` | Bad PID or LEN → `MALFORMED_MBAP` |
| `test_unexpected_unit_id` | UID 42 → `UNEXPECTED_UNIT_ID` |
| `test_flood` | 40 requests in 0.4 s → `REQUEST_FLOOD` |
| `test_two_adus_in_one_segment` | A legitimate FC03 with a UMAS frame hidden behind it in the same TCP segment → still caught |

The last test shows why the parser loops over the LEN field. A naive IDS that only reads the first FC of each packet would miss the smuggled UMAS command.

---

## 6. What each attack triggers

Derived from the rule logic. The attacker is 127.0.0.66, which is not on the allow-list, so R3 and R5 fire on every request; the interesting part is the extra rules.

| Scenario              | Rules fired (severity)                                                                          | PLC reaction                               |
| --------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------ |
| recon_read            | UNAUTHORIZED_SOURCE (high), UNAUTHORIZED_FC (medium) for FC03 and FC01                          | Answers: data leaked                       |
| write_coil            | UNAUTHORIZED_SOURCE (crit), UNAUTHORIZED_FC (high), **PROTECTED_WRITE (crit)** × 2 (on and off) | Obeys: E-stop toggled                      |
| write_crit_06         | SOURCE (crit), FC (high), **PROTECTED_WRITE (crit)**                                            | Obeys: interlock off                       |
| write_multi           | SOURCE (crit), FC (high), **PROTECTED_WRITE (crit)**                                            | Obeys: safety wiped                        |
| write_coils           | SOURCE (crit), FC (high), **PROTECTED_WRITE (crit)** (covers C2)                                | Obeys                                      |
| diagnostics           | SOURCE (crit), FC (high); with `--diag-sub 4`, also **DANGEROUS_DIAGNOSTIC (crit)**             | Echo (the sim refuses listen-only)         |
| device_id / server_id | SOURCE (high), FC (medium)                                                                      | Answers: vendor, model, firmware leaked    |
| umas                  | SOURCE (crit), FC (**crit**, vendor), PLC_EXCEPTION (low)                                       | Exception 1                                |
| unknown_fc            | SOURCE (high), **UNKNOWN_FUNCTION_CODE (high)**, PLC_EXCEPTION (low)                            | Exception 1                                |
| openplc_debug         | SOURCE (crit), FC (crit, vendor), PLC_EXCEPTION (low)                                           | Exception 1 (OpenPLC itself would answer!) |
| malformed             | **MALFORMED_MBAP (high)** × 3                                                                   | Closes the connection or times out         |
| flood                 | **REQUEST_FLOOD (high)** + SOURCE/FC (then deduplicated)                                        | Answers all 300                            |
| overflow              | PROTECTED_WRITE (crit), repeated every 10 s while it lasts                                      | **Tank overflows**                         |
| *HMI normal traffic*  | **none**                                                                                        | Normal                                     |
| *GUI monitor (.30)*   | **none**                                                                                        | Normal                                     |

**Key observation for the assessment:** the PLC **obeyed every write**. The IDS detected them but **did not stop them**, because an IDS is passive by design. In OT that is deliberate: a false-positive block could stop a real process. Prevention is the job of segmentation, firewalls with DPI, or an IPS in front of the PLC (see section 10).

---

## 7. Results and evidence

The local demo (`scripts/demo_local.sh`) produces `logs/alerts.jsonl`, `logs/demo.pcap` and the console summary. On a run on 2026-12-01, offline replay of the capture gave:

```
==== Modbus IDS summary ====
packets with payload: 292   Modbus requests: 143
alerts logged: 14   (repeats suppressed: 200)
  UNAUTHORIZED_SOURCE      4  (+89 repeats)
  UNAUTHORIZED_FC          4  (+89 repeats)
  MALFORMED_MBAP           3
  PROTECTED_WRITE          2  (+22 repeats)
  REQUEST_FLOOD            1
```

What this shows:
- **Zero false positives.** The HMI's FC03/FC06 traffic in the same capture raised no alert.
- **Thresholding works:** 214 rule hits became **14 actionable alerts**, and the 200 repeats are counted, not lost.
- The overflow attack was caught on its **first** packet (`PROTECTED_WRITE ... values=[65535, 100, 0]`), and the PLC log shows the tank reaching level 1130 (> 1000).

> That particular capture started late. It begins at the `malformed` scenario because of the sudo bug described in section 11, so it lacks the earlier scenarios. **Re-run `bash scripts/demo_local.sh` in a real terminal before the assessment** to get a complete capture covering all 14 scenarios. The fixed script waits for the IDS to be ready before attacking.

For screenshots, use the GUI (RUN.md, section A): the tank overflowing, TAMPERED registers, the severity counters and a decoded `PROTECTED_WRITE` row make the strongest slides.

---

## 8. How the project meets the course brief

| Brief requirement | Where it is met |
|---|---|
| Python 3 + Scapy | `modbus_ids.py` (Scapy `sniff`, `rdpcap`, `PcapWriter`) |
| OpenPLC runtime | `docker compose --profile openplc` with `tank.st` auto-deployed |
| **Step 1:** OpenPLC in Docker + Python polling client | `openplc` + `hmi` services (`hmi_client.py`, pymodbus) |
| **Step 2:** capture standard polling traffic (FC03, FC06) | `modbus_ids.py --learn -w captures/baseline.pcap`. The learned policy contains only FC 3 and 6 |
| **Step 3:** sniffing script inspecting MBAP headers and function codes | `modbus_common.split_adus()` + `ModbusIDS.inspect_request()` |
| **Step 4:** simulate an unauthorized command and verify log alerts | `attacker.py` (14 scenarios) → `logs/alerts.jsonl` |
| Software only, no hardware | Everything runs in Docker or on loopback |
| "Dangerous or administrative function codes" | Vendor (UMAS FC90, OpenPLC FC65), diagnostics (FC08), recon (FC17, FC43), writes, unknown FCs |
| Beyond the brief | Source and address policy, insider detection, flood detection, malformed-frame detection, MITRE mapping, alert thresholding, learning mode, offline pcap analysis, a physical consequence (overflow), unit tests, and the web GUI |

---

## 9. Design decisions and why

| Decision | Why |
|---|---|
| **Allow-list instead of signatures** | ICS traffic is predictable, so "anything new is suspicious" works and catches zero-days. Signatures only catch what someone already wrote a rule for |
| **Hand-written MBAP parser** | Must see broken frames, because broken frames are the signal. Scapy's dissector hides them and only works on port 502 |
| **Loop over every ADU in a segment** | Pipelining is legal, and attackers can hide a second command behind a harmless one (unit test `test_two_adus_in_one_segment`) |
| **Severity from FC category** | A read from an unknown host is recon (medium). A UMAS command can stop the plant (critical). Analysts triage by severity |
| **Per-client address ranges (R7)** | Catches insiders and compromised HMIs, which the source check alone cannot |
| **Global protected registers (R6)** | Safety limits are special: alert on every write, whoever sends it |
| **Dedup + flood cooldown** | Prevents alert fatigue without hiding data (repeats are counted) |
| **JSON Lines output** | Machine-readable, append-only and SIEM-friendly (Wazuh `log_format json`) |
| **Passive IDS, not IPS** | In OT, availability comes first. A false-positive block can be more dangerous than the attack |
| **Kernel BPF filter** | The kernel drops non-Modbus packets before Python sees them, so fewer drops under floods |
| **Simulator *and* OpenPLC** | The simulator is fast and reliable for demos. OpenPLC proves it works on a real PLC runtime |
| **Each role on its own 127.0.0.x** | Lets the source-IP policy work without Docker or VMs |

---

## 10. Limitations and future work

Be ready to discuss these. Knowing the weaknesses of your own system scores well.

| Limitation | Explanation | Improvement |
|---|---|---|
| **Detects, does not block** | The PLC still executes the write | IPS mode: Linux NFQUEUE + Scapy to drop packets inline, or a DPI firewall (Tofino, Fortinet OT) |
| **IP-based identity** | An attacker who takes over the HMI's IP (ARP spoofing on the same L2 segment) inherits its rights | MAC + IP binding, static ARP, 802.1X, **Modbus/TCP Security** (TLS on port 802 with X.509 client roles) |
| **No TCP stream reassembly** | Each segment is parsed alone. An ADU split across two segments looks truncated (a false positive), and a crafted split could hide an FC | Reassemble per TCP flow (Scapy `TCPSession`, or Zeek's Modbus analyzer) |
| **No value checking** | The HMI may write HR1, but writing 1000 instead of 500 is "allowed" | Per-register value ranges and rate-of-change limits in the policy |
| **No request/response correlation** | Replies are only checked for exceptions | Match TIDs to detect spoofed replies or unanswered requests |
| **Plaintext protocol** | The IDS can read it, but so can the attacker | TLS (Modbus/TCP Security), at the cost of losing passive DPI unless keys are shared |
| **Static policy** | Must be updated when the process changes | Learning mode helps. An ML baseline (timing, value distributions) could also catch subtle manipulation |
| **Flood rule is per source** | A distributed flood from many IPs stays under the limit | Global rate limit, plus PLC response-time monitoring |
| **Single sensor** | No central correlation | Ship JSON to Wazuh/ELK and correlate with firewall and VPN logs |

---

## 11. Lessons learned

**A race condition in the demo script.** The first version started the IDS with `sudo ... &`, in the background. When sudo asked for a password, the prompt competed with the rest of the script, which went on to start the HMI and launch the attacks. The IDS only began sniffing about 20 s after it was launched, and **the first 11 attack scenarios were never seen**. The capture literally starts at `malformed`.

**Fix:** ask for sudo in the foreground first (`sudo -v`), then start the IDS and **wait until it prints `sniffing on`** before generating any traffic. The general lesson for security monitoring: **verify the sensor is actually running before you trust its silence**. "No alerts" can mean "no attacks" or "blind sensor", and those look the same.

---

## 12. Likely assessment questions (with answers)

**Q: What is the MBAP header and what does each field do?**
A: The 7-byte Modbus Application Protocol header: Transaction ID (matches replies to requests), Protocol ID (always 0), Length (bytes that follow: unit id + PDU), and Unit ID (slave address). It is followed by the PDU: function code + data.

**Q: Which function codes are dangerous and why?**
A: Writes (05, 06, 15, 16, 22, 23) change the process. FC08 sub 0x0004 forces listen-only mode (DoS), and sub 0x0001 restarts communications. Vendor FCs such as Schneider UMAS (90) can stop the PLC or replace its logic, and OpenPLC's 0x41-0x45 can force variables. Recon FCs (17, 43/14) fingerprint the device for exploit selection. Undefined FCs indicate fuzzing.

**Q: How do you tell legitimate traffic from an attack?**
A: With an allow-list: approved source IPs, approved FCs per source, and approved write ranges per source. HR10-19 and coil C2 are protected from everyone. The HMI only ever uses FC03 and FC06 on HR1, so everything else stands out.

**Q: Why not just use Snort or Suricata?**
A: They can do Modbus with rules, but writing it ourselves shows the protocol parsing (the point of the assignment). It also gives us per-client address policy, learning mode and physical-process context. In production I would put this logic into Zeek or Suricata, or a commercial OT IDS (Nozomi, Claroty, Dragos).

**Q: The attacker could spoof the HMI's IP. Then what?**
A: Spoofing a TCP connection blindly is hard because of the 3-way handshake, but an attacker on the same L2 segment can ARP-spoof and take over the IP. Defences are static ARP / port security, MAC binding in the policy, and properly Modbus/TCP Security (TLS with certificate-based roles).

**Q: Why didn't the IDS stop the overflow?**
A: It is an IDS, not an IPS, and it is passive by design, because in OT a false-positive block can be as dangerous as an attack. It alerted on the first packet, which gives operators time to react. Blocking needs an inline component (NFQUEUE, or a DPI firewall).

**Q: How do you avoid alert fatigue?**
A: Identical alerts within 10 s are counted rather than printed, and flood alerts have a 5 s cooldown. In our capture, 214 hits became 14 alerts, and the summary still shows the suppressed counts.

**Q: What happens with two Modbus requests in one TCP packet?**
A: `split_adus` uses the LEN field to walk through every ADU and checks each one. A unit test hides a UMAS frame behind a legitimate FC03 in a single segment, and it is still detected.

**Q: What is a malformed frame and why care?**
A: Protocol ID ≠ 0, LEN < 2, LEN > 254, or LEN larger than the bytes actually present. Legitimate stacks never send these. They come from fuzzers or exploits that target parser bugs in PLC firmware (buffer overflows).

**Q: How would you deploy this in a real plant?**
A: On a SPAN/mirror port or a network TAP of the OT switch (passive, no latency added), with the policy built from a learning period and reviewed by engineers, and JSON shipped to the SIEM. Alerts would be tuned before anyone considers blocking.

**Q: Why does the loopback lab use port 5020 and 127.0.0.x addresses?**
A: Ports below 1024 need root and only the IDS should run as root. All of 127.0.0.0/8 is local on Linux, so each role can bind a distinct source address and the source policy still applies.

**Q: What is the MITRE ATT&CK for ICS mapping for?**
A: It gives analysts a shared vocabulary and links each alert to known adversary behaviour and mitigations. For example, `PROTECTED_WRITE` maps to T0836 Modify Parameter.

---

## 13. 5-minute live demo script

1. **(30 s) Set the scene.** Open the GUI (`bash scripts/gui.sh`). Point out the tank, the register map and the allow-list panel: "The HMI may only use FC03 and FC06, and only write HR1."
2. **(45 s) Normal operation.** Start the IDS, then the HMI. "The HMI polls every second. Notice: zero alerts. The allow-list has no false positives." Write a setpoint as the HMI, and there is still no alert.
3. **(45 s) Same request, wrong source.** Click **Write as attacker**. Alerts appear instantly. "Same bytes, different source: the policy is per client."
4. **(45 s) Insider.** Click **HMI writes HR12 = 0**. "A legitimate source with a legitimate function code, but a safety register: PROTECTED_WRITE, critical." Click **Reset PLC**.
5. **(60 s) The cyber-physical attack.** Click **Tank overflow**. Narrate: HR10-12 turn TAMPERED, the interlock goes OFF, the level climbs past 1000, the water turns red. "Six bytes of register values, and the tank overflows. The IDS flagged it on the very first packet."
6. **(30 s) Forensics.** Click a `PROTECTED_WRITE` row and walk through TID / PID / LEN / UID / FC / DATA. "This is the MBAP parsing the brief asks for, on a real captured packet."
7. **(30 s) Breadth.** Click **UMAS** and **Malformed MBAP**: vendor FCs and broken frames are caught too. Finish on the detections panel and mention the 12 passing unit tests.

Backup plan if sudo or the IDS misbehaves on the day: use **Replay pcap** with `logs/demo.pcap`. It needs no root and fills the GUI with real alerts.

---

## 14. Glossary

| Term | Meaning |
|---|---|
| ADU | Application Data Unit: MBAP header + PDU |
| PDU | Protocol Data Unit: function code + data |
| MBAP | Modbus Application Protocol header (7 bytes) |
| FC | Function code: the operation requested |
| HR | Holding register (16-bit read/write) |
| Coil | 1-bit read/write output |
| UID | Unit identifier (slave address) |
| TID | Transaction identifier |
| IDS / IPS | Intrusion Detection / Prevention System |
| Allow-list | Default-deny policy: only listed behaviour is normal |
| BPF | Berkeley Packet Filter, kernel-level packet filtering used by libpcap |
| SPAN / TAP | Switch mirror port / passive network tap that feeds an IDS |
| UMAS | Schneider Electric's proprietary protocol carried inside Modbus FC 90 |
| Interlock | Safety logic that overrides control (here: stop the pump at the trip level) |
| MITRE ATT&CK for ICS | Knowledge base of adversary techniques against industrial systems |
| IEC 61131-3 | Standard for PLC programming languages (Structured Text, ladder logic ...) |
| IEC 62443 | Security standard for industrial automation and control systems |
| Purdue model | Reference architecture with levels 0 (process) to 5 (enterprise) |
| JSON Lines | One JSON object per line, append-friendly log format |
