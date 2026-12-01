# Project 6: Modbus/TCP Unauthorized Function Code Detection

A software-only ICS lab built with Python 3, Scapy and OpenPLC. It has four parts:

| Part | File | Role |
|---|---|---|
| PLC | OpenPLC v3 in Docker running `openplc/tank.st`, **or** `src/plc_sim.py` | water-tank controller on TCP/502 |
| HMI | `src/hmi_client.py` | legitimate operator station: polls with **FC03**, writes the setpoint with **FC06** |
| Attacker | `src/attacker.py` | 13 attack scenarios (FC05/06/15/16 writes, FC08, FC43, FC17, FC90 UMAS, OpenPLC debug FC65, malformed MBAP, flood, overflow) |
| IDS | `src/modbus_ids.py` | Scapy sniffer: parses the MBAP header and applies an FC allow-list, a source-IP policy, register protection and flood detection, then logs JSON alerts |

**Quick start:** `bash scripts/gui.sh` opens a web control room at http://127.0.0.1:8050 (live tank, attack buttons, alert stream). Step-by-step run and test instructions are in [RUN.md](RUN.md). The full project explanation is in [EXP.md](EXP.md).

![Web control room during the tank-overflow attack](docs/gui.png)

Everything was tested end to end against the **real OpenPLC runtime** and against the simulator.

```
              172.28.0.0/24  (docker bridge "br-modbus")
  +-----------+        +-------------------+        +-------------+
  | HMI .20   |--FC03->|  PLC .10 :502     |<-FC16--| Attacker .66|
  | FC03/FC06 |<-------|  OpenPLC/plc_sim  |        | raw sockets |
  +-----------+        +-------------------+        +-------------+
          \___________________ | ____________________/
                               | (every frame crosses the bridge)
                     +---------------------+
                     | IDS (host network)  |--> logs/alerts.jsonl
                     | Scapy on br-modbus  |--> console (colour)
                     +---------------------+
```

## Register map (the "contract" shared by every component)

| Address | Name | Who may write | Notes |
|---|---|---|---|
| HR0 | tank_level | PLC only | process value, 0 to 1200 (above 1000 means overflow) |
| HR1 | level_setpoint | **HMI (FC06)** | the only register the HMI is allowed to write |
| HR2 | pump_speed | PLC only | % |
| HR3 | drain_valve | PLC only | % |
| HR10 | high_level_trip | nobody (critical) | safety limit, 900 |
| HR11 | max_pump_speed | nobody (critical) | 80 % |
| HR12 | interlock_enable | nobody (critical) | 1 = safety on |
| C0 / C1 / C2 | pump_run / drain_open / **emergency_stop** | C2 is critical | |

In OpenPLC, `%QWn` maps to holding register n and `%QX0.n` maps to coil n. That is why `tank.st` declares `level AT %QW0` and so on.

---

## 1. Setup on Linux Mint (one time)

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip libpcap0.8 tcpdump wireshark git docker.io docker-compose-v2
sudo usermod -aG docker $USER          # then log out and back in (or run: newgrp docker)

cd ~/Project6_Modbus_IDS               # wherever you copied this folder
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Why `libpcap0.8`? Scapy uses it to compile the `tcp port 502` filter into kernel BPF, so the kernel drops irrelevant packets before Python sees them. Without it the IDS still works because it falls back to filtering in Python, but it drops packets under heavy floods.

Run the unit tests (no root or network needed) to confirm everything imports:

```bash
python3 -m unittest discover -s tests -v       # 12 tests, should all say "ok"
```

---

## 2. Option A: Docker lab with real OpenPLC (recommended)

```bash
docker compose --profile openplc up -d --build
```
The first build compiles OpenPLC from the official GitHub repo and takes about 10 to 15 minutes. The `openplc-init` container then logs in to the web UI, uploads `openplc/tank.st`, compiles it and presses **Start PLC** for you:

```bash
docker compose logs -f openplc-init     # wait for: [+] PLC status: Running
docker compose logs -f hmi              # FC03 polls: level=..., setpoint=...
docker compose logs -f ids              # IDS console: should be silent (normal traffic only)
```
OpenPLC web UI: http://localhost:8080 (login `openplc` / `openplc`).

**Launch the attack** in a second terminal:
```bash
docker compose run --rm attacker                      # all scenarios
docker compose run --rm attacker python attacker.py --host 172.28.0.10 --port 502 write_multi umas   # pick some
```
Watch the IDS window fill with alerts, and watch the HMI log show `level=1100+` (the tank overflowed). Stop with:
```bash
docker compose stop ids && docker compose logs ids | tail -15    # summary table
docker compose --profile openplc down
```
Alerts are written to `./logs/alerts.jsonl`.

## 3. Option B: Docker lab with the Python PLC simulator (fallback)

Use this if the OpenPLC build fails or you are short on time. It uses the same IPs, register map and commands:
```bash
docker compose --profile sim up -d --build
docker compose logs -f plc-sim          # shows state=normal / OVERFLOW!
docker compose run --rm attacker
docker compose --profile sim down
```

## 4. Option C: no Docker at all (4 terminals, everything on loopback)

Linux routes all of `127.0.0.0/8` to `lo`, so each role can bind its own source IP and the source-IP policy still works. Port 5020 is used because ports below 1024 need root.

```bash
# T1 - PLC
source .venv/bin/activate && python3 src/plc_sim.py --host 127.0.0.1 --port 5020
# T2 - IDS (root needed to sniff)
sudo .venv/bin/python src/modbus_ids.py -i lo --port 5020
# T3 - HMI (whitelisted source 127.0.0.20)
source .venv/bin/activate && python3 src/hmi_client.py --port 5020 --src 127.0.0.20
# T4 - attacker (unknown source 127.0.0.66)
source .venv/bin/activate && python3 src/attacker.py --port 5020 --src 127.0.0.66 all
```
Or run everything in one shot: `./scripts/demo_local.sh`

---

## 5. The four course steps, mapped to commands

| Course step | What to run |
|---|---|
| 1. OpenPLC in Docker + Python polling client | `docker compose --profile openplc up -d --build` (the `hmi` service is the polling client) |
| 2. Capture normal polling traffic (FC03, FC06) | `sudo .venv/bin/python src/modbus_ids.py -i br-modbus --learn -w captures/baseline.pcap --timeout 60`. This saves a pcap you can open in Wireshark (filter `modbus`) **and** prints a learned allow-list, which should contain only FC 3 and 6 from 172.28.0.20 |
| 3. Sniffing script that inspects MBAP + FC | `src/modbus_ids.py` (MBAP parser in `src/modbus_common.py::split_adus`) |
| 4. Simulate unauthorized commands and check that alerts are logged | `docker compose run --rm attacker`, then `cat logs/alerts.jsonl \| python3 -m json.tool --json-lines \| less` |

Offline analysis of a saved capture:
```bash
python3 src/modbus_ids.py --pcap logs/demo.pcap --port 5020   # --port only for loopback-lab captures
```

## 6. Detection rules

| Rule | Fires when | Severity |
|---|---|---|
| `MALFORMED_MBAP` | protocol id ≠ 0, LEN field < 2, > 254 or longer than the bytes present, truncated frame | high |
| `UNEXPECTED_UNIT_ID` | unit id not in `allowed_unit_ids` | low |
| `UNAUTHORIZED_SOURCE` | client IP not in `allowed_clients` | high, or critical for writes/vendor/diag |
| `UNKNOWN_FUNCTION_CODE` | FC not defined by the Modbus spec | high |
| `UNAUTHORIZED_FC` | FC not on that client's allow-list | by category: read=medium, write/diag=high, vendor=critical |
| `PROTECTED_WRITE` | any write touching `critical_registers` / `critical_coils` | critical |
| `WRITE_OUTSIDE_ALLOWED` | allowed client, allowed FC, but outside its address range (insider or compromised HMI) | high |
| `DANGEROUS_DIAGNOSTIC` | FC08 sub-function 0x0001 (restart) or 0x0004 (force listen-only) | critical |
| `REQUEST_FLOOD` | more than `max_requests` per `window_seconds` from one source | high |
| `PLC_EXCEPTION` | the PLC answered with an exception (evidence of probing) | low |

The policy lives in `config/ids_policy.json`. Identical alerts within `alert_dedup_seconds` are counted rather than printed. Without that, a 300-packet flood would print 600 identical lines (alert fatigue).

## 7. Alert format (one JSON object per line)

This is a real line from the OpenPLC run, ready to ship to Wazuh or ELK:
```json
{"timestamp": "2026-12-01T19:35:46.123+00:00", "rule": "PROTECTED_WRITE", "severity": "critical",
 "src_ip": "172.28.0.66", "src_port": 47020, "dst_ip": "172.28.0.10", "dst_port": 502,
 "client_name": "UNKNOWN", "transaction_id": 4102, "protocol_id": 0, "length": 13, "unit_id": 1,
 "function_code": 16, "function_name": "Write Multiple Registers", "category": "write",
 "raw_hex": "10060000000d0110000a000306ffff00640000",
 "detail": "write to safety-critical HR10..12 values=[65535, 100, 0]", "mitre_ics": "T0836 Modify Parameter"}
```
Wazuh tip: add `<localfile><log_format>json</log_format><location>/path/to/logs/alerts.jsonl</location></localfile>` to the agent's `ossec.conf`.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `Need root for live capture` | use `sudo .venv/bin/python ...`. Plain `sudo python3` loses your venv |
| `libpcap not found, filtering in Python` | `sudo apt install libpcap0.8` |
| IDS sees nothing in Docker mode | check the bridge exists with `ip link show br-modbus`. The IDS must run on the host network (compose already does this) |
| OpenPLC build fails | use Option B (`--profile sim`). The IDS, HMI and attacker are identical |
| `openplc-init` keeps restarting | OpenPLC is still booting. It retries automatically; check with `docker compose logs openplc` |
| Port 5020 / 8080 already in use | change the left side of `ports:` in `docker-compose.yml` |
| `pymodbus` TypeError about `slave`/`device_id` | already handled. Any pymodbus 3.6 or later works |

## Contributors

- **Tamer** ([@bluemoth673](https://github.com/bluemoth673))
- **Seif Emad** ([@seifemad2134](https://github.com/seifemad2134))

## Safety

The attacker script is for this isolated lab only. Never point it at real equipment or networks you do not own. By default the FC08 scenario sends sub-function 0x0000 (echo). `--diag-sub 0x0004` (force listen-only) would make a real PLC stop answering until it is power-cycled.
