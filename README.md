# Project 6: Modbus/TCP Unauthorized Function Code Detection + AI Response

A software-only ICS security lab built with Python 3, Scapy and OpenPLC.
It goes beyond passive detection: an **inline gateway blocks prohibited
Modbus writes before they reach the PLC**, and a **local AI agent
(Ollama / qwen2.5:3b) automatically decides how to respond**.

| Part | File | Role |
|---|---|---|
| PLC | OpenPLC v3 in Docker (`openplc/tank.st`) **or** `src/plc_sim.py` | water-tank controller on TCP/502 |
| HMI | `src/hmi_client.py` | legitimate operator: polls with **FC03**, adjusts setpoint with **FC06** |
| Attacker | `src/attacker.py` | 14 attack scenarios (FC05/06/15/16, FC08 DoS, FC43, FC17, FC90 UMAS, OpenPLC debug, malformed MBAP, flood, overflow) |
| IDS | `src/modbus_ids.py` | Scapy sniffer — passive detection, 10 rules, JSON alert log |
| **Gateway** | `src/gateway.py` | **Inline enforcement proxy** — blocks prohibited writes before they reach the PLC, logs `blocked_events.jsonl` |
| **AI Agent** | `src/agent.py` | **Watches blocked events, calls Ollama (qwen2.5:3b)** to decide: monitor / escalate / suspend writes for N minutes |

Everything was tested end to end against the **real OpenPLC runtime** and the Python simulator.

[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/bluemoth673/modbus-tcp-ids?utm_source=readme&utm_medium=badge)

```
              172.28.0.0/24  (docker bridge "br-modbus")
  +-----------+     +---------------------+     +-------------------+     +-------------+
  | HMI .20   |---->| Gateway :5021       |---->|  PLC .10 :502     |<----| Attacker .66|
  | FC03/FC06 |<----| blocks bad writes   |<----|  OpenPLC/plc_sim  |     | raw sockets |
  +-----------+     | logs blocked events |     +-------------------+     +-------------+
                    +---------------------+
                             |
                    blocked_events.jsonl
                             |
                    +---------------------+       +--------------------+
                    | AI Agent (agent.py) |<----->| Ollama qwen2.5:3b  |
                    | monitor/escalate/   |       | (local, no cloud)  |
                    | suspend writes      |       +--------------------+
                    +---------------------+
                             |
                    suspensions.json  (gateway enforces immediately)
                             |
                    +---------------------+
                    | IDS (host network)  |--> logs/alerts.jsonl
                    | Scapy sniffer       |--> console (colour)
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

## 4. Option C: no Docker at all (local loopback demo)

Linux routes all of `127.0.0.0/8` to `lo`, so each role can bind its own source IP
and the source-IP policy still works.

**One-shot demo (recommended):**
```bash
bash scripts/demo_local.sh
```
This starts all 6 components automatically: PLC → Gateway → IDS → Agent → HMI → Attacker.
The script auto-detects Ollama and uses it if available, or falls back to rule-based decisions.

**Manual (6 terminals):**
```bash
# T1 - PLC simulator
source .venv/bin/activate && python3 src/plc_sim.py --host 127.0.0.1 --port 5020

# T2 - Gateway (clients connect here, NOT directly to PLC)
source .venv/bin/activate && python3 src/gateway.py --listen 5021 --plc-host 127.0.0.1 --plc-port 5020

# T3 - IDS (sniffs port 5021 — the gateway-facing side)
sudo .venv/bin/python src/modbus_ids.py -i lo --port 5021

# T4 - AI Agent (watches blocked events, calls Ollama)
source .venv/bin/activate && python3 src/agent.py          # live Ollama
# source .venv/bin/activate && python3 src/agent.py --mock  # no Ollama needed

# T5 - HMI (through the gateway)
source .venv/bin/activate && python3 src/hmi_client.py --port 5021 --src 127.0.0.20

# T6 - Attacker (through the gateway — writes will be blocked)
source .venv/bin/activate && python3 src/attacker.py --port 5021 --src 127.0.0.66 all
```

**Without Ollama** (rule-based agent, still enforces gateway suspensions):
```bash
MOCK=1 bash scripts/demo_local.sh
```

---

## 5. Gateway — inline enforcement

`src/gateway.py` is a transparent TCP proxy that evaluates every Modbus **write** request
against the policy before forwarding it. Reads always pass through (non-destructive).

| Rule enforced | Gateway action |
|---|---|
| `SUSPENDED` | client is currently suspended by the AI agent |
| `UNAUTHORIZED_SOURCE` | IP not in `allowed_clients` and trying to write |
| `UNAUTHORIZED_FC` | write FC not on this client's whitelist |
| `PROTECTED_WRITE` | write to `critical_registers` (HR10–19) or `critical_coils` (C2) |
| `WRITE_OUTSIDE_ALLOWED` | write outside the client's allowed address range |

Blocked requests get a **Modbus exception 0x01 (ILLEGAL FUNCTION)** response so the
attacker sees an immediate rejection. The event is written to `logs/blocked_events.jsonl`
for the agent to read.

The IDS still runs alongside the gateway and alerts on everything it sees (including reads
and malformed frames the gateway passes through). They complement each other.

## 6. AI Agent — automated response

`src/agent.py` watches `logs/blocked_events.jsonl` and triages each new event using
a local Ollama model (`qwen2.5:3b`). The model has three tools:

| Tool | What it does |
|---|---|
| `get_client_history(src_ip)` | Reads recent IDS alerts for this IP from `alerts.jsonl` |
| `check_policy(src_ip)` | Looks up the IP in `ids_policy.json` |
| `suspend_writes(src_ip, minutes, reason)` | Writes `suspensions.json`; gateway enforces immediately |

**Decisions the model can make:**
- `monitor` — low risk, keep watching
- `escalate` — flag for human review (logged)
- `suspend_writes` — high confidence attack; gateway blocks all writes from this IP for N minutes (max 60)

**Agent flags:**

| Flag | Effect |
|---|---|
| _(none)_ | Live Ollama mode — uses `qwen2.5:3b` |
| `--mock` | Rule-based fallback, no Ollama needed (for testing) |
| `--dry-run` | Ollama runs and decides but `suspensions.json` is never written |

The agent keeps running even if Ollama is unreachable — it logs a warning and the
gateway still blocks requests independently.

## 8. The four course steps, mapped to commands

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

## 9. Detection rules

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

## 10. Alert format (one JSON object per line)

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

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| `Need root for live capture` | use `sudo .venv/bin/python ...`. Plain `sudo python3` loses your venv |
| `libpcap not found, filtering in Python` | `sudo apt install libpcap0.8` |
| IDS sees nothing in Docker mode | check the bridge exists with `ip link show br-modbus`. The IDS must run on the host network (compose already does this) |
| OpenPLC build fails | use Option B (`--profile sim`). The IDS, HMI and attacker are identical |
| `openplc-init` keeps restarting | OpenPLC is still booting. It retries automatically; check with `docker compose logs openplc` |
| Port 5020 / 8080 already in use | change the left side of `ports:` in `docker-compose.yml` |
| `pymodbus` TypeError about `slave`/`device_id` | already handled. Any pymodbus 3.6 or later works |
| Agent prints "Ollama unavailable" | run `ollama serve` in a separate terminal |
| Agent falls back to mock mode | run `ollama pull qwen2.5:3b` then restart |
| Gateway blocks reads too | it shouldn't — only write FCs (05, 06, 0F, 10, 16, 17) are enforced |

## Contributors

- **Tamer** ([@bluemoth673](https://github.com/bluemoth673))
- **Seif Emad** ([@seifemad2134](https://github.com/seifemad2134))

## Safety

The attacker script is for this isolated lab only. Never point it at real equipment or networks you do not own. By default the FC08 scenario sends sub-function 0x0000 (echo). `--diag-sub 0x0004` (force listen-only) would make a real PLC stop answering until it is power-cycled.
