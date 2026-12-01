# RUN.md: how to run and test the Modbus/TCP IDS lab

This guide goes from a fresh clone to a full attack demo. There are three ways to run it:

| Way | Needs | Best for |
|---|---|---|
| **A. Web GUI** (`scripts/gui.sh`) | Python venv + sudo | The live demo in front of the assessors |
| **B. One-shot script** (`scripts/demo_local.sh`) | Python venv + sudo | Quickly producing logs and a pcap as evidence |
| **C. Docker + real OpenPLC** (`docker compose`) | Docker | Showing course step 1 ("OpenPLC in Docker") exactly as written |

All commands are run from the project folder:

```bash
git clone https://github.com/bluemoth673/modbus-tcp-ids.git
cd modbus-tcp-ids
```

> **Important:** anything that uses `sudo` must run in a **real terminal window**. Do not use Claude Code's `!` prefix, VS Code tasks or other runners without a TTY. If `sudo` has nowhere to ask for your password, it fails and the IDS never starts.

---

## 0. One-time setup

```bash
# system packages (Arch / Omarchy)
sudo pacman -S --needed python libpcap tcpdump wireshark-qt
# (Debian/Ubuntu/Mint: sudo apt install python3-venv libpcap0.8 tcpdump wireshark)

# Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Check it works with the unit tests. They need no root and no network:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

**Expected:** `Ran 12 tests ... OK`. Each test feeds hand-made packets to the IDS engine and checks that the right rule fires.

---

## A. Web GUI (recommended for the demo)

### Start it

```bash
bash scripts/gui.sh
```

1. It asks for your **sudo password once**. The IDS needs root to sniff packets on `lo`.
2. It starts the web server and opens **http://127.0.0.1:8050** in your browser.
3. The PLC simulator starts automatically, and the tank appears in the left panel.

Stop everything with **Ctrl+C** in that terminal. The GUI stops every process it started.

### What is on the screen

| Area                 | What it shows                                                                                                                                                                                                                    |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Top bar**          | Start/Stop for PLC, HMI and IDS (green = running, blinking amber = IDS starting), the threat level (SECURE / ELEVATED / UNDER ATTACK) and **Run full demo**                                                                      |
| **Water tank**       | Live level, setpoint (green line), trip limit (amber), overflow line (red), the pump spinning when on, interlock and E-STOP state, and a 2-minute level chart                                                                    |
| **PLC memory map**   | Holding registers HR0-3, HR10-12 and coils C0-2, live. Values flash when they change. Safety registers turn red with a **TAMPERED** tag when they are not at their safe defaults. Also lists the allowed masters from the policy |
| **Detections**       | Alert counts per severity, plus a bar per detection rule                                                                                                                                                                         |
| **Attack simulator** | 14 cards, one per attack. Click a card to launch it from the attacker IP 127.0.0.66                                                                                                                                              |
| **Operator & tools** | Legitimate setpoint write, insider attacks, offline pcap replay, Reset PLC, Clear alerts, Stop attack                                                                                                                            |
| **Alert stream**     | Every alert, newest first. Filter by severity or by text. **Click a row** to decode its MBAP header byte by byte                                                                                                                 |
| **Process console**  | Live output of every process, with tabs per process                                                                                                                                                                              |

### Test script for the GUI (do this before the assessment)

Run the steps in order and tick off the expected result for each.

| # | Do this | Expected result |
|---|---|---|
| 1 | Open the page | PLC dot green, tank state **NORMAL**, level oscillating around 500 |
| 2 | Click **Start** on **IDS** | Dot blinks amber, then turns green. The IDS console tab shows `sniffing on lo` |
| 3 | Click **Start** on **HMI** | HMI tab shows `FC03 poll #n` every second. **No alerts appear**: the HMI is allow-listed |
| 4 | Move the setpoint slider to 700 and click **Write as HMI · allowed** | The green setpoint line jumps and the tank fills toward it. **No alert**, because the HMI may write HR1 with FC06. (The HMI process puts its own random setpoint back every 10 s; stop the HMI first if you want the value to stay) |
| 5 | Click **Write as attacker** | Same request, but from 127.0.0.66: `UNAUTHORIZED_SOURCE` + `UNAUTHORIZED_FC` alerts |
| 6 | Click **HMI writes HR5 = 1** | `WRITE_OUTSIDE_ALLOWED` (high): allowed source and FC, but the wrong address |
| 7 | Click **HMI writes HR12 = 0** | `PROTECTED_WRITE` (critical). HR12 shows TAMPERED and the interlock shows **OFF** |
| 8 | Click **Reset PLC** | All registers return to their safe defaults |
| 9 | Click the **Reconnaissance read** card | Medium and high alerts for FC03 and FC01 |
| 10 | Click **Schneider UMAS** | Critical `UNAUTHORIZED_FC` for FC90, plus low `PLC_EXCEPTION` (the PLC rejected it) |
| 11 | Click **Malformed MBAP** | Three `MALFORMED_MBAP` alerts (bad protocol id, LEN too long, LEN = 1) |
| 12 | Click **Request flood** | `REQUEST_FLOOD`: more than 25 requests per second from one source |
| 13 | Click **Tank overflow** | For 12 s, HR10-12 show TAMPERED, the level climbs past the red line, the water turns red and the state shows **OVERFLOW** |
| 14 | Click a `PROTECTED_WRITE` row in the alert stream | Decoded TID / PID / LEN / UID / FC / DATA bytes, the MITRE technique and the raw hex |
| 15 | Click **Reset PLC**, then **Clear alerts**, then **Run full demo** | Runs everything automatically (PLC, IDS, HMI, then all 14 attacks) and fills every panel |

Files written by the GUI:

| File | Content |
|---|---|
| `logs/gui_alerts.jsonl` | One JSON alert per line, the same format as the CLI IDS |
| `logs/gui_capture.pcap` | Every Modbus packet the IDS saw. Open it in Wireshark with the filter `tcp.port == 5020` |

### GUI without root

If you have no sudo, the GUI still runs. A yellow banner explains that the IDS cannot start. You can still:
- launch attacks and watch their physical effect on the tank, and
- use **Replay pcap**: it runs the IDS engine offline on a saved capture (for example `logs/demo.pcap`), and the alerts fill the GUI as if they were live.

---

## B. One-shot terminal demo

```bash
bash scripts/demo_local.sh
```

What it does, in order:
1. Asks for your sudo password **up front**, in the foreground.
2. Checks that port 5020 is free.
3. Starts the PLC simulator on 127.0.0.1:5020.
4. Starts the IDS as root and **waits until it prints `sniffing on lo`** before going further.
5. Starts the HMI from 127.0.0.20 (60 polls).
6. Runs all 14 attacks from 127.0.0.66.
7. Waits for the IDS to finish (75 s timeout) and prints its summary table.

You will see coloured alerts in the terminal, ending with a summary like:

```
==== Modbus IDS summary ====
packets with payload: ...   Modbus requests: ...
alerts logged: ...   (repeats suppressed: ...)
  UNAUTHORIZED_SOURCE      ...
  UNAUTHORIZED_FC          ...
  PROTECTED_WRITE          ...
  ...
```

Evidence it produces:

| File | Content |
|---|---|
| `logs/alerts.jsonl` | JSON alerts (written by root, so read it with `cat`; it is not editable) |
| `logs/demo.pcap` | Full capture, for Wireshark |
| `logs/ids.log` | IDS console output |
| `logs/plc.log` | PLC state changes. Look for `state=OVERFLOW!` |
| `logs/hmi.log`, `logs/attacker.log` | Output from the HMI and the attacker |

Pretty-print the alerts:

```bash
python3 -m json.tool --json-lines logs/alerts.jsonl | less
```

Re-analyse the capture offline, without root. **`--port 5020` is required**, because the default is 502:

```bash
.venv/bin/python src/modbus_ids.py --pcap logs/demo.pcap --port 5020 -l /tmp/replay.jsonl
```

---

## C. Docker lab with the real OpenPLC runtime

This matches the course steps word for word: OpenPLC in Docker plus a Python polling client.

```bash
sudo systemctl start docker
docker compose --profile openplc up -d --build      # first build takes 10-15 min
docker compose logs -f openplc-init                  # wait for: [+] PLC status: Running
docker compose logs -f ids                           # IDS console: silent while only the HMI talks
```

In a second terminal, attack:

```bash
docker compose run --rm attacker                     # all 14 scenarios
docker compose run --rm attacker python attacker.py --host 172.28.0.10 --port 502 write_multi umas
```

- OpenPLC web UI: http://localhost:8080 (login `openplc` / `openplc`)
- Alerts: `logs/alerts.jsonl`
- Stop the IDS and see its summary: `docker compose stop ids && docker compose logs ids | tail -15`
- Tear down: `docker compose --profile openplc down`

If the OpenPLC build fails, use the pure-Python PLC with identical IPs:

```bash
docker compose --profile sim up -d --build
docker compose run --rm attacker
docker compose --profile sim down
```

### Course step 2: capture a baseline and learn the allow-list

```bash
sudo .venv/bin/python src/modbus_ids.py -i br-modbus --learn -w captures/baseline.pcap --timeout 60
```

After 60 s it prints a learned allow-list. It should contain **only FC 3 and 6 from 172.28.0.20** (the HMI). Open `captures/baseline.pcap` in Wireshark with the filter `modbus` to show the normal polling traffic.

---

## Manual mode (4 terminals, no scripts)

Useful if you want to explain each piece separately.

```bash
# T1 - PLC
.venv/bin/python src/plc_sim.py --host 127.0.0.1 --port 5020
# T2 - IDS (root)
sudo .venv/bin/python src/modbus_ids.py -i lo --port 5020
# T3 - HMI (allow-listed source 127.0.0.20)
.venv/bin/python src/hmi_client.py --port 5020 --src 127.0.0.20
# T4 - attacker (unknown source 127.0.0.66); pick any scenarios or "all"
.venv/bin/python src/attacker.py --port 5020 --src 127.0.0.66 recon_read write_multi umas
```

Stop the IDS with Ctrl+C. It prints the summary table on exit.

List of attack scenarios: `recon_read write_coil write_crit_06 write_multi write_coils diagnostics device_id server_id umas unknown_fc openplc_debug malformed flood overflow`

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `sudo: a terminal is required to read the password` | Started without a TTY (for example with `!` in Claude Code) | Run it in a normal terminal window |
| The IDS misses the first attacks | The old script asked for sudo in the background while the attacks were already running | Fixed: `demo_local.sh` now asks first and waits for `sniffing on` |
| `port 5020 is busy` / GUI banner "Another PLC is using port 5020" | A PLC simulator from an earlier run is still alive | `pkill -f plc_sim.py`, then start again |
| GUI banner "no sudo password is cached" even after `gui.sh` | Your sudo config does not share the cached password with child processes | Run the GUI as root instead: `sudo .venv/bin/python gui/server.py` |
| Replay shows `Modbus requests: 0` | Analysed a port-5020 capture with the default port 502 | Add `--port 5020` |
| `Need root for live capture` | IDS started without sudo | `sudo .venv/bin/python src/modbus_ids.py ...`. Plain `sudo python3` loses the venv |
| `libpcap not found, filtering in Python` | libpcap missing | `sudo pacman -S libpcap` (or `apt install libpcap0.8`) |
| Tank stays OFFLINE in the GUI | The PLC is not running | Click Start on PLC and check the PLC console tab |
| Port 8050 in use | Another GUI is still open | `bash scripts/gui.sh --port 8060` |

## Safety

The attacker is for this isolated lab only. Never point it at real equipment or at networks you do not own. FC08 sub-function `0x0004` (`--diag-sub 0x0004`) puts a real PLC into listen-only mode until it is power-cycled, so the default is the harmless echo (`0x0000`).
