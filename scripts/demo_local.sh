#!/usr/bin/env bash
# One-shot demo WITHOUT Docker: everything on loopback.
#   PLC sim 127.0.0.1:5020 | HMI binds 127.0.0.20 | attacker binds 127.0.0.66
# Why 127.0.0.x works: Linux routes the whole 127.0.0.0/8 to lo, so each
# role can have its own source IP and the IDS source-IP policy still applies.
set -euo pipefail
cd "$(dirname "$0")/.."
# Use the venv if present (has scapy + pymodbus), else fall back to system python3
if [ -f .venv/bin/python ]; then
  PY=${PY:-.venv/bin/python}
else
  PY=${PY:-$(command -v python3)}
fi
mkdir -p logs

# Ask for the sudo password NOW, in the foreground. If the prompt happens inside the
# backgrounded IDS, the attacks start before the IDS is sniffing and get missed.
if [ "$(id -u)" -ne 0 ]; then
  sudo -v || { echo "[!] sudo is needed for packet capture - run this in a real terminal"; exit 1; }
fi

if (exec 3<>/dev/tcp/127.0.0.1/5020) 2>/dev/null; then
  echo "[!] port 5020 is busy (a PLC from an earlier run?). Stop it: pkill -f plc_sim.py"; exit 1
fi
PLC=""; HMI=""
trap 'kill $PLC $HMI 2>/dev/null || true' EXIT
echo "[*] starting PLC simulator";  $PY src/plc_sim.py --host 127.0.0.1 --port 5020 > logs/plc.log 2>&1 &
PLC=$!; sleep 1
echo "[*] starting IDS (sudo)"
rm -f logs/ids.log
sudo "$PY" -u src/modbus_ids.py -i lo --port 5020 --timeout 75 -w logs/demo.pcap 2>&1 | tee logs/ids.log &
IDS=$!
for _ in $(seq 50); do grep -q "sniffing on" logs/ids.log 2>/dev/null && break; sleep 0.2; done
grep -q "sniffing on" logs/ids.log || { echo "[!] IDS did not start, see logs/ids.log"; kill $PLC; exit 1; }
sleep 1
echo "[*] starting HMI";            $PY src/hmi_client.py --port 5020 --src 127.0.0.20 --count 60 > logs/hmi.log 2>&1 &
HMI=$!; sleep 8
echo "[*] launching attacks";       $PY src/attacker.py --port 5020 --src 127.0.0.66 all | tee logs/attacker.log
wait $IDS || true
kill $HMI $PLC 2>/dev/null || true
echo "[+] done: alerts in logs/alerts.jsonl, PLC log in logs/plc.log, capture in logs/demo.pcap"
