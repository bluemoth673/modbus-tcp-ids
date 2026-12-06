#!/usr/bin/env bash
# Full demo WITHOUT Docker: PLC + Gateway + IDS + Agent + HMI + Attacker on loopback.
#
# Traffic flow:
#   HMI / Attacker  →  Gateway :5021  →  PLC :5020
#                              ↓
#                   IDS sniffs port 5021 (sees original client IPs)
#                   Agent watches logs/blocked_events.jsonl
#
# 127.0.0.x all route via lo on Linux, so each role gets its own source IP
# and the IDS / gateway source-IP policy still applies.
#
# Usage:
#   bash scripts/demo_local.sh              # uses Ollama if available
#   MOCK=1 bash scripts/demo_local.sh       # rule-based agent (no Ollama needed)
#   DRY_RUN=1 bash scripts/demo_local.sh    # Ollama runs but suspensions not enforced

set -euo pipefail
cd "$(dirname "$0")/.."

# ---- Python interpreter ------------------------------------------------
if [ -f .venv/bin/python ]; then
  PY=${PY:-.venv/bin/python}
else
  PY=${PY:-$(command -v python3)}
fi

mkdir -p logs

# ---- sudo pre-auth (IDS needs raw socket) ------------------------------
if [ "$(id -u)" -ne 0 ]; then
  echo "[*] sudo needed for IDS packet capture - enter password now:"
  sudo -v || { echo "[!] sudo failed"; exit 1; }
fi

# ---- agent mode flags --------------------------------------------------
AGENT_FLAGS=""
if [ "${MOCK:-0}" = "1" ]; then
  AGENT_FLAGS="--mock"
  echo "[*] agent mode: MOCK (rule-based, no Ollama)"
elif [ "${DRY_RUN:-0}" = "1" ]; then
  AGENT_FLAGS="--dry-run"
  echo "[*] agent mode: DRY-RUN (Ollama decisions logged, not enforced)"
else
  if ollama list 2>/dev/null | grep -q "qwen2.5:3b"; then
    echo "[*] agent mode: LIVE (Ollama qwen2.5:3b detected)"
  else
    echo "[!] Ollama / qwen2.5:3b not found — using mock agent (run: ollama pull qwen2.5:3b)"
    AGENT_FLAGS="--mock"
  fi
fi

# ---- port check --------------------------------------------------------
if (exec 3<>/dev/tcp/127.0.0.1/5020) 2>/dev/null; then
  echo "[!] port 5020 busy. Stop the previous run: pkill -f plc_sim.py"
  exit 1
fi
if (exec 3<>/dev/tcp/127.0.0.1/5021) 2>/dev/null; then
  echo "[!] port 5021 busy. Stop the previous run: pkill -f gateway.py"
  exit 1
fi

# ---- clean old logs ----------------------------------------------------
rm -f logs/blocked_events.jsonl logs/suspensions.json logs/ids.log logs/agent.log

# ---- cleanup on exit ---------------------------------------------------
PIDS=""
trap 'kill $PIDS 2>/dev/null || true; echo "[+] all processes stopped"' EXIT

# ---- 1. PLC simulator --------------------------------------------------
echo "[1] starting PLC simulator on :5020"
$PY src/plc_sim.py --host 127.0.0.1 --port 5020 > logs/plc.log 2>&1 &
PIDS="$! $PIDS"; sleep 1

# ---- 2. Gateway --------------------------------------------------------
echo "[2] starting Gateway on :5021 → PLC :5020"
$PY src/gateway.py --listen 5021 --plc-host 127.0.0.1 --plc-port 5020 \
    > logs/gateway.log 2>&1 &
PIDS="$! $PIDS"; sleep 1

# ---- 3. IDS (sniffs port 5021 — the gateway-facing side) ---------------
echo "[3] starting IDS (sudo) — sniffing port 5021"
sudo "$PY" -u src/modbus_ids.py -i lo --port 5021 --timeout 90 \
    -w logs/demo.pcap 2>&1 | tee logs/ids.log &
IDS_PID=$!; PIDS="$IDS_PID $PIDS"
for _ in $(seq 50); do
  grep -q "sniffing on" logs/ids.log 2>/dev/null && break; sleep 0.2
done
grep -q "sniffing on" logs/ids.log || {
  echo "[!] IDS did not start — check logs/ids.log"
  exit 1
}

# ---- 4. AI Agent -------------------------------------------------------
echo "[4] starting AI agent"
# shellcheck disable=SC2086
$PY src/agent.py $AGENT_FLAGS > logs/agent.log 2>&1 &
PIDS="$! $PIDS"; sleep 2

# ---- 5. HMI (legitimate traffic through gateway) -----------------------
echo "[5] starting HMI → gateway :5021"
$PY src/hmi_client.py --host 127.0.0.1 --port 5021 \
    --src 127.0.0.20 --count 60 > logs/hmi.log 2>&1 &
PIDS="$! $PIDS"; sleep 8

# ---- 6. Attacker (through gateway — attacks will be blocked) -----------
echo "[6] launching attacks → gateway :5021"
echo "    (gateway will block dangerous writes; agent will decide suspensions)"
$PY src/attacker.py --host 127.0.0.1 --port 5021 \
    --src 127.0.0.66 all 2>&1 | tee logs/attacker.log

# ---- wait for IDS to finish its timeout --------------------------------
echo "[*] waiting for IDS to finish (90s timeout) ..."
wait $IDS_PID || true

echo ""
echo "======================================================"
echo " Demo complete. Results:"
echo "   logs/blocked_events.jsonl  — gateway block log"
echo "   logs/agent.log             — AI agent decisions"
echo "   logs/suspensions.json      — active suspensions"
echo "   logs/alerts.jsonl          — IDS alert log"
echo "   logs/demo.pcap             — full packet capture"
echo "======================================================"

# Show a quick summary
echo ""
echo "--- Blocked events (gateway) ---"
wc -l logs/blocked_events.jsonl 2>/dev/null | awk '{print $1 " requests blocked"}'

echo ""
echo "--- Agent decisions ---"
grep -E "\[ACTION\]|\[MOCK\] decision|\[DRY-RUN\]|AGENT DECISION" logs/agent.log 2>/dev/null || echo "  (none logged)"

echo ""
echo "--- Suspensions enforced ---"
if [ -f logs/suspensions.json ]; then cat logs/suspensions.json; else echo "  (none)"; fi
