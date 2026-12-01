# One image for every Python role in the lab: plc-sim, hmi, attacker, ids, openplc-init
FROM python:3.12-slim
# libpcap lets Scapy compile BPF filters in the kernel (faster, fewer drops)
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 tcpdump iproute2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ src/
COPY config/ config/
COPY openplc/ openplc/
WORKDIR /app/src
