# Tooling image for attackers + legitimate clients.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        mosquitto-clients iproute2 tcpdump net-tools \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir paho-mqtt==2.1.0

WORKDIR /attacks
