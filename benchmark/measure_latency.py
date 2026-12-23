#!/usr/bin/env python3
"""Measure end-to-end delivery latency through the broker.

A single client subscribes to a probe topic and publishes timestamped
messages to it, measuring round-trip (publish -> broker -> deliver) latency.
Run it once for a baseline, and again while an attack (e.g. publish flood)
is active, to quantify the DoS impact.

Usage:  python3 measure_latency.py [samples] [interval_s]
        defaults: 50 samples, 0.1s apart
Outputs min/avg/p95/max in milliseconds (and appends CSV to /results).
"""
import sys
import os
import time
import statistics
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "attacks"))
from common import make_client, HOST, PORT, target_str  # noqa: E402

SAMPLES = int(sys.argv[1]) if len(sys.argv) > 1 else 50
INTERVAL = float(sys.argv[2]) if len(sys.argv) > 2 else 0.1
TOPIC = "probe/latency"
LABEL = os.environ.get("LABEL", "run")

lat = []
pending = {}


def on_message(c, u, msg):
    now = time.time()
    try:
        seq, t0 = msg.payload.decode().split(":")
        lat.append((now - float(t0)) * 1000.0)
    except Exception:
        pass


def main():
    c = make_client("probe", os.environ.get("USER_"), os.environ.get("PASS_"))
    c.on_message = on_message
    c.connect(HOST, PORT, 60)
    c.loop_start()
    c.subscribe(TOPIC, qos=1)
    time.sleep(0.3)
    print(f"[probe] {target_str()} label={LABEL} samples={SAMPLES}")
    for i in range(SAMPLES):
        c.publish(TOPIC, f"{i}:{time.time()}", qos=1)
        time.sleep(INTERVAL)
    time.sleep(0.5)
    c.loop_stop()
    if not lat:
        print("[probe] RESULT: no samples delivered (broker overloaded/blocked)")
        return
    lat.sort()
    p95 = lat[int(len(lat) * 0.95) - 1]
    stats = (min(lat), statistics.mean(lat), p95, max(lat), len(lat))
    print(f"[probe] RESULT {LABEL}: delivered {stats[4]}/{SAMPLES}  "
          f"min={stats[0]:.1f} avg={stats[1]:.1f} p95={stats[2]:.1f} "
          f"max={stats[3]:.1f} ms")
    try:
        os.makedirs("/results", exist_ok=True)
        new = not os.path.exists("/results/latency.csv")
        with open("/results/latency.csv", "a") as f:
            if new:
                f.write("label,delivered,samples,min_ms,avg_ms,p95_ms,max_ms\n")
            f.write(f"{LABEL},{stats[4]},{SAMPLES},{stats[0]:.1f},"
                    f"{stats[1]:.1f},{stats[2]:.1f},{stats[3]:.1f}\n")
    except Exception:
        pass


if __name__ == "__main__":
    main()
