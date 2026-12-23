#!/usr/bin/env python3
"""Legitimate smart-home traffic generator (the 'victim' workload).

Publishes realistic telemetry so sniffing/tampering have something to catch
and so latency probes run against a live topic tree.

Usage:  USER_=sensor_temp PASS_=S3nsorTempPass! python3 legit_publisher.py [seconds]
"""
import sys
import os
import time
import json
import random
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "attacks"))
from common import make_client, HOST, PORT  # noqa: E402

DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 30


def main():
    c = make_client("legit-pub", os.environ.get("USER_"), os.environ.get("PASS_"))
    c.connect(HOST, PORT, 60)
    c.loop_start()
    t0 = time.time()
    while time.time() - t0 < DURATION:
        temp = round(20 + random.random() * 6, 2)
        c.publish("home/livingroom/temperature",
                  json.dumps({"temperature": temp}), qos=1)
        c.publish("home/frontdoor/contact",
                  json.dumps({"open": random.random() > 0.8}), qos=1)
        time.sleep(1)
    c.loop_stop()
    print("[legit] done")


if __name__ == "__main__":
    main()
