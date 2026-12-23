# Measured Results — 3 core attacks

Validated live on a running MQTT broker in the lab. The broker used for
these runs was a Python MQTT broker (`amqtt`) standing in for Mosquitto so
the attacks could be executed without Docker; the Docker/Mosquitto profiles
(C0–C3) in `broker/config/` are the shipping testbed and reproduce the same
behaviour. Dates/figures below are from this environment and will vary by
hardware.

## 1. Eavesdropping / sniffing (`attacks/01_sniff.py`)

| Profile | Result |
|---|---|
| **C0** (anonymous, plaintext) | Anonymous client subscribed to `#` and **captured 17/17 messages** in clear text (temperatures, door state). Saved to `sniff_capture.csv`. |
| **C1** (auth) | Connection **refused — "Not authorized"**, 0 messages captured. |

**Takeaway:** authentication stops the unauthenticated sniffer; only TLS
(C2+) stops an *on-path* sniffer, because C1 traffic is still plaintext.

## 2. Credential brute force (`attacks/03_bruteforce.py`)

| Target account | Result |
|---|---|
| **admin** (weak pw `1234`) | **Cracked in 7 tries, 7.96 s** — no lockout, so the dictionary ran freely. |
| **dashboard** (strong pw) | **Not found** in the 12-word dictionary. |

Sanity: anonymous and `admin:wrongpass` both refused (rc=135); `admin:1234`
accepted (rc=0) — confirms auth is actually enforced.

**Takeaway:** weak password + no lockout = trivial compromise. Mitigate with
strong passwords, Fail2ban (throttle repeated failures), and mTLS (C2+),
which refuses the TLS handshake before auth is ever reached.

## 3. Publish-flood DoS (`attacks/05_publish_flood.py` + `benchmark/measure_latency.py`)

End-to-end delivery latency for a *legitimate* client, measured on C0:

| Condition | Delivered | avg latency | p95 | max |
|---|---|---|---|---|
| **Baseline** (no attack) | 40/40 | **1.1 ms** | 1.3 ms | 1.3 ms |
| **Light flood** (8 clients × 6000 msgs) | 60/60 | **2,440 ms** | 5,042 ms | 5,340 ms |
| **Heavy flood** (30 clients × 1500 msgs, ~7,600 msg/s) | **0/40** | — | — | — (total denial) |

**Takeaway:** a flood pushed legitimate latency from ~1 ms to ~2.4 s
(≈2,200×), and a heavier flood caused **complete starvation** — no
legitimate messages delivered. This matches the literature (Hadded et al.
and the 2026 threat paper report comparable latency blow-ups). Mitigate with
the C3 caps: `message_size_limit`, `max_inflight_messages`,
`max_queued_messages/bytes`, `receive_maximum`, and connection limits.

---

### Not run live (scripts shipped, to run in the Docker testbed)
MiTM length-preserving tamper (`02`), wildcard/ACL abuse (`04`), LWT flooding
(`06`), SlowTT slow-DoS (`07`). The C3 Mosquitto limits that defeat 06/07 are
config directives best verified against real Mosquitto in Docker.
