# MQTT Security Lab — Attacks & Countermeasures

Reproducible, containerized lab for the IoT Security project (Project 2:
*MQTT Protocol Security, Attacks, and Countermeasures*). It deploys an MQTT
broker in four progressively hardened profiles (**C0 → C3**), runs a set of
attacks against them, applies countermeasures, and measures the security vs
performance trade-off.

> ⚠️ **Lab use only.** Every attack runs against the included broker on an
> isolated Docker network. Do not point these tools at any system you don't
> own.

## Security profiles

| Profile | What it adds | Defeats |
|---|---|---|
| **C0** insecure | anonymous, plaintext, no limits | — (baseline) |
| **C1** auth | username/password + per-topic ACL | anonymous access, wildcard abuse |
| **C2** TLS/mTLS | TLS 1.2 + client certificates | sniffing, on-path MiTM, pre-auth brute force |
| **C3** hardened | size/rate/queue/connection caps, MQTT v5 flow control | publish flood, LWT flood, SlowTT |

Payload **signing + timestamps** (`defense/sign_payload.py`) add integrity
and replay/freshness protection on top, since TLS does not stop a *valid*
client from publishing forged data.

## Attacks

| # | Attack | Script | Live-tested |
|---|---|---|---|
| 1 | Eavesdropping / sniffing | `attacks/01_sniff.py` | ✅ |
| 2 | On-path MiTM, length-preserving tamper | `attacks/02_mitm_tamper.py` | — |
| 3 | Credential brute force | `attacks/03_bruteforce.py` | ✅ |
| 4 | Unauthorized wildcard subscribe (ACL) | `attacks/04_wildcard_abuse.py` | — |
| 5 | Publish flooding (DoS) | `attacks/05_publish_flood.py` | ✅ |
| 6 | Last-Will (LWT) flooding | `attacks/06_lwt_flood.py` | — |
| 7 | SlowTT (slow-rate connection DoS) | `attacks/07_slowtt.py` | — |

Measured outcomes for the three live-tested attacks are in
[`results/RESULTS.md`](results/RESULTS.md).

## Quick start (Docker)

```bash
# 1. one-time: generate lab certs (non-secret, for C2/C3)
bash broker/certs/gen_certs.sh

# 2. one-time: hash the passwords (needs mosquitto_passwd)
bash defense/make_passwords.sh

# 3. bring up a profile (c0_insecure | c1_auth | c2_tls | c3_hardened)
PROFILE=c0_insecure docker compose up -d broker attacker clients

# 4. generate legitimate traffic + run an attack
docker compose exec clients  python3 /benchmark/legit_publisher.py 30 &
docker compose exec attacker python3 /attacks/01_sniff.py 8

# 5. DoS: baseline vs under-flood latency
docker compose exec clients  python3 /benchmark/measure_latency.py 40 0.1   # baseline
docker compose exec attacker python3 /attacks/05_publish_flood.py 30 2000 200 &
docker compose exec clients  python3 /benchmark/measure_latency.py 40 0.1   # under attack

# switch profile
docker compose down && PROFILE=c3_hardened docker compose up -d broker
```

For TLS profiles (c2/c3), attack/benchmark scripts take `TLS=1 PORT=8883
CAFILE=/certs/ca.crt CERT=/certs/client.crt KEY=/certs/client.key`.

## Run without Docker

Any MQTT broker works. A quick local broker for validation:

```bash
pip install amqtt paho-mqtt
# insecure broker on :1883  (see run_broker.py in the repo root notes)
python3 run_broker.py          # MODE=insecure|auth, PORT=...
HOST=127.0.0.1 PORT=1883 python3 attacks/01_sniff.py 8
```

(This is how the three live results in `results/` were produced — an `amqtt`
broker standing in for Mosquitto. On Python 3.13+, hash broker passwords with
Argon2, not sha512_crypt.)

## Layout

```
broker/config/{c0_insecure,c1_auth,c2_tls,c3_hardened}/mosquitto.conf
broker/certs/gen_certs.sh          # CA + server + client certs for mTLS
attacks/                           # 7 attack scripts + common.py + Dockerfile
defense/                           # sign_payload.py, make_passwords.sh, fail2ban
benchmark/                         # measure_latency.py, legit_publisher.py
results/                           # RESULTS.md + captured CSVs
docker-compose.yml
```

## Team split (suggested)

- **A** — sniffing, MiTM, replay → TLS + payload signing
- **B** — brute force, wildcard abuse → auth, ACL, mTLS
- **C** — publish flood, LWT flood, SlowTT → C3 limits
- **D** — benchmarking, monitoring, reproducibility (+ one attack from C)

Each member owns their attacks end-to-end (attack → defence → measurement)
so they can defend it in the individual evaluation.
