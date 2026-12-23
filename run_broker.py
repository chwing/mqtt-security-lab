"""Minimal amqtt broker runner for live attack validation.
MODE=insecure  -> anonymous allowed (C0)
MODE=auth      -> password file required, no anonymous (C1)
"""
import os, asyncio, logging
from amqtt.broker import Broker

logging.basicConfig(level=logging.WARNING)
MODE = os.environ.get("MODE", "insecure")
PORT = os.environ.get("PORT", "1883")

if MODE == "auth":
    auth = {"allow-anonymous": False,
            "password-file": "/tmp/amqtt_pw",
            "plugins": ["auth_file"]}
else:
    auth = {"allow-anonymous": True, "plugins": ["auth_anonymous"]}

config = {
    "listeners": {"default": {"type": "tcp", "bind": f"0.0.0.0:{PORT}"}},
    "sys_interval": 0,
    "auth": auth,
    "topic-check": {"enabled": False},
}

async def main():
    broker = Broker(config)
    await broker.start()
    print(f"[broker] up MODE={MODE} PORT={PORT}", flush=True)
    while True:
        await asyncio.sleep(3600)

asyncio.run(main())
