"""Shared helpers for the MQTT attack/benchmark scripts.

Everything is parametrised by environment variables so the same script
runs against any profile (c0..c3) and against a local broker or the
docker broker:

    HOST     broker host           (default 127.0.0.1)
    PORT     broker port           (default 1883; use 8883 for TLS)
    TLS      "1" to enable TLS      (default off)
    CAFILE   CA cert for TLS
    CERT     client cert (mTLS)
    KEY      client key  (mTLS)
"""
import os
import ssl
import paho.mqtt.client as mqtt

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "1883"))
USE_TLS = os.environ.get("TLS", "0") == "1"
CAFILE = os.environ.get("CAFILE", "/certs/ca.crt")
CERT = os.environ.get("CERT", "/certs/client.crt")
KEY = os.environ.get("KEY", "/certs/client.key")


def make_client(client_id="", username=None, password=None, clean=True):
    """Return a configured (not yet connected) paho client (MQTT v3.1.1)."""
    c = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=client_id,
        clean_session=clean,
    )
    if username is not None:
        c.username_pw_set(username, password)
    if USE_TLS:
        c.tls_set(
            ca_certs=CAFILE,
            certfile=CERT if os.path.exists(CERT) else None,
            keyfile=KEY if os.path.exists(KEY) else None,
            cert_reqs=ssl.CERT_REQUIRED,
            tls_version=ssl.PROTOCOL_TLSv1_2,
        )
        # lab certs use CN=broker; allow connecting by IP in the lab
        c.tls_insecure_set(True)
    return c


def target_str():
    return f"{HOST}:{PORT} (TLS={'on' if USE_TLS else 'off'})"
