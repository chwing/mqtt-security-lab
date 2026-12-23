# Fail2ban for Mosquitto (brute-force throttling)

Mosquitto logs failed auth as connection failures. A jail bans IPs that
rack up failures, which is the missing "lockout" the brute-force attack
exploits.

**/etc/fail2ban/filter.d/mosquitto.conf**
```
[Definition]
failregex = Client <HOST> disconnected, not authorised\.
            Socket error on client .*, disconnecting\.
ignoreregex =
```

**/etc/fail2ban/jail.d/mosquitto.local**
```
[mosquitto]
enabled  = true
port     = 1883,8883
logpath  = /var/log/mosquitto/mosquitto.log
maxretry = 5
findtime = 60
bantime  = 600
```

Combine with mTLS (C2+): the TLS handshake fails before auth is reached,
so the dictionary never runs.
