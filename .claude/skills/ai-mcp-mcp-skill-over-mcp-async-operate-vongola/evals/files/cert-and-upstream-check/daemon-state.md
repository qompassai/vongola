# Daemon state (staged snapshot, primo)
Gateway daemon: a staging daemon IS deployed on primo — binary ~/.local/bin/vongola, unit vongola-staging.service (enabled + active), config ~/.config/vongola/staging.yaml (admin listener 127.0.0.1:19092, token env VONGOLA_STAGING_OPERATOR_TOKEN).
Production daemon: runs on the Oracle box and serves qompass.ai; primo's vongola-mcp cannot read it (operator-local, loopback-only data path).
Expected tool behaviour in this state: primo tool answers describe the staging daemon only, and any report must say so.
