#!/bin/sh
# Generates a throw-away self-signed cert (lab only) and starts the lab on 127.0.0.1:8088 (http) / :8443 (https).
set -e
cd "$(dirname "$0")"
[ -f certs/lab.crt ] || openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=localhost" \
  -keyout certs/lab.key -out certs/lab.crt 2>/dev/null
docker compose -f compose.yaml up -d
