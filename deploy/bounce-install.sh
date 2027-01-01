#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && $PWD == /opt/mailtunnel-exit && $(stat -c %u .) == 0 ]]
[[ ${1:-} =~ ^[a-z0-9.-]+$ && $1 == *.* && $1 != *..* ]]
[[ -f .env && ! -L .env && ! -e compose.override.yml ]]
[[ ! -e compose.override.yaml || -L compose.override.yaml && $(readlink compose.override.yaml) == compose.bounce.yaml ]]
if grep -q '^BOUNCE_CONTROLLER=' .env; then
  grep -Fxq "BOUNCE_CONTROLLER=$1" .env
else
  printf '\nBOUNCE_CONTROLLER=%s\n' "$1" >> .env
fi
bash deploy/bounce-cert.sh
[[ -L compose.override.yaml ]] || ln -s compose.bounce.yaml compose.override.yaml
docker compose config -q
cat >/etc/systemd/system/mailtunnel-bounce-cert.service <<'UNIT'
[Unit]
Description=Refresh MailTunnel SMTP certificate in RAM
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
ExecStart=/bin/bash /opt/mailtunnel-exit/deploy/bounce-cert.sh
UNIT
cat >/etc/systemd/system/mailtunnel-bounce-cert.timer <<'UNIT'
[Unit]
Description=Refresh MailTunnel SMTP certificate
[Timer]
OnBootSec=30s
OnUnitActiveSec=6h
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now mailtunnel-bounce-cert.timer
docker compose build exit
docker compose up -d --no-deps gateway
docker compose up -d --no-deps --no-build exit
