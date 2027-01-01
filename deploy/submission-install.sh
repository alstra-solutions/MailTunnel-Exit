#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && $PWD == /opt/mailtunnel-exit && $(stat -c %u .) == 0 ]]
[[ ${1:-} =~ ^[a-z0-9.-]+$ && $1 == *.* && $1 != *..* ]]
[[ -f .env && ! -L .env ]]
chmod 600 .env
if grep -q '^SUBMISSION_CONTROLLER=' .env; then
  grep -Fxq "SUBMISSION_CONTROLLER=$1" .env
else
  printf '\nSUBMISSION_CONTROLLER=%s\n' "$1" >> .env
fi
bash deploy/bounce-cert.sh submission
docker compose config -q
install -m 0644 deploy/mailtunnel-submission-cert.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mailtunnel-submission-cert.timer
docker compose build exit
docker compose up -d --no-deps --no-build exit
