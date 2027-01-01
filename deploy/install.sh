#!/bin/bash
set -euo pipefail
[[ "$EUID" == 0 && "$PWD" == /opt/mailtunnel-exit ]]
[[ "$(git remote get-url origin)" == https://github.com/alstra-solutions/MailTunnel-Exit.git ]]
[[ "$(stat -c %u .)" == 0 && ! -L .env ]]
test -f .env
chmod 600 .env
docker compose config -q
bash deploy/account.sh
install -D -m 0700 deploy/update.sh /usr/local/libexec/mailtunnel-update
install -m 0644 deploy/mailtunnel-update.socket deploy/mailtunnel-update@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mailtunnel-update.socket
systemctl is-active --quiet mailtunnel-update.socket
docker compose up -d --build --no-deps exit
