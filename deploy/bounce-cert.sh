#!/bin/bash
# Copy only this host's Caddy leaf and key to an ephemeral read-only mount.
set -euo pipefail
umask 077
cd /opt/mailtunnel-exit
[[ $EUID == 0 && $(stat -f -c %T /run) == tmpfs ]]
host=$(sed -n 's/^EXIT_HOST=//p' .env)
[[ $host =~ ^[a-z0-9.-]+$ && $host != *..* ]]
gateway=$(docker compose ps -q gateway)
root=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$gateway")
[[ -n $root && -d $root/caddy/certificates ]]
case "${1:-bounce}" in
  bounce|submission) dir="/run/mailtunnel-${1:-bounce}" ;;
  *) exit 1 ;;
esac
install -d -m 0750 -o root -g 61372 "$dir"
tmp=$(mktemp "$dir/.new.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
for cert in "$root"/caddy/certificates/*/"$host"/"$host".crt; do
  [[ -f $cert && -f ${cert%.crt}.key ]] || continue
  openssl x509 -in "$cert" -noout -checkhost "$host" -checkend 3600 >/dev/null || continue
  cmp -s <(openssl x509 -in "$cert" -pubkey -noout) <(openssl pkey -in "${cert%.crt}.key" -pubout) || continue
  cat "$cert" "${cert%.crt}.key" > "$tmp"
  if ! cmp -s "$tmp" "$dir/tls.pem"; then
    chgrp 61372 "$tmp"
    chmod 0640 "$tmp"
    mv "$tmp" "$dir/tls.pem"
  fi
  exit 0
done
exit 1
