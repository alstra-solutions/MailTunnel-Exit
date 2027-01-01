#!/bin/bash
# Resolve both name and number before making any host changes.
set -euo pipefail
name=mailtunnel-update
number=61372
lookup_entry(){
  local entry rc
  if entry=$(getent "$1" "$2"); then
    printf '%s' "$entry"
  else
    rc=$?
    [[ "$rc" == 2 ]] || exit "$rc"
  fi
}
conflict(){
  echo 'The dedicated account requires an unused UID/GID 61372 or a matching non-login mailtunnel-update account. No existing account will be repurposed.' >&2
  exit 1
}
user=$(lookup_entry passwd "$name")
group=$(lookup_entry group "$name")
[[ "$user" == "$(lookup_entry passwd "$number")" ]] || conflict
[[ "$group" == "$(lookup_entry group "$number")" ]] || conflict
if [[ -n "$group" ]]; then
  IFS=: read -r group_name _ gid members <<<"$group"
  [[ "$group_name" == "$name" && "$gid" == "$number" && -z "$members" ]] || conflict
fi
if [[ -n "$user" ]]; then
  IFS=: read -r account _ uid gid _ _ shell <<<"$user"
  [[ "$account" == "$name" && "$uid" == "$number" && "$gid" == "$number" && -n "$group" ]] || conflict
  case "$shell" in /sbin/nologin|/usr/sbin/nologin|/bin/false|/usr/bin/false) exit 0;; *) conflict;; esac
fi
nologin=$(command -v nologin)
[[ "$nologin" == /usr/sbin/nologin || "$nologin" == /sbin/nologin ]] || conflict
if [[ -z "$group" ]]; then
  groupadd --system --gid "$number" "$name"
fi
useradd --system --uid "$number" --gid "$number" --home-dir /nonexistent --no-create-home --shell "$nologin" "$name"
