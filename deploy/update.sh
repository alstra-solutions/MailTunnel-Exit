#!/bin/bash
set -euo pipefail
IFS= read -rt 3 -n 32 request
exec 0</dev/null
[[ "$request" == "update-main" ]] || exit 1
exec 3>&1
exec 1>&2
repo=https://github.com/alstra-solutions/MailTunnel-Exit.git
[[ "$(git remote get-url origin)" == "$repo" ]]
[[ "$(git branch --show-current)" == main ]]
[[ -z "$(git status --porcelain --untracked-files=no)" ]]
git -c protocol.version=2 fetch --no-tags "$repo" refs/heads/main
git merge-base --is-ancestor HEAD FETCH_HEAD
printf 'accepted\n' >&3
exec 3>&-
git merge --ff-only FETCH_HEAD
docker compose config -q
docker compose build exit
docker compose up -d --no-deps --no-build exit
for attempt in {1..20}; do
  if docker compose exec -T exit node -e 'const tls=process.env.BOUNCE_RECEIVER==="true";require(tls?"https":"http").get({host:"127.0.0.1",port:tls?8443:8080,servername:process.env.EXIT_HOST,path:"/challenge"},r=>{let s="";r.on("data",c=>s+=c);r.on("end",()=>process.exit(r.statusCode===200&&/^[a-f0-9]{64}$/.test(s)?0:1))}).on("error",()=>process.exit(1))'; then exit 0; fi
  sleep 1
done
exit 1
