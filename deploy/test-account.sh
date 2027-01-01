#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
temp=$(mktemp -d)
trap 'rm -- "$temp/getent" "$temp/useradd" "$temp/groupadd" "$temp/actions"; rmdir "$temp"' EXIT
cat >"$temp/getent" <<'MOCK'
#!/bin/bash
case "$1:$2" in
passwd:mailtunnel-update) result=$USER_NAME;;
passwd:61372) result=$USER_ID;;
group:mailtunnel-update) result=$GROUP_NAME;;
group:61372) result=$GROUP_ID;;
*) exit 3;;
esac
[[ -n "$result" ]] || exit 2
echo "$result"
MOCK
for command in useradd groupadd; do
  printf '%s\n' '#!/bin/bash' 'echo "${0##*/}" >>"$OUTPUT"' >"$temp/$command"
done
chmod 700 "$temp/"*
export OUTPUT="$temp/actions"
export PATH="$temp:/usr/sbin:/usr/bin:/bin"
export USER_NAME='' USER_ID='' GROUP_NAME='' GROUP_ID=''
: >"$OUTPUT"
bash deploy/account.sh
[[ "$(cat "$OUTPUT")" == $'groupadd\nuseradd' ]]
group='mailtunnel-update:x:61372:'
user='mailtunnel-update:x:61372:61372::/nonexistent:/usr/sbin/nologin'
: >"$OUTPUT"
GROUP_ID="$group" GROUP_NAME="$group" bash deploy/account.sh
[[ "$(cat "$OUTPUT")" == useradd ]]
: >"$OUTPUT"
export GROUP_NAME="$group" GROUP_ID="$group" USER_NAME="$user" USER_ID="$user"
bash deploy/account.sh
reject(){
  if env "$@" bash deploy/account.sh 2>/dev/null; then exit 1; fi
  [[ ! -s "$OUTPUT" ]]
}
reject USER_ID='other:x:61372:61372::/home/other:/bin/bash'
reject USER_NAME='mailtunnel-update:x:10:10::/:/sbin/nologin'
reject GROUP_ID='other:x:61372:'
reject GROUP_NAME='mailtunnel-update:x:100:'
reject USER_NAME="${user%:*}:/bin/bash" USER_ID="${user%:*}:/bin/bash"
reject GROUP_NAME="${group}other" GROUP_ID="${group}other"
echo 'Dedicated account checks passed'
