#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sends each request in SRS Table 4.7 to a running Rockgel server with curl, and checks the answers
# (T-R11b step 8). Uses fresh random keys, so it is safe to run against any server.
#
#   scripts/api-check.sh https://rockgel.example.org
#   CURL_OPTS="--cacert caddy-root.crt" scripts/api-check.sh https://192.168.1.20   # local test server
# Runs with the bash 3.2 and BSD tools that come with macOS, as well as on Linux.
set -uo pipefail
BASE="${1:?usage: api-check.sh https://<server>}"
BASE="${BASE%/}"
HOST="${BASE#https://}"
read -r -a OPTS <<< "${CURL_OPTS:-}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

b64url() { base64 | tr '+/' '-_' | tr -d '=\n'; }
rand() { head -c "$1" /dev/urandom | b64url; }
sha() { printf '%s' "$1" | tr -- '-_' '+/' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 --decode | openssl dgst -sha256 -binary | b64url; }
# status METHOD PATH [KEY] [curl args...]: prints the HTTP status only
status() {
  local m="$1" p="$2" k="${3:-}"; shift 3 2>/dev/null || shift $#
  local auth=(); [[ -n "$k" ]] && auth=(-H "Authorization: Bearer $k")
  # ${a[@]+"${a[@]}"} turns an empty list into nothing; bash 3.2 (macOS) calls a plain "${a[@]}" unbound.
  curl -s ${OPTS[@]+"${OPTS[@]}"} -o "$TMP/body" -w '%{http_code}' -X "$m" ${auth[@]+"${auth[@]}"} "$@" "$BASE$p"
}
check() { # check "description" expected actual [extra condition result]
  if [[ "$3" == "$2" && "${4:-ok}" == "ok" ]]; then PASS=$((PASS+1)); printf '  ok    %-58s %s\n' "$1" "$3"
  else FAIL=$((FAIL+1)); printf '  FAIL  %-58s got %s, expected %s %s\n' "$1" "$3" "$2" "${4:-}"; fi
}
upload() { status POST /v1/backups "$1" -H 'Rockgel-Backup-Format: 1' -H 'Content-Type: application/octet-stream' --data-binary "@$2"; }

echo "Rockgel API check against $BASE"
head -c 1000 /dev/urandom > "$TMP/small"
head -c 1000 /dev/urandom > "$TMP/other"

check "List backups with no access key" 401 "$(status GET /v1/backups "")"
check "List backups with a wrong access key" 401 "$(status GET /v1/backups "$(rand 32)")"

head -c $((33*1024*1024)) /dev/zero > "$TMP/big"
check "Upload a 33 MiB file" 413 "$(upload "$(rand 32)" "$TMP/big")"

K="$(rand 32)"; codes=""
for i in $(seq 1 61); do codes+="$(status GET /v1/backups "$K") "; done
last="${codes% }"; last="${last##* }"
check "61 requests within one minute with one key (61st)" 429 "$last"

K="$(rand 32)"
for i in 1 2 3 4; do upload "$K" "$TMP/small" > /dev/null; cp "$TMP/body" "$TMP/up$i"; done
s="$(status GET /v1/backups "$K")"
n="$(grep -o '"id"' "$TMP/body" | wc -l | tr -d ' ')"
first_kept="$(grep -o '"id":"[^"]*"' "$TMP/up2" | cut -d'"' -f4)"
grep -q "$first_kept" "$TMP/body" && ! grep -q "$(grep -o '"id":"[^"]*"' "$TMP/up1" | cut -d'"' -f4)" "$TMP/body" && ok=ok || ok="(wrong backups kept)"
check "List backups with the right key after 4 uploads ($n listed)" 200 "$s" "$([[ $n == 3 ]] && echo "$ok" || echo "($n listed, expected 3)")"

ID="$(grep -o '"id":"[^"]*"' "$TMP/up4" | cut -d'"' -f4)"
s="$(status GET "/v1/backups/$ID" "$K")"
cmp -s "$TMP/body" "$TMP/small" && same=ok || same="(file differs)"
check "Download a backup" 200 "$s" "$same"
check "Then delete all" 204 "$(status DELETE /v1/backups "$K")"
s="$(status GET /v1/backups "$K")"
grep -q '"backups":\[\]' "$TMP/body" && empty=ok || empty="(not empty)"
check "A following list returns no backups" 200 "$s" "$empty"

# A group, as the phones would set it up (docs/sync-protocol.md): one key per phone.
PARTNER="$(rand 32)"; VIEWER="$(rand 32)"; VENDOR="$(rand 32)"
GMB="$(rand 32)"; VMB="$(rand 32)"
J=(-H 'Content-Type: application/json')
status PUT "/v1/mailboxes/$GMB" "$PARTNER" > /dev/null
status PUT "/v1/mailboxes/$GMB/grants/$(sha "$VIEWER")" "$PARTNER" "${J[@]}" -d '{"role":"reader"}' > /dev/null
status PUT "/v1/mailboxes/$VMB" "$PARTNER" > /dev/null
status PUT "/v1/mailboxes/$VMB/grants/$(sha "$VENDOR")" "$PARTNER" "${J[@]}" -d '{"role":"reader"}' > /dev/null
status POST "/v1/mailboxes/$GMB/messages" "$PARTNER" -H 'Content-Type: application/octet-stream' --data-binary "@$TMP/small" > /dev/null

s="$(status GET "/v1/mailboxes/$GMB/messages" "$VIEWER")"
grep -q '"seq":1,"body":"' "$TMP/body" && msgs=ok || msgs="(unexpected body)"
check "Fetch a mailbox with the right key" 200 "$s" "$msgs"

check "Fetch the group mailbox with a vendor's key" 403 "$(status GET "/v1/mailboxes/$GMB/messages" "$VENDOR")"

# Remove the viewer: a new mailbox for the phones that stay, then the old one is deleted.
GMB2="$(rand 32)"
status PUT "/v1/mailboxes/$GMB2" "$PARTNER" > /dev/null
status DELETE "/v1/mailboxes/$GMB" "$PARTNER" > /dev/null
check "Fetch a mailbox with the old key after a member is removed" 401 "$(status GET "/v1/mailboxes/$GMB/messages" "$VIEWER")"

T1="$(rand 32)"; T2="$(rand 32)"
status POST /v1/invites "$PARTNER" "${J[@]}" -d "{\"token\":\"$T1\"}" > /dev/null
status POST "/v1/invites/$T1/request" "" --data-binary "@$TMP/small" > /dev/null
# Someone else using the link afterwards (repeating the same request is a safe retry, and gets 202).
check "Request an invite that was already used" 410 "$(status POST "/v1/invites/$T1/request" "" --data-binary "@$TMP/other")"
# A step repeated with the same bytes, as a phone does when an answer is lost, gets the same answer.
T3="$(rand 32)"
status POST /v1/invites "$PARTNER" "${J[@]}" -d "{\"token\":\"$T3\"}" > /dev/null
codes=""
for step in request request approve approve; do
  if [[ $step == request ]]; then codes+="$(status POST "/v1/invites/$T3/request" "" --data-binary "@$TMP/small") "
  else codes+="$(status POST "/v1/invites/$T3/approve" "$PARTNER" --data-binary "@$TMP/other") "; fi
done
codes+="$(status GET "/v1/invites/$T3/response" "") "; cp "$TMP/body" "$TMP/welcome"
codes+="$(status GET "/v1/invites/$T3/response" "")"
cmp -s "$TMP/welcome" "$TMP/other" && cmp -s "$TMP/body" "$TMP/other" && same=ok || same="(welcome differs)"
status DELETE "/v1/invites/$T3/response" "" > /dev/null
check "Repeat a join request, approval and collection (same bytes)" "202 202 204 204 200 200" "$codes" "$same"
check "Request an invite that doesn't exist or has expired" 410 "$(status POST "/v1/invites/$T2/request" "" --data-binary "@$TMP/small")"

# Plain HTTP: the connection must be closed with nothing returned.
out="$(curl -s -o "$TMP/plain" -w '%{http_code}' "http://$HOST/v1/backups" 2>/dev/null)"; rc=$?
if [[ -s "$TMP/plain" ]]; then res="data returned"; elif [[ "$out" == "000" ]]; then res="refused"; else res="HTTP $out"; fi
check "Any request over plain HTTP" refused "$res"

echo "$PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
