#!/usr/bin/env bash
# public-check.sh - checks from the internet (check-host.net nodes in several countries) that the appliance's public
# address answers neither ping nor TCP on the listed ports; also queries Shodan InternetDB (passive)
#   ./public-check.sh <public-ip> [ports...]      default ports: 6514 22 80 443 1514 1515
# After deployment every check should time out (only ESET addresses may reach 6514/tcp). Exit status 0 when nothing
# answered, 1 when a node got a reply or a check could not be completed.
# The address is sent to check-host.net and internetdb.shodan.io (third-party services).
set -uo pipefail
IP="${1:?usage: public-check.sh <public-ip> [ports...]}"; shift || true
PORTS=("$@"); [[ ${#PORTS[@]} -eq 0 ]] && PORTS=(6514 22 80 443 1514 1515)
[[ "$IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "not an IPv4 address: $IP"; exit 1; }
echo "public address: $IP"
req(){ curl -s --max-time 30 -H 'Accept: application/json' "https://check-host.net/$1&max_nodes=4" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p'; }
ids=(); kinds=(); bad=0
ids+=("$(req "check-ping?host=$IP")"); kinds+=("ping")
for p in "${PORTS[@]}"; do ids+=("$(req "check-tcp?host=$IP:$p")"); kinds+=("tcp/$p"); sleep 1; done
sleep 25
echo "=== check-host.net"
for i in "${!ids[@]}"; do
  if [[ -z "${ids[$i]}" ]]; then printf '%-9s request failed (no request id)\n' "${kinds[$i]}"; bad=1; continue; fi
  r="$(curl -s --max-time 30 -H 'Accept: application/json' "https://check-host.net/check-result/${ids[$i]}")"
  nodes=$(grep -o '\.node\.check-host\.net' <<<"$r" | wc -l)
  pending=$(grep -o ':null' <<<"$r" | wc -l)          # a node that has not finished reports null
  if [[ "${kinds[$i]}" == ping ]]; then
    ok=$(grep -o '"OK"' <<<"$r" | wc -l)
    printf '%-9s %s nodes, %s OK replies (expected 0)%s\n' ping "$nodes" "$ok" "$( (( pending > 0 )) && echo ", $pending node(s) still running")"
    (( ok > 0 )) && bad=1
  else
    open=$(grep -o '"time"' <<<"$r" | wc -l)
    printf '%-9s %s nodes, %s connected (expected 0)%s\n' "${kinds[$i]}" "$nodes" "$open" "$( (( pending > 0 )) && echo ", $pending node(s) still running")"
    (( open > 0 )) && bad=1
  fi
  (( nodes == 0 || pending > 0 )) && bad=1
done
echo "=== Shodan InternetDB (passive)"
curl -s --max-time 30 "https://internetdb.shodan.io/$IP" | sed 's/^{"detail":"No information available"}$/no record (good)/'
echo
(( bad == 0 )) && echo "RESULT: nothing reachable from the public nodes" || echo "RESULT: a reply was received or a check did not complete; re-run or investigate"
exit $bad
