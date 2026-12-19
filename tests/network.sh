#!/bin/sh
# Run inside a disposable Linux VM as root with both binaries on PATH.
set -eu
umask 077
[ -c /dev/net/tun ] || modprobe tun
if [ ! -c /dev/net/tun ]; then mkdir -p /dev/net; mknod /dev/net/tun c 10 200; fi
tmp=$(mktemp -d)
prefix=dx$$
created=""
cleanup(){
 for ns in $created; do
  for pid in $(ip netns pids "$ns"); do kill "$pid" 2>/dev/null || :; done
  ip netns del "$ns" || :
 done
 rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
run(){ ns=$1; shift; ip netns exec "$prefix-$ns" "$@"; }
for node in user gw direct relay nat conn lan; do
 ns=$prefix-$node; ip netns add "$ns"; created="$ns $created"
 run "$node" ip link set lo up
 run "$node" sysctl -qw net.ipv4.ip_forward=1
done
link(){
 a=$1; b=$2; n=$3
 run "$a" ip link add "eth$n" type veth peer name "end$n" netns "$prefix-$b"
 run "$b" ip link set "end$n" name "eth$n"
 for side in "$a:1" "$b:2"; do
  run "${side%:*}" ip addr add "10.10.$n.${side#*:}/24" dev "eth$n"
  run "${side%:*}" ip link set "eth$n" up
 done
}
link user gw 1; link gw relay 2; link gw direct 3
link relay nat 4; link nat conn 5; link conn lan 6
run user ip route add default via 10.10.1.2
run gw ip route add default via 10.10.3.2
run relay ip route add 10.10.1.0/24 via 10.10.2.1
run direct ip route add default via 10.10.3.1
run conn ip route add default via 10.10.5.1
run nat nft add table ip lab
run nat nft 'add chain ip lab post { type nat hook postrouting priority srcnat; }'
run nat nft add rule ip lab post oifname eth4 masquerade
for node in direct relay; do
 for last in 1 2 3; do run "$node" ip addr add "198.18.0.$last/32" dev lo; done
done
for node in direct relay; do
 for last in 1 2 3; do
  run "$node" dex-probe serve "198.18.0.$last:9000" "$node" &
 done
done
run nat dex-probe serve 10.10.4.2:9000 nat &
run lan dex-probe serve 10.10.6.2:9000 lan &
newkey(){ wg genkey > "$tmp/$1.key"; wg pubkey < "$tmp/$1.key"; }
rp=$(newkey relay); cp=$(newkey conn)
export DEX_TEST_UUID=$(cat /proc/sys/kernel/random/uuid)
dex-probe cert "$tmp"
cat > "$tmp/gw.json" <<JSON
{"domains":{"listen":"10.10.1.2:53","defaultDNS":"10.10.3.2:5353",
"nodes":{"relaynode":{"type":"socks","endpoint":"10.10.2.2:1080"},"secure":{"type":"vless","endpoint":"10.10.2.2:8443","uuidEnv":"DEX_TEST_UUID","serverName":"exit.test","wsPath":"/ws","caFile":"$tmp/cert.pem"},"badcert":{"type":"vless","endpoint":"10.10.2.2:8443","uuidEnv":"DEX_TEST_UUID","serverName":"wrong.test","wsPath":"/ws","caFile":"$tmp/cert.pem"}},
"rules":[{"suffix":"bad.test","dns":"10.10.2.2:5353","exit":"badcert"},{"suffix":"secure.test","dns":"10.10.2.2:5353","exit":"secure"},{"suffix":"via.test","dns":"10.10.2.2:5353","exit":"relaynode"},{"suffix":"split.test","dns":"10.10.2.2:5353","exit":"gateway"},{"suffix":"plain.test","dns":"10.10.3.2:5353","exit":"direct"}]},
"gateway":{"source":"10.10.1.0/24","table":12000,"priority":12000,"routes":[
{"prefix":"198.18.0.1/32","via":"10.10.2.2","device":"eth2"},
{"prefix":"198.18.0.3/32","block":true}]}}
JSON
mapping(){ printf '{"source":"%s","listen":"%s","port":%s,"target":"%s","targetPort":%s,"protocol":"%s"}' "$@"; }
pair(){ mapping "$@" tcp; printf ','; mapping "$@" udp; }
cat > "$tmp/relay.json" <<JSON
{"tunnel":{"address":"10.77.0.1","peerIP":"10.77.0.2","listenPort":51820,"publicKey":"$cp","keyFile":"$tmp/relay.key"},
"forwards":[$(pair 10.10.1.1/32 10.10.2.2 18080 10.10.4.2 9000),$(pair 10.10.1.1/32 10.10.2.2 18081 10.77.0.2 28081)]}
JSON
cat > "$tmp/conn.json" <<JSON
{"tunnel":{"address":"10.77.0.2","peerIP":"10.77.0.1","endpoint":"10.10.4.1:51820","listenPort":51821,"publicKey":"$rp","keyFile":"$tmp/conn.key"},
"forwards":[$(pair 10.77.0.1/32 10.77.0.2 28081 10.10.6.2 9000)]}
JSON
for node in gw relay conn; do
 dex-next plan "$tmp/$node.json" > "$tmp/$node.sh"
 if [ "$node" = conn ]; then
  mv "$tmp/conn.key" "$tmp/saved.key"
  echo invalid > "$tmp/conn.key"
  if run conn sh "$tmp/conn.sh"; then exit 1; fi
  if run conn ip link show dexwg0 2>/dev/null; then exit 1; fi
  mv "$tmp/saved.key" "$tmp/conn.key"
  echo "PASS rollback after invalid local key"
 fi
 run "$node" dex-next apply "$tmp/$node.json"
 if run "$node" dex-next apply "$tmp/$node.json"; then exit 1; fi
done
run conn ping -c 1 -W 3 10.77.0.1 >/dev/null
# Only the selected resolver knows the proxy target. Both exits host the same IP.
for node in relay direct; do
 addr=10.10.2.2
 answer='{"target.bad.test":"198.18.0.2","target.secure.test":"198.18.0.2","target.via.test":"198.18.0.2","host.split.test":"198.18.0.2"}'
 extra=',{"type":"socks","listen":"10.10.2.2","listen_port":1080}'
 extra="$extra"',{"type":"vless","listen":"10.10.2.2","listen_port":8443,"users":[{"uuid":"'"$DEX_TEST_UUID"'"}],"tls":{"enabled":true,"certificate_path":"'"$tmp"'/cert.pem","key_path":"'"$tmp"'/key.pem"},"transport":{"type":"ws","path":"/ws"}}'
 if [ "$node" = direct ]; then
  addr=10.10.3.2; answer='{"target.plain.test":"198.18.0.2","host.default.test":"198.18.0.2","host.split.test":"198.18.0.3"}'; extra=""
 fi
 cat > "$tmp/$node-engine.json" <<JSON
{"dns":{"servers":[{"type":"hosts","tag":"records","predefined":$answer}],"final":"records"},
"inbounds":[{"type":"direct","tag":"dns","listen":"$addr","listen_port":5353}$extra],
"route":{"rules":[{"inbound":"dns","action":"hijack-dns"}],"final":"local","default_domain_resolver":"records"},
"outbounds":[{"type":"direct","tag":"local"}]}
JSON
 run "$node" sing-box run -c "$tmp/$node-engine.json" &
done
run gw dex-next serve "$tmp/gw.json" &
i=0
until run user dex-probe lookup udp 10.10.1.2:53 host.default.test 198.18.0.2/32 >/dev/null 2>&1; do
 i=$((i+1)); [ "$i" -lt 12 ] || exit 1; sleep 1
done
for dnsproto in tcp udp; do
 run user dex-probe lookup "$dnsproto" 10.10.1.2:53 host.default.test 198.18.0.2/32 >/dev/null
 real=$(run user dex-probe lookup "$dnsproto" 10.10.1.2:53 host.split.test 198.18.0.2/32)
 virtual=$(run user dex-probe lookup "$dnsproto" 10.10.1.2:53 target.via.test 198.19.128.0/17)
 secure=$(run user dex-probe lookup "$dnsproto" 10.10.1.2:53 target.secure.test 198.19.128.0/17)
 plain=$(run user dex-probe lookup "$dnsproto" 10.10.1.2:53 target.plain.test 198.19.128.0/17)
 echo "PASS $dnsproto DNS default, split, synthetic"
done
for proto in tcp4 udp4; do
 run user dex-probe check "$proto" "$real:9000" direct
 run user dex-probe check "$proto" "$plain:9000" direct
 run user dex-probe check "$proto" "$virtual:9000" relay
 run user dex-probe check "$proto" "$secure:9000" relay
 echo "PASS $proto direct, VLESS-WS-TLS and SOCKS5 exits for shared destination"
done
bad=$(run user dex-probe lookup udp 10.10.1.2:53 target.bad.test 198.19.128.0/17)
run user dex-probe no-payload "$bad:9000"
run user dex-probe check tcp4 "$secure:9000" relay
echo "PASS mismatched TLS name refused"
run relay nft add table ip node_outage
run relay nft 'add chain ip node_outage input { type filter hook input priority filter; }'
run relay nft add rule ip node_outage input tcp dport 1080 reject
run user dex-probe no-payload "$virtual:9000"
run relay nft delete table ip node_outage
run user dex-probe check tcp4 "$virtual:9000" relay
echo "PASS proxy node recovery"
for pid in $(ip netns pids "$prefix-gw"); do
 if [ "$(cat "/proc/$pid/comm")" = dex-next ]; then kill -TERM "$pid"; fi
done
i=0
while run gw ip link show dexdns0 >/dev/null 2>&1; do i=$((i+1)); [ "$i" -lt 12 ] || exit 1; sleep 1; done
if run gw ip route get "$virtual" from 10.10.1.1 iif eth1 >/dev/null 2>&1; then exit 1; fi
run gw dex-next serve "$tmp/gw.json" &
i=0
until run user dex-probe check tcp4 "$virtual:9000" relay 2>/dev/null; do i=$((i+1)); [ "$i" -lt 12 ] || exit 1; sleep 1; done
echo "PASS stopped service blocks virtual range; cached address survives restart"
for proto in tcp4 udp4; do
 for item in 198.18.0.1:9000/relay 198.18.0.2:9000/direct 10.10.2.2:18080/nat 10.10.2.2:18081/lan; do
  run user dex-probe check "$proto" "${item%/*}" "${item#*/}"
  echo "PASS $proto $item"
 done
 if run user dex-probe check "$proto" 198.18.0.3:9000 direct; then exit 1; fi
 # direct lacks a route via the relay; use the gateway's connected address instead.
 if run gw dex-probe check "$proto" 10.10.2.2:18081 lan; then exit 1; fi
 echo "PASS $proto blocked route and excluded source"
done
run conn ip link set dexwg0 down
if run user dex-probe check tcp4 10.10.2.2:18081 lan; then exit 1; fi
run conn ip link set dexwg0 up
run conn ping -c 1 -W 3 10.77.0.1 >/dev/null
run user dex-probe check tcp4 10.10.2.2:18081 lan
echo "PASS connector recovery"
