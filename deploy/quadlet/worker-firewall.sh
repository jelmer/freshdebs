#!/bin/sh
# Run a command that can reach the internet, but not our own networks. The
# exceptions are the DNS servers and WORKER_ALLOW, which has pairs of address and
# port in the syntax of nftables: "192.0.2.1 . 80, 192.0.2.1 . 81".
#
# The command can't undo this, since it runs without CAP_NET_ADMIN.
set -e

: "${WORKER_ALLOW:?}"
nameservers=$(awk '$1 == "nameserver" && $2 !~ /:/ { print $2 }' /etc/resolv.conf | paste -sd,)
: "${nameservers:?no IPv4 nameservers in /etc/resolv.conf}"

# No IPv6 at all, since our networks have public IPv6 addresses.
nft -f - <<EOF
table inet worker {
    chain output {
        type filter hook output priority filter; policy drop;
        oifname "lo" accept
        ct state established,related accept
        ip daddr . tcp dport { $WORKER_ALLOW } accept
        ip daddr { $nameservers } meta l4proto { tcp, udp } th dport 53 accept
        ip daddr {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
            172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3
        } reject
        meta nfproto ipv4 accept
        reject
    }
}
EOF

exec setpriv --bounding-set=-net_admin --inh-caps=-net_admin -- "$@"
