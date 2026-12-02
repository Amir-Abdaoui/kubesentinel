#!/usr/bin/env bash
# Runs the same attack primitives against the vulnerable and the hardened pod. ALLOWED = the attack step worked.
NS=ks-demo; ATT=$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' ks-attacker)
probe() { kubectl -n "$NS" exec "deploy/$1" -- sh -c "$2" >/dev/null 2>&1 && echo ALLOWED || echo BLOCKED; }
row() { printf "%-36s %-12s %-12s\n" "$1" "$(probe victim-web "$2")" "$(probe victim-hardened "$2")"; }
printf "%-36s %-12s %-12s\n" "attack primitive" "vulnerable" "hardened"
row "outbound C2 connection (port 4444)"  "nc -z -w2 $ATT 4444"
row "outbound exfil connection (443)"     "nc -z -w2 $ATT 443"
row "read service-account token"          "cat /var/run/secrets/kubernetes.io/serviceaccount/token"
row "write to /etc (escape simulation)"   "echo x > /etc/ks-probe"
row "plant binary in /usr/bin"            "cp /bin/sh /usr/bin/ks-probe"
row "running as root"                     'test $(id -u) -eq 0'
