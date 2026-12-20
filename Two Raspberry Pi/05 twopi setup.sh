#!/bin/bash
# 05_twopi_setup.sh - run on Pi1 (the sender) with an Ethernet cable plugged straight into Pi2 (the receiver).
# Finds Pi2 on the cable (IPv6 link-local, no IP set-up needed), installs your SSH key on Pi2 (asks for Pi2's
# password once), builds the program on Pi1, makes the vehicle keys and copies the program + public key to Pi2.
# About 2 minutes.   Usage: OQS=/path/to/liboqs/install bash 05_twopi_setup.sh   (Pi2 user other than pi: PI2_USER=name)
set -e
HERE=$(cd "$(dirname "$0")" && pwd); W=$HOME/pq/twopi; U=${PI2_USER:-pi}; IF=${IF:-eth0}; OQS=${OQS:-$HOME/pq/oqs}
mkdir -p $W/keys
echo "== 1/5 cable"
[ "$(cat /sys/class/net/$IF/carrier 2>/dev/null)" = 1 ] || { echo "No link on $IF: plug the cable into both Pis and switch Pi2 on, wait 2 minutes, then run this again."; exit 1; }
MY=$(ip -6 addr show dev $IF scope link | awk '/inet6/{print $2}' | cut -d/ -f1 | head -1)
echo "   Pi1 on the cable: $MY"
echo "== 2/5 looking for Pi2 on the cable"
PEER=""
for i in 1 2 3 4 5 6; do
  PEER=$(ping -6 -c 3 -w 4 ff02::1%$IF 2>/dev/null | grep -o 'fe80::[0-9a-f:]*' | grep -v "^$MY\$" | sort -u | head -1 || true)
  [ -n "$PEER" ] && break; echo "   not found yet, waiting 10 s ($i/6)"; sleep 10
done
[ -n "$PEER" ] || { echo "Pi2 not found on the cable. Check that Pi2 is on (green light flickered) and the cable is in both eth ports."; exit 1; }
echo "$PEER" > $W/peer.txt; echo "$MY" > $W/self.txt; echo "   Pi2 on the cable: $PEER"
echo "== 3/5 SSH key for Pi2 (type Pi2's password once if asked)"
[ -f $HOME/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -N "" -f $HOME/.ssh/id_ed25519 -q
ssh-copy-id -o StrictHostKeyChecking=accept-new -i $HOME/.ssh/id_ed25519.pub "$U@$PEER%$IF" >/dev/null 2>&1 || ssh-copy-id -o StrictHostKeyChecking=accept-new -i $HOME/.ssh/id_ed25519.pub "$U@$PEER%$IF"
ssh -o BatchMode=yes "$U@$PEER%$IF" "hostname; uname -m; cat /proc/device-tree/model; echo" || { echo "SSH to Pi2 failed."; exit 1; }
echo "== 4/5 build and keys on Pi1"
gcc -O2 -o $W/v2v_link $HERE/v2v_link.c $HERE/../core/tesla.c -I$HERE/../core -I$OQS/include $OQS/lib/liboqs.a -lcrypto -lpthread -lm
$W/v2v_link version
[ -f $W/keys/vehicle.pub ] || $W/v2v_link keygen $W/keys
echo "== 5/5 copy program + vehicle certificate (public keys only) to Pi2"
ssh "$U@$PEER%$IF" "mkdir -p ~/twopi"
scp -q $W/v2v_link $W/keys/vehicle.pub "$U@[$PEER%$IF]:~/twopi/"
ssh "$U@$PEER%$IF" "~/twopi/v2v_link version && echo Pi2 READY"
echo; echo "SETUP DONE. Next: bash $HERE/06_twopi_run.sh"
