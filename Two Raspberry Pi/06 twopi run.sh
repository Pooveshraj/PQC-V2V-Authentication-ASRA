#!/bin/bash
# 06_twopi_run.sh - run on Pi1 after 05_twopi_setup.sh. Two runs of 120 s each over the cable:
#   normal: Pi1 broadcasts the 3,497-B bootstrap every 2 s (two fragments) and 68-B follow-ups at 10 Hz
#   attack: the same plus a replaying, an invalid-MAC, a key-forging and a forged-bootstrap attacker
# Pi2 checks every message with the full receiver logic. About 6 minutes. Logs and summaries: ~/pq/pi_twopi_results.tar.gz
# Usage: bash 06_twopi_run.sh          (Pi2 asks for its sudo password once, to fix its CPU clock)
set -e
HERE=$(cd "$(dirname "$0")" && pwd); W=$HOME/pq/twopi; U=${PI2_USER:-pi}; IF=${IF:-eth0}; SECS=${SECS:-120}; PORT=5000; CPU=3
PEER=$(cat $W/peer.txt); MY=$(cat $W/self.txt); P2="$U@$PEER%$IF"
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null
ssh -t "$P2" "echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor > /dev/null"
OUT=$W/results; rm -rf $OUT; mkdir -p $OUT
{ echo "pi1: $(hostname) $(cat /proc/device-tree/model | tr -d '\0') $(vcgencmd measure_temp) $(vcgencmd get_throttled)";
  echo "pi2: $(ssh $P2 "hostname; cat /proc/device-tree/model | tr -d '\0'; vcgencmd measure_temp 2>/dev/null; vcgencmd get_throttled 2>/dev/null" | tr '\n' ' ')";
  echo "link: $(cat /sys/class/net/$IF/speed) Mb/s full duplex=$(cat /sys/class/net/$IF/duplex)"; } | tee $OUT/boards.txt
for MODE in normal attack; do
  echo; echo "== $MODE run ($SECS s) =="
  ssh "$P2" "rm -rf ~/twopi/run_$MODE; mkdir -p ~/twopi/run_$MODE; cd ~/twopi; nohup taskset -c $CPU ./v2v_link receiver vehicle.pub '$MY%$IF' $PORT $SECS run_$MODE > run_$MODE/receiver_stdout.txt 2>&1 &"
  sleep 1
  mkdir -p $OUT/run_$MODE
  taskset -c $CPU $W/v2v_link sender $W/keys "$PEER%$IF" $PORT $SECS $OUT/run_$MODE $([ $MODE = attack ] && echo attack) | tee $OUT/run_$MODE/sender_stdout.txt
  for i in $(seq 1 30); do ssh "$P2" "test -f ~/twopi/run_$MODE/receiver_summary.txt" && break; sleep 2; done
  scp -q "$U@[$PEER%$IF]:~/twopi/run_$MODE/*" $OUT/run_$MODE/
  cat $OUT/run_$MODE/receiver_stdout.txt
done
{ echo "pi1 end: $(vcgencmd measure_temp) $(vcgencmd get_throttled)"; echo "pi2 end: $(ssh $P2 'vcgencmd measure_temp; vcgencmd get_throttled' | tr '\n' ' ')"; } | tee -a $OUT/boards.txt
for MODE in normal attack; do echo "== $MODE"; cat $OUT/run_$MODE/receiver_summary.txt; done
cd $HOME/pq && rm -f pi_twopi_results.tar.gz && tar czf pi_twopi_results.tar.gz -C $W results
echo; echo "TWO-PI DONE -> $HOME/pq/pi_twopi_results.tar.gz"
