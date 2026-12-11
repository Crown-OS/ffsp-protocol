#!/bin/sh
# usage: go.sh <linux_file> <phone_file> <suite>
cd "$(dirname "$0")/.."; rm -rf run/inbox_*; pkill -f "linux_peer 7423" ; sleep 0.3
timeout 240 harness/target/release/linux_peer 7423 7424 "$1" run/inbox_linux > run/linux.log 2>&1 &
sleep 0.5
timeout 230 python3 -I pyref/phone_peer.py 7423 "$2" run/inbox_phone "$3" > run/phone.log 2>&1
sleep 1; grep -v "^phone: chunk" run/phone.log; grep "^phone: chunk" run/phone.log | head -5; echo ---; cat run/linux.log
cmp "$1" run/inbox_phone/$(basename "$1") && echo "linux->phone bytes identical"
cmp "$2" run/inbox_linux/$(basename "$2") && echo "phone->linux bytes identical"
