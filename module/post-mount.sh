#!/system/bin/sh
MODDIR="${0%/*}"
mkdir -p /data/adb/shadowart
"$MODDIR/shadowart-ctl.sh" load >>/data/adb/shadowart/boot.log 2>&1
