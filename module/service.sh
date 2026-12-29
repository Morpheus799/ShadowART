#!/system/bin/sh
MODDIR="${0%/*}"

i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 60 ]; do
    sleep 1
    i=$((i + 1))
done

mkdir -p /data/adb/shadowart
"$MODDIR/shadowart-ctl.sh" load >>/data/adb/shadowart/boot.log 2>&1
