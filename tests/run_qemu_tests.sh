#!/bin/sh
mkdir -p /data/app /tmp/h
chmod 755 /data /data/app
dd if=/dev/zero of=/data/app/dummy_app.bin bs=16384 count=1 2>/dev/null
chmod 644 /data/app/dummy_app.bin

# Auto-detect GKI page variant via the exact shipped shadowart-ctl.sh logic
DET_VAR="$(sh /mnt/shared/shadowart-ctl.sh detect-variant 2>/dev/null || echo UNKNOWN)"
KO_FILE="/mnt/shared/shadowart_${DET_VAR}.ko"
LIB_FILE="/mnt/shared/libtarget.so"
case "$DET_VAR" in
    16k) LIB_FILE="/mnt/shared/libtarget_16k.so" ;;
esac
echo "=== [SHADOWART] Auto-detected variant=$DET_VAR ko=$KO_FILE lib=$LIB_FILE ==="

if mount -t tmpfs -o huge=always tmpfs /tmp/h 2>/dev/null; then
    cp "$LIB_FILE" /tmp/h/libtarget.so
    chmod 755 /tmp/h /tmp/h/libtarget.so
    echo "=== [SHADOWART] tmpfs huge=always mounted -> /tmp/h/libtarget.so ==="
fi
cp "$LIB_FILE" /tmp/libtarget.so
chmod 755 /tmp/libtarget.so

echo "=== [SHADOWART] Pass A: Policy A regression (policy_mode=0, 9p/tmp) ==="
insmod "$KO_FILE" target_so=libtarget.so policy_mode=0
echo "insmod policy_mode=0 rc=$?"
/mnt/shared/shadowart_test /tmp/libtarget.so
SA_RCA=$?
echo "shadowart_test policy_A rc=$SA_RCA"
rmmod shadowart
echo "rmmod policy_A rc=$?"

echo "=== [SHADOWART] insmod $KO_FILE target_so=libtarget.so policy_mode=1 (Policy B) ==="
insmod "$KO_FILE" target_so=libtarget.so policy_mode=1
echo "insmod policy_mode=1 rc=$?"

echo "=== [SHADOWART] Pass 1: Policy B on file-backed (/tmp/libtarget.so) ==="
/mnt/shared/shadowart_test /tmp/libtarget.so
SA_RC1=$?
echo "shadowart_test pass1 rc=$SA_RC1"

echo "=== [SHADOWART] Pass 2: Policy B on native PTE_CONT tmpfs huge=always (/tmp/h/libtarget.so) ==="
/mnt/shared/shadowart_test /tmp/h/libtarget.so
SA_RC2=$?
echo "shadowart_test pass2 rc=$SA_RC2"

echo "=== [SHADOWART] Pass 3: Per-UID rules + master switch + multi-.so whitelist ==="
chmod 644 /data/app/dummy_app.bin
/mnt/shared/shadowart_test --uid-test /tmp/libtarget.so
SA_RCU=$?
echo "shadowart_test uid_test rc=$SA_RCU"

echo "=== [SHADOWART] 30x SIGKILL stress test (on native PTE_CONT lib) ==="
KILL_OK=0
i=1
while [ $i -le 30 ]; do
    rm -f /tmp/hold_out
    /mnt/shared/shadowart_test --hold /tmp/h/libtarget.so > /tmp/hold_out 2>&1 &
    HPID=$!
    t=0
    while [ $t -lt 100 ]; do
        if grep -q READY /tmp/hold_out 2>/dev/null; then
            break
        fi
        usleep 10000 2>/dev/null || sleep 1
        t=$((t+1))
    done
    if grep -q READY /tmp/hold_out 2>/dev/null; then
        kill -9 $HPID 2>/dev/null
        wait $HPID 2>/dev/null
        KILL_OK=$((KILL_OK+1))
    else
        echo "[WARN] iter $i failed: $(cat /tmp/hold_out 2>/dev/null)"
        kill -9 $HPID 2>/dev/null
        wait $HPID 2>/dev/null
    fi
    i=$((i+1))
done
echo "SIGKILL stress completed: $KILL_OK / 30 OK"

echo "=== [SHADOWART] rmmod shadowart ==="
rmmod shadowart
echo "rmmod rc=$?"

echo "=== [SHADOWART] Kernel dmesg check ==="
dmesg | grep -iE 'shadowart: (loaded|unloaded|PTE_CONT_UNFOLD|AUTO_LOCKDOWN|MANUAL_|PATCH_CLEAN|MEM_WRITE_DENY|POLICY_B_ARM|unsupported)|Bad page|Bad rss|BUG:|Oops|Call trace|WARNING:|KASAN' | grep -v 'debugfs_create_str' | tail -n 80 || true
echo "=== SHADOWART_ALL_DONE (rcA=$SA_RCA rc1=$SA_RC1 rc2=$SA_RC2 rcU=$SA_RCU kill_ok=$KILL_OK) ==="
poweroff -f
