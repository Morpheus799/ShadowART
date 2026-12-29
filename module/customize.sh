#!/system/bin/sh
# KernelSU module installer for ShadowART

CFG_DIR="/data/adb/shadowart"
OLD_CFG_DIR="/data/adb/art_shadow"
CFG_FILE="$CFG_DIR/config.conf"
APPS_FILE="$CFG_DIR/apps.list"

MOD_VER="$(grep '^version=' "$MODPATH/module.prop" 2>/dev/null | head -n 1 | cut -d= -f2-)"
HOST_UNAME="$(uname -r)"
TARGET_KMI=""
TARGET_KERNEL_SERIES=""
if [ -r "$MODPATH/kernel.conf" ]; then
    while IFS='=' read -r k v; do
        case "$k" in
            TARGET_KMI) TARGET_KMI="$v" ;;
            TARGET_KERNEL_SERIES) TARGET_KERNEL_SERIES="$v" ;;
        esac
    done < "$MODPATH/kernel.conf"
fi

ui_print "- ShadowART (${MOD_VER:-unknown})"
ui_print "- Arch: $ARCH | Kernel: $HOST_UNAME"
[ -n "$TARGET_KMI" ] && ui_print "- Target GKI: $TARGET_KMI"

if [ "$ARCH" != "arm64" ]; then
    abort "! Unsupported architecture: $ARCH (requires arm64)"
fi

HOST_SERIES=""
case "$HOST_UNAME" in
    *.*)
        HOST_MAJOR="${HOST_UNAME%%.*}"
        HOST_REST="${HOST_UNAME#*.}"
        HOST_MINOR="${HOST_REST%%.*}"
        HOST_MINOR="${HOST_MINOR%%-*}"
        case "$HOST_MAJOR" in
            ""|*[!0-9]*) ;;
            *)
                case "$HOST_MINOR" in
                    ""|*[!0-9]*) ;;
                    *) HOST_SERIES="${HOST_MAJOR}.${HOST_MINOR}" ;;
                esac
                ;;
        esac
        ;;
esac

if [ -n "$TARGET_KERNEL_SERIES" ] && [ -n "$HOST_SERIES" ] && [ "$HOST_SERIES" != "$TARGET_KERNEL_SERIES" ]; then
    abort "! Kernel mismatch: this ZIP targets ${TARGET_KMI:-GKI $TARGET_KERNEL_SERIES} (${TARGET_KERNEL_SERIES}.x), but device runs ${HOST_UNAME}. Please flash the matching ShadowART ZIP."
fi

mkdir -p "$CFG_DIR"
if [ ! -f "$CFG_FILE" ] && [ -f "$OLD_CFG_DIR/config.conf" ]; then
    cp -f "$OLD_CFG_DIR/config.conf" "$CFG_FILE"
    [ -f "$OLD_CFG_DIR/apps.list" ] && cp -f "$OLD_CFG_DIR/apps.list" "$APPS_FILE"
    ui_print "- Migrated existing configuration from $OLD_CFG_DIR to $CFG_DIR"
fi

if [ ! -f "$CFG_FILE" ]; then
    cat > "$CFG_FILE" << 'EOF'
ENABLED=1
DEFAULT_ENABLED=0
POLICY_MODE=1
TARGET_SO=libart.so
ALLOW_ROOT_CROSS_READ=1
KO_VARIANT=auto
EOF
    ui_print "- Created default config at $CFG_FILE (whitelist mode, Policy B, target_so=libart.so, variant=auto)"
else
    ui_print "- Preserving existing config at $CFG_FILE"
fi

[ -f "$APPS_FILE" ] || : > "$APPS_FILE"

set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/post-mount.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/shadowart-ctl.sh" 0 0 0755
[ -f "$MODPATH/kernel.conf" ] && set_perm "$MODPATH/kernel.conf" 0 0 0644
for v in 4k 16k; do
    [ -f "$MODPATH/bin/shadowart_${v}.ko" ] && set_perm "$MODPATH/bin/shadowart_${v}.ko" 0 0 0644
done

DET_VAR="$("$MODPATH/shadowart-ctl.sh" detect-variant 2>/dev/null || echo unknown)"
ui_print "- Detected GKI page variant: $DET_VAR"

if [ -x /data/adb/ksud ] && /data/adb/ksud insmod --help >/dev/null 2>&1; then
    ui_print "- Detected ksud insmod (SHN_ABS + vermagic auto-relocation supported)"
else
    ui_print "- Note: ksud insmod not detected; module will fall back to standard insmod"
fi

if [ -d /data/adb/modules/art_shadow_page ]; then
    ui_print "- Note: legacy module 'art_shadow_page' detected; please remove it in KernelSU Manager to avoid conflict"
fi

ui_print "- Installation complete. Open WebUI in KernelSU Manager to configure scope."
