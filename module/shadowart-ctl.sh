#!/system/bin/sh
# ShadowART - Per-User Config & Kernel Sync Utility
# Compatible with KernelSU BusyBox ash and Android toybox/mksh.

MODDIR="$(cd "${0%/*}" && pwd)"
[ -d /data/adb/ksu/bin ] && PATH="/data/adb/ksu/bin:$PATH"
BIN_DIR="$MODDIR/bin"
SYS_PARAM="/sys/module/shadowart/parameters"
CFG_DIR="/data/adb/shadowart"
CFG_FILE="$CFG_DIR/config.conf"
APPS_FILE="$CFG_DIR/apps.list"

mkdir -p "$CFG_DIR"

init_defaults() {
    ENABLED=1
    DEFAULT_ENABLED=0
    POLICY_MODE=1
    TARGET_SO="libart.so"
    ALLOW_ROOT_CROSS_READ=1
    KO_VARIANT="auto"
}

read_config() {
    init_defaults
    if [ -f "$CFG_FILE" ]; then
        while IFS='=' read -r k v; do
            case "$k" in
                ENABLED) ENABLED="$v" ;;
                DEFAULT_ENABLED) DEFAULT_ENABLED="$v" ;;
                POLICY_MODE) POLICY_MODE="$v" ;;
                TARGET_SO) TARGET_SO="$v" ;;
                ALLOW_ROOT_CROSS_READ) ALLOW_ROOT_CROSS_READ="$v" ;;
                KO_VARIANT) KO_VARIANT="$v" ;;
            esac
        done < "$CFG_FILE"
    fi
}

write_config() {
    tmp="$CFG_FILE.tmp.$$"
    cat > "$tmp" << EOF
ENABLED=$ENABLED
DEFAULT_ENABLED=$DEFAULT_ENABLED
POLICY_MODE=$POLICY_MODE
TARGET_SO=$TARGET_SO
ALLOW_ROOT_CROSS_READ=$ALLOW_ROOT_CROSS_READ
KO_VARIANT=$KO_VARIANT
EOF
    mv "$tmp" "$CFG_FILE"
}

detect_page_tag() {
    ps=""
    if command -v getconf >/dev/null 2>&1; then
        ps="$(getconf PAGESIZE 2>/dev/null || true)"
    fi
    if [ -z "$ps" ] && [ -r /proc/self/smaps ]; then
        while read -r k v _rest; do
            if [ "$k" = "KernelPageSize:" ]; then
                case "$v" in
                    4) ps="4096" ;;
                    16) ps="16384" ;;
                    64) ps="65536" ;;
                esac
                break
            fi
        done < /proc/self/smaps
    fi
    case "$ps" in
        ""|4096) printf '%s' "4k" ;;
        16384) printf '%s' "16k" ;;
        *) printf 'unsupported_%s' "$ps" ;;
    esac
}

detect_cfi_tag() {
    if [ -r /proc/config.gz ]; then
        cfg_out=""
        if command -v gzip >/dev/null 2>&1; then
            cfg_out="$(gzip -dc /proc/config.gz 2>/dev/null | grep -E '^(CONFIG_CFI_CLANG=y|# CONFIG_CFI_CLANG is not set)$' | head -n 1 || true)"
        elif command -v zcat >/dev/null 2>&1; then
            cfg_out="$(zcat /proc/config.gz 2>/dev/null | grep -E '^(CONFIG_CFI_CLANG=y|# CONFIG_CFI_CLANG is not set)$' | head -n 1 || true)"
        fi
        case "$cfg_out" in
            "CONFIG_CFI_CLANG=y") printf '%s' "cfi"; return 0 ;;
            "# CONFIG_CFI_CLANG is not set") printf '%s' "nocfi"; return 0 ;;
        esac
    fi
    if [ -r /proc/kallsyms ]; then
        if grep -qE ' [Tt] (report_cfi_failure|handle_cfi_failure)$' /proc/kallsyms 2>/dev/null; then
            printf '%s' "cfi"
            return 0
        fi
        if grep -q ' ' /proc/kallsyms 2>/dev/null; then
            printf '%s' "nocfi"
            return 0
        fi
    fi
    printf '%s' "cfi"
}

detect_variant() {
    detect_page_tag
}

resolve_variant() {
    case "$KO_VARIANT" in
        4k|16k)
            printf '%s' "$KO_VARIANT"
            ;;
        *)
            detect_variant
            ;;
    esac
}

valid_pkg() {
    case "$1" in
        ""|*[!A-Za-z0-9._-]*) return 1 ;;
        *) return 0 ;;
    esac
}

valid_uint() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

read_target_kernel() {
    TARGET_KMI=""
    TARGET_KERNEL_SERIES=""
    if [ -r "$MODDIR/kernel.conf" ]; then
        while IFS='=' read -r k v; do
            case "$k" in
                TARGET_KMI) TARGET_KMI="$v" ;;
                TARGET_KERNEL_SERIES) TARGET_KERNEL_SERIES="$v" ;;
            esac
        done < "$MODDIR/kernel.conf"
    fi
}

detect_kernel_series() {
    raw="$(uname -r 2>/dev/null || true)"
    case "$raw" in
        *.*) ;;
        *) return 0 ;;
    esac
    major="${raw%%.*}"
    rest="${raw#*.}"
    minor="${rest%%.*}"
    minor="${minor%%-*}"
    if valid_uint "$major" && valid_uint "$minor"; then
        printf '%s.%s' "$major" "$minor"
    fi
}

valid_so_list() {
    case "$1" in
        ""|*[!A-Za-z0-9._,-]*) return 1 ;;
        *) return 0 ;;
    esac
}

normalize_app_id() {
    u="${1%%,*}"
    u="${u%% *}"
    valid_uint "$u" || return 1
    if [ "$u" -ge 100000 ]; then
        u=$((u % 100000))
    fi
    printf '%s' "$u"
}

compute_user_uid() {
    user_id="$1"
    raw_u="$2"
    valid_uint "$user_id" || return 1
    app_id="$(normalize_app_id "$raw_u" 2>/dev/null || true)"
    valid_uint "$app_id" || return 1
    printf '%s' "$((user_id * 100000 + app_id))"
}

is_loaded() {
    [ -d "$SYS_PARAM" ]
}

list_users() {
    out="$(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\([0-9][0-9]*\):\([^:}]*\):.*/\1 \2/p')"
    if [ -n "$out" ]; then
        printf '%s\n' "$out"
    else
        printf '0 机主\n'
    fi
}

list_user_pkgs() {
    user_id="$1"
    valid_uint "$user_id" || user_id=0
    {
        pm list packages -3 --user "$user_id" 2>/dev/null | sed 's/^package:/3 /'
        pm list packages -U --user "$user_id" 2>/dev/null | sed 's/^package:/U /'
    } | awk '
        $1 == "3" { u3[$2] = 1; next }
        $1 == "U" {
            p = $2
            u = $3
            sub(/^uid:/, "", u)
            sub(/,.*/, "", u)
            if (p != "" && u ~ /^[0-9]+$/) {
                print p, u, (p in u3 ? 0 : 1)
            }
        }
    '
}

list_pkg_uids() {
    if [ -r /data/system/packages.list ]; then
        while read -r p u _rest; do
            nu="$(normalize_app_id "$u" 2>/dev/null || true)"
            valid_pkg "$p" && [ -n "$nu" ] && printf '%s %s\n' "$p" "$nu"
        done < /data/system/packages.list
    else
        list_user_pkgs 0 | awk '{ print $1, $2 }'
    fi
}

lookup_app_id_for_pkg() {
    pkg="$1"
    user_hint="$2"
    valid_uint "$user_hint" || user_hint=0
    app_id=""
    if [ -r /data/system/packages.list ]; then
        while read -r p u _rest; do
            if [ "$p" = "$pkg" ]; then
                nu="$(normalize_app_id "$u" 2>/dev/null || true)"
                if [ -n "$nu" ]; then
                    app_id="$nu"
                    break
                fi
            fi
        done < /data/system/packages.list
    fi
    if [ -z "$app_id" ]; then
        app_id="$(pm list packages -U --user "$user_hint" "$pkg" 2>/dev/null | while read -r line; do
            case "$line" in
                "package:${pkg} uid:"*)
                    u="${line##* uid:}"
                    nu="$(normalize_app_id "$u" 2>/dev/null || true)"
                    if [ -n "$nu" ]; then
                        printf '%s' "$nu"
                        break
                    fi
                    ;;
            esac
        done)"
    fi
    printf '%s' "$app_id"
}

lookup_uid_for_user_pkg() {
    user_id="$1"
    pkg="$2"
    valid_uint "$user_id" || user_id=0
    app_id="$(lookup_app_id_for_pkg "$pkg" "$user_id")"
    if valid_uint "$app_id"; then
        printf '%s' "$((user_id * 100000 + app_id))"
    fi
}

emit_normalized_apps() {
    [ -r "$APPS_FILE" ] || return 0
    while read -r f1 f2 f3 _rest; do
        [ -n "$f1" ] && [ -n "$f2" ] || continue
        if [ -n "$f3" ]; then
            u="$f1"
            p="$f2"
            m="$f3"
        else
            u="0"
            p="$f1"
            m="$f2"
        fi
        valid_uint "$u" || continue
        valid_pkg "$p" || continue
        case "$m" in
            0|1|2) printf '%s %s %s\n' "$u" "$p" "$m" ;;
        esac
    done < "$APPS_FILE"
}

sync_kernel() {
    is_loaded || return 1
    read_config

    printf '%s' "$ENABLED" > "$SYS_PARAM/enabled" 2>/dev/null || true
    printf '%s' "$DEFAULT_ENABLED" > "$SYS_PARAM/default_enabled" 2>/dev/null || true
    printf '%s' "$POLICY_MODE" > "$SYS_PARAM/policy_mode" 2>/dev/null || true
    printf '%s' "$TARGET_SO" > "$SYS_PARAM/target_so" 2>/dev/null || true
    printf '%s' "$ALLOW_ROOT_CROSS_READ" > "$SYS_PARAM/allow_root_cross_read" 2>/dev/null || true

    printf 'clear' > "$SYS_PARAM/uid_rules" 2>/dev/null || true
    if [ -f "$APPS_FILE" ]; then
        emit_normalized_apps | while read -r user_id pkg mode; do
            exact_uid="$(lookup_uid_for_user_pkg "$user_id" "$pkg")"
            if valid_uint "$exact_uid"; then
                printf '%s:%s' "$exact_uid" "$mode" > "$SYS_PARAM/uid_rules" 2>/dev/null || true
            fi
        done
    fi
    return 0
}

load_ko() {
    if is_loaded; then
        sync_kernel
        echo "OK: already loaded and synced"
        return 0
    fi
    read_config
    read_target_kernel
    host_series="$(detect_kernel_series)"
    if [ -n "$TARGET_KERNEL_SERIES" ] && [ -n "$host_series" ] && [ "$host_series" != "$TARGET_KERNEL_SERIES" ]; then
        echo "ERR: kernel mismatch: installed module targets ${TARGET_KMI:-$TARGET_KERNEL_SERIES} (${TARGET_KERNEL_SERIES}.x), host kernel is $(uname -r)" >&2
        return 1
    fi
    cfi_tag="$(detect_cfi_tag)"
    if [ "$cfi_tag" != "cfi" ]; then
        echo "ERR: host kernel reports CONFIG_CFI_CLANG disabled; GKI build requires CONFIG_CFI_CLANG=y (matching KernelSU GKI baseline)" >&2
        return 1
    fi
    variant="$(resolve_variant)"
    KO_PATH="$BIN_DIR/shadowart_${variant}.ko"
    if [ ! -f "$KO_PATH" ]; then
        echo "ERR: unsupported page size variant or missing $KO_PATH (variant=$variant)" >&2
        return 1
    fi
    ksud_bin=""
    if [ -x /data/adb/ksud ]; then
        ksud_bin="/data/adb/ksud"
    elif command -v ksud >/dev/null 2>&1; then
        ksud_bin="$(command -v ksud)"
    fi

    loaded=0
    if [ -n "$ksud_bin" ]; then
        if "$ksud_bin" insmod "$KO_PATH" \
            "target_so=$TARGET_SO" \
            "enabled=$ENABLED" \
            "default_enabled=$DEFAULT_ENABLED" \
            "policy_mode=$POLICY_MODE" \
            "allow_root_cross_read=$ALLOW_ROOT_CROSS_READ" 2>&1; then
            loaded=1
        fi
    fi
    if [ "$loaded" -eq 0 ] && ! is_loaded; then
        insmod "$KO_PATH" \
            "target_so=$TARGET_SO" \
            "enabled=$ENABLED" \
            "default_enabled=$DEFAULT_ENABLED" \
            "policy_mode=$POLICY_MODE" \
            "allow_root_cross_read=$ALLOW_ROOT_CROSS_READ" 2>&1 || return 1
    fi

    sync_kernel
    echo "OK: loaded ($variant)"
    return 0
}

unload_ko() {
    if ! is_loaded; then
        echo "OK: not loaded"
        return 0
    fi
    rmmod shadowart 2>&1 || return 1
    echo "OK: unloaded"
    return 0
}

collect_logs() {
    echo "=== ShadowART Diagnostic Log ==="
    echo "Timestamp: $(date '+%Y-%m-%d %H:%M:%S %z' 2>/dev/null || echo unknown)"
    echo "Kernel: $(uname -a 2>/dev/null || echo unknown)"
    if [ -r "$MODDIR/module.prop" ]; then
        echo "--- module.prop ---"
        cat "$MODDIR/module.prop"
    fi
    if [ -r "$MODDIR/kernel.conf" ]; then
        echo "--- kernel.conf ---"
        cat "$MODDIR/kernel.conf"
    fi
    echo "--- config.conf ---"
    if [ -r "$CFG_FILE" ]; then cat "$CFG_FILE"; else echo "(missing)"; fi
    echo "--- apps.list ---"
    if [ -r "$APPS_FILE" ]; then cat "$APPS_FILE"; else echo "(empty)"; fi
    echo "--- kernel status ---"
    if [ -r "$SYS_PARAM/status" ]; then cat "$SYS_PARAM/status"; else echo "(module not loaded)"; fi
    echo "--- kernel uid_rules ---"
    if [ -r "$SYS_PARAM/uid_rules" ]; then cat "$SYS_PARAM/uid_rules"; else echo "(module not loaded)"; fi
    echo "--- boot.log ---"
    if [ -r "$CFG_DIR/boot.log" ]; then cat "$CFG_DIR/boot.log"; else echo "(empty)"; fi
    echo "--- dmesg (shadowart) ---"
    dmesg_out="$(dmesg 2>/dev/null | grep -i 'shadowart' | tail -n 300 || true)"
    if [ -n "$dmesg_out" ]; then
        printf '%s\n' "$dmesg_out"
    else
        echo "(no shadowart entries in current dmesg ring buffer)"
    fi
}

export_logs() {
    ts="$(date '+%Y%m%d_%H%M%S' 2>/dev/null || echo 0)"
    out_dir=""
    if [ -d /storage/emulated/0/Download ]; then
        out_dir="/storage/emulated/0/Download"
    elif [ -d /sdcard/Download ]; then
        out_dir="/sdcard/Download"
    else
        out_dir="$CFG_DIR"
    fi
    out_file="$out_dir/ShadowART_log_${ts}.txt"
    if ! collect_logs > "$out_file" 2>/dev/null; then
        out_file="$CFG_DIR/ShadowART_log_${ts}.txt"
        collect_logs > "$out_file" || return 1
    fi
    chmod 0644 "$out_file" 2>/dev/null || true
    printf '%s\n' "$out_file"
    return 0
}

cmd="$1"
shift || true

case "$cmd" in
    load)
        load_ko
        ;;
    unload)
        unload_ko
        ;;
    reload)
        if is_loaded; then
            unload_ko || exit 1
        fi
        load_ko
        ;;
    sync)
        sync_kernel && echo "OK: synced"
        ;;
    detect-variant)
        detect_variant
        printf '\n'
        ;;
    list-users)
        list_users
        ;;
    list-user-pkgs)
        list_user_pkgs "$1"
        ;;
    get-state)
        read_config
        read_target_kernel
        det_var="$(detect_variant)"
        act_var="$(resolve_variant)"
        echo "===META==="
        if is_loaded; then echo "LOADED=1"; else echo "LOADED=0"; fi
        mod_ver="$(grep '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n 1 | cut -d= -f2- || true)"
        echo "MOD_VERSION=$mod_ver"
        echo "UNAME=$(uname -r)"
        echo "TARGET_KMI=$TARGET_KMI"
        echo "TARGET_KERNEL_SERIES=$TARGET_KERNEL_SERIES"
        echo "DETECTED_VARIANT=$det_var"
        echo "ACTIVE_VARIANT=$act_var"
        echo "CFG_KO_VARIANT=$KO_VARIANT"
        echo "CFG_ENABLED=$ENABLED"
        echo "CFG_DEFAULT_ENABLED=$DEFAULT_ENABLED"
        echo "CFG_POLICY_MODE=$POLICY_MODE"
        echo "CFG_TARGET_SO=$TARGET_SO"
        echo "CFG_ALLOW_ROOT_CROSS_READ=$ALLOW_ROOT_CROSS_READ"
        echo "===USERS==="
        list_users
        echo "===STATUS==="
        if [ -r "$SYS_PARAM/status" ]; then
            cat "$SYS_PARAM/status"
        fi
        echo "===UID_RULES==="
        if [ -r "$SYS_PARAM/uid_rules" ]; then
            cat "$SYS_PARAM/uid_rules"
        fi
        echo "===APPS==="
        emit_normalized_apps
        ;;
    set-global)
        en="$1"
        def_en="$2"
        pmode="$3"
        tso="$4"
        arc="$5"
        case "$en" in 0|1) ;; *) echo "ERR: invalid enabled" >&2; exit 1 ;; esac
        case "$def_en" in 0|1) ;; *) echo "ERR: invalid default_enabled" >&2; exit 1 ;; esac
        case "$pmode" in 0|1) ;; *) echo "ERR: invalid policy_mode" >&2; exit 1 ;; esac
        valid_so_list "$tso" || { echo "ERR: invalid target_so" >&2; exit 1; }
        read_config
        ENABLED="$en"
        DEFAULT_ENABLED="$def_en"
        POLICY_MODE="$pmode"
        TARGET_SO="$tso"
        if [ -n "$arc" ]; then
            case "$arc" in 0|1) ALLOW_ROOT_CROSS_READ="$arc" ;; *) echo "ERR: invalid allow_root_cross_read" >&2; exit 1 ;; esac
        fi
        write_config
        if is_loaded; then
            sync_kernel
        fi
        echo "OK: saved"
        ;;
    set-app)
        if [ "$#" -ge 4 ]; then
            user_id="$1"
            pkg="$2"
            uid_arg="$3"
            mode="$4"
        else
            user_id="0"
            pkg="$1"
            uid_arg="$2"
            mode="$3"
        fi
        valid_uint "$user_id" || { echo "ERR: invalid user_id" >&2; exit 1; }
        valid_pkg "$pkg" || { echo "ERR: invalid pkg" >&2; exit 1; }
        case "$mode" in 0|1|2|default) ;; *) echo "ERR: invalid mode" >&2; exit 1 ;; esac

        [ -f "$APPS_FILE" ] || : > "$APPS_FILE"
        tmp="$APPS_FILE.tmp.$$"
        : > "$tmp"
        emit_normalized_apps | while read -r eu ep em; do
            if [ "$eu" = "$user_id" ] && [ "$ep" = "$pkg" ]; then
                continue
            fi
            printf '%s %s %s\n' "$eu" "$ep" "$em" >> "$tmp"
        done
        if [ "$mode" != "default" ]; then
            printf '%s %s %s\n' "$user_id" "$pkg" "$mode" >> "$tmp"
        fi
        mv "$tmp" "$APPS_FILE"

        if is_loaded; then
            exact_uid="$(compute_user_uid "$user_id" "$uid_arg" 2>/dev/null || true)"
            if [ -z "$exact_uid" ]; then
                exact_uid="$(lookup_uid_for_user_pkg "$user_id" "$pkg")"
            fi
            if valid_uint "$exact_uid"; then
                if [ "$mode" = "default" ]; then
                    printf '%s:-' "$exact_uid" > "$SYS_PARAM/uid_rules" 2>/dev/null || true
                else
                    printf '%s:%s' "$exact_uid" "$mode" > "$SYS_PARAM/uid_rules" 2>/dev/null || true
                fi
            fi
        fi
        echo "OK: updated user=$user_id $pkg -> $mode"
        ;;
    list-uids)
        list_pkg_uids
        ;;
    get-logs)
        collect_logs
        ;;
    export-logs)
        export_logs
        ;;
    restart-app)
        pkg="$1"
        user_id="$2"
        valid_pkg "$pkg" || { echo "ERR: invalid pkg" >&2; exit 1; }
        if valid_uint "$user_id"; then
            am force-stop --user "$user_id" "$pkg" 2>&1 || exit 1
        else
            am force-stop "$pkg" 2>&1 || exit 1
        fi
        echo "OK: stopped $pkg"
        ;;
    *)
        echo "Usage: $0 {load|unload|reload|sync|detect-variant|list-users|list-user-pkgs|get-state|set-global|set-app|list-uids|get-logs|export-logs|restart-app}" >&2
        exit 1
        ;;
esac
