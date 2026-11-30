#!/bin/sh
# Функциональный тест etc/dinit.d/scripts/zram-setup.sh без настоящего zram.
#
# Использование (нужен root, например через sudo):
#   tools/tests/test-zram-setup.sh
#
# Тест перезапускает себя в приватном mount namespace и там подменяет:
#   /sys/block      -> tmpfs, каталог zram0 создаёт заглушка modprobe;
#   /dev            -> tmpfs с узлами null и zram0 (block 252:0);
#   /proc/swaps     -> файл, который ведут заглушки swapon/swapoff;
#   /proc/meminfo   -> MemTotal = 16000000 kB.
# modprobe, zramctl, mkswap, swapon, swapoff — POSIX-заглушки в начале PATH,
# которые пишут вызовы в журнал. Хост-система не изменяется.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
SCRIPT=$REPO/etc/dinit.d/scripts/zram-setup.sh
REPO_CONF=$REPO/etc/dinit.d/config/zram.conf

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    if [ -n "${CALLS:-}" ] && [ -f "$CALLS" ]; then
        printf -- '--- calls:\n' >&2
        cat "$CALLS" >&2
    fi
    exit 1
}

if [ "${ZRAM_TEST_INNER:-}" != 1 ]; then
    [ "$(id -u)" -eq 0 ] || fail "must be run as root"
    ZRAM_TEST_INNER=1 exec unshare --mount --propagation private -- /bin/sh "$0"
fi

T=$(mktemp -d)
STUBS=$T/stubs
CALLS=$T/calls
SWAPS=$T/swaps
export CALLS SWAPS
mkdir -p "$STUBS"

# --- окружение -------------------------------------------------------------
printf 'MemTotal:       16000000 kB\nMemFree:         8000000 kB\n' >"$T/meminfo"
mount --bind "$T/meminfo" /proc/meminfo
printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' >"$SWAPS"
mount --bind "$SWAPS" /proc/swaps
mount -t tmpfs tmpfs /sys/block
mount -t tmpfs tmpfs /dev
mknod -m 666 /dev/null c 1 3
mknod -m 660 /dev/zram0 b 252 0

# --- заглушки ---------------------------------------------------------------
cat >"$STUBS/modprobe" <<'EOF'
#!/bin/sh
echo "modprobe $*" >>"$CALLS"
[ -z "${STUB_MODPROBE_FAIL:-}" ] || exit 1
mkdir -p /sys/block/zram0
echo 0 >/sys/block/zram0/disksize
echo "${STUB_ALGOS:-lzo [lzo-rle] lz4 lz4hc 842 zstd}" >/sys/block/zram0/comp_algorithm
EOF
cat >"$STUBS/zramctl" <<'EOF'
#!/bin/sh
echo "zramctl $*" >>"$CALLS"
alg= size= reset=
while [ "$#" -gt 1 ]; do
    case $1 in
        --algorithm) alg=$2; shift 2 ;;
        --size) size=$2; shift 2 ;;
        --reset) reset=1; shift ;;
        *) echo "zramctl stub: unexpected argument $1" >&2; exit 64 ;;
    esac
done
[ "$1" = /dev/zram0 ] || { echo "zramctl stub: bad device $1" >&2; exit 64; }
if [ -n "$reset" ]; then
    echo 0 >/sys/block/zram0/disksize
    exit 0
fi
[ "$(cat /sys/block/zram0/disksize)" = 0 ] || { echo "zramctl stub: busy" >&2; exit 1; }
echo "[$alg]" >/sys/block/zram0/comp_algorithm
echo "$size" >/sys/block/zram0/disksize
EOF
cat >"$STUBS/mkswap" <<'EOF'
#!/bin/sh
echo "mkswap $*" >>"$CALLS"
[ -z "${STUB_MKSWAP_FAIL:-}" ] || exit 1
echo "Setting up swapspace version 1"
EOF
cat >"$STUBS/swapon" <<'EOF'
#!/bin/sh
echo "swapon $*" >>"$CALLS"
[ "$1" = -p ] || exit 64
printf '%s\t\t\t\tpartition\t16000000\t0\t\t%s\n' "$3" "$2" >>"$SWAPS"
EOF
cat >"$STUBS/swapoff" <<'EOF'
#!/bin/sh
echo "swapoff $*" >>"$CALLS"
grep -v "^$1[[:space:]]" "$SWAPS" >"$SWAPS.new" || :
cat "$SWAPS.new" >"$SWAPS"
EOF
chmod 0755 "$STUBS"/*

pass=0
ok() {
    pass=$((pass + 1))
    printf 'ok %d - %s\n' "$pass" "$1"
}

reset_state() {
    : >"$CALLS"
    rm -rf /sys/block/zram0
    printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' >"$SWAPS"
}

# run_setup CONF ACTION [VAR=value...] — запуск скрипта в чистом окружении.
run_setup() {
    _conf=$1
    _action=$2
    shift 2
    env -i PATH="$STUBS:/usr/bin:/bin" CALLS="$CALLS" SWAPS="$SWAPS" \
        ZRAM_SETUP_CONF="$_conf" "$@" /bin/sh "$SCRIPT" "$_action"
}

called() {
    grep -qxF "$1" "$CALLS" || fail "expected call: $1"
}

not_called() {
    if grep -q "^$1" "$CALLS"; then
        fail "unexpected call: $1"
    fi
}

# 16000000 KiB * 1024 * 100% = 16384000000 байт.
FULL=16384000000
HALF=8192000000

# 1. Штатный запуск с конфигом из репозитория.
reset_state
out=$(run_setup "$REPO_CONF" start 2>&1) || fail "start failed: $out"
called "modprobe zram num_devices=1"
called "zramctl --algorithm zstd --size $FULL /dev/zram0"
called "mkswap -L zram0 /dev/zram0"
called "swapon -p 100 /dev/zram0"
grep -q '^/dev/zram0' /proc/swaps || fail "/dev/zram0 not in /proc/swaps"
case $out in
    *"algorithm=zstd size=15625MiB priority=100"*) ;;
    *) fail "unexpected log: $out" ;;
esac
ok "start: repo zram.conf -> zstd, 100% of MemTotal, priority 100"

# 2. Повторный запуск идемпотентен.
: >"$CALLS"
out=$(run_setup "$REPO_CONF" start 2>&1) || fail "second start failed: $out"
not_called zramctl
not_called mkswap
case $out in *"already active as swap"*) ;; *) fail "no idempotency message: $out" ;; esac
ok "start: already active swap is left untouched"

# 3. Остановка.
: >"$CALLS"
run_setup "$REPO_CONF" stop >/dev/null 2>&1 || fail "stop failed"
called "swapoff /dev/zram0"
called "zramctl --reset /dev/zram0"
if grep -q '^/dev/zram0' /proc/swaps; then fail "zram0 still in /proc/swaps"; fi
[ "$(cat /sys/block/zram0/disksize)" = 0 ] || fail "device not reset"
ok "stop: swapoff and device reset"

# 4. Повторная остановка безопасна.
: >"$CALLS"
run_setup "$REPO_CONF" stop >/dev/null 2>&1 || fail "second stop failed"
not_called swapoff
not_called zramctl
ok "stop: no-op when already stopped"

# 5. Ядро без zstd: откат на алгоритм по умолчанию с предупреждением.
reset_state
out=$(run_setup "$REPO_CONF" start STUB_ALGOS='lzo [lzo-rle] lz4' 2>&1) ||
    fail "start without zstd failed: $out"
called "zramctl --algorithm lzo-rle --size $FULL /dev/zram0"
case $out in *"warning: algorithm 'zstd' is not supported"*) ;; *) fail "no fallback warning: $out" ;; esac
ok "start: unsupported algorithm falls back to the kernel default"

# 6. Разбор конфига: пробелы, кавычки, комментарии, неизвестный ключ, без LF в конце.
reset_state
printf '  # comment\n\nZRAM_ALGORITHM = "lz4"\nZRAM_SIZE_PERCENT= 50\nZRAM_FOO=1\nZRAM_SWAP_PRIORITY='"'"'32767'"'" >"$T/custom.conf"
out=$(run_setup "$T/custom.conf" start 2>&1) || fail "custom config failed: $out"
called "zramctl --algorithm lz4 --size $HALF /dev/zram0"
called "swapon -p 32767 /dev/zram0"
case $out in *"unknown key 'ZRAM_FOO' ignored"*) ;; *) fail "no unknown-key warning: $out" ;; esac
ok "config: whitespace, quotes, comments, unknown keys, missing final newline"

# 7. Некорректные значения останавливают службу с ошибкой.
# shellcheck disable=SC2016 # '$(id)' намеренно не раскрывается: проверяем, что конфиг не исполняется
for bad in 'ZRAM_SIZE_PERCENT=abc' 'ZRAM_SIZE_PERCENT=0' 'ZRAM_SIZE_PERCENT=201' \
    'ZRAM_SIZE_PERCENT=050' 'ZRAM_SWAP_PRIORITY=40000' 'ZRAM_SWAP_PRIORITY=-1' \
    'ZRAM_ALGORITHM=zstd;reboot' 'ZRAM_ALGORITHM=$(id)' 'garbage line'; do
    reset_state
    printf '%s\n' "$bad" >"$T/bad.conf"
    rc=0
    out=$(run_setup "$T/bad.conf" start 2>&1) || rc=$?
    [ "$rc" = 1 ] || fail "'$bad' must fail with 1, got $rc: $out"
    not_called zramctl
done
ok "config: invalid values and shell code are rejected, nothing is executed"

# 8. Нет конфига — встроенные значения по умолчанию.
reset_state
out=$(run_setup "$T/missing.conf" start 2>&1) || fail "missing config failed: $out"
called "zramctl --algorithm zstd --size $FULL /dev/zram0"
case $out in *"using built-in defaults"*) ;; *) fail "no defaults warning: $out" ;; esac
ok "missing config: built-in defaults (zstd, 100%, 100)"

# 9. Ошибка mkswap — устройство сбрасывается, код 1.
reset_state
rc=0
run_setup "$REPO_CONF" start STUB_MKSWAP_FAIL=1 >/dev/null 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "mkswap failure must exit 1, got $rc"
called "zramctl --reset /dev/zram0"
not_called swapon
ok "mkswap failure: device reset, exit 1"

# 10. Модуль не загружается.
reset_state
rc=0
out=$(run_setup "$REPO_CONF" start STUB_MODPROBE_FAIL=1 2>&1) || rc=$?
[ "$rc" = 1 ] || fail "modprobe failure must exit 1, got $rc"
case $out in *"cannot load the zram kernel module"*) ;; *) fail "bad message: $out" ;; esac
ok "modprobe failure: clear error, exit 1"

# 11. Чужое инициализированное устройство не трогается.
reset_state
mkdir -p /sys/block/zram0
echo 4096 >/sys/block/zram0/disksize
echo 'lzo [lzo-rle] zstd' >/sys/block/zram0/comp_algorithm
rc=0
out=$(run_setup "$REPO_CONF" start 2>&1) || rc=$?
[ "$rc" = 1 ] || fail "busy device must exit 1, got $rc"
not_called zramctl
not_called modprobe
ok "foreign initialised zram0: refused without changes"

# 12. Контейнер: ничего не делается.
reset_state
out=$(run_setup "$REPO_CONF" start DINIT_CONTAINER=1 2>&1) || fail "container start failed"
[ ! -s "$CALLS" ] || fail "commands executed in a container"
ok "DINIT_CONTAINER: start is skipped"

# 13. Неверное использование.
rc=0
run_setup "$REPO_CONF" restart >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "unknown action must exit 2, got $rc"
rc=0
env -i PATH="$STUBS:/usr/bin:/bin" /bin/sh "$SCRIPT" >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "no action must exit 2, got $rc"
ok "usage errors exit with 2"

rm -rf "$T"
printf 'PASS: %d checks\n' "$pass"
