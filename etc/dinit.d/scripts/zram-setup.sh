#!/bin/sh
# zram-setup.sh — инициализация сжатого свопа ZRAM (/dev/zram0) для dinit.
#
# Запускается службой etc/dinit.d/zram-setup:
#   zram-setup.sh start   загрузить модуль zram, задать алгоритм и размер,
#                         разметить устройство как swap и включить его;
#   zram-setup.sh stop    выключить swap на zram0 и сбросить устройство.
#
# Параметры: etc/dinit.d/config/zram.conf (путь можно переопределить
# переменной ZRAM_SETUP_CONF). Конфиг разбирается построчно и не исполняется.
#
# Идемпотентность: если /dev/zram0 уже активен как swap (повторный запуск или
# zram-device@zram0 из dinit-chimera), скрипт ничего не меняет и завершается
# с кодом 0. В контейнере (DINIT_CONTAINER, выставляет early-env из
# dinit-chimera) ZRAM не настраивается.
#
# Совместимость: чистый POSIX sh (dash). /proc и /sys читаются встроенной
# командой read, без внешних утилит. Внешние программы: modprobe (kmod),
# zramctl, mkswap, swapon, swapoff (util-linux) — runtime-зависимости
# dinit-chimera. GNU-специфичные утилиты и флаги не используются.

set -eu

PATH=${PATH:-/usr/bin}
export PATH

PROG=zram-setup
CONF=${ZRAM_SETUP_CONF:-/etc/dinit.d/config/zram.conf}
DEV=zram0
SYSDEV=/sys/block/$DEV
BLKDEV=/dev/$DEV

log() {
    printf '%s: %s\n' "$PROG" "$1"
}

warn() {
    printf '%s: warning: %s\n' "$PROG" "$1" >&2
}

die() {
    printf '%s: error: %s\n' "$PROG" "$1" >&2
    exit 1
}

usage() {
    printf 'Usage: %s start|stop\n' "$PROG" >&2
    exit 2
}

# Беззнаковое десятичное целое без ведущих нулей (кроме самого "0").
is_uint() {
    case $1 in
        '' | *[!0-9]* | 0?*) return 1 ;;
        *) return 0 ;;
    esac
}

# Удаляет пробельные символы по краям $1, результат — в $_trim.
trim() {
    _trim=$1
    _trim=${_trim#"${_trim%%[![:space:]]*}"}
    _trim=${_trim%"${_trim##*[![:space:]]}"}
}

load_config() {
    ZRAM_ALGORITHM=zstd
    ZRAM_SIZE_PERCENT=100
    ZRAM_SWAP_PRIORITY=100

    if [ ! -e "$CONF" ]; then
        warn "$CONF not found, using built-in defaults"
        return 0
    fi
    [ -r "$CONF" ] || die "cannot read $CONF"

    _lineno=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        _lineno=$((_lineno + 1))
        trim "$_line"
        _line=$_trim
        case $_line in
            '' | '#'*) continue ;;
            *=*) ;;
            *) die "$CONF:$_lineno: expected KEY=value, got '$_line'" ;;
        esac
        trim "${_line%%=*}"
        _key=$_trim
        trim "${_line#*=}"
        _value=$_trim
        case $_value in
            \"*\") _value=${_value#\"} _value=${_value%\"} ;;
            \'*\') _value=${_value#\'} _value=${_value%\'} ;;
            *) ;;
        esac
        case $_key in
            ZRAM_ALGORITHM) ZRAM_ALGORITHM=$_value ;;
            ZRAM_SIZE_PERCENT) ZRAM_SIZE_PERCENT=$_value ;;
            ZRAM_SWAP_PRIORITY) ZRAM_SWAP_PRIORITY=$_value ;;
            *) warn "$CONF:$_lineno: unknown key '$_key' ignored" ;;
        esac
    done <"$CONF"

    case $ZRAM_ALGORITHM in
        '' | *[!a-z0-9-]*)
            die "$CONF: invalid ZRAM_ALGORITHM '$ZRAM_ALGORITHM'"
            ;;
        *) ;;
    esac
    if ! is_uint "$ZRAM_SIZE_PERCENT" || [ "$ZRAM_SIZE_PERCENT" -lt 1 ] ||
        [ "$ZRAM_SIZE_PERCENT" -gt 200 ]; then
        die "$CONF: ZRAM_SIZE_PERCENT must be an integer 1..200, got '$ZRAM_SIZE_PERCENT'"
    fi
    if ! is_uint "$ZRAM_SWAP_PRIORITY" || [ "$ZRAM_SWAP_PRIORITY" -gt 32767 ]; then
        die "$CONF: ZRAM_SWAP_PRIORITY must be an integer 0..32767, got '$ZRAM_SWAP_PRIORITY'"
    fi
}

# MemTotal в КиБ из /proc/meminfo -> $_mem_kib.
read_mem_total() {
    _mem_kib=
    while read -r _k _v _; do
        if [ "$_k" = MemTotal: ]; then
            _mem_kib=$_v
            break
        fi
    done </proc/meminfo
    is_uint "$_mem_kib" || die "cannot read MemTotal from /proc/meminfo"
}

# Успешно, если /dev/zram0 указан в /proc/swaps (т.е. активен как swap).
swap_active() {
    [ -r /proc/swaps ] || return 1
    while read -r _name _; do
        [ "$_name" = "$BLKDEV" ] && return 0
    done </proc/swaps
    return 1
}

# Текущий размер устройства в байтах -> $_disksize.
read_disksize() {
    _disksize=0
    if [ -r "$SYSDEV/disksize" ]; then
        read -r _disksize <"$SYSDEV/disksize" || :
    fi
}

# Выбор алгоритма: запрошенный, если ядро его поддерживает, иначе текущий
# алгоритм ядра (в списке comp_algorithm он отмечен квадратными скобками).
select_algorithm() {
    _algos=
    read -r _algos <"$SYSDEV/comp_algorithm" ||
        die "cannot read $SYSDEV/comp_algorithm"
    _current=
    for _a in $_algos; do
        case $_a in
            \[*\])
                _a=${_a#\[}
                _a=${_a%\]}
                _current=$_a
                ;;
            *) ;;
        esac
        if [ "$_a" = "$ZRAM_ALGORITHM" ]; then
            _algorithm=$_a
            return 0
        fi
    done
    [ -n "$_current" ] || die "kernel reports no zram compression algorithms"
    warn "algorithm '$ZRAM_ALGORITHM' is not supported by the kernel ($_algos), using '$_current'"
    _algorithm=$_current
}

do_start() {
    if [ -n "${DINIT_CONTAINER:-}" ]; then
        log "running in a container, zram is not configured"
        return 0
    fi

    load_config

    if swap_active; then
        log "$BLKDEV is already active as swap, nothing to do"
        return 0
    fi

    if [ ! -d "$SYSDEV" ]; then
        modprobe zram num_devices=1 ||
            die "cannot load the zram kernel module (CONFIG_ZRAM)"
    fi
    [ -d "$SYSDEV" ] || die "$SYSDEV does not exist after loading zram"
    [ -b "$BLKDEV" ] || die "$BLKDEV is not a block device"

    read_disksize
    if [ "$_disksize" != 0 ]; then
        die "$BLKDEV is already initialised (disksize=$_disksize) but not used as swap; refusing to touch it"
    fi

    select_algorithm
    read_mem_total
    _size=$((_mem_kib * 1024 * ZRAM_SIZE_PERCENT / 100))

    zramctl --algorithm "$_algorithm" --size "$_size" "$BLKDEV" ||
        die "zramctl failed to configure $BLKDEV"

    if ! mkswap -L "$DEV" "$BLKDEV" >/dev/null; then
        zramctl --reset "$BLKDEV" || :
        die "mkswap failed on $BLKDEV"
    fi
    if ! swapon -p "$ZRAM_SWAP_PRIORITY" "$BLKDEV"; then
        zramctl --reset "$BLKDEV" || :
        die "swapon failed on $BLKDEV"
    fi

    log "$BLKDEV active: algorithm=$_algorithm size=$((_size / 1048576))MiB priority=$ZRAM_SWAP_PRIORITY"
}

do_stop() {
    if [ -n "${DINIT_CONTAINER:-}" ]; then
        return 0
    fi
    if swap_active; then
        swapoff "$BLKDEV" || die "swapoff failed on $BLKDEV"
    fi
    if [ -d "$SYSDEV" ]; then
        read_disksize
        if [ "$_disksize" != 0 ]; then
            zramctl --reset "$BLKDEV" || die "cannot reset $BLKDEV"
        fi
    fi
    log "$BLKDEV deactivated"
}

[ "$#" -eq 1 ] || usage
case $1 in
    start) do_start ;;
    stop) do_stop ;;
    *) usage ;;
esac
