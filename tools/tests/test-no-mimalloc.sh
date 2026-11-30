#!/bin/sh
# Интеграционный тест usr/bin/no-mimalloc на настоящем mimalloc.
#
# Использование (нужен root, например через sudo):
#   tools/tests/test-no-mimalloc.sh /path/to/libmimalloc.so [UID]
#
# libmimalloc.so должна быть собрана так же, как в ru-linux/recipes
# (base/mimalloc/recipe.toml, -DMI_OVERRIDE=ON). UID — непривилегированный
# пользователь для проверки пути через user namespaces (по умолчанию
# SUDO_UID или 65534).
#
# Тест не трогает систему: он перезапускает себя в приватном mount namespace
# и уже там bind-монтирует тестовый ld.so.preload поверх /etc/ld.so.preload.
# Если /etc/ld.so.preload на хосте отсутствует, на время теста создаётся
# пустой файл-точка монтирования (пустой файл не меняет поведение ld.so)
# и удаляется по завершении.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WRAPPER=$REPO/usr/bin/no-mimalloc

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

if [ "${NO_MIMALLOC_TEST_INNER:-}" != 1 ]; then
    [ "$#" -ge 1 ] || fail "usage: $0 /path/to/libmimalloc.so [UID]"
    [ "$(id -u)" -eq 0 ] || fail "must be run as root"
    [ -r "$1" ] || fail "library not found: $1"
    created=
    if [ ! -e /etc/ld.so.preload ]; then
        : >/etc/ld.so.preload
        created=1
    fi
    rc=0
    NO_MIMALLOC_TEST_INNER=1 unshare --mount --propagation private \
        -- /bin/sh "$0" "$@" || rc=$?
    if [ -n "$created" ]; then
        rm -f /etc/ld.so.preload
    fi
    exit "$rc"
fi

LIB=$1
TEST_UID=${2:-${SUDO_UID:-65534}}
TEST_GID=$(id -g "$TEST_UID" 2>/dev/null || echo "$TEST_UID")
TMP=$(mktemp -d)
trap 'umount /etc/ld.so.preload 2>/dev/null || :; rm -rf "$TMP"' EXIT
chmod 0755 "$TMP"

printf '%s\n' "$LIB" >"$TMP/ld.so.preload"
mount --bind "$TMP/ld.so.preload" /etc/ld.so.preload

pass=0
ok() {
    pass=$((pass + 1))
    printf 'ok %d - %s\n' "$pass" "$1"
}

# Загружена ли libmimalloc в адресное пространство процесса grep.
mapped() {
    grep -c 'libmimalloc' /proc/self/maps 2>/dev/null || :
}

as_user() {
    setpriv --reuid="$TEST_UID" --regid="$TEST_GID" --clear-groups -- "$@"
}

# 1. Базовая линия: перехват действительно работает.
[ "$(grep -c libmimalloc /proc/self/maps || :)" -gt 0 ] ||
    fail "baseline: mimalloc is not preloaded for root"
ok "root: /etc/ld.so.preload loads mimalloc"
[ "$(as_user grep -c libmimalloc /proc/self/maps || :)" -gt 0 ] ||
    fail "baseline: mimalloc is not preloaded for uid $TEST_UID"
ok "uid $TEST_UID: /etc/ld.so.preload loads mimalloc"

# 2. Путь root (только mount namespace).
[ "$("$WRAPPER" grep -c libmimalloc /proc/self/maps || :)" = 0 ] ||
    fail "root: no-mimalloc did not bypass mimalloc"
ok "root: no-mimalloc bypasses mimalloc"

# 3. Путь обычного пользователя (вложенные user namespaces).
[ "$(as_user "$WRAPPER" grep -c libmimalloc /proc/self/maps || :)" = 0 ] ||
    fail "user: no-mimalloc did not bypass mimalloc"
ok "uid $TEST_UID: no-mimalloc bypasses mimalloc"

[ "$(as_user "$WRAPPER" id -u)" = "$TEST_UID" ] ||
    fail "user: target runs under a different uid"
[ "$(as_user "$WRAPPER" id -g)" = "$TEST_GID" ] ||
    fail "user: target runs under a different gid"
ok "uid $TEST_UID: target keeps the original uid/gid"

capeff=$(as_user "$WRAPPER" grep '^CapEff:' /proc/self/status)
case $capeff in
    *0000000000000000) ok "uid $TEST_UID: target has no effective capabilities" ;;
    *) fail "user: target has capabilities: $capeff" ;;
esac

# 4. Аргументы передаются без искажений, код возврата сохраняется.
# shellcheck disable=SC2016 # $1/$2 раскрывает дочерний sh, а не этот скрипт
out=$(as_user "$WRAPPER" sh -c 'printf "%s|%s" "$1" "$2"' sh 'a b' '*')
[ "$out" = 'a b|*' ] || fail "arguments were altered: $out"
ok "arguments with spaces and globs are passed verbatim"

rc=0
as_user "$WRAPPER" sh -c 'exit 42' || rc=$?
[ "$rc" = 42 ] || fail "exit status not propagated: $rc"
ok "exit status of the command is propagated"

# 5. Ошибки и опции.
rc=0
as_user "$WRAPPER" /nonexistent/command 2>/dev/null || rc=$?
[ "$rc" = 127 ] || fail "missing command must exit 127, got $rc"
ok "missing command exits with 127"

rc=0
"$WRAPPER" 2>/dev/null || rc=$?
[ "$rc" = 2 ] || fail "no arguments must exit 2, got $rc"
"$WRAPPER" --help | grep -q '^Usage: no-mimalloc' || fail "--help output"
[ "$("$WRAPPER" -- sh -c 'echo dd')" = dd ] || fail "'--' separator"
ok "usage errors, --help and '--' are handled"

# 6. LD_PRELOAD: удаляется только mimalloc, прочие библиотеки сохраняются.
# shellcheck disable=SC2016 # $LD_PRELOAD раскрывает дочерний sh
out=$(LD_PRELOAD="$LIB" "$WRAPPER" sh -c 'echo "${LD_PRELOAD-unset}"')
[ "$out" = unset ] || fail "LD_PRELOAD with mimalloc was not removed: $out"
[ "$(LD_PRELOAD="$LIB" "$WRAPPER" grep -c libmimalloc /proc/self/maps || :)" = 0 ] ||
    fail "LD_PRELOAD=$LIB still loads mimalloc"
# shellcheck disable=SC2016 # $LD_PRELOAD раскрывает дочерний sh
out=$(LD_PRELOAD="$LIB:/nonexistent/libother.so" "$WRAPPER" \
    sh -c 'echo "$LD_PRELOAD"' 2>/dev/null)
[ "$out" = /nonexistent/libother.so ] || fail "unrelated LD_PRELOAD entries lost: $out"
ok "LD_PRELOAD: mimalloc entries removed, others kept"

# 7. Внутренняя переменная стадии не утекает в целевую программу.
# shellcheck disable=SC2016 # переменные раскрывает дочерний sh
out=$(as_user "$WRAPPER" sh -c 'echo "${NO_MIMALLOC_STAGE-}${NO_MIMALLOC_UID-}${NO_MIMALLOC_GID-}"')
[ -z "$out" ] || fail "internal variables leaked: $out"
ok "internal NO_MIMALLOC_* variables do not leak"

# 8. Подмена видна только внутри: у родителя предзагрузка не тронута.
[ "$(grep -c libmimalloc /proc/self/maps || :)" -gt 0 ] ||
    fail "parent namespace lost the preload"
ok "masking does not leak into the parent mount namespace"

# 9. Пустой /etc/ld.so.preload: прямой exec без namespace.
: >"$TMP/ld.so.preload"
[ "$(readlink /proc/self/ns/mnt)" = "$("$WRAPPER" readlink /proc/self/ns/mnt)" ] ||
    fail "empty preload file must exec directly"
ok "empty /etc/ld.so.preload: command is executed directly"

printf 'PASS: %d checks\n' "$pass"
