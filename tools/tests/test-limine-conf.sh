#!/bin/sh
# Проверка boot/limine/limine.conf настоящим парсером конфигурации Limine.
#
# Использование:
#   tools/tests/test-limine-conf.sh /path/to/ru-linux/Limine
#
# Из исходников Limine (ветка v12.x, как в ru-linux/recipes base/Limine)
# берётся без изменений common/lib/config.c начиная с MAX_MENU_NESTING
# (create_menu_tree, expand_macros, init_config, config_get_value),
# компилируется на хосте с tools/tests/limine-conf-check.c и разбирает
# конфиг. Затем проверяется контракт ru-linux: таймаут 2 с, пункт по
# умолчанию 1, ровно два пункта — Native и Fallback — с protocol linux,
# правильными ядрами и раскрытой командной строкой.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
CONF=$REPO/boot/limine/limine.conf

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

[ "$#" -eq 1 ] || fail "usage: $0 /path/to/Limine-source"
SRC=$1/common/lib/config.c
[ -r "$SRC" ] || fail "Limine config parser not found: $SRC"
CC=${CC:-cc}

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

sed -n '/^#define MAX_MENU_NESTING/,$p' "$SRC" >"$T/limine-config-slice.c"
[ -s "$T/limine-config-slice.c" ] || fail "cannot extract the parser from $SRC"
"$CC" -std=gnu11 -O1 -Wall -Wno-unused-function -I"$T" \
    -o "$T/limine-conf-check" "$HERE/limine-conf-check.c" ||
    fail "cannot build the Limine config parser harness"

"$T/limine-conf-check" "$CONF" >"$T/out" || fail "Limine rejected $CONF"
printf '%s\n' '--- parsed by Limine:'
cat "$T/out"
printf '%s\n' '---'

CMDLINE='root=PARTLABEL=ru-linux rootwait quiet loglevel=3 nowatchdog'
cat >"$T/expected" <<EOF
global timeout: 2
global default_entry: 1
global interface_branding: ru-linux
entry[0]: ru-linux (Native Kernel)
  protocol: linux
  path: boot():/vmlinuz-ru-linux-native
  cmdline: $CMDLINE
entry[0]: ru-linux (Fallback Base Kernel)
  protocol: linux
  path: boot():/vmlinuz-ru-linux
  cmdline: $CMDLINE
EOF

if ! diff -u "$T/expected" "$T/out"; then
    fail "parsed configuration differs from the ru-linux contract"
fi
if grep -q '[$][{]' "$T/out"; then
    fail "unexpanded macro left in the parsed configuration"
fi
printf 'PASS: limine.conf parsed by Limine (%s) matches the contract\n' \
    "$(git -C "$1" rev-parse --short HEAD 2>/dev/null || echo 'source tree')"
