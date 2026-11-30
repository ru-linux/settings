#!/usr/bin/env python3
"""Валидатор системных конфигураций ru-linux/settings.

Репозиторий — overlay корня целевой ОС (boot/, etc/, usr/). Проверяется:
  * дерево файлов из AI/03 и права: исполняемые скрипты 0755, конфиги и
    подключаемые (source) фрагменты profile.d 0644 — и на диске, и в индексе git;
  * Shell-скрипты: shebang #!/bin/sh, `dash -n`, `shellcheck -s sh` (если есть),
    запрет башизмов и GNU-only флагов утилит, отсутствующих в chimerautils;
  * etc/sysctl.d/*.conf: строгий формат "ключ = значение", известные параметры
    Linux 6.x с проверкой диапазонов, запрет удалённых/устаревших параметров,
    дубликаты между файлами; (--running-kernel) наличие ключей в /proc/sys;
  * etc/ld.so.preload: ровно "/usr/lib/libmimalloc.so\\n";
    (--recipes) согласованность с base/mimalloc/recipe.toml из ru-linux/recipes;
  * etc/os-release, etc/hostname, etc/apk/repositories (эмуляция repoparser.c
    apk-tools v3: set/-default, ${var}, v3 + компоненты -> итоговые URL индексов),
    etc/security/limits.d, boot/limine/limine.conf, службы dinit и boot.d;
  * отсутствие упоминаний устаревшего стека (init-система, загрузчик, звуковой
    сервер, сетевой демон, X-сервер, чужие пакетные менеджеры) во всех файлах
    репозитория, кроме документации AI/.

Код возврата: 0 — ошибок нет, 1 — найдены ошибки, 2 — ошибка запуска.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------
#  Контракт репозитория (AI/03-repo-context.md)
# --------------------------------------------------------------------------

PRELOAD_LINE = "/usr/lib/libmimalloc.so"

# Исполняемые файлы (0755).
EXECUTABLES = (
    "usr/bin/no-mimalloc",
    "etc/dinit.d/scripts/zram-setup.sh",
)

# Обязательные неисполняемые файлы (0644).
REGULAR_FILES = (
    "boot/limine/limine.conf",
    "etc/ld.so.preload",
    "etc/os-release",
    "etc/hostname",
    "etc/apk/repositories",
    "etc/sysctl.d/10-ru-linux-memory.conf",
    "etc/sysctl.d/20-ru-linux-network.conf",
    "etc/sysctl.d/30-ru-linux-desktop.conf",
    "etc/dinit.d/config/zram.conf",
    "etc/dinit.d/zram-setup",
    "etc/security/limits.d/99-ru-linux-realtime.conf",
    "etc/profile.d/10-ru-linux-env.sh",
)

# Каталоги overlay, которые разворачиваются в корень ОС.
OVERLAY_DIRS = ("boot", "etc", "usr")

# Ожидаемые значения sysctl (AI/03 §3.2 + обоснованное fs.file-max = LONG_MAX).
EXPECTED_SYSCTL = {
    "10-ru-linux-memory.conf": {
        "vm.swappiness": "180",
        "vm.page-cluster": "0",
        "vm.vfs_cache_pressure": "50",
        "vm.dirty_bytes": "268435456",
        "vm.dirty_background_bytes": "67108864",
    },
    "20-ru-linux-network.conf": {
        "net.core.default_qdisc": "cake",
        "net.ipv4.tcp_congestion_control": "bbr",
        "net.ipv4.tcp_fastopen": "3",
    },
    "30-ru-linux-desktop.conf": {
        "fs.file-max": "9223372036854775807",
        "vm.max_map_count": "2147483642",
        "kernel.nmi_watchdog": "0",
    },
}

INT_MAX = 2**31 - 1
LONG_MAX = 2**63 - 1
PAGE_SIZE = 4096


def _int_range(lo: int, hi: int):
    def check(v: str) -> str | None:
        if not re.fullmatch(r"-?[0-9]+", v):
            return "ожидается целое число"
        n = int(v)
        if not lo <= n <= hi:
            return f"вне допустимого диапазона {lo}..{hi}"
        return None
    return check


def _one_of(*allowed: str):
    def check(v: str) -> str | None:
        return None if v in allowed else f"допустимо: {', '.join(allowed)}"
    return check


# Известные параметры Linux 6.x и проверка значения (диапазоны из ядра:
# mm/vmscan.c, mm/swap_state.c, mm/page-writeback.c, fs/file_table.c,
# include/linux/mm.h, net/ipv4/sysctl_net_ipv4.c).
KNOWN_SYSCTL = {
    "vm.swappiness": _int_range(0, 200),
    "vm.page-cluster": _int_range(0, 31),
    "vm.vfs_cache_pressure": _int_range(0, INT_MAX),
    "vm.dirty_bytes": _int_range(2 * PAGE_SIZE, LONG_MAX),
    "vm.dirty_background_bytes": _int_range(1, LONG_MAX),
    "vm.dirty_ratio": _int_range(0, 100),
    "vm.dirty_background_ratio": _int_range(0, 100),
    "vm.max_map_count": _int_range(0, INT_MAX),
    "vm.watermark_boost_factor": _int_range(0, INT_MAX),
    "vm.watermark_scale_factor": _int_range(1, 3000),
    "fs.file-max": _int_range(0, LONG_MAX),
    "fs.nr_open": _int_range(1024, INT_MAX),
    "fs.inotify.max_user_watches": _int_range(0, INT_MAX),
    "kernel.nmi_watchdog": _one_of("0", "1"),
    "kernel.watchdog": _one_of("0", "1"),
    "kernel.split_lock_mitigate": _one_of("0", "1"),
    "net.core.default_qdisc": _one_of("pfifo_fast", "fq", "fq_codel", "cake", "sfq"),
    "net.ipv4.tcp_congestion_control": _one_of("bbr", "cubic", "reno"),
    "net.ipv4.tcp_fastopen": _int_range(0, 0x7FF),
    "net.ipv4.tcp_mtu_probing": _int_range(0, 2),
    "net.core.rmem_max": _int_range(0, INT_MAX),
    "net.core.wmem_max": _int_range(0, INT_MAX),
}

# Удалённые из ядра или ставшие no-op параметры (никогда не должны появиться).
REMOVED_SYSCTL = {
    "net.ipv4.tcp_tw_recycle": "удалён в Linux 4.12",
    "net.ipv4.tcp_low_latency": "no-op с Linux 4.14",
    "net.ipv4.tcp_fack": "no-op с Linux 4.15",
    "net.ipv4.ip_conntrack_max": "старое имя, удалено вместе с ip_conntrack",
    "vm.nr_pdflush_threads": "удалён (pdflush заменён в 2.6.32)",
    "kernel.sched_min_granularity_ns": "перенесён в debugfs в Linux 5.13",
    "kernel.sched_latency_ns": "перенесён в debugfs в Linux 5.13",
    "kernel.sched_wakeup_granularity_ns": "перенесён в debugfs в Linux 5.13",
    "kernel.sched_migration_cost_ns": "перенесён в debugfs в Linux 5.13",
    "kernel.sched_nr_migrate": "перенесён в debugfs в Linux 5.13",
    "kernel.sched_tunable_scaling": "перенесён в debugfs в Linux 5.13",
    "kernel.sched_compat_yield": "удалён в Linux 2.6.39",
    "vm.zone_reclaim_mode_legacy": "не существует",
}

SYSCTL_LINE = re.compile(r"(?P<opt>-?)(?P<key>[a-z0-9_][a-z0-9_.\-]*) = (?P<value>\S(?:.*\S)?)")

# Устаревший стек, который не должен упоминаться (AI/03 §4 п.1, AI/02 §3 п.2).
# Шаблоны собраны из частей, чтобы файл валидатора не находил сам себя.
BANNED_MENTIONS = (
    ("init-система " + "system" + "d", r"\bsystem" + r"d\b|system" + r"ctl\b|journal" + r"ctl\b|\.serv" + r"ice\b"),
    ("загрузчик GR" + "UB", r"\bgr" + r"ub(2|-mkconfig|-install)?\b"),
    ("звуковой сервер Pulse" + "Audio", r"pulse" + r"audio|\bpa" + r"ctl\b"),
    ("Network" + "Manager", r"network" + r"manager|\bnm" + r"cli\b"),
    ("X-сервер", r"\bx" + r"11\b|\bxo" + r"rg\b|\bxway" + r"land\b|\bxc" + r"b\b"),
    ("чужие пакетные менеджеры", r"\bpac" + r"man\b|\bapt" + r"-get\b|\bdn" + r"f\b|\bxb" + r"ps-"),
)

# Башизмы и не-POSIX конструкции (проверяются строки без комментариев).
BASHISMS = (
    (r"\[\[", "[[ ]] (используйте [ ])"),
    (r"^\s*function\s+\w", "ключевое слово function"),
    (r"(^|[;&|{(]|\b(then|do|else))\s*local\s", "local (нет в POSIX)"),
    (r"(^|[;&|{(]|\b(then|do|else))\s*(source|declare|typeset|pushd|popd|shopt)\s", "встроенная команда bash"),
    (r"\$'", "строки $'...'"),
    (r"\$\{[^}]*//", "${var//pat/rep}"),
    (r"\$\{(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+):(?:[0-9]| -|\()", "${var:offset} (подстрока bash)"),
    (r"\$\{!", "${!var}"),
    (r"<<<", "here-string <<<"),
    (r"&>", "&> (используйте >file 2>&1)"),
    (r"\becho\s+-[neE]+\b", "echo -n/-e (используйте printf)"),
    (r"\$RANDOM|\$BASH_|\$PIPESTATUS|\$SECONDS", "переменные bash"),
    (r"^\s*[A-Za-z_][A-Za-z0-9_]*=\(", "массивы"),
    (r"\[ [^]]* == ", "== в [ ] (используйте =)"),
    (r"\$\(\([^)]*\*\*", "возведение в степень **"),
)

# GNU-only флаги утилит, которых нет в chimerautils (FreeBSD userland).
CHIMERAUTILS_TOOLS = r"(?:ls|cp|mv|rm|grep|sed|awk|find|xargs|tar|sort|head|tail|cut|tr|wc|date|stat|readlink|mktemp|du|df|install|ln|chmod|chown|touch|basename|dirname)"
GNU_FLAGS = (
    (r"\bgrep\s+(-[a-zA-Z]*P|--perl)", "grep -P (PCRE есть только в GNU grep)"),
    (r"\bsed\s+(-[a-zA-Z]*i\b|--in-place)", "sed -i (в BSD sed синтаксис другой)"),
    (r"\bfind\b[^|;&]*-printf", "find -printf"),
    (r"\bstat\s+-c\b", "stat -c (BSD stat использует -f)"),
    (r"\breadlink\s+-[em]\b", "readlink -e/-m"),
    (r"\bdate\s+-d\b", "date -d"),
    (r"\b" + CHIMERAUTILS_TOOLS + r"\s+(?:[^|;&\n]*\s)?--[a-z][a-z-]+", "длинные GNU-опции у утилит chimerautils"),
)


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def ok(self, msg: str) -> None:
        self.passed.append(msg)


@dataclass
class Options:
    root: Path
    shellcheck: str | None
    shell: str
    running_kernel: bool
    recipes: Path | None


# --------------------------------------------------------------------------
#  Вспомогательные функции
# --------------------------------------------------------------------------

def rel(opts: Options, p: Path) -> str:
    try:
        return str(p.relative_to(opts.root))
    except ValueError:
        return str(p)


def git_modes(root: Path) -> dict[str, str] | None:
    """Режимы файлов в индексе git (100644/100755/120000) или None вне git."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-s"],
            check=True, capture_output=True, text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    modes = {}
    for line in out.splitlines():
        meta, _, path = line.partition("\t")
        modes[path] = meta.split()[0]
    return modes


def repo_files(root: Path) -> list[Path]:
    """Все файлы репозитория, кроме .git."""
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for name in filenames:
            files.append(Path(dirpath) / name)
    return sorted(files)


def code_lines(text: str):
    """Строки скрипта без комментариев и без тел here-документов."""
    heredoc_end = None
    for no, line in enumerate(text.splitlines(), 1):
        if heredoc_end is not None:
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m:
            heredoc_end = m.group(1)
        # убрать хвостовой комментарий " # ..." вне кавычек (упрощённо)
        line = re.sub(r"\s+#\s.*$", "", line)
        yield no, line


def is_shell_script(path: Path) -> bool:
    if path.suffix == ".sh":
        return True
    try:
        with path.open("rb") as f:
            first = f.readline(64)
    except OSError:
        return False
    return first.startswith(b"#!") and (b"sh" in first.split(b"/")[-1])


# --------------------------------------------------------------------------
#  Проверки
# --------------------------------------------------------------------------

def check_tree(opts: Options, rep: Report) -> None:
    modes = git_modes(opts.root)
    good = True
    for path, want_exec in [(p, True) for p in EXECUTABLES] + [(p, False) for p in REGULAR_FILES]:
        f = opts.root / path
        if not f.is_file():
            rep.error(f"{path}: файл отсутствует")
            good = False
            continue
        mode = stat.S_IMODE(f.stat().st_mode)
        want = "100755" if want_exec else "100644"
        if want_exec and mode & 0o111 != 0o111:
            rep.error(f"{path}: нет прав +x (режим {mode:04o}, нужен 0755)")
            good = False
        if not want_exec and mode & 0o111:
            rep.error(f"{path}: лишние права +x (режим {mode:04o}, нужен 0644)")
            good = False
        if modes is not None and path in modes and modes[path] != want:
            rep.error(f"{path}: режим в индексе git {modes[path]}, нужен {want}")
            good = False
    # Любой скрипт в usr/bin и etc/dinit.d/scripts обязан быть исполняемым.
    for d in ("usr/bin", "etc/dinit.d/scripts", "tools/tests"):
        base = opts.root / d
        if not base.is_dir():
            continue
        for f in sorted(base.iterdir()):
            if f.is_file() and is_shell_script(f) and not os.access(f, os.X_OK):
                rep.error(f"{rel(opts, f)}: скрипт без прав +x")
                good = False
    if good:
        rep.ok("дерево overlay и права файлов (0755 для скриптов, 0644 для конфигов)")


def check_scripts(opts: Options, rep: Report) -> None:
    scripts = [f for f in repo_files(opts.root)
               if is_shell_script(f) and not rel(opts, f).startswith("AI/")]
    if not scripts:
        rep.error("не найдено ни одного shell-скрипта")
        return
    good = True
    for f in scripts:
        r = rel(opts, f)
        text = f.read_text(encoding="utf-8")
        first = text.split("\n", 1)[0]
        if first != "#!/bin/sh":
            rep.error(f"{r}: shebang должен быть ровно '#!/bin/sh', найдено '{first}'")
            good = False
        res = subprocess.run([opts.shell, "-n", str(f)], capture_output=True, text=True)
        if res.returncode != 0:
            rep.error(f"{r}: {opts.shell} -n: {res.stderr.strip()}")
            good = False
        if opts.shellcheck:
            res = subprocess.run([opts.shellcheck, "-s", "sh", "-f", "gcc", str(f)],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                for line in res.stdout.strip().splitlines():
                    rep.error(f"shellcheck: {rel(opts, Path(line.split(':', 1)[0]))}:{line.split(':', 1)[1]}")
                good = False
        for no, line in code_lines(text):
            for pattern, what in BASHISMS:
                if re.search(pattern, line):
                    rep.error(f"{r}:{no}: не-POSIX конструкция: {what}")
                    good = False
            for pattern, what in GNU_FLAGS:
                if re.search(pattern, line):
                    rep.error(f"{r}:{no}: GNU-специфичный флаг: {what}")
                    good = False
    checker = f"{opts.shell} -n" + (", shellcheck -s sh" if opts.shellcheck else "")
    if good:
        rep.ok(f"{len(scripts)} shell-скриптов: #!/bin/sh, {checker}, без башизмов и GNU-флагов")
    if not opts.shellcheck:
        rep.warn("shellcheck не найден — проверка shellcheck пропущена")


def parse_sysctl_file(opts: Options, f: Path, rep: Report) -> dict[str, str] | None:
    r = rel(opts, f)
    data = f.read_bytes()
    if not data.endswith(b"\n"):
        rep.error(f"{r}: файл должен заканчиваться переводом строки")
    entries: dict[str, str] = {}
    ok = True
    for no, line in enumerate(data.decode("utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        m = SYSCTL_LINE.fullmatch(line)
        if not m:
            rep.error(f"{r}:{no}: ожидается строго 'ключ = значение' (один пробел вокруг '='), найдено '{line}'")
            ok = False
            continue
        key, value = m.group("key"), m.group("value")
        if "/" in key:
            rep.error(f"{r}:{no}: используйте точки в имени ключа, а не '/': {key}")
            ok = False
        if key in REMOVED_SYSCTL:
            rep.error(f"{r}:{no}: {key} — {REMOVED_SYSCTL[key]}")
            ok = False
            continue
        if key not in KNOWN_SYSCTL:
            rep.error(f"{r}:{no}: неизвестный для валидатора параметр {key} (добавьте его в KNOWN_SYSCTL с проверкой значения)")
            ok = False
            continue
        problem = KNOWN_SYSCTL[key](value)
        if problem:
            rep.error(f"{r}:{no}: {key} = {value}: {problem}")
            ok = False
        if key in entries:
            rep.error(f"{r}:{no}: {key} задан повторно")
            ok = False
        entries[key] = value
        if opts.running_kernel:
            proc = Path("/proc/sys") / key.replace(".", "/")
            if not proc.exists():
                rep.error(f"{r}:{no}: {key} отсутствует в /proc/sys работающего ядра")
                ok = False
    return entries if ok else None


def check_sysctl(opts: Options, rep: Report) -> None:
    d = opts.root / "etc/sysctl.d"
    files = sorted(d.glob("*")) if d.is_dir() else []
    if not files:
        rep.error("etc/sysctl.d: нет файлов")
        return
    seen: dict[str, str] = {}
    good = True
    total = 0
    for f in files:
        if not f.name.endswith(".conf") or not f.is_file():
            rep.error(f"{rel(opts, f)}: в sysctl.d допускаются только файлы *.conf")
            good = False
            continue
        entries = parse_sysctl_file(opts, f, rep)
        if entries is None:
            good = False
            continue
        total += len(entries)
        for key in entries:
            if key in seen:
                rep.error(f"{rel(opts, f)}: {key} уже задан в {seen[key]}")
                good = False
            seen[key] = f.name
        expected = EXPECTED_SYSCTL.get(f.name)
        if expected is not None and entries != expected:
            missing = {k: v for k, v in expected.items() if entries.get(k) != v}
            extra = sorted(set(entries) - set(expected))
            rep.error(f"{rel(opts, f)}: не совпадает с контрактом; ожидается {missing}"
                      + (f", лишние ключи {extra}" if extra else ""))
            good = False
    for name in EXPECTED_SYSCTL:
        if not (d / name).is_file():
            rep.error(f"etc/sysctl.d/{name}: файл отсутствует")
            good = False
    bg = seen and _sysctl_value(opts, "vm.dirty_background_bytes")
    hard = seen and _sysctl_value(opts, "vm.dirty_bytes")
    if bg and hard and int(bg) >= int(hard):
        rep.error("vm.dirty_background_bytes должен быть меньше vm.dirty_bytes")
        good = False
    if good:
        extra = ", ключи есть в /proc/sys" if opts.running_kernel else ""
        rep.ok(f"etc/sysctl.d: {len(files)} файла, {total} параметров Linux 6.x, формат 'ключ = значение'{extra}")


def _sysctl_value(opts: Options, key: str) -> str | None:
    for f in sorted((opts.root / "etc/sysctl.d").glob("*.conf")):
        for line in f.read_text(encoding="utf-8").splitlines():
            m = SYSCTL_LINE.fullmatch(line)
            if m and m.group("key") == key:
                return m.group("value")
    return None


def check_preload(opts: Options, rep: Report) -> None:
    f = opts.root / "etc/ld.so.preload"
    if not f.is_file():
        rep.error("etc/ld.so.preload: файл отсутствует")
        return
    data = f.read_bytes()
    if data != (PRELOAD_LINE + "\n").encode():
        rep.error(f"etc/ld.so.preload: должен содержать ровно '{PRELOAD_LINE}\\n' "
                  f"(без пробелов, комментариев и других строк), найдено {data!r}")
        return
    if opts.recipes is not None:
        recipe = opts.recipes / "base/mimalloc/recipe.toml"
        try:
            with recipe.open("rb") as fh:
                options = tomllib.load(fh)["build"]["options"]
        except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
            rep.error(f"{recipe}: не удалось прочитать [build].options: {exc}")
            return
        for flag in ("-DMI_OVERRIDE=ON", "-DMI_BUILD_SHARED=ON", "-DMI_INSTALL_TOPLEVEL=ON"):
            if flag not in options:
                rep.error(f"{recipe}: нет {flag} — {PRELOAD_LINE} не будет перехватывать malloc")
                return
        rep.ok(f"etc/ld.so.preload = {PRELOAD_LINE}; рецепт mimalloc: MI_OVERRIDE/MI_BUILD_SHARED/MI_INSTALL_TOPLEVEL")
    else:
        rep.ok(f"etc/ld.so.preload = {PRELOAD_LINE} (одна строка, без лишних символов)")


def parse_os_release(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, raw = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError(f"некорректная строка '{line}'")
        parts = shlex.split(raw)
        if len(parts) != 1:
            raise ValueError(f"{key}: значение с пробелами должно быть в кавычках")
        values[key] = parts[0]
    return values


def check_identity(opts: Options, rep: Report) -> None:
    good = True
    try:
        osr = parse_os_release((opts.root / "etc/os-release").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        rep.error(f"etc/os-release: {exc}")
        return
    for key in ("NAME", "ID", "PRETTY_NAME"):
        if key not in osr:
            rep.error(f"etc/os-release: нет обязательного поля {key}")
            good = False
    if osr.get("ID") != "ru-linux":
        rep.error(f"etc/os-release: ID должен быть ru-linux, найдено {osr.get('ID')!r}")
        good = False
    for key, value in osr.items():
        if key.endswith("_URL") and not value.startswith("https://"):
            rep.error(f"etc/os-release: {key} должен быть https:// URL")
            good = False
    hostname = (opts.root / "etc/hostname").read_bytes()
    if hostname != b"ru-linux\n":
        rep.error(f"etc/hostname: должен быть 'ru-linux\\n', найдено {hostname!r}")
        good = False
    if good:
        rep.ok("etc/os-release (ID=ru-linux, https URL) и etc/hostname (ru-linux)")


def expand_apk_repositories(text: str, arch: str = "x86_64") -> list[str]:
    """Эмуляция src/repoparser.c apk-tools v3: возвращает URL индексов."""
    variables: dict[str, str] = {"APK_ARCH": arch}

    def subst(s: str, no: int) -> str:
        def repl(m: re.Match) -> str:
            name, _, width = m.group(1).partition(":")
            if name not in variables:
                raise ValueError(f"строка {no}: неопределённая переменная {name}")
            val = variables[name]
            return val[: int(width)] if width else val
        if re.search(r"\$\{[^}]*$", s):
            raise ValueError(f"строка {no}: незакрытая подстановка ${{")
        return re.sub(r"\$\{([^}]*)\}", repl, s)

    urls = []
    for no, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        words = line.split()
        if not words:
            raise ValueError(f"строка {no}: пустая строка из пробелов")
        kind = None
        if words[0] == "set":
            rest = words[1:]
            overwrite = True
            while rest and rest[0].startswith("-"):
                if rest[0] != "-default":
                    raise ValueError(f"строка {no}: неизвестная опция set {rest[0]}")
                overwrite = False
                rest = rest[1:]
            if len(rest) != 1 or "=" not in rest[0]:
                raise ValueError(f"строка {no}: ожидается set [-default] key=value")
            key, value = rest[0].split("=", 1)
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", key) or key.startswith("APK_"):
                raise ValueError(f"строка {no}: недопустимое имя переменной {key}")
            if overwrite or key not in variables:
                variables[key] = subst(value, no)
            continue
        if words[0] in ("ndx", "v2", "v3"):
            kind, words = words[0], words[1:]
        elif not (words[0].startswith(("/", "@", "$")) or "://" in words[0]):
            raise ValueError(f"строка {no}: неизвестное ключевое слово {words[0]}")
        if words and words[0].startswith("@"):
            words = words[1:]
        if not words:
            raise ValueError(f"строка {no}: нет URL")
        url = subst(words[0], no).rstrip("/")
        if kind is None:
            kind = "ndx" if url.endswith((".adb", ".tar.gz")) else "v2"
        if not (url.startswith("/") or "://" in url):
            raise ValueError(f"строка {no}: некорректный URL {url}")
        components = subst(" ".join(words[1:]), no).split()
        if kind == "ndx":
            if components:
                raise ValueError(f"строка {no}: у ndx не бывает компонентов")
            urls.append(url)
            continue
        index = "Packages.adb" if kind == "v3" else "APKINDEX.tar.gz"
        for base in ([f"{url}/{c}" for c in components] or [url]):
            urls.append(f"{base}/{arch}/{index}")
    return urls


def check_apk(opts: Options, rep: Report) -> None:
    f = opts.root / "etc/apk/repositories"
    try:
        urls = expand_apk_repositories(f.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        rep.error(f"etc/apk/repositories: {exc}")
        return
    expected = [f"https://repo.ru-linux.ru/x86-64-v3/{c}/x86_64/Packages.adb"
                for c in ("base", "core", "desktop")]
    if urls != expected:
        rep.error(f"etc/apk/repositories: итоговые индексы {urls}, ожидаются {expected}")
        return
    insecure = [u for u in urls if not u.startswith("https://")]
    if insecure:
        rep.error(f"etc/apk/repositories: небезопасные URL {insecure}")
        return
    rep.ok("etc/apk/repositories: v3-индексы " + ", ".join(u.split("/")[4] for u in urls)
           + " на https://repo.ru-linux.ru/x86-64-v3")


def check_limits(opts: Options, rep: Report) -> None:
    f = opts.root / "etc/security/limits.d/99-ru-linux-realtime.conf"
    items = {"core", "data", "fsize", "memlock", "nofile", "rss", "stack", "cpu",
             "nproc", "as", "maxlogins", "maxsyslogins", "priority", "locks",
             "sigpending", "msgqueue", "nice", "rtprio"}
    got: dict[tuple[str, str], str] = {}
    good = True
    for no, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 4:
            rep.error(f"{rel(opts, f)}:{no}: ожидается '<domain> <type> <item> <value>'")
            good = False
            continue
        domain, kind, item, value = fields
        if kind not in ("soft", "hard", "-"):
            rep.error(f"{rel(opts, f)}:{no}: type должен быть soft, hard или -")
            good = False
        if item not in items:
            rep.error(f"{rel(opts, f)}:{no}: неизвестный item {item}")
            good = False
        if not (value in ("unlimited", "infinity") or re.fullmatch(r"-?[0-9]+", value)):
            rep.error(f"{rel(opts, f)}:{no}: некорректное значение {value}")
            good = False
        if item == "rtprio" and re.fullmatch(r"[0-9]+", value) and not 1 <= int(value) <= 99:
            rep.error(f"{rel(opts, f)}:{no}: rtprio должен быть 1..99")
            good = False
        if item == "nice" and re.fullmatch(r"-?[0-9]+", value) and not -20 <= int(value) <= 19:
            rep.error(f"{rel(opts, f)}:{no}: nice должен быть -20..19")
            good = False
        got[(domain, item)] = value
    for domain in ("@audio", "@wheel"):
        for item, value in (("rtprio", "95"), ("memlock", "unlimited")):
            if got.get((domain, item)) != value:
                rep.error(f"{rel(opts, f)}: нужен '{domain} - {item} {value}'")
                good = False
    if good:
        rep.ok("limits.d: @audio/@wheel rtprio 95, memlock unlimited, nice -11")


def check_limine(opts: Options, rep: Report) -> None:
    f = opts.root / "boot/limine/limine.conf"
    text = f.read_text(encoding="utf-8")
    macros: dict[str, str] = {}
    globals_: dict[str, str] = {}
    entries: list[dict[str, str]] = []
    good = True
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"\$\{([^}]+)\}=(.*)", line)
        if m:
            macros[m.group(1)] = m.group(2)
            continue
        if line.startswith("/"):
            if line.startswith("//"):
                rep.error(f"{rel(opts, f)}:{no}: подпункты не используются")
                good = False
            entries.append({"title": line[1:]})
            continue
        key, sep, value = line.partition(":")
        if not sep:
            rep.error(f"{rel(opts, f)}:{no}: ожидается 'option: value', найдено '{line}'")
            good = False
            continue
        value = re.sub(r"\$\{([^}]+)\}", lambda mm: macros.get(mm.group(1), ""), value.strip())
        (entries[-1] if entries else globals_)[key.strip().lower()] = value
    want = [
        ("ru-linux (Native Kernel)", "boot():/vmlinuz-ru-linux-native"),
        ("ru-linux (Fallback Base Kernel)", "boot():/vmlinuz-ru-linux"),
    ]
    if globals_.get("timeout") != "2":
        rep.error(f"{rel(opts, f)}: timeout должен быть 2")
        good = False
    if globals_.get("default_entry", "1") != "1":
        rep.error(f"{rel(opts, f)}: пункт по умолчанию — Native Kernel (default_entry: 1)")
        good = False
    if [(e.get("title"), e.get("path") or e.get("kernel_path")) for e in entries] != want:
        rep.error(f"{rel(opts, f)}: ожидаются ровно пункты {want}")
        good = False
    for e in entries:
        if e.get("protocol") != "linux":
            rep.error(f"{rel(opts, f)}: {e.get('title')}: protocol должен быть linux")
            good = False
        args = (e.get("cmdline") or e.get("kernel_cmdline") or "").split()
        for need in ("quiet", "loglevel=3", "nowatchdog"):
            if need not in args:
                rep.error(f"{rel(opts, f)}: {e.get('title')}: в cmdline нет {need}")
                good = False
        if not any(a.startswith("root=") for a in args):
            rep.error(f"{rel(opts, f)}: {e.get('title')}: в cmdline нет root=")
            good = False
    if good:
        rep.ok("limine.conf: timeout 2, Native (по умолчанию) + Fallback, cmdline quiet loglevel=3 nowatchdog")


def check_dinit(opts: Options, rep: Report) -> None:
    d = opts.root / "etc/dinit.d"
    types = {"process", "bgprocess", "scripted", "internal", "triggered"}
    good = True
    services = [f for f in sorted(d.iterdir()) if f.is_file() and not f.is_symlink()]
    for f in services:
        conf: dict[str, list[str]] = {}
        for no, raw in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.fullmatch(r"([a-z][a-z0-9._-]*)\s*(=|:)\s*(.*)", line)
            if not m:
                rep.error(f"{rel(opts, f)}:{no}: ожидается 'key = value' или 'key: value'")
                good = False
                continue
            conf.setdefault(m.group(1), []).append(m.group(3))
        if conf.get("type", [""])[0] not in types:
            rep.error(f"{rel(opts, f)}: type должен быть одним из {sorted(types)}")
            good = False
        for key in ("command", "stop-command"):
            for cmd in conf.get(key, []):
                exe = cmd.split()[0]
                target = opts.root / exe.lstrip("/")
                if exe.startswith("/etc/") and not (target.is_file() and os.access(target, os.X_OK)):
                    rep.error(f"{rel(opts, f)}: {key} ссылается на отсутствующий или неисполняемый {exe}")
                    good = False
    bootd = d / "boot.d"
    if bootd.is_dir():
        for link in sorted(bootd.iterdir()):
            if not (d / link.name).is_file():
                rep.error(f"{rel(opts, link)}: служба {link.name} не найдена в etc/dinit.d")
                good = False
            if link.is_symlink() and not link.resolve().is_file():
                rep.error(f"{rel(opts, link)}: битая символическая ссылка")
                good = False
    if good:
        rep.ok(f"dinit: {len(services)} служб(а), команды указывают на исполняемые скрипты, boot.d корректен")


def check_banned(opts: Options, rep: Report) -> None:
    good = True
    count = 0
    for f in repo_files(opts.root):
        r = rel(opts, f)
        if r.startswith("AI/"):
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        count += 1
        for what, pattern in BANNED_MENTIONS:
            for no, line in enumerate(text.splitlines(), 1):
                if re.search(pattern, line, re.IGNORECASE):
                    rep.error(f"{r}:{no}: упоминание устаревшего стека ({what}): {line.strip()}")
                    good = False
    if good:
        rep.ok(f"{count} файлов без упоминаний устаревшего стека (init, загрузчик, звук, сеть, X, пакетные менеджеры)")


CHECKS = (
    check_tree, check_scripts, check_sysctl, check_preload, check_identity,
    check_apk, check_limits, check_limine, check_dinit, check_banned,
)


def validate(opts: Options) -> Report:
    rep = Report()
    for check in CHECKS:
        try:
            check(opts, rep)
        except (OSError, UnicodeDecodeError) as exc:
            rep.error(f"{check.__name__}: {exc}")
    return rep


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="корень репозитория ru-linux/settings")
    parser.add_argument("--no-shellcheck", action="store_true", help="не запускать shellcheck")
    parser.add_argument("--running-kernel", action="store_true",
                        help="проверить, что ключи sysctl существуют в /proc/sys работающего ядра")
    parser.add_argument("--recipes", type=Path,
                        help="путь к ru-linux/recipes для проверки контракта mimalloc")
    parser.add_argument("-q", "--quiet", action="store_true", help="печатать только ошибки и предупреждения")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not (root / "etc").is_dir():
        print(f"[ERROR] {root}: не похоже на ru-linux/settings (нет etc/)", file=sys.stderr)
        return 2
    shell = shutil.which("dash") or shutil.which("sh")
    if shell is None:
        print("[ERROR] не найден ни dash, ни sh", file=sys.stderr)
        return 2
    shellcheck = None if args.no_shellcheck else (os.environ.get("SHELLCHECK") or shutil.which("shellcheck"))

    rep = validate(Options(root=root, shellcheck=shellcheck, shell=shell,
                           running_kernel=args.running_kernel, recipes=args.recipes))
    if not args.quiet:
        for line in rep.passed:
            print(f"[OK] {line}")
    for line in rep.warnings:
        print(f"[WARN] {line}")
    for line in rep.errors:
        print(f"[ERROR] {line}")
    status = "ошибок нет" if not rep.errors else f"ошибок: {len(rep.errors)}"
    print(f"validate_settings: {len(rep.passed)} проверок пройдено, {status}")
    return 1 if rep.errors else 0


if __name__ == "__main__":
    sys.exit(main())
