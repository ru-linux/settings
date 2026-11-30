"""Тесты валидатора: python3 -m unittest discover -s tools/tests -v

Каждый тест копирует репозиторий во временный каталог (с сохранением прав и
символических ссылок), вносит одно нарушение и проверяет, что валидатор его
находит; эталонная копия должна проходить без ошибок.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("validate_settings", REPO / "tools" / "validate_settings.py")
vs = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = vs  # dataclasses разрешают аннотации через sys.modules
_spec.loader.exec_module(vs)

SHELL = shutil.which("dash") or shutil.which("sh")
SHELLCHECK = os.environ.get("SHELLCHECK") or shutil.which("shellcheck")


class RepoCopy(unittest.TestCase):
    """Базовый класс: свежая копия репозитория на каждый тест."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "settings"
        shutil.copytree(REPO, self.root, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "__pycache__"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_validator(self, shellcheck: bool = False) -> "vs.Report":
        return vs.validate(vs.Options(root=self.root, shellcheck=SHELLCHECK if shellcheck else None,
                                      shell=SHELL, running_kernel=False, recipes=None))

    def write(self, path: str, text: str, mode: int | None = None) -> None:
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
        if mode is not None:
            f.chmod(mode)

    def append(self, path: str, text: str) -> None:
        with (self.root / path).open("a", encoding="utf-8") as fh:
            fh.write(text)

    def assertError(self, rep: "vs.Report", fragment: str) -> None:
        if not any(fragment in e for e in rep.errors):
            self.fail(f"нет ошибки с '{fragment}', получено: {rep.errors}")


class CleanTree(RepoCopy):
    def test_repository_is_clean(self) -> None:
        rep = self.run_validator(shellcheck=True)
        self.assertEqual(rep.errors, [])
        self.assertGreaterEqual(len(rep.passed), 9)


class Sysctl(RepoCopy):
    MEM = "etc/sysctl.d/10-ru-linux-memory.conf"

    def test_format_without_spaces(self) -> None:
        self.append(self.MEM, "vm.swappiness=180\n")
        self.assertError(self.run_validator(), "ожидается строго 'ключ = значение'")

    def test_removed_parameter(self) -> None:
        self.append(self.MEM, "net.ipv4.tcp_tw_recycle = 1\n")
        self.assertError(self.run_validator(), "удалён в Linux 4.12")

    def test_scheduler_knob_moved_to_debugfs(self) -> None:
        self.append(self.MEM, "kernel.sched_latency_ns = 4000000\n")
        self.assertError(self.run_validator(), "debugfs")

    def test_out_of_range(self) -> None:
        text = (self.root / self.MEM).read_text().replace("vm.swappiness = 180", "vm.swappiness = 250")
        self.write(self.MEM, text)
        self.assertError(self.run_validator(), "вне допустимого диапазона 0..200")

    def test_unknown_parameter(self) -> None:
        self.append(self.MEM, "vm.made_up_knob = 1\n")
        self.assertError(self.run_validator(), "неизвестный для валидатора параметр")

    def test_duplicate_across_files(self) -> None:
        self.write("etc/sysctl.d/40-extra.conf", "vm.swappiness = 100\n")
        self.assertError(self.run_validator(), "уже задан в 10-ru-linux-memory.conf")

    def test_contract_value(self) -> None:
        net = "etc/sysctl.d/20-ru-linux-network.conf"
        self.write(net, (self.root / net).read_text().replace("= bbr", "= cubic"))
        self.assertError(self.run_validator(), "не совпадает с контрактом")

    def test_non_conf_file(self) -> None:
        self.write("etc/sysctl.d/README", "notes\n")
        self.assertError(self.run_validator(), "только файлы *.conf")


class Preload(RepoCopy):
    def test_trailing_space(self) -> None:
        self.write("etc/ld.so.preload", "/usr/lib/libmimalloc.so \n")
        self.assertError(self.run_validator(), "etc/ld.so.preload: должен содержать ровно")

    def test_comment(self) -> None:
        self.write("etc/ld.so.preload", "# mimalloc\n/usr/lib/libmimalloc.so\n")
        self.assertError(self.run_validator(), "etc/ld.so.preload: должен содержать ровно")

    def test_recipe_without_override(self) -> None:
        recipes = Path(self._tmp.name) / "recipes"
        self.write(str(recipes / "base/mimalloc/recipe.toml"),
                   '[build]\noptions = ["-DMI_BUILD_SHARED=ON", "-DMI_INSTALL_TOPLEVEL=ON"]\n')
        rep = vs.validate(vs.Options(root=self.root, shellcheck=None, shell=SHELL,
                                     running_kernel=False, recipes=recipes))
        self.assertError(rep, "нет -DMI_OVERRIDE=ON")


class Scripts(RepoCopy):
    def test_missing_exec_bit(self) -> None:
        (self.root / "usr/bin/no-mimalloc").chmod(0o644)
        self.assertError(self.run_validator(), "нет прав +x")

    def test_profile_fragment_must_not_be_executable(self) -> None:
        (self.root / "etc/profile.d/10-ru-linux-env.sh").chmod(0o755)
        self.assertError(self.run_validator(), "лишние права +x")

    def test_bash_shebang(self) -> None:
        self.write("usr/bin/tool", "#!/bin/bash\necho hi\n", 0o755)
        self.assertError(self.run_validator(), "shebang должен быть ровно '#!/bin/sh'")

    def test_bashisms(self) -> None:
        self.write("usr/bin/tool", textwrap.dedent("""\
            #!/bin/sh
            if [[ -n "$1" ]]; then echo -e "x"; fi
            f() { local a=1; }
            s=${1:2}
            """), 0o755)
        rep = self.run_validator()
        for what in ("[[ ]]", "echo -n/-e", "local", "${var:offset}"):
            self.assertError(rep, what)

    def test_posix_default_expansion_is_allowed(self) -> None:
        self.write("usr/bin/tool", '#!/bin/sh\nx=${X:-1} y=${Y:=2} z=${Z:+3}\necho "$x$y$z"\n', 0o755)
        rep = self.run_validator()
        self.assertFalse([e for e in rep.errors if "usr/bin/tool" in e], rep.errors)

    def test_gnu_flags(self) -> None:
        self.write("etc/dinit.d/scripts/gnu.sh", textwrap.dedent("""\
            #!/bin/sh
            sed -i 's/a/b/' /etc/x
            grep -P 'a+' /etc/x
            stat -c %s /etc/x
            ls --color=auto
            """), 0o755)
        rep = self.run_validator()
        for what in ("sed -i", "grep -P", "stat -c", "длинные GNU-опции"):
            self.assertError(rep, what)

    def test_heredoc_body_is_not_code(self) -> None:
        self.write("usr/bin/tool", "#!/bin/sh\ncat <<EOF\nUse [[ in bash, not here\nEOF\n", 0o755)
        rep = self.run_validator()
        self.assertFalse([e for e in rep.errors if "usr/bin/tool" in e], rep.errors)

    def test_syntax_error(self) -> None:
        self.write("usr/bin/tool", "#!/bin/sh\nif true; then\n", 0o755)
        self.assertError(self.run_validator(), "-n:")

    @unittest.skipUnless(SHELLCHECK, "shellcheck недоступен")
    def test_shellcheck_findings_fail(self) -> None:
        self.write("usr/bin/tool", '#!/bin/sh\nrm -rf $1/*\n', 0o755)
        self.assertError(self.run_validator(shellcheck=True), "shellcheck:")


class Banned(RepoCopy):
    def test_init_system_mention(self) -> None:
        self.append("etc/os-release", "# managed by " + "system" + "d\n")
        self.assertError(self.run_validator(), "init-система")

    def test_bootloader_mention(self) -> None:
        self.append("boot/limine/limine.conf", "# migrated from " + "GR" + "UB2\n")
        self.assertError(self.run_validator(), "загрузчик")

    def test_sound_and_network_mentions(self) -> None:
        self.append("etc/profile.d/10-ru-linux-env.sh", "# Pulse" + "Audio, Network" + "Manager\n")
        rep = self.run_validator()
        self.assertError(rep, "звуковой сервер")
        self.assertError(rep, "Network")

    def test_ai_docs_are_exempt(self) -> None:
        rep = self.run_validator()
        self.assertFalse([e for e in rep.errors if e.startswith("AI/")], rep.errors)


class ApkRepositories(RepoCopy):
    def test_expansion_matches_apk_rules(self) -> None:
        text = textwrap.dedent("""\
            # comment
            set -default mirror=https://a.example
            set -default mirror=https://ignored.example
            set branch=x86-64-v3
            v3 ${mirror}/${branch} base core
            v2 https://legacy.example/main
            ndx https://x.example/Packages.adb
            set short=abcdef
            v3 https://b.example/${short:3}
            """)
        self.assertEqual(vs.expand_apk_repositories(text), [
            "https://a.example/x86-64-v3/base/x86_64/Packages.adb",
            "https://a.example/x86-64-v3/core/x86_64/Packages.adb",
            "https://legacy.example/main/x86_64/APKINDEX.tar.gz",
            "https://x.example/Packages.adb",
            "https://b.example/abc/x86_64/Packages.adb",
        ])

    def test_undefined_variable(self) -> None:
        with self.assertRaisesRegex(ValueError, "неопределённая переменная"):
            vs.expand_apk_repositories("v3 ${nope}/x86-64-v3 base\n")

    def test_reserved_variable(self) -> None:
        with self.assertRaisesRegex(ValueError, "недопустимое имя"):
            vs.expand_apk_repositories("set APK_ARCH=aarch64\n")

    def test_plain_http_is_rejected(self) -> None:
        f = "etc/apk/repositories"
        self.write(f, (self.root / f).read_text().replace("https://repo", "http://repo"))
        self.assertError(self.run_validator(), "etc/apk/repositories")


class Identity(RepoCopy):
    def test_wrong_hostname(self) -> None:
        self.write("etc/hostname", "localhost\n")
        self.assertError(self.run_validator(), "etc/hostname")

    def test_unquoted_value_with_spaces(self) -> None:
        self.append("etc/os-release", "VARIANT=Gaming Edition\n")
        self.assertError(self.run_validator(), "в кавычках")


class Limine(RepoCopy):
    CONF = "boot/limine/limine.conf"

    def test_timeout(self) -> None:
        self.write(self.CONF, (self.root / self.CONF).read_text().replace("timeout: 2", "timeout: 5"))
        self.assertError(self.run_validator(), "timeout должен быть 2")

    def test_missing_fallback(self) -> None:
        text = (self.root / self.CONF).read_text()
        self.write(self.CONF, text.split("/ru-linux (Fallback Base Kernel)")[0])
        self.assertError(self.run_validator(), "ожидаются ровно пункты")

    def test_missing_kernel_parameter(self) -> None:
        self.write(self.CONF, (self.root / self.CONF).read_text().replace(" nowatchdog", ""))
        self.assertError(self.run_validator(), "в cmdline нет nowatchdog")


class Limits(RepoCopy):
    F = "etc/security/limits.d/99-ru-linux-realtime.conf"

    def test_rtprio_range(self) -> None:
        self.write(self.F, (self.root / self.F).read_text().replace("rtprio    95", "rtprio    120"))
        self.assertError(self.run_validator(), "rtprio должен быть 1..99")

    def test_bad_type(self) -> None:
        self.append(self.F, "@audio   both   nofile   1024\n")
        self.assertError(self.run_validator(), "type должен быть soft, hard или -")


class Dinit(RepoCopy):
    def test_service_points_to_missing_script(self) -> None:
        self.write("etc/dinit.d/broken", "type = scripted\ncommand = /etc/dinit.d/scripts/nope.sh start\n")
        self.assertError(self.run_validator(), "отсутствующий или неисполняемый")

    def test_boot_d_without_service(self) -> None:
        (self.root / "etc/dinit.d/boot.d/ghost").symlink_to("../ghost")
        self.assertError(self.run_validator(), "служба ghost не найдена")


if __name__ == "__main__":
    unittest.main()
