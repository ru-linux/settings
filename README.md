# ru-linux/settings

Системная конфигурация, низкоуровневый тюнинг и брендирование ОС **ru-linux**.
Каталоги `boot/`, `etc/` и `usr/` — overlay корня целевой системы: мета-пакет
`ru-linux-base-settings` (ru-linux/recipes), генератор образов
`ru-linux/chimera-live` и установщик разворачивают их в `/` как есть, с
сохранением прав и символических ссылок. `AI/` и `tools/` в систему не попадают.

## Состав

| Путь в ОС | Назначение |
| :--- | :--- |
| `/etc/ld.so.preload` | Глобальный `mimalloc`: `/usr/lib/libmimalloc.so` (MI_OVERRIDE=ON). **Не копировать в initramfs.** |
| `/usr/bin/no-mimalloc` | Запуск программы в обход `mimalloc` (приватный mount namespace, `/etc/ld.so.preload` → `/dev/null`) |
| `/etc/sysctl.d/10-ru-linux-memory.conf` | swappiness 180 под ZRAM, page-cluster 0, vfs_cache_pressure 50, dirty 256/64 МиБ |
| `/etc/sysctl.d/20-ru-linux-network.conf` | qdisc CAKE, TCP BBR, TCP Fast Open 3 |
| `/etc/sysctl.d/30-ru-linux-desktop.conf` | file-max, max_map_count для Proton, nmi_watchdog 0 |
| `/etc/dinit.d/zram-setup`, `boot.d/zram-setup` | Служба dinit сжатого свопа, включена через `boot.d` |
| `/etc/dinit.d/config/zram.conf` | ZRAM: zstd, 100% ОЗУ, приоритет 100 |
| `/etc/dinit.d/scripts/zram-setup.sh` | POSIX-скрипт `start`/`stop` для `/dev/zram0` |
| `/etc/security/limits.d/99-ru-linux-realtime.conf` | `@audio`/`@wheel`: rtprio 95, memlock unlimited, nice -11 |
| `/etc/profile.d/10-ru-linux-env.sh` | Окружение нативного Wayland и кэши шейдеров |
| `/etc/apk/repositories` | apk-tools v3: `https://repo.ru-linux.ru/x86-64-v3/{base,core,desktop}` |
| `/etc/os-release`, `/etc/hostname` | Идентификация системы, имя хоста `ru-linux` |
| `/boot/limine/limine.conf` | Limine: Native Kernel (по умолчанию) + Fallback Base Kernel, таймаут 2 с |

## Контракты с другими репозиториями

* **ru-linux/recipes** — `base/mimalloc` ставит `/usr/lib/libmimalloc.so`
  (`-DMI_OVERRIDE=ON -DMI_INSTALL_TOPLEVEL=ON`); ядро (`base/linux`) должно
  включать `ZRAM` + `ZRAM_BACKEND_ZSTD`, `NET_SCH_CAKE`, `TCP_CONG_BBR`
  (y или m, для варианта native — также в `kconfig_keep`) и встроенный (=y)
  драйвер корневого диска, в том числе `BLK_DEV_NVME` (загрузка без initramfs).
* **Загрузчик и установщик** — ESP (FAT32) смонтирован в `/boot`; ядра
  копируются в `/boot/vmlinuz-ru-linux` и `/boot/vmlinuz-ru-linux-native`;
  корневой GPT-раздел называется `ru-linux` (`root=PARTLABEL=ru-linux`); пока
  персональное ядро не собрано, `default_entry: 2`.
* **apk-tools** — зеркало подменяется без правки файла:
  `apk --repository-config 'set ru_linux_mirror=file:///srv/ru-linux' ...`.

## Проверка

Все Shell-скрипты — POSIX `sh` под `dash`, только утилиты `chimerautils`
(POSIX-флаги) и `util-linux`/`kmod`.

```sh
# Статический валидатор: дерево и права, dash -n, shellcheck -s sh, башизмы и
# GNU-флаги, sysctl (формат, диапазоны, удалённые ключи), ld.so.preload,
# os-release, apk (эмуляция repoparser.c), limits.d, limine.conf, dinit,
# отсутствие упоминаний устаревшего стека.
python3 tools/validate_settings.py [--running-kernel] [--recipes ../recipes]

# Тесты валидатора.
python3 -m unittest discover -s tools/tests -v

# Интеграционные тесты (root; систему не меняют — работают в приватном mount namespace).
sudo tools/tests/test-no-mimalloc.sh /path/to/libmimalloc.so "$(id -u)"
sudo tools/tests/test-zram-setup.sh
tools/tests/test-limine-conf.sh /path/to/ru-linux/Limine   # настоящий парсер Limine 12.x
```
