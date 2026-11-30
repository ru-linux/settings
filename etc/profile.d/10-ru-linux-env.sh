#!/bin/sh
# ru-linux: глобальное окружение графической сессии (нативный Wayland).
#
# Фрагмент подключается (source) из /etc/profile login-оболочкой, поэтому
# он не исполняемый (0644) и не вызывает exit. Совместим с POSIX sh (dash).
# Каждая переменная задаётся только если ещё не определена — пользователь
# или отдельная программа может переопределить её в ~/.profile или при
# запуске.
#
# В ru-linux нет другого графического сервера, кроме композитора Wayland,
# поэтому тулкиты сразу выбирают Wayland-бэкенд, без перебора и запасного
# варианта.

# GTK 3/4.
export GDK_BACKEND="${GDK_BACKEND:-wayland}"
# Qt 5/6 (плагин qtwayland).
export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-wayland}"
# SDL2 читает SDL_VIDEODRIVER, SDL3 — SDL_VIDEO_DRIVER: игры и эмуляторы.
export SDL_VIDEODRIVER="${SDL_VIDEODRIVER:-wayland}"
export SDL_VIDEO_DRIVER="${SDL_VIDEO_DRIVER:-wayland}"
# Clutter (старые приложения GNOME).
export CLUTTER_BACKEND="${CLUTTER_BACKEND:-wayland}"
# Firefox и Thunderbird.
export MOZ_ENABLE_WAYLAND="${MOZ_ENABLE_WAYLAND:-1}"
# Chromium/Electron (VS Code, Discord и др.): Ozone-бэкенд Wayland.
export ELECTRON_OZONE_PLATFORM_HINT="${ELECTRON_OZONE_PLATFORM_HINT:-wayland}"
# Proton: драйвер winewayland.drv вместо отсутствующего X-сервера.
export PROTON_ENABLE_WAYLAND="${PROTON_ENABLE_WAYLAND:-1}"

# Дисковый кэш шейдеров Mesa (RADV, ANV, radeonsi, iris, Zink): 10 ГБ вместо
# 1 ГБ по умолчанию. Скомпилированные шейдеры игр не вытесняются, повторный
# запуск не вызывает статтеров компиляции.
export MESA_SHADER_CACHE_MAX_SIZE="${MESA_SHADER_CACHE_MAX_SIZE:-10G}"
# То же для проприетарного драйвера NVIDIA (устанавливается chwd): 10 ГБ и
# без автоматической очистки кэша драйвером.
export __GL_SHADER_DISK_CACHE_SIZE="${__GL_SHADER_DISK_CACHE_SIZE:-10737418240}"
export __GL_SHADER_DISK_CACHE_SKIP_CLEANUP="${__GL_SHADER_DISK_CACHE_SKIP_CLEANUP:-1}"
