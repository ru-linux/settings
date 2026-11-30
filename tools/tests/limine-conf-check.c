/*
 * limine-conf-check — разбор limine.conf настоящим парсером Limine на хосте.
 *
 * Компилируется скриптом tools/tests/test-limine-conf.sh вместе с
 * неизменённым срезом common/lib/config.c из ru-linux/Limine (функции
 * create_menu_tree, expand_macros, init_config, config_get_value). Здесь
 * только заглушки окружения загрузчика (аллокатор, panic, print) и вывод
 * результата: глобальные опции, дерево меню и опции каждого пункта после
 * раскрытия макросов — ровно то, что увидит Limine при загрузке.
 *
 * Код возврата: 0 — конфиг разобран, 1 — panic() парсера, 2 — ошибка запуска.
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* --- окружение загрузчика ------------------------------------------------ */

#define no_unwind
#define CHECKED_ADD(a, b, onerror) ({                         \
        __typeof__(a) checked_add_res__;                      \
        if (__builtin_add_overflow(a, b, &checked_add_res__)) { \
            onerror;                                          \
        }                                                     \
        checked_add_res__;                                    \
    })

#define BLAKE2B_OUT_BYTES 64

struct menu_entry {
    char *name;
    struct menu_entry *parent;
    struct menu_entry *sub;
    bool expanded;
    char *body;
    struct menu_entry *next;
    bool skipped_computed;
    bool skipped;
    bool dup_index_computed;
    size_t dup_index;
};

struct conf_tuple {
    char *value1;
    char *value2;
};

/* Прототипы из common/lib/config.h. */
char *config_get_value(const char *config, size_t index, const char *key);
struct conf_tuple config_get_tuple(const char *config, size_t index,
                                   const char *key1, const char *key2);
int init_config(size_t config_size);

static bool secure_boot_active;
static bool editor_enabled = true;

static void *ext_mem_alloc(size_t n) {
    void *p = calloc(1, n);
    if (p == NULL) {
        fputs("limine-conf-check: out of memory\n", stderr);
        exit(2);
    }
    return p;
}

static void *ext_mem_alloc_counted(uint64_t count, uint64_t elem_size) {
    return ext_mem_alloc((size_t)(count * elem_size));
}

static void pmm_free(void *p, size_t n) {
    (void)n;
    free(p);
}

/* Формат print/panic Limine: %s, %u, %U (uint64_t), %x, %X. */
static void vreport(const char *fmt, va_list ap) {
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') {
            fputc(*p, stderr);
            continue;
        }
        switch (*++p) {
            case 's': fputs(va_arg(ap, const char *), stderr); break;
            case 'u': fprintf(stderr, "%u", va_arg(ap, unsigned)); break;
            case 'U': fprintf(stderr, "%llu", (unsigned long long)va_arg(ap, uint64_t)); break;
            case 'x': fprintf(stderr, "%x", va_arg(ap, unsigned)); break;
            case 'X': fprintf(stderr, "%llx", (unsigned long long)va_arg(ap, uint64_t)); break;
            case '%': fputc('%', stderr); break;
            default: fputc('?', stderr); break;
        }
    }
}

__attribute__((noreturn))
static void panic(bool allow_menu, const char *fmt, ...) {
    (void)allow_menu;
    va_list ap;
    va_start(ap, fmt);
    fputs("limine panic: ", stderr);
    vreport(fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}

static int digit_to_int(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void blake2b(void *out, const void *in, size_t len) {
    (void)out; (void)in; (void)len;
    panic(false, "blake2b is not available in the host harness");
}

static const char *current_arch(void) { return "x86-64"; }
static const char *current_firmware(void) { return "UEFI"; }
static const char *loader_arch(void) { return "x86-64"; }

/* --- состояние из начала config.c ------------------------------------------ */

#define CONFIG_B2SUM_SIGNATURE "++CONFIG_B2SUM_SIGNATURE++"
#define CONFIG_B2SUM_EMPTY "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
static const char *config_b2sum = CONFIG_B2SUM_SIGNATURE CONFIG_B2SUM_EMPTY;
#define SEPARATOR '\n'
static bool config_ready = false;
static bool bad_config = false;
static char *config_addr;

/* Неизменённый срез common/lib/config.c (генерирует test-limine-conf.sh). */
#include "limine-config-slice.c"

/* --- вывод ----------------------------------------------------------------- */

static const char *const global_keys[] = {
    "timeout", "default_entry", "remember_last_entry", "quiet", "graphics",
    "interface_branding", "verbose", "serial", "editor_enabled", NULL,
};

static const char *const entry_keys[] = {
    "protocol", "path", "kernel_path", "module_path", "cmdline",
    "kernel_cmdline", "comment", NULL,
};

static void dump_entries(struct menu_entry *e, int depth) {
    for (; e != NULL; e = e->next) {
        printf("entry[%d]: %s\n", depth, e->name);
        for (const char *const *k = entry_keys; *k; k++) {
            for (size_t i = 0;; i++) {
                char *v = config_get_value(e->body, i, *k);
                if (v == NULL) break;
                printf("  %s: %s\n", *k, v);
            }
        }
        dump_entries(e->sub, depth + 1);
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fputs("usage: limine-conf-check limine.conf\n", stderr);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) {
        perror(argv[1]);
        return 2;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        perror("fseek");
        return 2;
    }
    long size = ftell(f);
    rewind(f);
    if (size <= 0) {
        fputs("limine-conf-check: empty config\n", stderr);
        return 2;
    }
    /* Как init_config_disk: размер файла + 2 байта под '\n' и '\0'. */
    config_addr = ext_mem_alloc((size_t)size + 2);
    if (fread(config_addr, 1, (size_t)size, f) != (size_t)size) {
        perror("fread");
        return 2;
    }
    fclose(f);

    init_config((size_t)size + 2);
    if (bad_config) {
        fputs("limine-conf-check: bad_config set\n", stderr);
        return 1;
    }

    for (const char *const *k = global_keys; *k; k++) {
        char *v = config_get_value(NULL, 0, *k);
        if (v != NULL) printf("global %s: %s\n", *k, v);
    }
    dump_entries(menu_tree, 0);
    (void)secure_boot_active;
    (void)editor_enabled;
    return 0;
}
