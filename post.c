#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <inttypes.h>
#include <libelf.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "uprobe.h"

#define MAX_NAME        64
#define MAX_GRAPH_DEPTH 128

_Static_assert(sizeof(struct path_key) == 272, "path_key ABI size mismatch");

struct sym {
    uint64_t start;
    uint64_t size; // 0 for funcs.conf entries, >0 for ELF symbols
    uint8_t  is_filter;
    char     name[MAX_NAME];
};

struct sym_table {
    struct sym *items;
    size_t len;
    size_t cap;
};

struct edge {
    uint64_t caller;
    uint64_t callee;
    uint64_t count;
};

struct graph {
    struct edge *edges;
    size_t len;
    size_t cap;
};

static void *dyn_grow(void *items, size_t *cap, size_t len, size_t elem_size, size_t init) {
    if (len < *cap) return items;
    size_t ncap = *cap ? *cap * 2 : init;
    void *grown = realloc(items, ncap * elem_size);
    if (!grown) return NULL;
    *cap = ncap;
    return grown;
}

static int sym_push(struct sym_table *st, uint64_t start, uint64_t size,
                    uint8_t is_filter, const char *name) {
    void *grown = dyn_grow(st->items, &st->cap, st->len, sizeof(*st->items), 128);
    if (!grown) return -1;
    st->items = grown;
    struct sym *s = &st->items[st->len++];
    s->start = start;
    s->size = size;
    s->is_filter = is_filter;
    snprintf(s->name, sizeof(s->name), "%s", name);
    return 0;
}

static const struct sym *sym_find(const struct sym_table *st, uint64_t start, int conf_only) {
    for (size_t i = 0; i < st->len; i++) {
        if (conf_only && st->items[i].size != 0) continue;
        if (st->items[i].start == start) return &st->items[i];
    }
    return NULL;
}

static const struct sym *sym_find_containing(const struct sym_table *st, uint64_t off) {
    const struct sym *best = NULL;
    for (size_t i = 0; i < st->len; i++) {
        const struct sym *s = &st->items[i];
        if (s->size > 0 && off >= s->start && off < s->start + s->size) {
            if (!best || s->size < best->size)
                best = s;
        }
    }
    return best;
}

struct conflist {
    struct sym_table *syms;
    size_t loaded;
    size_t max;
};

static int addmap(const char *name, size_t off, void *ctx) {
    if (off > UINT32_MAX) {
        fprintf(stderr, "offset '%#zx' exceeds 32-bit range\n", off);
        return -1;
    }
    struct conflist *cl = ctx;
    if (sym_find(cl->syms, (uint64_t)off, 1)) {
        fprintf(stderr, "warning: duplicate offset %#zx (%s), skipping\n", off, name);
        return 1;
    }
    if (cl->loaded >= cl->max) {
        fprintf(stderr, "too many offsets (max %zu)\n", cl->max);
        return -1;
    }
    if (sym_push(cl->syms, (uint64_t)off, 0, (uint8_t)(cl->loaded == 0), name) != 0) {
        fprintf(stderr, "out of memory loading mappings\n");
        return -1;
    }
    cl->loaded++;
    return 0;
}

static int sym_load_elf(struct sym_table *st, const char *path) {
    if (elf_version(EV_CURRENT) == EV_NONE) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        close(fd);
        return -1;
    }

    int rc = 0;
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL && rc == 0) {
        GElf_Shdr shdr;
        if (!gelf_getshdr(scn, &shdr) || shdr.sh_type != SHT_SYMTAB) continue;
        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data || !shdr.sh_entsize) continue;

        size_t count = shdr.sh_size / shdr.sh_entsize;
        for (size_t i = 0; i < count; i++) {
            GElf_Sym sym;
            if (!gelf_getsym(data, (int)i, &sym)) continue;
            if (GELF_ST_TYPE(sym.st_info) != STT_FUNC || !sym.st_value || !sym.st_size)
                continue;
            const char *name = elf_strptr(elf, shdr.sh_link, sym.st_name);
            if (!name || !name[0]) continue;
            if (sym_push(st, sym.st_value, sym.st_size, 0, name) != 0) {
                rc = -1;
                break;
            }
        }
    }

    elf_end(elf);
    close(fd);
    return rc;
}

// --- Shared tree graph builder & printer (used by both call graph and stack trace) ---

static int graph_add_edge(struct graph *g, uint64_t caller, uint64_t callee, uint64_t count) {
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].caller == caller && g->edges[i].callee == callee) {
            g->edges[i].count += count;
            return 0;
        }
    }
    void *grown = dyn_grow(g->edges, &g->cap, g->len, sizeof(*g->edges), 64);
    if (!grown) return -1;
    g->edges = grown;
    g->edges[g->len++] = (struct edge){ .caller = caller, .callee = callee, .count = count };
    return 0;
}

static int graph_has_other_caller(const struct graph *g, uint64_t id) {
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].callee == id && g->edges[i].caller != id)
            return 1;
    }
    return 0;
}

static uint64_t graph_root_count(const struct graph *g, uint64_t id) {
    uint64_t out = 0;
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].caller == 0 && g->edges[i].callee == id)
            return g->edges[i].count;
        if (g->edges[i].caller == id)
            out += g->edges[i].count;
    }
    return out;
}

static void graph_print_node(const struct graph *g, const struct sym_table *st,
                             uint64_t id, uint64_t count, int depth,
                             int *is_last, uint64_t *path, int use_color) {
    for (int d = 0; d < depth; d++) {
        if (d == depth - 1)
            printf(is_last[d] ? " └── " : " ├── ");
        else
            printf(is_last[d] ? "     " : " │   ");
    }

    int cycle = 0;
    for (int i = 0; i < depth; i++) {
        if (path[i] == id) {
            cycle = 1;
            break;
        }
    }

    const struct sym *s = sym_find(st, id, 0);
    const char *cyc = cycle ? " [cycle]" : "";
    if (s && s->is_filter) {
        if (use_color)
            printf("\033[1;33m>>> %s (%" PRIu64 ") <<< [FILTER]%s\033[0m\n", s->name, count, cyc);
        else
            printf(">>> %s (%" PRIu64 ") <<< [FILTER]%s\n", s->name, count, cyc);
    } else if (s) {
        printf("%s (%" PRIu64 ")%s\n", s->name, count, cyc);
    } else {
        printf("%#" PRIx64 " (%" PRIu64 ")%s\n", id, count, cyc);
    }

    if (cycle || depth >= MAX_GRAPH_DEPTH - 1)
        return;

    size_t nchild = 0;
    for (size_t i = 0; i < g->len; i++)
        if (g->edges[i].caller == id) nchild++;

    path[depth] = id;
    size_t seen = 0;
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].caller != id) continue;
        is_last[depth] = (++seen == nchild);
        graph_print_node(g, st, g->edges[i].callee, g->edges[i].count,
                         depth + 1, is_last, path, use_color);
    }
}

static void graph_print(const struct graph *g, const struct sym_table *st,
                        const char *title, const char *empty_msg, int *printed) {
    printf("%s%s\n", (*printed)++ ? "\n" : "", title);
    if (g->len == 0) {
        puts(empty_msg);
        return;
    }

    uint64_t *roots = NULL;
    size_t nr = 0, rcap = 0;
    for (size_t i = 0; i < g->len; i++) {
        uint64_t id = g->edges[i].caller == 0 ? g->edges[i].callee : g->edges[i].caller;
        if (g->edges[i].caller != 0 && graph_has_other_caller(g, g->edges[i].caller))
            continue;

        int dup = 0;
        for (size_t r = 0; r < nr; r++)
            if (roots[r] == id) { dup = 1; break; }
        if (dup) continue;

        void *grown = dyn_grow(roots, &rcap, nr, sizeof(*roots), 32);
        if (!grown) {
            fprintf(stderr, "out of memory collecting graph roots\n");
            free(roots);
            return;
        }
        roots = grown;
        roots[nr++] = id;
    }

    int is_last[MAX_GRAPH_DEPTH] = {0};
    uint64_t path[MAX_GRAPH_DEPTH] = {0};
    int use_color = isatty(STDOUT_FILENO);
    for (size_t r = 0; r < nr; r++) {
        puts("");
        graph_print_node(g, st, roots[r], graph_root_count(g, roots[r]),
                         0, is_last, path, use_color);
    }
    free(roots);
}

// --- Section readers ---

static FILE *open_dump(const char *path, int required, int *err) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        if (errno != ENOENT || required) {
            fprintf(stderr, "failed to fopen %s: %s\n", path, strerror(errno));
            *err = -1;
        }
    }
    return fp;
}

static int print_counts(const struct sym_table *st, int required, int *printed) {
    int err = 0;
    FILE *fp = open_dump(RCOUF, required, &err);
    if (!fp) return err;

    uint64_t base = 0;
    if (fread(&base, sizeof(base), 1, fp) != 1) {
        fprintf(stderr, "could not read binary base from %s\n", RCOUF);
        fclose(fp);
        return -1;
    }

    struct count_rec { uint32_t off; uint64_t count; } *items = NULL;
    size_t len = 0, cap = 0;
    uint32_t key = 0;
    uint64_t count = 0;
    while (fread(&key, sizeof(key), 1, fp) == 1 && fread(&count, sizeof(count), 1, fp) == 1) {
        void *grown = dyn_grow(items, &cap, len, sizeof(*items), 32);
        if (!grown) {
            fprintf(stderr, "out of memory reading %s\n", RCOUF);
            free(items);
            fclose(fp);
            return -1;
        }
        items = grown;
        items[len++] = (struct count_rec){ .off = KEY_DECODE_OFF(key, base), .count = count };
    }
    if (ferror(fp)) {
        fprintf(stderr, "error reading %s\n", RCOUF);
        free(items);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    printf("%s----<function call counts>----\n\n", (*printed)++ ? "\n" : "");
    printf("%-35s | %-15s\n", "function", "calls");
    printf("--------------------------------------------------\n");
    for (size_t i = 0; i < st->len; i++) {
        const struct sym *s = &st->items[i];
        if (s->size != 0) continue;
        for (size_t j = 0; j < len; j++) {
            if (items[j].off == s->start) {
                printf("%-35s | %" PRIu64 "\n", s->name, items[j].count);
                break;
            }
        }
    }

    free(items);
    return 0;
}

static int print_call_graph(const struct sym_table *st, int rel, int required, int *printed) {
    int err = 0;
    FILE *fp = open_dump(REVF, required, &err);
    if (!fp) return err;

    uint64_t hdr[3]; // { base, realtime_ns, monotonic_ns }
    if (fread(hdr, sizeof(hdr), 1, fp) != 1) {
        fprintf(stderr, "could not read header from %s\n", REVF);
        fclose(fp);
        return -1;
    }
    uint64_t base = hdr[0];
    int64_t ts_off = (int64_t)(hdr[1] - hdr[2]);

    uint32_t stack[MAX_DEPTH];
    uint32_t depth = 0;
    struct graph g = {0};

    printf("%s----<entry and exit events>----\n\n", (*printed)++ ? "\n" : "");
    uint32_t key = 0, cpu = 0;
    uint64_t ts = 0;
    size_t skipped = 0, bad_ts = 0;
    int rc = 0;

    while (fread(&key, sizeof(key), 1, fp) == 1
        && fread(&cpu, sizeof(cpu), 1, fp) == 1
        && fread(&ts, sizeof(ts), 1, fp) == 1) {
        uint8_t is_exit = KEY_IS_EXIT(key);
        uint32_t dec = KEY_DECODE_OFF(key, base);
        const struct sym *s = sym_find(st, (uint64_t)dec, 1);
        if (!s) {
            skipped++;
            continue;
        }

        if (is_exit) {
            if (depth > 0) depth--;
        } else {
            uint64_t caller = depth > 0 ? stack[depth - 1] : 0;
            if (graph_add_edge(&g, caller, dec, 1) != 0) {
                fprintf(stderr, "out of memory building call graph\n");
                rc = -1;
                break;
            }
            if (depth >= MAX_DEPTH) {
                fprintf(stderr, "call stack exceeded MAX_DEPTH (%d), aborting\n", MAX_DEPTH);
                rc = -1;
                break;
            }
            stack[depth++] = dec;
        }

        if (rel) {
            printf("[%5" PRIu64 ".%09" PRIu64 "] %s %s on cpu=%" PRIu32 "\n",
                   ts / UINT64_C(1000000000), ts % UINT64_C(1000000000),
                   is_exit ? "EXIT " : "ENTER", s->name, cpu);
        } else {
            uint64_t utc = (uint64_t)((int64_t)ts + ts_off);
            time_t sec = (time_t)(utc / UINT64_C(1000000000));
            struct tm tm;
            char tbuf[32];
            if (!gmtime_r(&sec, &tm)) {
                bad_ts++;
                continue;
            }
            strftime(tbuf, sizeof(tbuf), "%Y-%m-%dT%H:%M:%S", &tm);
            printf("[%s.%09" PRIu64 "Z] %s %s on cpu=%" PRIu32 "\n",
                   tbuf, utc % UINT64_C(1000000000),
                   is_exit ? "EXIT " : "ENTER", s->name, cpu);
        }
    }

    if (rc == 0 && ferror(fp)) {
        fprintf(stderr, "error reading %s\n", REVF);
        rc = -1;
    }
    fclose(fp);

    if (skipped)
        fprintf(stderr, "%zu event(s) skipped: offset not in mapping file\n", skipped);
    if (bad_ts)
        fprintf(stderr, "%zu event(s) skipped: timestamp out of range\n", bad_ts);

    if (rc == 0)
        graph_print(&g, st, "----<call graph>----",
                    "(no call graph edges recorded)", printed);

    free(g.edges);
    return rc;
}

static int print_stack_trace(struct sym_table *st, int required, int *printed) {
    int err = 0;
    FILE *fp = open_dump(RSTACK, required, &err);
    if (!fp) return err;

    uint64_t base = 0;
    if (fread(&base, sizeof(base), 1, fp) != 1) {
        fprintf(stderr, "could not read binary base from %s\n", RSTACK);
        fclose(fp);
        return -1;
    }

    if (sym_load_elf(st, BINARY) != 0) {
        fprintf(stderr, "failed to read symbols from %s\n", BINARY);
        fclose(fp);
        return -1;
    }

    struct graph g = {0};
    struct path_key pk;
    uint64_t count = 0;
    int rc = 0;

    while (fread(&pk, sizeof(pk), 1, fp) == 1 && fread(&count, sizeof(count), 1, fp) == 1) {
        if (pk.leaf < base) continue;

        uint32_t nframes = pk.nframes > STACK_FRAMES ? STACK_FRAMES : pk.nframes;
        uint64_t chain[STACK_FRAMES + 1];
        size_t clen = 0;

        for (uint32_t i = 0; i < nframes; i++) {
            if (pk.frame[i] < base) break;
            const struct sym *s = sym_find_containing(st, pk.frame[i] - base);
            if (!s) break;
            chain[clen++] = s->start;
        }

        // Reverse callers to top-down order (outermost -> direct caller)
        for (size_t i = 0; i < clen / 2; i++) {
            uint64_t tmp = chain[i];
            chain[i] = chain[clen - 1 - i];
            chain[clen - 1 - i] = tmp;
        }

        uint64_t leaf_off = pk.leaf - base;
        const struct sym *ls = sym_find_containing(st, leaf_off);
        chain[clen++] = ls ? ls->start : leaf_off;

        if (clen == 1) {
            rc = graph_add_edge(&g, 0, chain[0], count);
        } else {
            for (size_t i = 0; i + 1 < clen && rc == 0; i++)
                rc = graph_add_edge(&g, chain[i], chain[i + 1], count);
        }
        if (rc != 0) {
            fprintf(stderr, "out of memory building stack trace\n");
            break;
        }
    }

    if (rc == 0 && ferror(fp)) {
        fprintf(stderr, "error reading %s\n", RSTACK);
        rc = -1;
    }
    fclose(fp);

    if (rc == 0)
        graph_print(&g, st, "----<stack trace>----",
                    "(no stack traces recorded: no packet passed the filter/sampler)", printed);

    free(g.edges);
    return rc;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [-a | -r] [-c] [-g] [-t] [function mappings file]\n"
            "  -a    absolute UTC timestamps (default)\n"
            "  -r    boot-relative monotonic timestamps\n"
            "  -c    print call counts (%s)\n"
            "  -g    print events and call graph (%s)\n"
            "  -t    print stack trace (%s)\n"
            "  -h    show this help message\n"
            "(with no -c/-g/-t flags, auto-detects and prints all present .bin files)\n",
            prog, RCOUF, REVF, RSTACK);
}

int main(int argc, char **argv) {
    int opt, rel = 0, ts_set = 0;
    uint8_t want = 0;

    while ((opt = getopt(argc, argv, "arcgth")) != -1) {
        switch (opt) {
        case 'a':
            if (ts_set && rel) {
                fprintf(stderr, "cannot specify both -a and -r\n");
                return 1;
            }
            rel = 0;
            ts_set = 1;
            break;
        case 'r':
            if (ts_set && !rel) {
                fprintf(stderr, "cannot specify both -a and -r\n");
                return 1;
            }
            rel = 1;
            ts_set = 1;
            break;
        case 'c': want |= FEAT_COUNTS;    break;
        case 'g': want |= FEAT_CALLGRAPH; break;
        case 't': want |= FEAT_STACK;     break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }
    if (argc - optind > 1) {
        print_usage(argv[0]);
        return 1;
    }

    const char *conf = (optind < argc) ? argv[optind] : CONF;
    struct sym_table syms = {0};
    struct conflist cl = { .syms = &syms, .loaded = 0, .max = FUNC };
    if (parse_conf(conf, FUNC, addmap, &cl) < 0) {
        free(syms.items);
        return 1;
    }

    int auto_mode = (want == 0);
    int printed = 0, rc = 0;

    if (auto_mode || (want & FEAT_COUNTS)) {
        if (print_counts(&syms, !auto_mode, &printed) != 0)
            rc = 1;
    }
    if (auto_mode || (want & FEAT_CALLGRAPH)) {
        if (print_call_graph(&syms, rel, !auto_mode, &printed) != 0)
            rc = 1;
    }
    if (auto_mode || (want & FEAT_STACK)) {
        if (print_stack_trace(&syms, !auto_mode, &printed) != 0)
            rc = 1;
    }

    if (auto_mode && printed == 0 && rc == 0) {
        fprintf(stderr, "no trace files found (%s, %s, %s)\n", RCOUF, REVF, RSTACK);
        rc = 1;
    }

    free(syms.items);
    return rc;
}
