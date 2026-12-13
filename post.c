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

#ifndef BINARY
#define BINARY "/usr/local/bin/dpdk-testpmd"
#endif

#define MAX_NAME        64
#define MAX_GRAPH_DEPTH 128

_Static_assert(sizeof(struct path_key) == 272, "path_key ABI size mismatch");

struct sym {
    uint64_t start;
    uint64_t size; // 0 for conf-only entries without ELF size
    uint8_t is_filter;
    char name[MAX_NAME];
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

/* Grow a dynamic array so that one more element fits. `initial` is used on the first grow.
 * Returns the array to use (the same pointer when it already had room), NULL on OOM;
 * *cap is updated on success. */
static void *dyn_grow(void *items, size_t *cap, size_t len, size_t elem_size, size_t initial) {
    if (len < *cap)
        return items;
    size_t ncap = *cap ? *cap * 2 : initial;
    void *grown = realloc(items, ncap * elem_size);
    if (!grown)
        return NULL;
    *cap = ncap;
    return grown;
}

static FILE *open_dump(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp)
        fprintf(stderr, "failed to open %s: %s\n", path, strerror(errno));
    return fp;
}

/* Every dump starts with the testpmd load base as a u64. */
static int read_base(FILE *fp, const char *path, uint64_t *base) {
    if (fread(base, sizeof(*base), 1, fp) == 1)
        return 0;
    fprintf(stderr, "could not read binary base from %s (empty or truncated)\n", path);
    return -1;
}

/* Read one {key, u64 count} record: key_size bytes of key, then the count. */
static int read_counted_record(FILE *fp, void *key, size_t key_size, uint64_t *count) {
    return fread(key, key_size, 1, fp) == 1 && fread(count, sizeof(*count), 1, fp) == 1;
}

static int sym_table_push(struct sym_table *st, uint64_t start, uint64_t size,
                          uint8_t is_filter, const char *name) {
    void *grown = dyn_grow(st->items, &st->cap, st->len, sizeof(*st->items), 1024);
    if (!grown)
        return -1;
    st->items = grown;
    struct sym *s = &st->items[st->len++];
    s->start = start;
    s->size = size;
    s->is_filter = is_filter;
    snprintf(s->name, sizeof(s->name), "%s", name);
    return 0;
}

static int sym_table_load_conf(struct sym_table *st, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "failed to open %s: %s\n", path, strerror(errno));
        return -1;
    }

    char line[MAX_LINE], name[MAX_NAME];
    size_t loaded = 0;
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *tok = strtok(line, " ");
        if (!tok)
            continue;
        snprintf(name, sizeof(name), "%s", tok);

        while ((tok = strtok(NULL, " ")) != NULL) {
            char *endp = NULL;
            errno = 0;
            unsigned long val = strtoul(tok, &endp, 0);
            if (errno || endp == tok || *endp != '\0' || val > UINT32_MAX) {
                fprintf(stderr, "invalid key '%s' in %s\n", tok, path);
                fclose(fp);
                return -1;
            }
            // Only the very first offset in the file is the filter probe (loader offs[0]).
            if (sym_table_push(st, (uint64_t)val, 0, (uint8_t)(loaded == 0), name) != 0) {
                fprintf(stderr, "out of memory loading %s\n", path);
                fclose(fp);
                return -1;
            }
            loaded++;
        }
    }
    fclose(fp);

    if (loaded == 0) {
        fprintf(stderr, "no mappings found in %s\n", path);
        return -1;
    }
    return 0;
}

static int sym_table_load_elf(struct sym_table *st, const char *path) {
    if (elf_version(EV_CURRENT) == EV_NONE)
        return -1;

    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        close(fd);
        return -1;
    }

    int rc = 0;
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL && rc == 0) {
        GElf_Shdr shdr;
        if (!gelf_getshdr(scn, &shdr) || shdr.sh_type != SHT_SYMTAB)
            continue;

        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data || !shdr.sh_entsize)
            continue;

        size_t count = shdr.sh_size / shdr.sh_entsize;
        for (size_t i = 0; i < count; i++) {
            GElf_Sym sym;
            if (!gelf_getsym(data, (int)i, &sym))
                continue;
            if (GELF_ST_TYPE(sym.st_info) != STT_FUNC || sym.st_value == 0 || sym.st_size == 0)
                continue;

            const char *name = elf_strptr(elf, shdr.sh_link, sym.st_name);
            if (!name || !name[0])
                continue;

            if (sym_table_push(st, sym.st_value, sym.st_size, 0, name) != 0) {
                rc = -1;
                break;
            }
        }
    }

    elf_end(elf);
    close(fd);
    return rc;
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

static const struct sym *sym_find_exact(const struct sym_table *st, uint64_t start) {
    for (size_t i = 0; i < st->len; i++) {
        if (st->items[i].start == start)
            return &st->items[i];
    }
    return NULL;
}

static int graph_add_edge(struct graph *g, uint64_t caller, uint64_t callee, uint64_t count) {
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].caller == caller && g->edges[i].callee == callee) {
            g->edges[i].count += count;
            return 0;
        }
    }
    void *grown = dyn_grow(g->edges, &g->cap, g->len, sizeof(*g->edges), 64);
    if (!grown)
        return -1;
    g->edges = grown;
    g->edges[g->len++] = (struct edge){ .caller = caller, .callee = callee, .count = count };
    return 0;
}

/* A chain of one call is an edge from the synthetic root 0; otherwise one edge per step. */
static int graph_add_chain(struct graph *g, const uint64_t *chain, size_t clen, uint64_t count) {
    if (clen == 1)
        return graph_add_edge(g, 0, chain[0], count);
    for (size_t i = 0; i + 1 < clen; i++)
        if (graph_add_edge(g, chain[i], chain[i + 1], count) != 0)
            return -1;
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

    const struct sym *s = sym_find_exact(st, id);
    if (s && s->is_filter) {
        if (use_color)
            printf("\033[1;33m>>> %s (%" PRIu64 ") <<< [FILTER]\033[0m\n", s->name, count);
        else
            printf(">>> %s (%" PRIu64 ") <<< [FILTER]\n", s->name, count);
    } else if (s) {
        printf("%s (%" PRIu64 ")\n", s->name, count);
    } else {
        printf("%#" PRIx64 " (%" PRIu64 ")\n", id, count);
    }

    if (depth >= MAX_GRAPH_DEPTH - 1)
        return;

    for (int i = 0; i < depth; i++) {
        if (path[i] == id)
            return;
    }

    size_t nchild = 0;
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].caller == id)
            nchild++;
    }

    path[depth] = id;
    size_t seen = 0;
    for (size_t i = 0; i < g->len; i++) {
        if (g->edges[i].caller != id)
            continue;
        seen++;
        is_last[depth] = (seen == nchild);
        graph_print_node(g, st, g->edges[i].callee, g->edges[i].count,
                         depth + 1, is_last, path, use_color);
    }
}

static void graph_print(const struct graph *g, const struct sym_table *st) {
    puts("\n----<caller graph>----");
    if (g->len == 0) {
        puts("(no caller chains recorded: no packet passed the filter/sampler)");
        return;
    }

    uint64_t *roots = NULL;
    size_t nr = 0, rcap = 0;
    for (size_t i = 0; i < g->len; i++) {
        uint64_t id = g->edges[i].caller == 0 ? g->edges[i].callee : g->edges[i].caller;
        if (g->edges[i].caller != 0 && graph_has_other_caller(g, g->edges[i].caller))
            continue;

        int seen = 0;
        for (size_t r = 0; r < nr; r++) {
            if (roots[r] == id) {
                seen = 1;
                break;
            }
        }
        if (seen)
            continue;

        void *grown = dyn_grow(roots, &rcap, nr, sizeof(*roots), 64);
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
        graph_print_node(g, st, roots[r], graph_root_count(g, roots[r]), 0, is_last, path, use_color);
    }

    free(roots);
}

static int read_base_fallback(uint64_t *base_out) {
    FILE *fp = fopen(RCOUF, "rb");
    if (!fp) {
        fprintf(stderr, "failed to open %s or %s to read binary base\n", RSTACK, RCOUF);
        return -1;
    }
    int rc = read_base(fp, RCOUF, base_out);
    fclose(fp);
    return rc;
}

static int load_caller_graph(struct sym_table *st, struct graph *g, uint64_t *base_out, int *has_graph) {
    FILE *fp = fopen(RSTACK, "rb");
    if (!fp) {
        if (errno != ENOENT) {
            fprintf(stderr, "failed to open %s: %s\n", RSTACK, strerror(errno));
            return -1;
        }
        return read_base_fallback(base_out);
    }

    uint64_t base = 0;
    if (read_base(fp, RSTACK, &base) != 0) {
        // A truncated/empty dump (killed loader) only loses the graph, not the trace.
        fclose(fp);
        return read_base_fallback(base_out);
    }
    *base_out = base;

    if (sym_table_load_elf(st, BINARY) != 0) {
        fprintf(stderr, "failed to read symbols from %s\n", BINARY);
        fclose(fp);
        return 0; // base is valid; skip caller graph but still print events
    }

    struct path_key pk;
    uint64_t count = 0;
    while (read_counted_record(fp, &pk, sizeof(pk), &count)) {
        if (pk.leaf < base)
            continue;

        uint32_t nframes = pk.nframes > STACK_FRAMES ? STACK_FRAMES : pk.nframes;
        uint64_t chain[STACK_FRAMES + 1];
        size_t clen = 0;

        for (uint32_t i = 0; i < nframes; i++) {
            if (pk.frame[i] < base)
                break;
            const struct sym *s = sym_find_containing(st, pk.frame[i] - base);
            if (!s)
                break;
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

        if (graph_add_chain(g, chain, clen, count) != 0) {
            fprintf(stderr, "out of memory building caller graph\n");
            fclose(fp);
            return -1;
        }
    }

    fclose(fp);
    *has_graph = 1;
    return 0;
}

static int print_counts(const struct sym_table *st) {
    FILE *fp = open_dump(RCOUF);
    if (!fp)
        return -1;

    uint64_t base = 0;
    if (read_base(fp, RCOUF, &base) != 0) {
        fclose(fp);
        return -1;
    }

    // Load the whole counter map dump (key already decoded to a file offset).
    struct count { uint32_t off; uint64_t count; } *items = NULL;
    size_t len = 0, cap = 0;
    uint32_t key = 0;
    uint64_t count = 0;
    while (read_counted_record(fp, &key, sizeof(key), &count)) {
        void *grown = dyn_grow(items, &cap, len, sizeof(*items), 32);
        if (!grown) {
            fprintf(stderr, "out of memory reading %s\n", RCOUF);
            free(items);
            fclose(fp);
            return -1;
        }
        items = grown;
        items[len++] = (struct count){ .off = decode_uprobe_offset(key, base), .count = count };
    }
    fclose(fp);

    // Print in funcs.conf order (conf entries are the size == 0 ones), so the table is stable
    // across runs instead of following hash-map iteration order.
    puts("----<function call counts>----");
    printf("%-35s | %s\n", "function", "calls");
    printf("-----------------------------------------------------\n");
    for (size_t i = 0; i < st->len; i++) {
        const struct sym *s = &st->items[i];
        if (s->size != 0)
            continue;
        for (size_t j = 0; j < len; j++) {
            if (items[j].off == s->start) {
                printf("%-35s | %" PRIu64 "\n", s->name, items[j].count);
                break;
            }
        }
    }
    puts("");

    free(items);
    return 0;
}

static int print_events(const struct sym_table *st, uint64_t base) {
    FILE *fp = open_dump(REVF);
    if (!fp)
        return -1;

    uint64_t hdr[2];
    if (fread(hdr, sizeof(hdr), 1, fp) != 1) {
        fprintf(stderr, "could not read header from %s\n", REVF);
        fclose(fp);
        return -1;
    }
    int64_t utc_off = (int64_t)(hdr[0] - hdr[1]);

    puts("----<entry and exit events>----");
    uint32_t key = 0, cpu = 0;
    uint64_t ts = 0;
    size_t skipped = 0, bad_ts = 0;
    while (fread(&key, sizeof(key), 1, fp) == 1 &&
           fread(&cpu, sizeof(cpu), 1, fp) == 1 &&
           fread(&ts, sizeof(ts), 1, fp) == 1) {
        int is_exit = decode_uprobe_is_exit(key);
        uint32_t off_key = decode_uprobe_offset(key, base);
        const struct sym *s = sym_find_exact(st, (uint64_t)off_key);
        if (!s) {
            skipped++;
            continue;
        }

        uint64_t utc = (uint64_t)((int64_t)ts + utc_off);
        time_t sec = (time_t)(utc / 1000000000ULL);
        struct tm tm;
        char tbuf[32];
        if (!gmtime_r(&sec, &tm)) {
            bad_ts++;
            continue;
        }
        strftime(tbuf, sizeof(tbuf), "%Y-%m-%dT%H:%M:%S", &tm);
        printf("[%s.%09" PRIu64 "Z] %s %s on cpu=%" PRIu32 "\n",
               tbuf, (uint64_t)(utc % 1000000000ULL),
               is_exit ? "EXIT " : "ENTER", s->name, cpu);
    }

    if (skipped)
        fprintf(stderr,
                "%zu event(s) skipped: their offset is not in the mapping file "
                "(wrong or missing base?)\n", skipped);
    if (bad_ts)
        fprintf(stderr, "%zu event(s) skipped: timestamp out of range\n", bad_ts);

    fclose(fp);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <function mappings file>\n", argv[0]);
        return 1;
    }

    struct sym_table syms = {0};
    struct graph cg = {0};
    int rc = 0;

    if (sym_table_load_conf(&syms, argv[1]) != 0) {
        rc = 1;
        goto cleanup;
    }

    // Counts first, so a missing/broken rstacks.bin cannot hide them. A failure here is
    // reported but does not stop the trace and the graph.
    if (print_counts(&syms) != 0)
        rc = 1;

    uint64_t base = 0;
    int has_graph = 0;
    if (load_caller_graph(&syms, &cg, &base, &has_graph) != 0) {
        rc = 1;
        goto cleanup;
    }

    if (print_events(&syms, base) != 0) {
        rc = 1;
        goto cleanup;
    }

    if (has_graph)
        graph_print(&cg, &syms);

cleanup:
    free(cg.edges);
    free(syms.items);
    return rc;
}
