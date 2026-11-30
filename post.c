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

static int sym_table_push(struct sym_table *st, uint64_t start, uint64_t size,
                          uint8_t is_filter, const char *name) {
    if (st->len == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 1024;
        struct sym *grown = realloc(st->items, ncap * sizeof(*grown));
        if (!grown)
            return -1;
        st->items = grown;
        st->cap = ncap;
    }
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
    uint8_t first_line = 1;
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *tok = strtok(line, " ");
        if (!tok)
            continue;
        snprintf(name, sizeof(name), "%s", tok);

        size_t line_loaded = 0;
        while ((tok = strtok(NULL, " ")) != NULL) {
            char *endp = NULL;
            errno = 0;
            unsigned long val = strtoul(tok, &endp, 0);
            if (errno || endp == tok || *endp != '\0' || val > UINT32_MAX) {
                fprintf(stderr, "invalid key '%s' in %s\n", tok, path);
                fclose(fp);
                return -1;
            }
            if (sym_table_push(st, (uint64_t)val, 0, first_line, name) != 0) {
                fprintf(stderr, "out of memory loading %s\n", path);
                fclose(fp);
                return -1;
            }
            line_loaded++;
            loaded++;
        }
        if (line_loaded > 0)
            first_line = 0;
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
    if (g->len == g->cap) {
        size_t ncap = g->cap ? g->cap * 2 : 64;
        struct edge *grown = realloc(g->edges, ncap * sizeof(*grown));
        if (!grown)
            return -1;
        g->edges = grown;
        g->cap = ncap;
    }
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

        if (nr == rcap) {
            size_t ncap = rcap ? rcap * 2 : 64;
            uint64_t *grown = realloc(roots, ncap * sizeof(*grown));
            if (!grown) {
                fprintf(stderr, "out of memory collecting graph roots\n");
                free(roots);
                return;
            }
            roots = grown;
            rcap = ncap;
        }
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
    int ok = fread(base_out, sizeof(*base_out), 1, fp) == 1;
    fclose(fp);
    if (!ok) {
        fprintf(stderr, "could not read binary base from %s\n", RCOUF);
        return -1;
    }
    return 0;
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
    if (fread(&base, sizeof(base), 1, fp) != 1) {
        fprintf(stderr, "could not read binary base from %s\n", RSTACK);
        fclose(fp);
        return -1;
    }
    *base_out = base;

    if (sym_table_load_elf(st, BINARY) != 0) {
        fprintf(stderr, "failed to read symbols from %s\n", BINARY);
        fclose(fp);
        return 0; // base is valid; skip caller graph but still print events
    }

    struct path_key pk;
    uint64_t count = 0;
    while (fread(&pk, sizeof(pk), 1, fp) == 1 && fread(&count, sizeof(count), 1, fp) == 1) {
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

        if (clen == 1) {
            if (graph_add_edge(g, 0, chain[0], count) != 0) {
                fprintf(stderr, "out of memory building caller graph\n");
                fclose(fp);
                return -1;
            }
        } else {
            for (size_t i = 0; i < clen - 1; i++) {
                if (graph_add_edge(g, chain[i], chain[i + 1], count) != 0) {
                    fprintf(stderr, "out of memory building caller graph\n");
                    fclose(fp);
                    return -1;
                }
            }
        }
    }

    fclose(fp);
    *has_graph = 1;
    return 0;
}

static int print_events(const struct sym_table *st, uint64_t base) {
    FILE *fp = fopen(REVF, "rb");
    if (!fp) {
        fprintf(stderr, "failed to open %s: %s\n", REVF, strerror(errno));
        return -1;
    }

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
    while (fread(&key, sizeof(key), 1, fp) == 1 &&
           fread(&cpu, sizeof(cpu), 1, fp) == 1 &&
           fread(&ts, sizeof(ts), 1, fp) == 1) {
        int is_exit = decode_uprobe_is_exit(key);
        uint32_t off_key = decode_uprobe_offset(key, base);
        const struct sym *s = sym_find_exact(st, (uint64_t)off_key);
        if (!s)
            continue;

        uint64_t utc = (uint64_t)((int64_t)ts + utc_off);
        time_t sec = (time_t)(utc / 1000000000ULL);
        struct tm tm;
        char tbuf[32];
        gmtime_r(&sec, &tm);
        strftime(tbuf, sizeof(tbuf), "%Y-%m-%dT%H:%M:%S", &tm);
        printf("[%s.%09" PRIu64 "Z] %s %s on cpu=%" PRIu32 "\n",
               tbuf, (uint64_t)(utc % 1000000000ULL),
               is_exit ? "EXIT " : "ENTER", s->name, cpu);
    }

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
