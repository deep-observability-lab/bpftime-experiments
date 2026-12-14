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

#define CONF            "funcs.conf"
#define MAX_NAME        64
#define MAX_EDGE        ((FUNC + 1) * FUNC)
#define MAX_GRAPH_DEPTH 128

_Static_assert(sizeof(struct path_key) == 272, "path_key ABI size mismatch");

enum post_mode {
    POST_AUTO      = -1,
    POST_CALLGRAPH = MODE_CALLGRAPH,
    POST_STACK     = MODE_STACK,
};

struct sym {
    uint64_t start;
    uint64_t size; // 0 for conf-only entries without ELF size
    uint8_t  is_filter;
    char     name[MAX_NAME];
};

struct sym_table {
    struct sym *items;
    size_t len;
    size_t cap;
};

struct stack {
    uint32_t depth;
    uint32_t addrs[MAX_DEPTH];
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
    for (size_t i = 0; i < cl->syms->len; i++) {
        if (cl->syms->items[i].start == (uint64_t)off) {
            fprintf(stderr, "warning: duplicate offset %#zx (%s), skipping\n", off, name);
            return 1;
        }
    }
    if (cl->loaded >= cl->max) {
        fprintf(stderr, "too many offsets (max %zu)\n", cl->max);
        return -1;
    }
    if (sym_table_push(cl->syms, (uint64_t)off, 0, (uint8_t)(cl->loaded == 0), name) != 0) {
        fprintf(stderr, "out of memory loading mappings\n");
        return -1;
    }
    cl->loaded++;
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

static const struct sym *sym_find_conf(const struct sym_table *st, uint64_t start) {
    for (size_t i = 0; i < st->len; i++) {
        if (st->items[i].size == 0 && st->items[i].start == start)
            return &st->items[i];
    }
    return NULL;
}

static const struct sym *sym_find_exact(const struct sym_table *st, uint64_t start) {
    for (size_t i = 0; i < st->len; i++) {
        if (st->items[i].start == start)
            return &st->items[i];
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

static int read_base(FILE *fp, const char *path, uint64_t *base) {
    if (fread(base, sizeof(*base), 1, fp) == 1)
        return 0;
    fprintf(stderr, "could not read binary base from %s\n", path);
    return -1;
}

static int read_counted_record(FILE *fp, void *key, size_t key_size, uint64_t *count) {
    return fread(key, key_size, 1, fp) == 1 && fread(count, sizeof(*count), 1, fp) == 1;
}

// --- Call-graph (shadow-stack) printer ---

static void print_node(uint64_t key, uint64_t count, const struct sym_table *st, int cycle) {
    const struct sym *s = sym_find_conf(st, key);
    const char *name = s ? s->name : "unknown";
    if (s && s->is_filter)
        printf(">>> %s (%" PRIu64 ") <<< [FILTER]%s\n", name, count, cycle ? " [cycle]" : "");
    else
        printf("%s (%" PRIu64 ")%s\n", name, count, cycle ? " [cycle]" : "");
}

static void print_tree(uint64_t current_caller, const struct sym_table *st,
                       const struct edge *edges, uint32_t ei, int depth, uint64_t *path) {
    if (depth >= MAX_DEPTH) return;
    for (uint32_t i = 0; i < ei; i++) {
        if (edges[i].caller == current_caller) {
            for (int d = 0; d < depth; d++) {
                if (d == depth - 1) printf(" └── ");
                else printf("    ");
            }

            int cycle = 0;
            for (int d = 0; d < depth; d++) {
                if (path[d] == edges[i].callee) {
                    cycle = 1;
                    break;
                }
            }
            print_node(edges[i].callee, edges[i].count, st, cycle);
            if (cycle) continue;

            path[depth] = edges[i].callee;
            print_tree(edges[i].callee, st, edges, ei, depth + 1, path);
        }
    }
}

static void print_function_graph(const struct sym_table *st, const struct edge *edges, uint32_t ei) {
    uint64_t path[MAX_DEPTH];
    puts("\n----<function graph>----");
    for (uint32_t i = 0; i < ei; i++) {
        if (edges[i].caller == 0) {
            puts("");
            putchar(' ');
            print_node(edges[i].callee, edges[i].count, st, 0);
            path[0] = edges[i].callee;
            print_tree(edges[i].callee, st, edges, ei, 1, path);
        }
    }
}

// --- Caller-graph (stack-tracing) builder & printer ---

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

// --- Dump loaders ---

static int print_counts(const struct sym_table *st, uint64_t *base_out, int *has_base) {
    FILE *fp = fopen(RCOUF, "rb");
    if (!fp) {
        if (errno == ENOENT)
            return 0;
        fprintf(stderr, "failed to fopen %s: %s\n", RCOUF, strerror(errno));
        return -1;
    }

    uint64_t base = 0;
    if (read_base(fp, RCOUF, &base) != 0) {
        fclose(fp);
        return -1;
    }
    *base_out = base;
    *has_base = 1;

    struct count_rec { uint32_t off; uint64_t count; } *items = NULL;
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
        items[len++] = (struct count_rec){ .off = KEY_DECODE_OFF(key, base), .count = count };
    }
    if (ferror(fp)) {
        fprintf(stderr, "error reading %s\n", RCOUF);
        free(items);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    puts("----<function call counts>----");
    printf("%-35s | %-15s\n", "function", "calls");
    printf("--------------------------------------------------\n");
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

    free(items);
    return 0;
}

static int load_caller_graph(struct sym_table *st, struct graph *g,
                             uint64_t *base_out, int *has_base, int *has_graph, int required) {
    FILE *fp = fopen(RSTACK, "rb");
    if (!fp) {
        if (errno == ENOENT && !required)
            return 0;
        fprintf(stderr, "failed to fopen %s: %s\n", RSTACK, strerror(errno));
        return -1;
    }

    uint64_t base = 0;
    if (read_base(fp, RSTACK, &base) != 0) {
        fclose(fp);
        return required ? -1 : 0;
    }
    if (!*has_base) {
        *base_out = base;
        *has_base = 1;
    }

    if (sym_table_load_elf(st, BINARY) != 0) {
        fprintf(stderr, "failed to read symbols from %s\n", BINARY);
        fclose(fp);
        return -1;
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
    if (ferror(fp)) {
        fprintf(stderr, "error reading %s\n", RSTACK);
        fclose(fp);
        return -1;
    }

    fclose(fp);
    *has_graph = 1;
    return 0;
}

static int process_events(const struct sym_table *st, uint64_t base,
                          int rel, int build_graph, int required) {
    FILE *fp = fopen(REVF, "rb");
    if (!fp) {
        if (errno == ENOENT && !required)
            return 0;
        fprintf(stderr, "failed to fopen %s: %s\n", REVF, strerror(errno));
        return -1;
    }

    uint64_t hdr[2];
    if (fread(hdr, sizeof(hdr), 1, fp) != 1) {
        fprintf(stderr, "could not read header from %s\n", REVF);
        fclose(fp);
        return -1;
    }
    int64_t off = (int64_t)(hdr[0] - hdr[1]);

    struct stack st_call = {0};
    struct edge *edges = NULL;
    uint32_t ei = 0;
    uint8_t edge_warned = 0;
    if (build_graph) {
        edges = calloc(MAX_EDGE, sizeof(*edges));
        if (!edges) {
            fprintf(stderr, "failed to allocate edge table\n");
            fclose(fp);
            return -1;
        }
    }

    puts("\n----<entry and exit events>----");
    uint32_t key = 0, cpu = 0;
    uint64_t ts = 0;
    size_t skipped = 0, bad_ts = 0;
    while (fread(&key, sizeof(uint32_t), 1, fp) == 1
       && fread(&cpu, sizeof(uint32_t), 1, fp) == 1
       && fread(&ts, sizeof(uint64_t), 1, fp) == 1) {
        uint8_t is_exit = KEY_IS_EXIT(key);
        uint32_t dec = KEY_DECODE_OFF(key, base);

        const struct sym *s = sym_find_conf(st, (uint64_t)dec);
        if (!s) {
            skipped++;
            continue;
        }

        if (build_graph) {
            if (is_exit && st_call.depth > 0) {
                st_call.depth--;
            } else if (!is_exit) {
                struct edge e = { .caller = 0, .callee = dec, .count = 1 };
                if (st_call.depth > 0)
                    e.caller = st_call.addrs[st_call.depth - 1];

                uint8_t exist = 0;
                for (uint32_t i = 0; i < ei; i++) {
                    if (edges[i].caller == e.caller && edges[i].callee == e.callee) {
                        exist = 1;
                        edges[i].count++;
                        break;
                    }
                }
                if (!exist) {
                    if (ei < MAX_EDGE)
                        edges[ei++] = e;
                    else if (!edge_warned) {
                        fprintf(stderr, "edge table exceeded MAX_EDGE (%d), ignoring further edges\n", MAX_EDGE);
                        edge_warned = 1;
                    }
                }

                if (st_call.depth < MAX_DEPTH) {
                    st_call.addrs[st_call.depth++] = dec;
                } else {
                    fprintf(stderr, "call stack exceeded MAX_DEPTH (%d), aborting\n", MAX_DEPTH);
                    free(edges);
                    fclose(fp);
                    return -1;
                }
            }
        }

        if (rel) {
            printf("[%5" PRIu64 ".%09" PRIu64 "] %s %s on cpu=%" PRIu32 "\n",
                (uint64_t)(ts / 1000000000ULL), (uint64_t)(ts % 1000000000ULL),
                is_exit ? "EXIT " : "ENTER", s->name, cpu);
        } else {
            uint64_t utc = (uint64_t)((int64_t)ts + off);
            time_t sec = (time_t)(utc / 1000000000ULL);
            struct tm tm;
            char tbuf[32];
            if (!gmtime_r(&sec, &tm)) {
                bad_ts++;
                continue;
            }
            strftime(tbuf, sizeof tbuf, "%Y-%m-%dT%H:%M:%S", &tm);
            printf("[%s.%09" PRIu64 "Z] %s %s on cpu=%" PRIu32 "\n",
                tbuf, (uint64_t)(utc % 1000000000ULL),
                is_exit ? "EXIT " : "ENTER", s->name, cpu);
        }
    }
    if (ferror(fp)) {
        fprintf(stderr, "error reading %s\n", REVF);
        free(edges);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    if (skipped)
        fprintf(stderr, "%zu event(s) skipped: offset not in mapping file\n", skipped);
    if (bad_ts)
        fprintf(stderr, "%zu event(s) skipped: timestamp out of range\n", bad_ts);

    if (build_graph) {
        print_function_graph(st, edges, ei);
        free(edges);
    }
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr, "usage: %s [-a | -r] [-m callgraph|stack] [function mappings file]\n", prog);
}

int main(int argc, char **argv) {
    int opt, rel = 0, ts_set = 0;
    enum post_mode mode = POST_AUTO;

    while ((opt = getopt(argc, argv, "arm:")) != -1) {
        switch (opt) {
        case 'a':
            if (ts_set && rel) {
                fprintf(stderr, "cannot specify both -a and -r\n");
                print_usage(argv[0]);
                return 1;
            }
            rel = 0;
            ts_set = 1;
            break;
        case 'r':
            if (ts_set && !rel) {
                fprintf(stderr, "cannot specify both -a and -r\n");
                print_usage(argv[0]);
                return 1;
            }
            rel = 1;
            ts_set = 1;
            break;
        case 'm':
            if (strcmp(optarg, "callgraph") == 0) {
                mode = POST_CALLGRAPH;
            } else if (strcmp(optarg, "stack") == 0) {
                mode = POST_STACK;
            } else {
                fprintf(stderr, "invalid mode '%s' (expected 'callgraph' or 'stack')\n", optarg);
                print_usage(argv[0]);
                return 1;
            }
            break;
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
    struct graph cg = {0};
    int rc = 0;

    struct conflist cl = { .syms = &syms, .loaded = 0, .max = FUNC };
    if (parse_conf(conf, FUNC, addmap, &cl) < 0) {
        rc = 1;
        goto cleanup;
    }

    uint64_t base = 0;
    int has_base = 0;
    int has_caller_graph = 0;

    if (print_counts(&syms, &base, &has_base) != 0)
        rc = 1;

    if (mode != POST_CALLGRAPH) {
        if (load_caller_graph(&syms, &cg, &base, &has_base, &has_caller_graph,
                              mode == POST_STACK) != 0) {
            rc = 1;
            goto cleanup;
        }
    }

    if (!has_base) {
        fprintf(stderr, "failed to open %s or %s to read binary base\n", RCOUF, RSTACK);
        rc = 1;
        goto cleanup;
    }

    int build_fn_graph = (mode != POST_STACK);
    if (process_events(&syms, base, rel, build_fn_graph, mode == POST_CALLGRAPH) != 0)
        rc = 1;

    if (has_caller_graph)
        graph_print(&cg, &syms);

cleanup:
    free(cg.edges);
    free(syms.items);
    return rc;
}
