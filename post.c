#include <stdio.h>
#include <inttypes.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <linux/types.h>
#include <time.h>
#include <unistd.h>
#include "uprobe.h"

#define CONF      "funcs.conf"
#define MAX_NAME  64
#define MAX_EDGE  ((FUNC + 1) * FUNC)

struct map {
    uint32_t key;
    char name[MAX_NAME];
};

struct maplist {
    struct map *maps;
    uint8_t mi;
    size_t max;
};

struct stack {
    uint32_t depth;
    uint32_t addrs[MAX_DEPTH];
};

struct edge {
    uint32_t caller;
    uint32_t callee;
    uint64_t count;
};

static int addmap(const char *name, size_t off, void *ctx) {
    if (off > UINT32_MAX) {
        fprintf(stderr, "offset '%#zx' exceeds 32-bit range\n", off);
        return -1;
    }
    struct maplist *ml = ctx;
    for (uint8_t i = 0; i < ml->mi; i++) {
        if (ml->maps[i].key == (uint32_t)off) {
            fprintf(stderr, "warning: duplicate offset %#zx (%s), skipping\n", off, name);
            return 1;
        }
    }
    if (ml->mi >= ml->max) {
        fprintf(stderr, "too many offsets (max %zu)\n", ml->max);
        return -1;
    }
    ml->maps[ml->mi].key = (uint32_t)off;
    strncpy(ml->maps[ml->mi].name, name, MAX_NAME - 1);
    ml->maps[ml->mi].name[MAX_NAME - 1] = '\0';
    ml->mi++;
    return 0;
}

const char* findname(uint32_t key, struct map *maps, uint8_t mi) {
    for (uint8_t i = 0; i < mi; i++) {
        if (maps[i].key == key) return maps[i].name;
    }
    return NULL;
}

const char* getname(uint32_t key, struct map *maps, uint8_t mi) {
    const char *name = findname(key, maps, mi);
    return name ? name : "unknown";
}

static void print_node(uint32_t key, uint64_t count, struct map *maps, uint8_t mi, int cycle) {
    const char *name = getname(key, maps, mi);
    if (mi > 0 && key == maps[0].key)
        printf(">>> %s (%" PRIu64 ") <<< [FILTER]%s\n", name, count, cycle ? " [cycle]" : "");
    else
        printf("%s (%" PRIu64 ")%s\n", name, count, cycle ? " [cycle]" : "");
}

void print_tree(uint32_t current_caller, struct map *maps, uint8_t mi,
                struct edge *edges, uint32_t ei, int depth, uint32_t *path) {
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
            print_node(edges[i].callee, edges[i].count, maps, mi, cycle);
            if (cycle) continue;

            path[depth] = edges[i].callee;
            print_tree(edges[i].callee, maps, mi, edges, ei, depth + 1, path);
        }
    }
}

void print_graph(struct map *maps, uint8_t mi, struct edge *edges, uint32_t ei) {
    uint32_t path[MAX_DEPTH];
    for (uint32_t i = 0; i < ei; i++) {
        if (edges[i].caller == 0) {
            puts("");
            putchar(' ');
            print_node(edges[i].callee, edges[i].count, maps, mi, 0);
            path[0] = edges[i].callee;
            print_tree(edges[i].callee, maps, mi, edges, ei, 1, path);
        }
    }
}

int main(int argc, char **argv) {
    int opt, rel = 0, mode_set = 0;
    while ((opt = getopt(argc, argv, "ar")) != -1) {
        switch (opt) {
        case 'a':
            if (mode_set && rel) {
                fprintf(stderr, "cannot specify both -a and -r\n");
                fprintf(stderr, "usage: %s [-a | -r] [function mappings file]\n", argv[0]);
                return 1;
            }
            rel = 0;
            mode_set = 1;
            break;
        case 'r':
            if (mode_set && !rel) {
                fprintf(stderr, "cannot specify both -a and -r\n");
                fprintf(stderr, "usage: %s [-a | -r] [function mappings file]\n", argv[0]);
                return 1;
            }
            rel = 1;
            mode_set = 1;
            break;
        default:
            fprintf(stderr, "usage: %s [-a | -r] [function mappings file]\n", argv[0]);
            return 1;
        }
    }
    if (argc - optind > 1) {
        fprintf(stderr, "usage: %s [-a | -r] [function mappings file]\n", argv[0]);
        return 1;
    }
    const char *conf = (optind < argc) ? argv[optind] : CONF;

    // read mappings from input file
    struct map maps[FUNC] = {0};
    struct maplist ml = { .maps = maps, .mi = 0, .max = FUNC };
    if (parse_conf(conf, FUNC, addmap, &ml) < 0)
        return 1;
    uint8_t mi = ml.mi;

    FILE *fp = fopen(RCOUF, "rb");
    if (!fp) {
        fprintf(stderr, "failed to fopen %s\n", RCOUF);
        return 1;
    }
    uint64_t base;
    if (!fread(&base, sizeof(uint64_t), 1, fp)) {
        fprintf(stderr, "could not read binary base from %s\n", RCOUF);
        fclose(fp);
        return 1;
    }

    uint32_t key;
    uint64_t count;
    printf("%-35s | %-15s\n", "function", "calls");
    printf("--------------------------------------------------\n");

    while (fread(&key, sizeof(uint32_t), 1, fp) &&
               fread(&count, sizeof(uint64_t), 1, fp)) {
        key = KEY_DECODE_OFF(key, base);
        const char *fname = findname(key, maps, mi);
        if (fname)
            printf("%-35s | %" PRIu64 "\n", fname, count);
    }
    if (ferror(fp)) {
        fprintf(stderr, "error reading %s\n", RCOUF);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    fp = fopen(REVF, "rb");
    if (!fp) {
        fprintf(stderr, "failed to fopen %s\n", REVF);
        return 1;
    }

    uint64_t hdr[2];
    if (fread(hdr, sizeof(hdr), 1, fp) != 1) {
        fprintf(stderr, "could not read header from %s\n", REVF);
        fclose(fp);
        return 1;
    }
    int64_t off = (int64_t)(hdr[0] - hdr[1]);

    uint8_t is_exit, exist, edge_warned = 0;
    uint32_t cpu, ei = 0;
    uint64_t ts;
    struct stack st = {0};
    struct edge e, *edges = calloc(MAX_EDGE, sizeof(*edges));
    if (!edges) {
        fprintf(stderr, "failed to allocate edge table\n");
        fclose(fp);
        return 1;
    }
    puts("\n----<entry and exit events>----");
    while (fread(&key, sizeof(uint32_t), 1, fp) == 1
       && fread(&cpu, sizeof(uint32_t), 1, fp) == 1
       && fread(&ts, sizeof(uint64_t), 1, fp) == 1) {
        is_exit = KEY_IS_EXIT(key);
        key = KEY_DECODE_OFF(key, base);

        const char *fname = findname(key, maps, mi);
        if (!fname) continue;

        if (is_exit && st.depth > 0) // remove from stack
            st.depth--;

        else if (!is_exit) { // is entry, create edge or increment count
            e = (struct edge){ .caller = 0, .callee = key, .count = 1 };
            if (st.depth > 0) // has caller
                e.caller = st.addrs[st.depth - 1];

            exist = 0;
            for (uint32_t i = 0; i < ei; i++)
                if (edges[i].caller == e.caller && edges[i].callee == e.callee) {
                    exist = 1;
                    edges[i].count++;
                    break;
                }

            if (!exist) {
                if (ei < MAX_EDGE)
                    edges[ei++] = e;
                else if (!edge_warned) {
                    fprintf(stderr, "edge table exceeded MAX_EDGE (%d), ignoring further edges\n", MAX_EDGE);
                    edge_warned = 1;
                }
            }

            if (st.depth < MAX_DEPTH) // add on stack
                st.addrs[st.depth++] = key;
            else {
                fprintf(stderr, "call stack exceeded MAX_DEPTH (%d), aborting\n", MAX_DEPTH);
                free(edges);
                fclose(fp);
                return 1;
            }
        }

        if (rel) {
            printf("[%5" PRIu64 ".%09" PRIu64 "] %s %s on cpu=%" PRIu32 "\n",
                (uint64_t)(ts / 1000000000ULL), (uint64_t)(ts % 1000000000ULL),
                is_exit ? "EXIT " : "ENTER", fname, cpu);
        } else {
            uint64_t utc = ts + off;
            time_t sec = (time_t)(utc / 1000000000ULL);
            struct tm tm;
            char tbuf[32];
            if (gmtime_r(&sec, &tm)) {
                strftime(tbuf, sizeof tbuf, "%Y-%m-%dT%H:%M:%S", &tm);
                printf("[%s.%09" PRIu64 "Z] %s %s on cpu=%" PRIu32 "\n",
                    tbuf, (uint64_t)(utc % 1000000000ULL),
                    is_exit ? "EXIT " : "ENTER", fname, cpu);
            }
        }
    }
    if (ferror(fp)) {
        fprintf(stderr, "error reading %s\n", REVF);
        free(edges);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    puts("\n----<function graph>----");
    print_graph(maps, mi, edges, ei);
    free(edges);

    return 0;
}
