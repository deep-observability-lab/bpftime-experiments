// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Deepobservability */
/* Copyright (c) 2020 Facebook */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/types.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "uprobe.skel.h"
#include "uprobe.h"

#define round_up(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#define LINKS    (FUNC * 2)
#define PAGEC    2048
#define MAX_PATH 64
#define MAX_NAME 256

_Static_assert(sizeof(struct path_key) == 272, "path_key ABI size mismatch");

static volatile sig_atomic_t exiting = 0;

static void sig_handler(int sig) { (void)sig; exiting = 1; }

static int libbpf_print_fn(enum libbpf_print_level level, const char *fmt, va_list args) {
    (void)level;
    return vfprintf(stderr, fmt, args);
}

static void handle_event(void *ctx, int cpu, void *data, unsigned int size) {
    FILE *ev_fp = ctx;
    if (!ev_fp || !data || size < 12) return;
    uint32_t rec[4];
    memcpy(&rec[0], data, sizeof(uint32_t));
    rec[1] = (uint32_t)cpu;
    memcpy(&rec[2], (char *)data + 4, sizeof(uint64_t));
    if (fwrite(rec, sizeof(rec), 1, ev_fp) != 1) {
        fprintf(stderr, "failed to write event to %s\n", REVF);
        exiting = 1;
    }
}

static void handle_lost(void *ctx, int cpu, __u64 cnt) {
    (void)ctx;
    fprintf(stderr, "lost %llu events on cpu %d\n", (unsigned long long)cnt, cpu);
}

static int dump_percpu_u64_map(const struct bpf_map *map, const char *filename,
                               uint64_t base, size_t key_size, int ncpus) {
    FILE *out = fopen(filename, "wb");
    if (!out) {
        fprintf(stderr, "failed to open %s: %s\n", filename, strerror(errno));
        return -1;
    }

    int rc = 0;
    const size_t stride = round_up(sizeof(uint64_t), 8);
    const size_t val_bytes = stride * (size_t)ncpus;
    void *cur_key = calloc(1, key_size);
    void *nxt_key = calloc(1, key_size);
    uint8_t *vals = calloc(1, val_bytes);
    if (!cur_key || !nxt_key || !vals) {
        fprintf(stderr, "out of memory while dumping %s\n", filename);
        rc = -1;
        goto done;
    }

    if (fwrite(&base, sizeof(base), 1, out) != 1) {
        fprintf(stderr, "failed to write binary base to %s\n", filename);
        rc = -1;
        goto done;
    }

    void *prev_key = NULL;
    while (bpf_map__get_next_key(map, prev_key, nxt_key, key_size) == 0) {
        if (bpf_map__lookup_elem(map, nxt_key, key_size, vals, val_bytes, 0) == 0) {
            uint64_t total = 0;
            for (int i = 0; i < ncpus; i++) {
                uint64_t v = 0;
                memcpy(&v, vals + (size_t)i * stride, sizeof(v));
                total += v;
            }
            if (fwrite(nxt_key, key_size, 1, out) != 1
                || fwrite(&total, sizeof(total), 1, out) != 1) {
                fprintf(stderr, "failed to write entry to %s\n", filename);
                rc = -1;
                break;
            }
        }
        memcpy(cur_key, nxt_key, key_size);
        prev_key = cur_key;
    }

done:
    free(vals);
    free(nxt_key);
    free(cur_key);
    if (fclose(out) != 0 && rc == 0) {
        fprintf(stderr, "failed to close %s: %s\n", filename, strerror(errno));
        rc = -1;
    }
    return rc;
}

struct offlist {
    size_t *offs;
    size_t oi;
    size_t max;
    const char *conf;
};

static int addoff(const char *name, size_t off, void *ctx) {
    struct offlist *ol = ctx;
    for (size_t i = 0; i < ol->oi; i++) {
        if (ol->offs[i] == off) {
            fprintf(stderr, "warning: duplicate offset %#zx (%s), skipping\n", off, name);
            return 1;
        }
    }
    if (ol->oi >= ol->max) {
        fprintf(stderr, "too many offsets in %s (max %zu)\n", ol->conf, ol->max);
        return -1;
    }
    ol->offs[ol->oi++] = off;
    return 0;
}

static int find_target_base(uint64_t *base_out) {
    FILE *pfp = popen("pidof dpdk-testpmd", "r");
    if (!pfp) {
        fprintf(stderr, "popen failed\n");
        return -1;
    }
    int pid;
    int got_pid = (fscanf(pfp, "%d", &pid) == 1);
    pclose(pfp);
    if (!got_pid) {
        fprintf(stderr, "pid not found\n");
        return -1;
    }

    char path[MAX_PATH], line[MAX_LINE], name[MAX_NAME];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *mfp = fopen(path, "r");
    if (!mfp) {
        fprintf(stderr, "failed to fopen %s\n", path);
        return -1;
    }
    uint64_t base = 0;
    int found = 0;
    while (fgets(line, sizeof(line), mfp)) {
        if (sscanf(line, "%" SCNx64 "-%*x %*s %*s %*s %*d %255s", &base, name) == 2
            && strcmp(name, BINARY) == 0) {
            found = 1;
            break;
        }
    }
    fclose(mfp);
    if (!found) {
        fprintf(stderr, "bin base not found\n");
        return -1;
    }
    *base_out = base;
    return 0;
}

static int attach_pair(struct bpf_program *en, struct bpf_program *ex,
                       size_t off, struct bpf_link **links, size_t *nlinks) {
    links[*nlinks] = bpf_program__attach_uprobe(en, false, -1, BINARY, off);
    if (!links[*nlinks]) {
        fprintf(stderr, "%#zx: failed to attach uprobe\n", off);
        return -1;
    }
    (*nlinks)++;

    links[*nlinks] = bpf_program__attach_uprobe(ex, true, -1, BINARY, off);
    if (!links[*nlinks]) {
        fprintf(stderr, "%#zx: failed to attach uretprobe\n", off);
        return -1;
    }
    (*nlinks)++;
    return 0;
}

static int parse_ipv4_arg(const char *arg, const char *label, __be32 *out) {
    if (strcmp(arg, "0") == 0) {
        *out = 0;
        return 0;
    }
    if (!inet_pton(AF_INET, arg, out)) {
        fprintf(stderr, "invalid %s address: %s\n", label, arg);
        return -1;
    }
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [options]\n"
            "Feature toggles (default: counts + call graph ON, stack trace OFF):\n"
            "  -c / -C          enable / disable call counts (%s)\n"
            "  -g / -G          enable / disable call graph & events (%s)\n"
            "  -t / -T          enable / disable stack trace (%s)\n"
            "Packet filter & sampling (default: 0 = wildcard / no sampling):\n"
            "  -p <proto>       IPv4 protocol number (0..255, e.g. 1=ICMP, 6=TCP, 17=UDP)\n"
            "  -s <src_ip>      source IPv4 address (or 0)\n"
            "  -d <dst_ip>      destination IPv4 address (or 0)\n"
            "  -S <src_port>    source TCP/UDP port (0..65535)\n"
            "  -D <dst_port>    destination TCP/UDP port (0..65535)\n"
            "  -r <rate>        sample every N-th match (0 or 1 = keep all)\n"
            "Other:\n"
            "  -f <file>        function mappings file (default: %s)\n"
            "  -h               show this help message\n",
            prog, RCOUF, REVF, RSTACK, CONF);
}

int main(int argc, char **argv) {
    struct flow tf = { .features = FEAT_COUNTS | FEAT_CALLGRAPH };
    const char *conf = CONF;
    uint32_t sr = 0;
    uint64_t val;
    int opt;

    while ((opt = getopt(argc, argv, "cCgGtTp:s:d:S:D:r:f:h")) != -1) {
        switch (opt) {
        case 'c': tf.features |= FEAT_COUNTS;     break;
        case 'C': tf.features &= ~FEAT_COUNTS;    break;
        case 'g': tf.features |= FEAT_CALLGRAPH;  break;
        case 'G': tf.features &= ~FEAT_CALLGRAPH; break;
        case 't': tf.features |= FEAT_STACK;      break;
        case 'T': tf.features &= ~FEAT_STACK;     break;
        case 'p':
            if (parse_u64(optarg, 10, UINT8_MAX, &val) != 0) {
                fprintf(stderr, "invalid protocol: %s\n", optarg);
                return 1;
            }
            tf.proto = (uint8_t)val;
            break;
        case 's':
            if (parse_ipv4_arg(optarg, "source", &tf.saddr) != 0) return 1;
            break;
        case 'd':
            if (parse_ipv4_arg(optarg, "destination", &tf.daddr) != 0) return 1;
            break;
        case 'S':
            if (parse_u64(optarg, 10, UINT16_MAX, &val) != 0) {
                fprintf(stderr, "invalid source port: %s\n", optarg);
                return 1;
            }
            tf.sport = htons((uint16_t)val);
            break;
        case 'D':
            if (parse_u64(optarg, 10, UINT16_MAX, &val) != 0) {
                fprintf(stderr, "invalid destination port: %s\n", optarg);
                return 1;
            }
            tf.dport = htons((uint16_t)val);
            break;
        case 'r':
            if (parse_u64(optarg, 10, UINT32_MAX, &val) != 0) {
                fprintf(stderr, "invalid sample rate: %s\n", optarg);
                return 1;
            }
            sr = (uint32_t)val;
            break;
        case 'f':
            conf = optarg;
            break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "unexpected argument: %s\n", argv[optind]);
        print_usage(argv[0]);
        return 1;
    }
    if (tf.features == 0) {
        fprintf(stderr, "at least one feature (-c, -g, -t) must be enabled\n");
        return 1;
    }

    size_t offs[FUNC] = {0};
    struct offlist ol = { .offs = offs, .oi = 0, .max = FUNC, .conf = conf };
    if (parse_conf(conf, FUNC, addoff, &ol) < 0)
        return 1;

    uint64_t base = 0;
    if (find_target_base(&base) != 0)
        return 1;

    libbpf_set_print(libbpf_print_fn);

    struct sigaction sa = {0};
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0) {
        fprintf(stderr, "failed to install signal handlers\n");
        return 1;
    }

    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        fprintf(stderr, "failed to get cpu count\n");
        return 1;
    }

    struct bpf_link *links[LINKS] = {0};
    size_t nlinks = 0;
    struct perf_buffer *pb = NULL;
    FILE *ev_fp = NULL;
    int err = 0;

    struct uprobe_bpf *skel = uprobe_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open BPF skeleton\n");
        return 1;
    }

    if (bpf_map__set_max_entries(skel->maps.events, ncpus) != 0) {
        fprintf(stderr, "failed to resize events map to %d cpus\n", ncpus);
        err = -1;
        goto cleanup;
    }

    err = uprobe_bpf__load(skel);
    if (err) {
        fprintf(stderr, "failed to load and verify BPF skeleton\n");
        goto cleanup;
    }

    tf.sample_rate = sr > 1 ? sr : 0;
    tf.has_filter = (tf.proto || tf.saddr || tf.daddr || tf.sport || tf.dport) ? 1 : 0;

    uint32_t zkey = 0;
    if (bpf_map__update_elem(skel->maps.target,
                             &zkey, sizeof(zkey), &tf, sizeof(tf), BPF_ANY) != 0) {
        fprintf(stderr, "failed to pass target config to eBPF\n");
        err = -1;
        goto cleanup;
    }

    // Attach filter probe to first offset, unified probe to remaining offsets
    if (attach_pair(skel->progs.do_uprobe_match, skel->progs.do_uretprobe_match,
                    offs[0], links, &nlinks) != 0) {
        err = -1;
        goto cleanup;
    }
    for (size_t i = 1; i < ol.oi; i++) {
        if (attach_pair(skel->progs.do_uprobe, skel->progs.do_uretprobe,
                        offs[i], links, &nlinks) != 0) {
            err = -1;
            goto cleanup;
        }
    }

    // Remove stale output files for disabled features so post auto-detect matches this run
    if (!(tf.features & FEAT_COUNTS))    unlink(RCOUF);
    if (!(tf.features & FEAT_CALLGRAPH)) unlink(REVF);
    if (!(tf.features & FEAT_STACK))     unlink(RSTACK);

    if (tf.features & FEAT_CALLGRAPH) {
        ev_fp = fopen(REVF, "wb");
        if (!ev_fp) {
            fprintf(stderr, "failed to open %s\n", REVF);
            err = -1;
            goto cleanup;
        }

        pb = perf_buffer__new(bpf_map__fd(skel->maps.events), PAGEC,
                              handle_event, handle_lost, ev_fp, NULL);
        if (!pb) {
            fprintf(stderr, "perf_buffer__new failed\n");
            err = -1;
            goto cleanup;
        }

        struct timespec rt, mt;
        if (clock_gettime(CLOCK_REALTIME, &rt) != 0
            || clock_gettime(CLOCK_MONOTONIC, &mt) != 0) {
            fprintf(stderr, "clock_gettime failed: %s\n", strerror(errno));
            err = -1;
            goto cleanup;
        }
        uint64_t hdr[3] = {
            base,
            (uint64_t)rt.tv_sec * 1000000000ULL + rt.tv_nsec,
            (uint64_t)mt.tv_sec * 1000000000ULL + mt.tv_nsec,
        };
        if (fwrite(hdr, sizeof(hdr), 1, ev_fp) != 1) {
            fprintf(stderr, "failed to write header to %s\n", REVF);
            err = -1;
            goto cleanup;
        }

        while (!exiting) {
            int pret = perf_buffer__poll(pb, 100);
            if (pret < 0 && pret != -EINTR) {
                fprintf(stderr, "perf_buffer__poll failed: %d\n", pret);
                err = pret;
                break;
            }
        }

        if (fclose(ev_fp) != 0) {
            fprintf(stderr, "failed to close %s\n", REVF);
            err = -1;
        }
        ev_fp = NULL;
    } else {
        while (!exiting)
            pause();
    }

    if ((tf.features & FEAT_COUNTS)
        && dump_percpu_u64_map(skel->maps.counters, RCOUF, base, sizeof(uint32_t), ncpus) != 0) {
        err = -1;
        goto cleanup;
    }

    if ((tf.features & FEAT_STACK)
        && dump_percpu_u64_map(skel->maps.paths, RSTACK, base, sizeof(struct path_key), ncpus) != 0) {
        err = -1;
        goto cleanup;
    }

cleanup:
    if (ev_fp) fclose(ev_fp);
    for (size_t i = 0; i < nlinks; i++)
        bpf_link__destroy(links[i]);
    if (pb) perf_buffer__free(pb);
    uprobe_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
