// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Deepobservability */
/* Copyright (c) 2020 Facebook */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdlib.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "uprobe.skel.h"
#include <time.h>
#include <linux/types.h>
#include "uprobe.h"

#define round_up(x, y) ((((x) + ((y) - 1)) / (y)) * (y))

#define BINARY   "/usr/local/bin/dpdk-testpmd"
#define CONF     "funcs.conf"
#define LINKS    (FUNC * 2)
#define PAGEC    2048
#define MAX_PATH 64
#define MAX_NAME 256

_Static_assert(sizeof(struct path_key) == 272, "path_key ABI size mismatch");

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) { return vfprintf(stderr, format, args); }

static volatile sig_atomic_t exiting = 0;

static void sig_handler(int sig) { (void)sig; exiting = 1; }

static void handle_event(void *ctx, int cpu, void *data, unsigned int size) {
    FILE *ev_fp = ctx;
    if (!ev_fp || !data || size < 12) return;
    uint32_t rec[4];
    memcpy(&rec[0], data, sizeof(uint32_t));
    rec[1] = (uint32_t)cpu;
    memcpy(&rec[2], (char *)data + 4, sizeof(uint64_t)); // timestamp
    if (fwrite(rec, sizeof(rec), 1, ev_fp) != 1) {
        fprintf(stderr, "failed to write event to %s\n", REVF);
        exiting = 1;
    }
}

static void handle_lost(void *ctx, int cpu, __u64 cnt) {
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
        fprintf(stderr, "too many offsets in %s (max %zu)\n", CONF, ol->max);
        return -1;
    }
    ol->offs[ol->oi++] = off;
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr, "usage: %s [-m callgraph|stack] <proto> <src_addr> <dst_addr> "
            "<src_port> <dst_port> <sample_rate> (use 0 as wildcard)\n", prog);
}

int main(int argc, char **argv) {
    enum trace_mode mode = MODE_CALLGRAPH;
    int opt;
    while ((opt = getopt(argc, argv, "m:")) != -1) {
        switch (opt) {
        case 'm':
            if (strcmp(optarg, "callgraph") == 0) {
                mode = MODE_CALLGRAPH;
            } else if (strcmp(optarg, "stack") == 0) {
                mode = MODE_STACK;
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

    if (argc - optind != 6) {
        print_usage(argv[0]);
        return 1;
    }

    char **pargs = argv + optind;
    struct flow tf = {0};
    uint32_t sr, key = 0;
    uint64_t val;

    if (parse_u64(pargs[0], 10, UINT8_MAX, &val) != 0) {
        fprintf(stderr, "invalid protocol: %s\n", pargs[0]);
        return 1;
    }
    tf.proto = (uint8_t)val;

    if (strcmp(pargs[1], "0") != 0)
        if (!inet_pton(AF_INET, pargs[1], &tf.saddr)) {
            fprintf(stderr, "invalid source address: %s\n", pargs[1]);
            return 1;
        }

    if (strcmp(pargs[2], "0") != 0)
        if (!inet_pton(AF_INET, pargs[2], &tf.daddr)) {
            fprintf(stderr, "invalid destination address: %s\n", pargs[2]);
            return 1;
        }

    if (parse_u64(pargs[3], 10, UINT16_MAX, &val) != 0) {
        fprintf(stderr, "invalid source port: %s\n", pargs[3]);
        return 1;
    }
    tf.sport = htons((uint16_t)val);

    if (parse_u64(pargs[4], 10, UINT16_MAX, &val) != 0) {
        fprintf(stderr, "invalid destination port: %s\n", pargs[4]);
        return 1;
    }
    tf.dport = htons((uint16_t)val);

    if (parse_u64(pargs[5], 10, UINT32_MAX, &val) != 0) {
        fprintf(stderr, "invalid sample rate: %s\n", pargs[5]);
        return 1;
    }
    sr = (uint32_t)val;

    // read offsets from conf file
    char line[MAX_LINE];
    size_t offs[FUNC] = {0};
    struct offlist ol = { .offs = offs, .oi = 0, .max = FUNC };
    if (parse_conf(CONF, FUNC, addoff, &ol) < 0)
        return 1;
    size_t oi = ol.oi;

    // find pid
    FILE *pfp = popen("pidof dpdk-testpmd", "r");
    if (!pfp) {
        fprintf(stderr, "popen failed\n");
        return 1;
    }
    int pid;
    if (fscanf(pfp, "%d", &pid) != 1) {
        fprintf(stderr, "pid not found\n");
        pclose(pfp);
        return 1;
    }
    pclose(pfp);

    // get binary base
    char path[MAX_PATH], name[MAX_NAME];
    snprintf(path, MAX_PATH, "/proc/%d/maps", pid);
    FILE *mfp = fopen(path, "r");
    if (!mfp) {
        fprintf(stderr, "failed to fopen /proc/maps\n");
        return 1;
    }
    uint64_t base;
    int err = 1;
    while (fgets(line, MAX_LINE, mfp)) {
        // format: address perms offset dev inode filename
        if (sscanf(line, "%" SCNx64 "-%*x %*s %*s %*s %*d %255s", &base, name) == 2
            && strcmp(name, BINARY) == 0) {
            err = 0;
            break;
        }
    }
    fclose(mfp);
    if (err) {
        fprintf(stderr, "bin base not found\n");
        return 1;
    }

    /* Set up libbpf errors and debug info callback */
    libbpf_set_print(libbpf_print_fn);

    /* Cleaner handling of Ctrl-C */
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
    struct perf_buffer *pb = NULL;
    FILE *ev_fp = NULL;
    int pret;

    /* Load and verify BPF application */
    struct uprobe_bpf *skel = uprobe_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open and load BPF skeleton\n");
        return 1;
    }

    if (bpf_map__set_max_entries(skel->maps.events, ncpus) != 0) {
        fprintf(stderr, "failed to resize events map to %d cpus\n", ncpus);
        err = -1;
        goto cleanup;
    }

    /* Load & verify BPF programs */
    err = uprobe_bpf__load(skel);
    if (err) {
        fprintf(stderr, "failed to load and verify BPF skeleton\n");
        goto cleanup;
    }

    tf.sample_rate = sr > 1 ? sr : 0;
    tf.has_filter = (tf.proto || tf.saddr || tf.daddr || tf.sport || tf.dport) ? 1 : 0;
    tf.mode = (uint8_t)mode;

    if (bpf_map__update_elem(skel->maps.target,
                             &key, sizeof(key), &tf, sizeof(tf), BPF_ANY) != 0) {
        fprintf(stderr, "failed to pass target flow to eBPF\n");
        err = -1;
        goto cleanup;
    }

    struct bpf_program *p_match_en = (mode == MODE_STACK)
        ? skel->progs.do_uprobe_match_stack : skel->progs.do_uprobe_match;
    struct bpf_program *p_en = (mode == MODE_STACK)
        ? skel->progs.do_uprobe_stack : skel->progs.do_uprobe;
    struct bpf_program *p_ex = (mode == MODE_STACK)
        ? skel->progs.do_uretprobe_stack : skel->progs.do_uretprobe;

    // attach to filter
    links[0] = bpf_program__attach_uprobe(
        p_match_en, false, -1, BINARY, offs[0]);
    if (!links[0]) {
        fprintf(stderr, "%#zx: failed to attach uprobe\n", offs[0]);
        err = -1;
        goto cleanup;
    }
    links[1] = bpf_program__attach_uprobe(
        skel->progs.do_uretprobe_match, true, -1, BINARY, offs[0]);
    if (!links[1]) {
        fprintf(stderr, "%#zx: failed to attach uretprobe\n", offs[0]);
        err = -1;
        goto cleanup;
    }

    // attach to other
    for (size_t i = 1; i < oi; i++) {
        links[2*i] = bpf_program__attach_uprobe(
            p_en, false, -1, BINARY, offs[i]);
        if (!links[2*i]) {
            fprintf(stderr, "%#zx: failed to attach uprobe\n", offs[i]);
            err = -1;
            goto cleanup;
        }
        links[2*i+1] = bpf_program__attach_uprobe(
            p_ex, true, -1, BINARY, offs[i]);
        if (!links[2*i+1]) {
            fprintf(stderr, "%#zx: failed to attach uretprobe\n", offs[i]);
            err = -1;
            goto cleanup;
        }
    }

    ev_fp = fopen(REVF, "wb");
    if (!ev_fp) {
        fprintf(stderr, "failed to open %s\n", REVF);
        err = -1;
        goto cleanup;
    }

    pb = perf_buffer__new(bpf_map__fd(skel->maps.events), PAGEC, handle_event, handle_lost, ev_fp, NULL);
    if (!pb) {
        fprintf(stderr, "perf_buffer__new failed\n");
        err = -1;
        goto cleanup;
    }

    // offset to change time to UTC
    struct timespec rt, mt;
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0
        || clock_gettime(CLOCK_MONOTONIC, &mt) != 0) {
        fprintf(stderr, "clock_gettime failed: %s\n", strerror(errno));
        err = -1;
        goto cleanup;
    }
    uint64_t hdr[2] = {
        (uint64_t)rt.tv_sec * 1000000000ULL + rt.tv_nsec,
        (uint64_t)mt.tv_sec * 1000000000ULL + mt.tv_nsec,
    };
    if (fwrite(hdr, sizeof(hdr), 1, ev_fp) != 1) {
        fprintf(stderr, "failed to write header to %s\n", REVF);
        err = -1;
        goto cleanup;
    }

    while (!exiting) {
        pret = perf_buffer__poll(pb, 100);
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

    if (dump_percpu_u64_map(skel->maps.counters, RCOUF, base, sizeof(uint32_t), ncpus) != 0) {
        err = -1;
        goto cleanup;
    }

    if (mode == MODE_STACK
        && dump_percpu_u64_map(skel->maps.paths, RSTACK, base, sizeof(struct path_key), ncpus) != 0) {
        err = -1;
        goto cleanup;
    }

cleanup:
    if (ev_fp) fclose(ev_fp);
    for (size_t i = 0; i < LINKS && links[i]; i++)
        bpf_link__destroy(links[i]);
    if (pb) perf_buffer__free(pb);
    uprobe_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
