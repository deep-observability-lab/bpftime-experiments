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

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "usage: %s <proto> <src_addr> <dst_addr> <src_port> "
                "<dst_port> <sample_rate> (use 0 as wildcard)\n", argv[0]);
        return 1;
    }

    struct flow tf = {0};
    uint32_t sr, key = 0;
    uint64_t val;

    if (parse_u64(argv[1], 10, UINT8_MAX, &val) != 0) {
        fprintf(stderr, "invalid protocol: %s\n", argv[1]);
        return 1;
    }
    tf.proto = (uint8_t)val;

    if (strcmp(argv[2], "0") != 0)
        if (!inet_pton(AF_INET, argv[2], &tf.saddr)) {
            fprintf(stderr, "invalid source address: %s\n", argv[2]);
            return 1;
        }

    if (strcmp(argv[3], "0") != 0)
        if (!inet_pton(AF_INET, argv[3], &tf.daddr)) {
            fprintf(stderr, "invalid destination address: %s\n", argv[3]);
            return 1;
        }

    if (parse_u64(argv[4], 10, UINT16_MAX, &val) != 0) {
        fprintf(stderr, "invalid source port: %s\n", argv[4]);
        return 1;
    }
    tf.sport = htons((uint16_t)val);

    if (parse_u64(argv[5], 10, UINT16_MAX, &val) != 0) {
        fprintf(stderr, "invalid destination port: %s\n", argv[5]);
        return 1;
    }
    tf.dport = htons((uint16_t)val);

    if (parse_u64(argv[6], 10, UINT32_MAX, &val) != 0) {
        fprintf(stderr, "invalid sample rate: %s\n", argv[6]);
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

    uint64_t counts[ncpus], tcount;
    struct bpf_link *links[LINKS] = {0};
    struct perf_buffer *pb = NULL;
    FILE *ev_fp = NULL, *cnt_fp = NULL;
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

    if (sr != 0)
        tf.sthresh = UINT32_MAX / sr;
    tf.has_filter = (tf.proto || tf.saddr || tf.daddr || tf.sport || tf.dport) ? 1 : 0;

    if (bpf_map__update_elem(skel->maps.target,
                             &key, sizeof(key), &tf, sizeof(tf), BPF_ANY) != 0) {
        fprintf(stderr, "failed to pass target flow to eBPF\n");
        err = -1;
        goto cleanup;
    }

    // attach to filter
    // counter + entry
    links[0] = bpf_program__attach_uprobe(
        skel->progs.do_uprobe_match, false, -1, BINARY, offs[0]);
    if (!links[0]) {
        fprintf(stderr, "%#zx: failed to attach uprobe\n", offs[0]);
        err = -1;
        goto cleanup;
    }
    // exit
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
            skel->progs.do_uprobe, false, -1, BINARY, offs[i]);
        if (!links[2*i]) {
            fprintf(stderr, "%#zx: failed to attach uprobe\n", offs[i]);
            err = -1;
            goto cleanup;
        }
        links[2*i+1] = bpf_program__attach_uprobe(
            skel->progs.do_uretprobe, true, -1, BINARY, offs[i]);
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
    clock_gettime(CLOCK_REALTIME, &rt);
    clock_gettime(CLOCK_MONOTONIC, &mt);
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

    cnt_fp = fopen(RCOUF, "wb");
    if (!cnt_fp) {
        fprintf(stderr, "failed to open %s\n", RCOUF);
        err = -1;
        goto cleanup;
    }
    // also write binary base to rcounts.bin
    if (fwrite(&base, sizeof(uint64_t), 1, cnt_fp) != 1) {
        fprintf(stderr, "failed to write binary base to %s\n", RCOUF);
        err = -1;
        goto cleanup;
    }
    uint32_t *prev_key = NULL;
    while (bpf_map__get_next_key(skel->maps.counters, prev_key, &key, sizeof(key)) == 0
           && bpf_map__lookup_elem(skel->maps.counters, &key, sizeof(key),
                                   counts, round_up(sizeof(uint64_t), 8) * ncpus, 0) == 0) {
        prev_key = &key;
        tcount = 0;
        for (size_t i = 0; i < (size_t)ncpus; i++) tcount += counts[i];
        if (fwrite(&key, sizeof(uint32_t), 1, cnt_fp) != 1
            || fwrite(&tcount, sizeof(uint64_t), 1, cnt_fp) != 1) {
            fprintf(stderr, "failed to write counter to %s\n", RCOUF);
            err = -1;
            goto cleanup;
        }
    }
    if (fclose(cnt_fp) != 0) {
        fprintf(stderr, "failed to close %s\n", RCOUF);
        err = -1;
    }
    cnt_fp = NULL;

cleanup:
    if (cnt_fp) fclose(cnt_fp);
    if (ev_fp) fclose(ev_fp);
    for (size_t i = 0; i < LINKS && links[i]; i++)
        bpf_link__destroy(links[i]);
    if (pb) perf_buffer__free(pb);
    uprobe_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
