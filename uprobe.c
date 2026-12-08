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
#define LINKS    1024
#define PAGEC    2048
#define MAX_PATH 64
#define MAX_NAME 256

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) { return vfprintf(stderr, format, args); }

static volatile bool exiting = false;

static void sig_handler(int sig) { exiting = true; }

FILE *fp;

static void handle_event(void *ctx, int cpu, void *data, unsigned int size) {
    if (!fp || !data || size < 12) return;
    fwrite(data, sizeof(uint32_t), 1, fp);
    fwrite(&cpu, sizeof(uint32_t), 1, fp);
    fwrite((char *)data + 4, sizeof(uint64_t), 1, fp); // timestamp
}

static void handle_lost(void *ctx, int cpu, __u64 cnt) {
    fprintf(stderr, "lost %llu events on cpu %d\n", (unsigned long long)cnt, cpu);
}

struct offlist {
    size_t *offs;
    size_t oi;
};

static int addoff(const char *name, size_t off, void *ctx) {
    (void)name;
    struct offlist *ol = ctx;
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
    size_t offs[LINKS / 2] = {0};
    struct offlist ol = { .offs = offs, .oi = 0 };
    if (parse_conf(CONF, LINKS / 2, addoff, &ol) < 0)
        return 1;
    size_t oi = ol.oi;

    // find pid
    fp = popen("pidof dpdk-testpmd", "r");
    if (!fp) {
        fprintf(stderr, "popen failed\n");
        return 1;
    }
    int pid;
    if (fscanf(fp, "%d", &pid) != 1) {
        fprintf(stderr, "pid not found\n");
        pclose(fp);
        return 1;
    }
    pclose(fp);

    // get binary base
    char path[MAX_PATH], name[MAX_NAME];
    snprintf(path, MAX_PATH, "/proc/%d/maps", pid);
    fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "failed to fopen /proc/maps\n");
        return 1;
    }
    uint64_t base;
    int err = 1;
    while (fgets(line, MAX_LINE, fp)) {
        // format: address perms offset dev inode filename
        if (sscanf(line, "%" SCNx64 "-%*x %*s %*s %*s %*d %255s", &base, name) == 2
            && strcmp(name, BINARY) == 0) {
            err = 0;
            break;
        }
    }
    fclose(fp);
    if (err) {
        fprintf(stderr, "bin base not found\n");
        return 1;
    }

    /* Set up libbpf errors and debug info callback */
    libbpf_set_print(libbpf_print_fn);

    /* Cleaner handling of Ctrl-C */
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        fprintf(stderr, "failed to get cpu count\n");
        return 1;
    }

    uint64_t counts[ncpus], tcount;
    struct bpf_link *links[LINKS] = {0};
    struct perf_buffer *pb = NULL;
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

    if (sr != 0) {
        uint64_t srray[ncpus];
        for (int i = 0; i < ncpus; i++) srray[i] = UINT32_MAX / sr;
        if (bpf_map__update_elem(skel->maps.sthresh, &key, sizeof(key),
                                 srray, sizeof(srray), BPF_ANY) != 0) {
            fprintf(stderr, "failed to pass sample_rate to eBPF\n");
            err = -1;
            goto cleanup;
        }
    }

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

    pb = perf_buffer__new(bpf_map__fd(skel->maps.events), PAGEC, handle_event, handle_lost, NULL, NULL);
    if (!pb) {
        fprintf(stderr, "perf_buffer__new failed\n");
        err = -1;
        goto cleanup;
    }

    fp = fopen(REVF, "wb");
    if (!fp) {
        fprintf(stderr, "failed to open %s\n", REVF);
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
    fwrite(hdr, sizeof(hdr), 1, fp);

    while (!exiting) {
        pret = perf_buffer__poll(pb, 100);
        if (pret < 0 && pret != -EINTR) {
            fprintf(stderr, "perf_buffer__poll failed: %d\n", pret);
            err = pret;
            break;
        }
    }

    fclose(fp);

    fp = fopen(RCOUF, "wb");
    if (!fp) {
        fprintf(stderr, "failed to open %s\n", RCOUF);
        err = -1;
        goto cleanup;
    }
    // also write binary base to rcounts.bin
    fwrite(&base, sizeof(uint64_t), 1, fp);
    uint32_t *prev_key = NULL;
    while (bpf_map__get_next_key(skel->maps.counters, prev_key, &key, sizeof(key)) == 0
           && bpf_map__lookup_elem(skel->maps.counters, &key, sizeof(key),
                                   counts, round_up(sizeof(uint64_t), 8) * ncpus, 0) == 0) {
            prev_key = &key;
            tcount = 0;
            for (size_t i = 0; i < ncpus; i++) tcount += counts[i];
            fwrite(&key, sizeof(uint32_t), 1, fp);
            fwrite(&tcount, sizeof(uint64_t), 1, fp);
        }
    fclose(fp);

cleanup:
    for (size_t i = 0; i < LINKS && links[i]; i++)
        bpf_link__destroy(links[i]);
    if (pb) perf_buffer__free(pb);
    uprobe_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
