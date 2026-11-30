// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Deepobservability */
/* Copyright (c) 2020 Facebook */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/types.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "uprobe.h"
#include "uprobe.skel.h"

#define BINARY   "/usr/local/bin/dpdk-testpmd"
#define CONF     "funcs.conf"
#define LINKS    1024
#define PAGEC    2048
#define MAX_PATH 64
#define MAX_NAME 256

_Static_assert(sizeof(struct path_key) == 272, "path_key ABI size mismatch");

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    (void)level;
    return vfprintf(stderr, format, args);
}

static volatile sig_atomic_t exiting = 0;

static void sig_handler(int sig) {
    (void)sig;
    exiting = 1;
}

static int parse_u32_range(const char *s, uint32_t max_val, uint32_t *out) {
    if (!s || *s == '\0' || *s == '-' || *s == '+' || isspace((unsigned char)*s))
        return -1;

    char *endp = NULL;
    errno = 0;
    unsigned long val = strtoul(s, &endp, 10);
    if (errno == ERANGE || endp == s || *endp != '\0' || val > max_val)
        return -1;

    *out = (uint32_t)val;
    return 0;
}

static void handle_event(void *ctx, int cpu, void *data, unsigned int size) {
    FILE *ev_fp = (FILE *)ctx;
    if (!ev_fp || !data || size < 12)
        return;

    uint32_t ucpu = (uint32_t)cpu;
    fwrite(data, sizeof(uint32_t), 1, ev_fp);
    fwrite(&ucpu, sizeof(uint32_t), 1, ev_fp);
    fwrite((const char *)data + 4, sizeof(uint64_t), 1, ev_fp); // timestamp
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
    void *cur_key = calloc(1, key_size);
    void *nxt_key = calloc(1, key_size);
    uint64_t *vals = calloc((size_t)ncpus, sizeof(*vals));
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

    const size_t val_bytes = (size_t)ncpus * sizeof(*vals);
    void *prev_key = NULL;
    while (bpf_map__get_next_key(map, prev_key, nxt_key, key_size) == 0) {
        if (bpf_map__lookup_elem(map, nxt_key, key_size, vals, val_bytes, 0) == 0) {
            uint64_t total = 0;
            for (int i = 0; i < ncpus; i++)
                total += vals[i];
            if (fwrite(nxt_key, key_size, 1, out) != 1 ||
                fwrite(&total, sizeof(total), 1, out) != 1) {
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

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr,
                "usage: %s <proto> <src_addr> <dst_addr> <src_port> <dst_port> <sample_rate> (use 0 as wildcard)\n",
                argv[0]);
        return 1;
    }

    struct flow tf = {0};
    uint32_t tmp = 0, sr = 0, key = 0;

    if (parse_u32_range(argv[1], UINT8_MAX, &tmp) != 0) {
        fprintf(stderr, "invalid protocol: %s\n", argv[1]);
        return 1;
    }
    tf.proto = (uint8_t)tmp;

    if (strcmp(argv[2], "0") != 0) {
        if (inet_pton(AF_INET, argv[2], &tf.saddr) != 1) {
            fprintf(stderr, "invalid source address: %s\n", argv[2]);
            return 1;
        }
    }

    if (strcmp(argv[3], "0") != 0) {
        if (inet_pton(AF_INET, argv[3], &tf.daddr) != 1) {
            fprintf(stderr, "invalid destination address: %s\n", argv[3]);
            return 1;
        }
    }

    if (parse_u32_range(argv[4], UINT16_MAX, &tmp) != 0) {
        fprintf(stderr, "invalid source port: %s\n", argv[4]);
        return 1;
    }
    tf.sport = htons((uint16_t)tmp);

    if (parse_u32_range(argv[5], UINT16_MAX, &tmp) != 0) {
        fprintf(stderr, "invalid destination port: %s\n", argv[5]);
        return 1;
    }
    tf.dport = htons((uint16_t)tmp);

    if (parse_u32_range(argv[6], UINT32_MAX, &sr) != 0) {
        fprintf(stderr, "invalid sample rate: %s\n", argv[6]);
        return 1;
    }

    // read offsets from conf file
    FILE *conf_fp = fopen(CONF, "r");
    if (!conf_fp) {
        fprintf(stderr, "failed to open %s: %s\n", CONF, strerror(errno));
        return 1;
    }
    char line[MAX_LINE], *tok, *endp;
    size_t oi = 0, off, offs[LINKS / 2] = {0};
    while (fgets(line, MAX_LINE, conf_fp) && oi < LINKS / 2) {
        line[strcspn(line, "\r\n")] = '\0';
        tok = strtok(line, " "); // skip function name
        if (!tok)
            continue;
        tok = strtok(NULL, " ");
        while (tok && oi < LINKS / 2) {
            errno = 0;
            off = strtoul(tok, &endp, 0);
            if (errno || endp == tok || *endp != '\0') {
                fprintf(stderr, "invalid offset '%s' in %s\n", tok, CONF);
                fclose(conf_fp);
                return 1;
            }
            offs[oi++] = off;
            tok = strtok(NULL, " ");
        }
    }
    fclose(conf_fp);
    if (oi == 0) {
        fprintf(stderr, "no offsets found in %s\n", CONF);
        return 1;
    }

    // find pid
    FILE *pid_fp = popen("pidof dpdk-testpmd", "r");
    if (!pid_fp) {
        fprintf(stderr, "popen failed\n");
        return 1;
    }
    int pid = 0;
    if (fscanf(pid_fp, "%d", &pid) != 1 || pid <= 0) {
        fprintf(stderr, "pid not found\n");
        pclose(pid_fp);
        return 1;
    }
    pclose(pid_fp);

    // get binary base
    char path[MAX_PATH], name[MAX_NAME];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *maps_fp = fopen(path, "r");
    if (!maps_fp) {
        fprintf(stderr, "failed to open %s: %s\n", path, strerror(errno));
        return 1;
    }
    uint64_t base = 0;
    int err = 1;
    while (fgets(line, MAX_LINE, maps_fp)) {
        // format: address perms offset dev inode filename
        if (sscanf(line, "%" SCNx64 "-%*x %*s %*s %*s %*d %255s", &base, name) == 2 &&
            strcmp(name, BINARY) == 0) {
            err = 0;
            break;
        }
    }
    fclose(maps_fp);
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

    struct bpf_link *links[LINKS] = {0};
    struct perf_buffer *pb = NULL;
    FILE *ev_fp = NULL;
    int pret = 0;

    /* Open BPF application */
    struct uprobe_bpf *skel = uprobe_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open BPF skeleton\n");
        return 1;
    }

    if (bpf_map__set_max_entries(skel->maps.events, (uint32_t)ncpus) != 0) {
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
        // Per-CPU BPF map values require 8-byte stride alignment per CPU slot
        uint64_t *srray = calloc((size_t)ncpus, sizeof(*srray));
        if (!srray) {
            fprintf(stderr, "out of memory allocating sthresh buffer\n");
            err = -1;
            goto cleanup;
        }
        const uint32_t thresh = UINT32_MAX / sr;
        for (int i = 0; i < ncpus; i++)
            srray[i] = (uint64_t)thresh;

        int uerr = bpf_map__update_elem(skel->maps.sthresh, &key, sizeof(key),
                                        srray, (size_t)ncpus * sizeof(*srray), BPF_ANY);
        free(srray);
        if (uerr != 0) {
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

    // attach filter probe (entry + exit) on offs[0]
    links[0] = bpf_program__attach_uprobe(
        skel->progs.do_uprobe_match, false, -1, BINARY, offs[0]);
    if (!links[0]) {
        fprintf(stderr, "%#zx: failed to attach uprobe\n", offs[0]);
        err = -1;
        goto cleanup;
    }
    links[1] = bpf_program__attach_uprobe(
        skel->progs.do_uretprobe, true, -1, BINARY, offs[0]);
    if (!links[1]) {
        fprintf(stderr, "%#zx: failed to attach uretprobe\n", offs[0]);
        err = -1;
        goto cleanup;
    }

    // attach nested probes on offs[1..oi-1]
    for (size_t i = 1; i < oi; i++) {
        links[2 * i] = bpf_program__attach_uprobe(
            skel->progs.do_uprobe, false, -1, BINARY, offs[i]);
        if (!links[2 * i]) {
            fprintf(stderr, "%#zx: failed to attach uprobe\n", offs[i]);
            err = -1;
            goto cleanup;
        }
        links[2 * i + 1] = bpf_program__attach_uprobe(
            skel->progs.do_uretprobe, true, -1, BINARY, offs[i]);
        if (!links[2 * i + 1]) {
            fprintf(stderr, "%#zx: failed to attach uretprobe\n", offs[i]);
            err = -1;
            goto cleanup;
        }
    }

    ev_fp = fopen(REVF, "wb");
    if (!ev_fp) {
        fprintf(stderr, "failed to open %s: %s\n", REVF, strerror(errno));
        err = -1;
        goto cleanup;
    }

    // offset to convert monotonic timestamps to UTC
    struct timespec rt, mt;
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &mt) != 0) {
        fprintf(stderr, "clock_gettime failed: %s\n", strerror(errno));
        err = -1;
        goto cleanup;
    }
    uint64_t hdr[2] = {
        (uint64_t)rt.tv_sec * 1000000000ULL + (uint64_t)rt.tv_nsec,
        (uint64_t)mt.tv_sec * 1000000000ULL + (uint64_t)mt.tv_nsec,
    };
    if (fwrite(hdr, sizeof(hdr), 1, ev_fp) != 1) {
        fprintf(stderr, "failed to write header to %s\n", REVF);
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

    while (!exiting) {
        pret = perf_buffer__poll(pb, 100);
        if (pret < 0 && pret != -EINTR) {
            fprintf(stderr, "perf_buffer__poll failed: %d\n", pret);
            err = pret;
            break;
        }
    }

    fclose(ev_fp);
    ev_fp = NULL;

    if (dump_percpu_u64_map(skel->maps.counters, RCOUF, base, sizeof(uint32_t), ncpus) != 0) {
        err = -1;
        goto cleanup;
    }

    if (dump_percpu_u64_map(skel->maps.paths, RSTACK, base, sizeof(struct path_key), ncpus) != 0) {
        err = -1;
        goto cleanup;
    }

cleanup:
    if (ev_fp)
        fclose(ev_fp);
    for (size_t i = 0; i < LINKS && links[i]; i++)
        bpf_link__destroy(links[i]);
    if (pb)
        perf_buffer__free(pb);
    uprobe_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
