#ifndef UPROBE_H
#define UPROBE_H

#if !defined(__VMLINUX_H__) && !defined(__bpf__)
#include <linux/types.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif

#define REVF          "revents.bin"
#define RCOUF         "rcounts.bin"
#define RSTACK        "rstacks.bin"
#define CONF          "funcs.conf"
#ifndef BINARY
#define BINARY        "/usr/local/bin/dpdk-testpmd"
#endif
#define MAX_LINE      1024
#define FUNC          64
#define MAX_DEPTH     1024
#define MAX_PRE_DEPTH 16
#define STACK_FRAMES  32

// Feature bitmask shared between uprobe.c and uprobe.bpf.c
#define FEAT_COUNTS    (1U << 0) // rcounts.bin: per-function call counts
#define FEAT_CALLGRAPH (1U << 1) // revents.bin: ENTER/EXIT events + shadow-stack call graph
#define FEAT_STACK     (1U << 2) // rstacks.bin: frame-pointer stack trace

// Added LSB specifies entry (0) or exit (1)
#define KEY_ENCODE(ip, is_exit)   ((__u32)((((ip) << 1) | ((is_exit) & 1U))))
#define KEY_IS_EXIT(key)          ((key) & 1U)
#define KEY_DECODE_OFF(key, base) (((key) - (__u32)((base) << 1)) >> 1)

struct path_key {
    __u64 leaf;
    __u32 nframes;
    __u32 pad;
    __u64 frame[STACK_FRAMES];
};

struct flow {
    __u32  sample_rate;
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
    __u8   proto;
    __u8   has_filter;
    __u8   features;
};

struct staged_event {
    __u32 key;
    __u32 ts_lo;
    __u32 ts_hi;
};

struct thread_stage {
    __u32 depth;
    __u32 open_depth;
    __u32 suppressed;
    __u32 floor;
    __u32 pre_overflow;
    __u32 sample_cnt;
    struct staged_event stack[MAX_PRE_DEPTH];
};

#if !defined(__VMLINUX_H__) && !defined(__bpf__)
static inline int parse_u64(const char *s, int base, uint64_t max, uint64_t *out) {
    if (!s || !*s || *s == '-' || *s == '+' || isspace((unsigned char)*s))
        return -1;
    errno = 0;
    char *endp;
    unsigned long long v = strtoull(s, &endp, base);
    if (errno || endp == s || *endp != '\0' || v > max)
        return -1;
    *out = (uint64_t)v;
    return 0;
}

static inline int parse_conf(const char *path, size_t max_entries,
                             int (*cb)(const char *name, size_t off, void *ctx),
                             void *ctx) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "failed to fopen %s\n", path);
        return -1;
    }
    char line[MAX_LINE], *name, *tok, *saveptr;
    size_t count = 0;
    while (fgets(line, MAX_LINE, fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        name = strtok_r(line, " \t", &saveptr);
        if (!name || name[0] == '#') continue;
        for (tok = strtok_r(NULL, " \t", &saveptr); tok; tok = strtok_r(NULL, " \t", &saveptr)) {
            uint64_t off;
            if (parse_u64(tok, 0, SIZE_MAX, &off) != 0) {
                fprintf(stderr, "invalid offset '%s' in %s\n", tok, path);
                fclose(fp);
                return -1;
            }
            int rc = cb(name, (size_t)off, ctx);
            if (rc < 0) {
                fclose(fp);
                return -1;
            }
            if (rc == 0 && ++count > max_entries) {
                fprintf(stderr, "too many offsets in %s (max %zu)\n", path, max_entries);
                fclose(fp);
                return -1;
            }
        }
    }
    fclose(fp);
    if (count == 0) {
        fprintf(stderr, "no offsets found in %s\n", path);
        return -1;
    }
    return (int)count;
}
#endif

#endif
