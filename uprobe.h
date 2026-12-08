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
#define MAX_LINE      1024
#define FUNC          64
#define MAX_DEPTH     1024
#define MAX_STAGED    64
#define MAX_PRE_DEPTH 16

// added LSB specifies entry (0) or exit (1)
#define KEY_ENCODE(ip, is_exit)   ((__u32)((((ip) << 1) | ((is_exit) & 1U))))
#define KEY_IS_EXIT(key)          ((key) & 1U)
#define KEY_DECODE_OFF(key, base) (((key) - (__u32)((base) << 1)) >> 1)

struct flow {
    __u8   proto;
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
};

struct staged_event {
    __u32 key;
    __u32 ts_lo;
    __u32 ts_hi;
};

struct thread_stage {
    __u32 count;
    __u32 open_depth;
    __u32 suppressed;
    __u32 floor;
    __u32 anc_depth;
    __u32 exited_mask;
    __u32 child_mask;
    __u32 ancestors[MAX_PRE_DEPTH];
    __u32 idle_exited[MAX_PRE_DEPTH];
    struct staged_event stack[MAX_PRE_DEPTH];
    struct staged_event events[MAX_STAGED];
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
    char line[MAX_LINE], *name, *tok;
    size_t count = 0;
    while (fgets(line, MAX_LINE, fp) && count < max_entries) {
        line[strcspn(line, "\r\n")] = '\0';
        name = strtok(line, " \t");
        if (!name || name[0] == '#') continue;
        tok = strtok(NULL, " \t");
        while (tok && count < max_entries) {
            uint64_t off;
            if (parse_u64(tok, 0, SIZE_MAX, &off) != 0) {
                fprintf(stderr, "invalid offset '%s' in %s\n", tok, path);
                fclose(fp);
                return -1;
            }
            if (cb(name, (size_t)off, ctx) != 0) {
                fclose(fp);
                return -1;
            }
            count++;
            tok = strtok(NULL, " \t");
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
