#ifndef UPROBE_H
#define UPROBE_H

#define REVF         "revents.bin"
#define RCOUF        "rcounts.bin"
#define RSTACK       "rstacks.bin"
#define MAX_LINE     1024
#define FUNC         32
#define MAX_DEPTH    1024
#define STACK_FRAMES 32

struct path_key {
    __u64 leaf;
    __u32 nframes;
    __u32 pad;
    __u64 frame[STACK_FRAMES];
};

struct flow {
    __u8   proto;
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
};

static inline __u32 encode_uprobe_key(__u64 ip, int is_exit) {
    return ((__u32)(ip << 1)) | (is_exit ? 1U : 0U);
}

static inline int decode_uprobe_is_exit(__u32 key) {
    return (int)(key & 1U);
}

static inline __u32 decode_uprobe_offset(__u32 key, __u64 base) {
    return (key - (__u32)(base << 1)) >> 1;
}

#endif
