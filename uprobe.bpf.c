#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "uprobe.h"

#define NORD_ETH_P_IP     0x0008
#define NORD_ETH_P_IPV6   0xdd86
#define NORD_ETH_P_8021Q  0x0081
#define NORD_ETH_P_8021AD 0xa888
#define ETHERTYPE_OFFSET  12

struct mbuf_hdr {
    __u8  *buf_addr;
    __u64  pad0;
    __u16  data_off;
    __u8   pad1[22];
    __u16  data_len;
} __attribute__((packed));

struct ipv4_l4_hdr {
    __u8   ver_ihl;
    __u8   tos;
    __be16 tot_len;
    __be16 id;
    __be16 frag_off;
    __u8   ttl;
    __u8   proto;
    __u16  csum;
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
} __attribute__((packed));

struct eth_ipv4_fast {
    __be16 ethertype;
    struct ipv4_l4_hdr ip;
} __attribute__((packed));

struct gre_hdr {
    __u8   flags;
    __u8   ver;
    __be16 proto;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct flow);
} target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, FUNC);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(max_entries, 32); // placeholder, will be updated by userspace
    __type(key, __u32);
    __type(value, __u32);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct thread_stage);
} staging_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct path_key);
    __type(value, __u64);
} paths SEC(".maps");

static __always_inline int has_ports(__u8 proto) {
    return proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == IPPROTO_SCTP;
}

static __always_inline int match_ipv4_hdr(const struct flow *tf,
                                          const struct ipv4_l4_hdr *ip,
                                          __u8 *pkt, __u32 data_len,
                                          __u32 l3_off, __u32 *out_ihl) {
    if ((ip->ver_ihl >> 4) != 4) return 0;
    __u32 ihl = (ip->ver_ihl & 0x0fU) * 4;
    if (ihl < 20 || data_len < l3_off + ihl) return 0;
    *out_ihl = ihl;

    if (tf->proto != 0 && ip->proto != tf->proto) return 0;
    if (tf->saddr != 0 && ip->saddr != tf->saddr) return 0;
    if (tf->daddr != 0 && ip->daddr != tf->daddr) return 0;

    if (tf->sport != 0 || tf->dport != 0) {
        if (!has_ports(ip->proto)) return 0;
        if (data_len < l3_off + ihl + 4) return 0;
        __be16 sport, dport;
        if (ihl == 20) {
            sport = ip->sport;
            dport = ip->dport;
        } else {
            __be16 ports[2];
            if (bpf_probe_read_user(ports, sizeof(ports), pkt + l3_off + ihl) != 0)
                return 0;
            sport = ports[0];
            dport = ports[1];
        }
        if (tf->sport != 0 && sport != tf->sport) return 0;
        if (tf->dport != 0 && dport != tf->dport) return 0;
    }
    return 1;
}

static __always_inline int sample_keep(struct thread_stage *st, __u32 sr) {
    if (sr == 0) return 1;
    if (++st->sample_cnt < sr) return 0;
    st->sample_cnt = 0;
    return 1;
}

static __always_inline int match(struct pt_regs *ctx, struct thread_stage *st) {
    __u8 *mbuf = (__u8 *)PT_REGS_PARM1(ctx);
    if (!mbuf) return 0;

    __u32 key = 0;
    struct flow *tf = bpf_map_lookup_elem(&target, &key);
    if (!tf) return 0;

    if (!tf->has_filter)
        return sample_keep(st, tf->sample_rate);

    struct mbuf_hdr mh;
    if (bpf_probe_read_user(&mh, sizeof(mh), mbuf) != 0 || !mh.buf_addr)
        return 0;
    if (mh.data_len < 34) return 0;

    __u8 *pkt = mh.buf_addr + mh.data_off;
    struct eth_ipv4_fast fast;
    if (bpf_probe_read_user(&fast, sizeof(fast), pkt + ETHERTYPE_OFFSET) != 0)
        return 0;

    __be16 etype = fast.ethertype;
    __u32 l3_off = 14;
    struct ipv4_l4_hdr ip_buf;
    const struct ipv4_l4_hdr *ip = &fast.ip;

    if (etype == NORD_ETH_P_8021Q || etype == NORD_ETH_P_8021AD) {
        __be16 v[4];
        if (bpf_probe_read_user(v, sizeof(v), pkt + 14) != 0) return 0;
        l3_off = 18;
        etype = v[1];
        if (etype == NORD_ETH_P_8021Q || etype == NORD_ETH_P_8021AD) {
            l3_off = 22;
            etype = v[3];
        }
        if (etype == NORD_ETH_P_IP) {
            if (mh.data_len < l3_off + 20) return 0;
            if (bpf_probe_read_user(&ip_buf, sizeof(ip_buf), pkt + l3_off) != 0)
                return 0;
            ip = &ip_buf;
        }
    }

    int matched = 0;
    if (etype == NORD_ETH_P_IP) {
        __u32 ihl = 0;
        if (match_ipv4_hdr(tf, ip, pkt, mh.data_len, l3_off, &ihl)) {
            matched = 1;
        } else if (ihl >= 20 && (ip->proto == IPPROTO_IPIP || ip->proto == IPPROTO_GRE)) {
            __u32 inner_off = 0;
            if (ip->proto == IPPROTO_IPIP) {
                inner_off = l3_off + ihl;
            } else if (mh.data_len >= l3_off + ihl + 4) {
                struct gre_hdr gh;
                if (bpf_probe_read_user(&gh, sizeof(gh), pkt + l3_off + ihl) == 0
                    && gh.proto == NORD_ETH_P_IP) {
                    __u32 glen = 4
                        + ((gh.flags & 0x80) ? 4 : 0)
                        + ((gh.flags & 0x20) ? 4 : 0)
                        + ((gh.flags & 0x10) ? 4 : 0);
                    inner_off = l3_off + ihl + glen;
                }
            }
            if (inner_off > 0 && mh.data_len >= inner_off + 20) {
                struct ipv4_l4_hdr inner;
                if (bpf_probe_read_user(&inner, sizeof(inner), pkt + inner_off) == 0) {
                    __u32 inner_ihl = 0;
                    if (match_ipv4_hdr(tf, &inner, pkt, mh.data_len, inner_off, &inner_ihl))
                        matched = 1;
                }
            }
        }
    } else if (etype == NORD_ETH_P_IPV6) {
        if (tf->saddr == 0 && tf->daddr == 0 && mh.data_len >= l3_off + 40) {
            __u8 nexthdr;
            if (bpf_probe_read_user(&nexthdr, sizeof(nexthdr), pkt + l3_off + 6) == 0
                && (tf->proto == 0 || nexthdr == tf->proto)) {
                if (tf->sport != 0 || tf->dport != 0) {
                    __be16 ports[2];
                    if (has_ports(nexthdr) && mh.data_len >= l3_off + 44
                        && bpf_probe_read_user(ports, sizeof(ports), pkt + l3_off + 40) == 0
                        && (tf->sport == 0 || ports[0] == tf->sport)
                        && (tf->dport == 0 || ports[1] == tf->dport))
                        matched = 1;
                } else {
                    matched = 1;
                }
            }
        }
    }

    if (!matched) return 0;
    return sample_keep(st, tf->sample_rate);
}

static __always_inline void save_path(struct pt_regs *ctx) {
    struct path_key k;
    __builtin_memset(&k, 0, sizeof(k));
    k.leaf = PT_REGS_IP(ctx);

    __u64 ra = 0;
    __u64 sp = PT_REGS_SP(ctx);
    __u64 fp = PT_REGS_FP(ctx);
    if (sp != 0 && bpf_probe_read_user(&ra, sizeof(ra), (void *)sp) == 0 && ra != 0) {
        k.frame[0] = ra;
        k.nframes = 1;

        for (int i = 1; i < STACK_FRAMES; i++) {
            __u64 next_fp = 0, next_ra = 0;
            if (fp == 0)
                break;
            if (bpf_probe_read_user(&next_ra, sizeof(next_ra), (void *)(fp + 8)) != 0)
                break;
            if (bpf_probe_read_user(&next_fp, sizeof(next_fp), (void *)fp) != 0)
                break;
            if (next_ra == 0 || next_fp <= fp)
                break;
            k.frame[i] = next_ra;
            k.nframes = i + 1;
            fp = next_fp;
        }
    }

    __u64 init = 1, *val = bpf_map_lookup_elem(&paths, &k);
    if (val) (*val)++;
    else bpf_map_update_elem(&paths, &k, &init, BPF_ANY);
}

static __always_inline void record(struct pt_regs *ctx, struct thread_stage *st) {
    if (st->floor + st->depth >= MAX_DEPTH) {
        st->depth++;
        return;
    }
    st->depth++; // advance one level deeper inside the filter subtree

    const __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 0);
    __u64 init = 1, *val = bpf_map_lookup_elem(&counters, &key);
    if (val) (*val)++;
    else bpf_map_update_elem(&counters, &key, &init, BPF_ANY);

    __u64 t = bpf_ktime_get_ns();
    // Payload MUST remain <= 12 bytes under bpftime v0.9.0 (16 bytes deadlocks SIGINT)
    __u32 ev[3] = { key, (__u32)t, (__u32)(t >> 32) };
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
}

static __always_inline void emit_exit_raw(struct pt_regs *ctx) {
    __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 1);
    __u64 t = bpf_ktime_get_ns();
    __u32 ev[3] = { key, (__u32)t, (__u32)(t >> 32) };
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
}

static __always_inline void emit_exit(struct pt_regs *ctx, struct thread_stage *st) {
    if (st->floor + st->depth > MAX_DEPTH) {
        st->depth--;
        return;
    }
    st->depth--; // retreat one level
    emit_exit_raw(ctx);
}

static __always_inline void flush_stage(struct pt_regs *ctx,
                                        struct thread_stage *st) {
    __u32 od = st->open_depth;
    if (od > MAX_PRE_DEPTH) od = MAX_PRE_DEPTH;
    for (__u32 i = 0; i < MAX_PRE_DEPTH; i++) {
        if (i >= od) break;
        __u32 k = st->stack[i].key;
        __u32 ev[3] = { k, st->stack[i].ts_lo, st->stack[i].ts_hi };
        bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
        __u64 init = 1, *val = bpf_map_lookup_elem(&counters, &k);
        if (val) (*val)++;
        else bpf_map_update_elem(&counters, &k, &init, BPF_ANY);
    }
    st->floor     += od;
    st->open_depth = 0;
}

// --- Mode 1: Call graph probes (open-ancestor staging, zero save_path overhead) ---

SEC("uprobe")
int do_uprobe_match(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st) return 0;

    if (st->suppressed > 0 || !match(ctx, st)) {
        st->suppressed++;
        return 0;
    }

    if (st->depth == 0 && st->open_depth > 0)
        flush_stage(ctx, st);

    record(ctx, st);
    return 0;
}

SEC("uretprobe")
int do_uretprobe_match(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st) return 0;

    if (st->suppressed > 0) {
        st->suppressed--;
        return 0;
    }

    if (st->depth == 0) return 0;

    emit_exit(ctx, st);
    return 0;
}

SEC("uprobe")
int do_uprobe(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st || st->suppressed > 0) return 0;

    if (st->depth > 0) {
        record(ctx, st);
        return 0;
    }

    __u32 od = st->open_depth;
    if (st->pre_overflow == 0 && od < MAX_PRE_DEPTH) {
        __u64 t = bpf_ktime_get_ns();
        st->stack[od].key   = KEY_ENCODE(PT_REGS_IP(ctx), 0);
        st->stack[od].ts_lo = (__u32)t;
        st->stack[od].ts_hi = (__u32)(t >> 32);
        st->open_depth = od + 1;
    } else {
        st->pre_overflow++;
    }
    return 0;
}

SEC("uretprobe")
int do_uretprobe(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st || st->suppressed > 0) return 0;

    if (st->depth > 0) {
        emit_exit(ctx, st);
        return 0;
    }

    if (st->pre_overflow > 0) {
        st->pre_overflow--;
        return 0;
    }

    if (st->open_depth > 0) {
        st->open_depth--;
        return 0;
    }

    if (st->floor > 0) {
        st->floor--;
        emit_exit_raw(ctx);
    }
    return 0;
}

// --- Mode 2: Stack tracing probes (filtered subtree + frame-pointer walk, no idle staging) ---

SEC("uprobe")
int do_uprobe_match_stack(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st) return 0;

    if (st->suppressed > 0 || !match(ctx, st)) {
        st->suppressed++;
        return 0;
    }

    if (st->depth >= MAX_DEPTH) {
        st->depth++;
        return 0;
    }

    // Emit ENTER before frame walk so the timestamp excludes walk cost
    record(ctx, st);
    save_path(ctx);
    return 0;
}

SEC("uprobe")
int do_uprobe_stack(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st || st->suppressed > 0 || st->depth == 0) return 0;

    if (st->depth >= MAX_DEPTH) {
        st->depth++;
        return 0;
    }

    record(ctx, st);
    save_path(ctx);
    return 0;
}

SEC("uretprobe")
int do_uretprobe_stack(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &zkey);
    if (!st || st->suppressed > 0 || st->depth == 0) return 0;

    emit_exit(ctx, st);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
