#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "uprobe.h"

// Little-endian network byte order for ETH_P_IP (0x0800)
#define NORD_ETH_P_IP    0x0008
#define ETHERTYPE_OFFSET 12
#define IP_VER_OFFSET    14
#define PROTO_OFFSET     23
#define SADDR_OFFSET     26
#define DADDR_OFFSET     30
#define SPORT_OFFSET     34
#define DPORT_OFFSET     36

// Prefix of DPDK struct rte_mbuf up to data_len (offset 40)
struct mbuf_hdr {
    __u8  *buf_addr;
    __u64  pad0;
    __u16  data_off;
    __u8   pad1[22];
    __u16  data_len;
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
    __uint(max_entries, 32); // resized by userspace to libbpf_num_possible_cpus()
    __type(key, __u32);
    __type(value, __u32);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 1024);
    __type(key, struct path_key);
    __type(value, __u64);
} paths SEC(".maps");

/*
 * Per-worker tracing state (depth, staging stack, suppression, sample counter).
 *
 * We use a 1-entry BPF_MAP_TYPE_PERCPU_ARRAY (key 0) without a thread ID because
 * DPDK pins each lcore 1:1 to a dedicated CPU core (one worker thread per lcore).
 * Per-CPU array indexing is therefore race-free and avoids per-event hash lookups
 * and inter-process lock contention.
 *
 * If DPDK is ever run without lcore-to-CPU pinning (threads migrating across CPUs
 * or multiple traced threads sharing one CPU), switch to the tid-keyed hash map:
 *   1. Comment out the PERCPU_ARRAY staging_map and per-CPU get_stage() below.
 *   2. Uncomment the HASH staging_map, zero_stage, and tid-keyed get_stage() block.
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct thread_stage);
} staging_map SEC(".maps");

static __always_inline struct thread_stage *get_stage(int create) {
    (void)create;
    __u32 zkey = 0;
    return bpf_map_lookup_elem(&staging_map, &zkey);
}

/* --- Alternative tid-keyed staging_map (for unpinned threads) ---
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_DEPTH);
    __type(key, __u64);
    __type(value, struct thread_stage);
} staging_map SEC(".maps");

// Zero-initialized template to avoid placing struct thread_stage on the 512 B BPF stack.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct thread_stage);
} zero_stage SEC(".maps");

static __always_inline struct thread_stage *get_stage(int create) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &tid);
    if (st || !create) return st;

    __u32 zkey = 0;
    struct thread_stage *z = bpf_map_lookup_elem(&zero_stage, &zkey);
    if (!z) return NULL;
    bpf_map_update_elem(&staging_map, &tid, z, BPF_NOEXIST);
    return bpf_map_lookup_elem(&staging_map, &tid);
}
*/

static __always_inline int sample_keep(struct thread_stage *st, __u32 sr) {
    if (sr == 0) return 1;
    if (++st->sample_cnt < sr) return 0;
    st->sample_cnt = 0;
    return 1;
}

// Simple Ethernet + IPv4 + TCP/UDP packet filter on PT_REGS_PARM1 (struct rte_mbuf *)
static __always_inline int match(struct pt_regs *ctx, const struct flow *tf,
                                 struct thread_stage *st) {
    __u8 *mbuf = (__u8 *)PT_REGS_PARM1(ctx);
    if (!mbuf) return 0;

    if (!tf->has_filter)
        return sample_keep(st, tf->sample_rate);

    struct mbuf_hdr mh;
    if (bpf_probe_read_user(&mh, sizeof(mh), mbuf) != 0 || !mh.buf_addr)
        return 0;
    if (mh.data_len < 34) return 0; // Ethernet (14) + IPv4 (20)

    __u8 *pkt = mh.buf_addr + mh.data_off;

    __be16 ethertype;
    if (bpf_probe_read_user(&ethertype, sizeof(ethertype), pkt + ETHERTYPE_OFFSET) != 0)
        return 0;
    if (ethertype != NORD_ETH_P_IP) return 0;

    __u8 ver_ihl;
    if (bpf_probe_read_user(&ver_ihl, sizeof(ver_ihl), pkt + IP_VER_OFFSET) != 0)
        return 0;
    if ((ver_ihl >> 4) != 4) return 0;

    __u8 proto;
    if (bpf_probe_read_user(&proto, sizeof(proto), pkt + PROTO_OFFSET) != 0)
        return 0;
    if (tf->proto != 0 && proto != tf->proto) return 0;

    __be32 saddr, daddr;
    if (bpf_probe_read_user(&saddr, sizeof(saddr), pkt + SADDR_OFFSET) != 0)
        return 0;
    if (tf->saddr != 0 && saddr != tf->saddr) return 0;

    if (bpf_probe_read_user(&daddr, sizeof(daddr), pkt + DADDR_OFFSET) != 0)
        return 0;
    if (tf->daddr != 0 && daddr != tf->daddr) return 0;

    if (tf->sport != 0 || tf->dport != 0) {
        if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return 0;
        if (mh.data_len < 38) return 0; // + TCP/UDP ports (4)

        __be16 sport, dport;
        if (bpf_probe_read_user(&sport, sizeof(sport), pkt + SPORT_OFFSET) != 0)
            return 0;
        if (tf->sport != 0 && sport != tf->sport) return 0;

        if (bpf_probe_read_user(&dport, sizeof(dport), pkt + DPORT_OFFSET) != 0)
            return 0;
        if (tf->dport != 0 && dport != tf->dport) return 0;
    }

    return sample_keep(st, tf->sample_rate);
}

static __always_inline void inc_counter(__u32 key) {
    __u64 init = 1, *val = bpf_map_lookup_elem(&counters, &key);
    if (val) (*val)++;
    else bpf_map_update_elem(&counters, &key, &init, BPF_ANY);
}

// Payload MUST remain <= 12 bytes under bpftime v0.9.0 (16 bytes deadlocks SIGINT)
static __always_inline void emit_event(struct pt_regs *ctx, __u32 key, __u64 ts) {
    __u32 ev[3] = { key, (__u32)ts, (__u32)(ts >> 32) };
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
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
            if (fp == 0) break;
            if (bpf_probe_read_user(&next_ra, sizeof(next_ra), (void *)(fp + 8)) != 0) break;
            if (bpf_probe_read_user(&next_fp, sizeof(next_fp), (void *)fp) != 0) break;
            if (next_ra == 0 || next_fp <= fp) break;
            k.frame[i] = next_ra;
            k.nframes = i + 1;
            fp = next_fp;
        }
    }

    __u64 init = 1, *val = bpf_map_lookup_elem(&paths, &k);
    if (val) (*val)++;
    else bpf_map_update_elem(&paths, &k, &init, BPF_ANY);
}

static __always_inline void record_entry(struct pt_regs *ctx,
                                         struct thread_stage *st,
                                         __u8 feat) {
    if (st->floor + st->depth >= MAX_DEPTH) {
        st->depth++;
        return;
    }
    st->depth++;

    const __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 0);
    if (feat & FEAT_COUNTS)
        inc_counter(key);
    // Emit ENTER before save_path() so the timestamp excludes frame-walk cost
    if (feat & FEAT_CALLGRAPH)
        emit_event(ctx, key, bpf_ktime_get_ns());
    if (feat & FEAT_STACK)
        save_path(ctx);
}

static __always_inline void record_exit(struct pt_regs *ctx,
                                        struct thread_stage *st,
                                        __u8 feat) {
    if (st->floor + st->depth > MAX_DEPTH) {
        st->depth--;
        return;
    }
    st->depth--;
    if (feat & FEAT_CALLGRAPH)
        emit_event(ctx, KEY_ENCODE(PT_REGS_IP(ctx), 1), bpf_ktime_get_ns());
}

static __always_inline void flush_stage(struct pt_regs *ctx,
                                        struct thread_stage *st,
                                        __u8 feat) {
    __u32 od = st->open_depth;
    if (od > MAX_PRE_DEPTH) od = MAX_PRE_DEPTH;
    for (__u32 i = 0; i < MAX_PRE_DEPTH; i++) {
        if (i >= od) break;
        __u32 k = st->stack[i].key;
        __u32 ev[3] = { k, st->stack[i].ts_lo, st->stack[i].ts_hi };
        bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
        if (feat & FEAT_COUNTS)
            inc_counter(k);
    }
    st->floor     += od;
    st->open_depth = 0;
}

SEC("uprobe")
int do_uprobe_match(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct flow *tf = bpf_map_lookup_elem(&target, &zkey);
    struct thread_stage *st = get_stage(1); // per-CPU array (see tid alternative above)
    if (!tf || !st) return 0;

    if (st->suppressed > 0 || !match(ctx, tf, st)) {
        st->suppressed++;
        return 0;
    }

    if ((tf->features & FEAT_CALLGRAPH) && st->depth == 0 && st->open_depth > 0)
        flush_stage(ctx, st, tf->features);

    record_entry(ctx, st, tf->features);
    return 0;
}

SEC("uretprobe")
int do_uretprobe_match(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct flow *tf = bpf_map_lookup_elem(&target, &zkey);
    struct thread_stage *st = get_stage(0); // per-CPU array (see tid alternative above)
    if (!tf || !st) return 0;

    if (st->suppressed > 0) {
        st->suppressed--;
        return 0;
    }
    if (st->depth == 0) return 0;

    record_exit(ctx, st, tf->features);
    return 0;
}

SEC("uprobe")
int do_uprobe(struct pt_regs *ctx) {
    __u32 zkey = 0;
    struct flow *tf = bpf_map_lookup_elem(&target, &zkey);
    struct thread_stage *st = get_stage(1); // per-CPU array (see tid alternative above)
    if (!tf || !st || st->suppressed > 0) return 0;

    if (st->depth > 0) {
        record_entry(ctx, st, tf->features);
        return 0;
    }
    if (!(tf->features & FEAT_CALLGRAPH)) return 0;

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
    struct flow *tf = bpf_map_lookup_elem(&target, &zkey);
    struct thread_stage *st = get_stage(0); // per-CPU array (see tid alternative above)
    if (!tf || !st || st->suppressed > 0) return 0;

    if (st->depth > 0) {
        record_exit(ctx, st, tf->features);
        return 0;
    }
    if (!(tf->features & FEAT_CALLGRAPH)) return 0;

    if (st->pre_overflow > 0) {
        st->pre_overflow--;
    } else if (st->open_depth > 0) {
        st->open_depth--;
    } else if (st->floor > 0) {
        st->floor--;
        emit_event(ctx, KEY_ENCODE(PT_REGS_IP(ctx), 1), bpf_ktime_get_ns());
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
