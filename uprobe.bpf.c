#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "uprobe.h"

#define NORD_ETH_P_IP    0x0008
#define DATA_OFF_OFFSET  16
#define ETHERTYPE_OFFSET 12
#define PROTO_OFFSET     23
#define SADDR_OFFSET     26
#define DADDR_OFFSET     30
#define SPORT_OFFSET     34
#define DPORT_OFFSET     36

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct flow);
} target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} sthresh SEC(".maps");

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
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_DEPTH);
    __type(key, __u64);
    __type(value, __u32);
} depths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_DEPTH);
    __type(key, __u64);
    __type(value, struct thread_stage);
} staging_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct thread_stage);
} zero_stage SEC(".maps");

static __always_inline int match(struct pt_regs *ctx) {
    __u8 *mbuf = (__u8 *)PT_REGS_PARM1(ctx), *buf_addr, *pkt, proto;
    if (!mbuf) return 0;

    if (bpf_probe_read_user(&buf_addr, sizeof(buf_addr), mbuf) != 0) return 0;
    if (!buf_addr) return 0;

    __u16 data_off;
    if (bpf_probe_read_user(&data_off, sizeof(data_off), mbuf + DATA_OFF_OFFSET) != 0) return 0;
    pkt = buf_addr + data_off;

    __be16 ethertype, sport, dport;
    if (bpf_probe_read_user(&ethertype, sizeof(ethertype), pkt + ETHERTYPE_OFFSET) != 0) return 0;
    if (ethertype != NORD_ETH_P_IP) return 0;

    __u32 key = 0;
    struct flow *tf = bpf_map_lookup_elem(&target, &key);
    if (!tf) return 0;

    if (bpf_probe_read_user(&proto, sizeof(proto), pkt + PROTO_OFFSET) != 0) return 0;
    if (tf->proto != 0 && proto != tf->proto) return 0;

    __be32 saddr, daddr;
    if (bpf_probe_read_user(&saddr, sizeof(saddr), pkt + SADDR_OFFSET) != 0) return 0;
    if (tf->saddr != 0 && saddr != tf->saddr) return 0;

    if (bpf_probe_read_user(&daddr, sizeof(daddr), pkt + DADDR_OFFSET) != 0) return 0;
    if (tf->daddr != 0 && daddr != tf->daddr) return 0;

    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        if (bpf_probe_read_user(&sport, sizeof(sport), pkt + SPORT_OFFSET) != 0) return 0;
        if (tf->sport != 0 && sport != tf->sport) return 0;

        if (bpf_probe_read_user(&dport, sizeof(dport), pkt + DPORT_OFFSET) != 0) return 0;
        if (tf->dport != 0 && dport != tf->dport) return 0;
    } else if (tf->sport != 0 || tf->dport != 0) return 0;

    return 1;
}

static __always_inline void record(struct pt_regs *ctx, __u64 tid, __u32 *dp) {
    (void)tid;
    (*dp)++; // advance one level deeper, this also enables tracing for later uprobes

    const __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 0);
    __u64 init = 1, *val = bpf_map_lookup_elem(&counters, &key);
    if (val) (*val)++;
    else bpf_map_update_elem(&counters, &key, &init, BPF_ANY);

    __u64 t = bpf_ktime_get_ns();
    __u32 ev[3] = { key, (__u32)t, (__u32)(t >> 32) };
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
}

static __always_inline void emit_exit_raw(struct pt_regs *ctx) {
    __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 1);
    __u64 t = bpf_ktime_get_ns();
    __u32 ev[3] = { key, (__u32)t, (__u32)(t >> 32) };
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
}

static __always_inline void emit_exit(struct pt_regs *ctx, __u32 *dp) {
    (*dp)--; // retreat one level
    emit_exit_raw(ctx);
}

static __always_inline struct thread_stage *get_or_init_stage(__u64 tid) {
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &tid);
    if (st) return st;

    __u32 zkey = 0;
    struct thread_stage *z = bpf_map_lookup_elem(&zero_stage, &zkey);
    if (!z) return NULL;
    bpf_map_update_elem(&staging_map, &tid, z, BPF_NOEXIST);
    return bpf_map_lookup_elem(&staging_map, &tid);
}

static __always_inline void rewind_stage(struct thread_stage *st) {
    __u32 od = st->open_depth;
    if (od > MAX_PRE_DEPTH) od = MAX_PRE_DEPTH;
    for (__u32 i = 0; i < MAX_PRE_DEPTH; i++) {
        if (i >= od) break;
        st->events[i] = st->stack[i];
    }
    st->count = od;
}

static __always_inline void flush_stage(struct pt_regs *ctx,
                                        struct thread_stage *st, __u32 *dp) {
    __u32 cnt = st->count;
    if (cnt > MAX_STAGED) cnt = MAX_STAGED;
    for (__u32 i = 0; i < MAX_STAGED; i++) {
        if (i >= cnt) break;
        __u32 k = st->events[i].key;
        __u32 ev[3] = { k, st->events[i].ts_lo, st->events[i].ts_hi };
        bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
        if (!KEY_IS_EXIT(k)) {
            __u64 init = 1, *val = bpf_map_lookup_elem(&counters, &k);
            if (val) (*val)++;
            else bpf_map_update_elem(&counters, &k, &init, BPF_ANY);
        }
    }
    __u32 od = st->open_depth;
    __u32 save = od < MAX_PRE_DEPTH ? od : MAX_PRE_DEPTH;
    for (__u32 i = 0; i < MAX_PRE_DEPTH; i++) {
        if (i < save)
            st->ancestors[i] = st->stack[i].key;
        st->idle_exited[i] = 0;
    }
    st->anc_depth   = save;
    st->exited_mask = 0;
    if (*dp + od <= MAX_DEPTH) *dp += od;
    else *dp = MAX_DEPTH;
    st->count      = 0;
    st->open_depth = 0;
    st->child_mask = 0;
}

SEC("uprobe")
int do_uprobe_match(struct pt_regs *ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 *dp = bpf_map_lookup_elem(&depths, &tid);
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &tid);

    int keep = match(ctx);
    if (keep) {
        const __u32 zkey = 0;
        const __u64 *sth = bpf_map_lookup_elem(&sthresh, &zkey);
        if (sth && *sth != 0 && bpf_get_prandom_u32() >= *sth)
            keep = 0;
    }

    if (!keep) {
        if (!st) st = get_or_init_stage(tid);
        if (st) {
            if ((!dp || *dp == 0) && st->count > 0)
                rewind_stage(st);
            st->suppressed++;
        }
        return 0;
    }

    if (!dp) {
        __u32 init = 0;
        bpf_map_update_elem(&depths, &tid, &init, BPF_NOEXIST);
        dp = bpf_map_lookup_elem(&depths, &tid);
        if (!dp) return 0;
    }

    if (*dp == 0 && st && st->count > 0)
        flush_stage(ctx, st, dp);

    if (*dp >= MAX_DEPTH) return 0;

    record(ctx, tid, dp);
    return 0;
}

SEC("uretprobe")
int do_uretprobe_match(struct pt_regs *ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &tid);
    if (st && st->suppressed > 0) {
        st->suppressed--;
        return 0;
    }

    __u32 *dp = bpf_map_lookup_elem(&depths, &tid);
    if (!dp || *dp == 0) return 0;

    emit_exit(ctx, dp);
    return 0;
}

SEC("uprobe")
int do_uprobe(struct pt_regs *ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 *dp = bpf_map_lookup_elem(&depths, &tid);
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &tid);
    if (st && st->suppressed > 0) return 0;

    __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 0);

    if (dp && *dp > 0) {
        __u32 d = *dp;
        if (st && d < st->anc_depth && d < MAX_PRE_DEPTH
            && (st->exited_mask & (1U << d)) && st->ancestors[d] == key) {
            // Re-entered an exited flushed ancestor under a long-lived loop wrapper
            st->floor      += d;
            st->anc_depth   = 0;
            st->exited_mask = 0;
            st->count       = 0;
            st->open_depth  = 0;
            st->child_mask  = 0;
            *dp             = 0;
        } else {
            if (d >= MAX_DEPTH) return 0;
            record(ctx, tid, dp);
            return 0;
        }
    }

    if (!st) {
        st = get_or_init_stage(tid);
        if (!st) return 0;
    }

    __u32 od = st->open_depth;
    if (od < MAX_PRE_DEPTH && st->idle_exited[od] == key) {
        rewind_stage(st);
        st->idle_exited[od] = 0;
    } else {
        if (od < MAX_PRE_DEPTH)
            st->idle_exited[od] = 0;
        if (st->count >= MAX_STAGED)
            rewind_stage(st);
    }

    __u64 t = bpf_ktime_get_ns();
    struct staged_event sev = {
        .key   = key,
        .ts_lo = (__u32)t,
        .ts_hi = (__u32)(t >> 32),
    };

    if (od > 0 && (od - 1) < MAX_PRE_DEPTH)
        st->child_mask |= (1U << (od - 1));
    if (od < MAX_PRE_DEPTH) {
        st->stack[od] = sev;
        st->child_mask &= ~(1U << od);
    }
    st->open_depth = od + 1;

    __u32 idx = st->count;
    if (idx < MAX_STAGED) {
        st->events[idx] = sev;
        st->count = idx + 1;
    }
    return 0;
}

SEC("uretprobe")
int do_uretprobe(struct pt_regs *ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 *dp = bpf_map_lookup_elem(&depths, &tid);
    struct thread_stage *st = bpf_map_lookup_elem(&staging_map, &tid);
    if (st && st->suppressed > 0) return 0;

    if (dp && *dp > 0) {
        emit_exit(ctx, dp);
        if (st) {
            __u32 d = *dp;
            if (d == 0) {
                st->anc_depth   = 0;
                st->exited_mask = 0;
            } else if (d < st->anc_depth && d < MAX_PRE_DEPTH) {
                st->exited_mask |= (1U << d);
            }
        }
        return 0;
    }

    if (!st) return 0;
    if (st->open_depth == 0) {
        if (st->floor > 0) {
            st->floor--;
            emit_exit_raw(ctx);
        }
        return 0;
    }

    __u32 od = --st->open_depth;
    if (od < MAX_PRE_DEPTH) {
        if (st->child_mask & (1U << od))
            st->idle_exited[od] = KEY_ENCODE(PT_REGS_IP(ctx), 0);
        else
            st->idle_exited[od] = 0;
        st->child_mask &= ~(1U << od);
    }
    if (od == 0) {
        st->count = 0;
        return 0;
    }

    __u32 idx = st->count;
    if (idx < MAX_STAGED) {
        __u64 t = bpf_ktime_get_ns();
        st->events[idx].key   = KEY_ENCODE(PT_REGS_IP(ctx), 1);
        st->events[idx].ts_lo = (__u32)t;
        st->events[idx].ts_hi = (__u32)(t >> 32);
        st->count = idx + 1;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
