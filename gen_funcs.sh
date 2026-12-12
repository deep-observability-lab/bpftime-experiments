#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Statically generate funcs.conf from an unstripped debug DPDK binary (dpdk-testpmd).
# Uses readelf (PT_LOAD + .symtab), pyelftools (DWARF .debug_aranges/.debug_info),
# and targeted per-CU objdump -d call-graph reachability.

set -euo pipefail

BINARY="/usr/local/bin/dpdk-testpmd"
OUTPUT="funcs.conf"
MAX_OFFSETS=64
PMD="net_tap"
FWD_MODE="io"
EXTRA_SEEDS=""
MAX_DEPTH=3

usage() {
    cat >&2 <<EOF
usage: $0 [-b <binary>] [-o <output>] [-n <max_offsets>] [-p <pmd>] [-f <fwd_mode>] [-s <seed1,seed2,...>] [-d <max_depth>] [binary]

Options:
  -b <binary>       Target ELF binary (default: /usr/local/bin/dpdk-testpmd)
  -o <output>       Output funcs.conf path (default: funcs.conf)
  -n <max_offsets>  Maximum total offsets to emit (default: 64, matching FUNC in uprobe.h)
  -p <pmd>          Target PMD hint for indirect RX/TX burst discovery (default: net_tap)
  -f <fwd_mode>     testpmd forwarding mode or entry function (default: io -> pkt_burst_io_forward)
  -s <seeds>        Comma-separated extra seed function names to trace
  -d <max_depth>    Max static call-graph BFS depth from seeds (default: 3)
  -h                Show this help message
EOF
}

while getopts ":b:o:n:p:f:s:d:h" opt; do
    case "$opt" in
        b) BINARY="$OPTARG" ;;
        o) OUTPUT="$OPTARG" ;;
        n) MAX_OFFSETS="$OPTARG" ;;
        p) PMD="$OPTARG" ;;
        f) FWD_MODE="$OPTARG" ;;
        s) EXTRA_SEEDS="$OPTARG" ;;
        d) MAX_DEPTH="$OPTARG" ;;
        h) usage; exit 0 ;;
        :) echo "error: option -$OPTARG requires an argument" >&2; usage; exit 1 ;;
        ?) echo "error: unknown option -$OPTARG" >&2; usage; exit 1 ;;
    esac
done
shift $((OPTIND - 1))

if [ $# -gt 1 ]; then
    echo "error: too many positional arguments" >&2
    usage
    exit 1
elif [ $# -eq 1 ]; then
    BINARY="$1"
fi

if [ ! -f "$BINARY" ] || [ ! -r "$BINARY" ]; then
    echo "error: cannot read binary '$BINARY'" >&2
    exit 1
fi

if ! [[ "$MAX_OFFSETS" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: -n <max_offsets> must be a positive integer (got '$MAX_OFFSETS')" >&2
    exit 1
fi

if ! [[ "$MAX_DEPTH" =~ ^[0-9]+$ ]]; then
    echo "error: -d <max_depth> must be a non-negative integer (got '$MAX_DEPTH')" >&2
    exit 1
fi

for tool in readelf objdump python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found in PATH" >&2
        exit 1
    fi
done

if ! python3 -c "import elftools" 2>/dev/null; then
    echo "error: python3-pyelftools is required (install via: sudo apt-get install python3-pyelftools)" >&2
    exit 1
fi

exec python3 - "$BINARY" "$OUTPUT" "$MAX_OFFSETS" "$PMD" "$FWD_MODE" "$EXTRA_SEEDS" "$MAX_DEPTH" <<'PYEOF'
import os
import re
import subprocess
import sys
from collections import deque
from elftools.elf.elffile import ELFFile

binary, out_path, max_off_s, pmd_arg, fwd_arg, extra_seeds_s, max_depth_s = sys.argv[1:8]
max_offsets = int(max_off_s)
max_depth = int(max_depth_s)

# Map short testpmd forwarding mode names to their forwarding entry functions
FWD_MODE_MAP = {
    "io":      "pkt_burst_io_forward",
    "mac":     "pkt_burst_mac_forward",
    "macswap": "pkt_burst_macswap_forward",
    "csum":    "pkt_burst_checksum_forward",
    "rxonly":  "pkt_burst_receive",
    "txonly":  "pkt_burst_transmit",
    "icmpecho":"reply_to_icmp_echo_rqsts",
}
fwd_func = FWD_MODE_MAP.get(fwd_arg, fwd_arg)

# Strip optional "net_" prefix from PMD hint (e.g., net_tap -> tap)
pmd_norm = pmd_arg[4:] if pmd_arg.startswith("net_") else pmd_arg

# Cold error/logging/sanitizer helpers to skip during static call-graph expansion
SKIP_NAMES = {
    "__stack_chk_fail", "__assert_fail", "abort", "exit", "rte_exit",
    "rte_panic", "__rte_panic", "rte_log", "rte_vlog", "rte_log_can_log",
    "rte_strerror", "rte_dump_stack", "printf", "fprintf", "snprintf",
    "vsnprintf", "puts", "perror", "strerror", "malloc", "calloc", "free",
    "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp", "strncmp",
    "rte_eth_trace_rx_burst", "rte_eth_trace_tx_burst",
    "rte_gso_segment", "rte_pktmbuf_copy",
}
SKIP_PREFIXES = (
    "__asan_", "__ubsan_", "__tsan_", "__rte_trace_", "rte_trace_",
    "rte_log_", "rte_telemetry_",
)

# ---------------------------------------------------------------------------
# 1. Parse executable PT_LOAD segments via readelf -lW (VirtAddr -> File Offset)
# ---------------------------------------------------------------------------
def load_exec_segments(bin_path):
    out = subprocess.check_output(["readelf", "-lW", bin_path], text=True)
    segs = []
    # Example: LOAD 0x1b7000 0x00000000001b7000 0x00000000001b7000 0x32b6141 0x32b6141 R E 0x1000
    pat = re.compile(
        r"^\s*LOAD\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+"
        r"0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+([RWE ]+?)\s+0x[0-9a-fA-F]+\s*$"
    )
    for ln in out.splitlines():
        m = pat.match(ln)
        if not m:
            continue
        off = int(m.group(1), 16)
        vaddr = int(m.group(2), 16)
        filesz = int(m.group(3), 16)
        flags = m.group(5)
        if "E" in flags:
            segs.append((vaddr, vaddr + filesz, vaddr - off))
    if not segs:
        sys.exit(f"error: no executable PT_LOAD segment found in {bin_path}")
    return segs

def vaddr_to_file_off(vaddr, segs):
    for lo, hi, delta in segs:
        if lo <= vaddr < hi:
            return vaddr - delta
    return None

# ---------------------------------------------------------------------------
# 2. Parse FUNC symbols via readelf -Ws --wide
# ---------------------------------------------------------------------------
def load_func_symbols(bin_path, exec_segs):
    out = subprocess.check_output(["readelf", "-Ws", "--wide", bin_path], text=True)
    sym_by_addr = {}    # vaddr -> (name, size, bind)
    addrs_by_name = {}  # name -> list of vaddr

    # Num: Value Size Type Bind Vis Ndx Name
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        if parts[3] != "FUNC":
            continue
        ndx = parts[6]
        if ndx == "UND" or ndx == "ABS":
            continue
        try:
            vaddr = int(parts[1], 16)
            size = int(parts[2], 0)
        except ValueError:
            continue
        if vaddr == 0 or size == 0:
            continue
        if vaddr_to_file_off(vaddr, exec_segs) is None:
            continue
        bind = parts[4]
        name = parts[7].split("@")[0]
        if not name:
            continue
        # Prefer GLOBAL/WEAK over LOCAL when aliases share the exact address
        prev = sym_by_addr.get(vaddr)
        if prev is None or (prev[2] == "LOCAL" and bind != "LOCAL"):
            sym_by_addr[vaddr] = (name, size, bind)

    for vaddr, (name, size, bind) in sym_by_addr.items():
        addrs_by_name.setdefault(name, []).append(vaddr)
    for name in addrs_by_name:
        addrs_by_name[name].sort()
    return sym_by_addr, addrs_by_name

# ---------------------------------------------------------------------------
# 3. DWARF helpers (lazy per-CU parsing via .debug_aranges)
# ---------------------------------------------------------------------------
class DwarfIndex:
    def __init__(self, fobj):
        self.ef = ELFFile(fobj)
        if not self.ef.has_dwarf_info():
            sys.exit(f"error: {binary} has no DWARF debug info (.debug_info required)")
        self.di = self.ef.get_dwarf_info()
        self.aranges = self.di.get_aranges()
        self.cu_cache = {}       # cu_off -> CUInfo dict
        self.cu_header_meta = {} # cu_off -> (cu_name, low_pc, high_pc)

    def _decode_str(self, val):
        if isinstance(val, bytes):
            return val.decode("utf-8", errors="replace")
        return str(val)

    def cu_offset_for_addr(self, vaddr):
        if self.aranges is None:
            return None
        return self.aranges.cu_offset_at_addr(vaddr)

    def _is_rte_mbuf_ptr(self, param_die):
        """Return True iff formal parameter has type (const) struct rte_mbuf * (single indirection)."""
        if "DW_AT_type" not in param_die.attributes:
            return False
        td = param_die.get_DIE_from_attribute("DW_AT_type")
        # Peel outer qualifiers on the pointer itself (e.g. struct rte_mbuf * const)
        seen = set()
        while td.tag in ("DW_TAG_const_type", "DW_TAG_volatile_type",
                         "DW_TAG_restrict_type", "DW_TAG_typedef"):
            if td.offset in seen or "DW_AT_type" not in td.attributes:
                return False
            seen.add(td.offset)
            td = td.get_DIE_from_attribute("DW_AT_type")
        if td.tag != "DW_TAG_pointer_type":
            return False
        if "DW_AT_type" not in td.attributes:
            return False
        td = td.get_DIE_from_attribute("DW_AT_type")
        # Peel inner qualifiers (const/volatile/typedef) — reject second DW_TAG_pointer_type (mbuf **)
        while td.tag in ("DW_TAG_const_type", "DW_TAG_volatile_type",
                         "DW_TAG_restrict_type", "DW_TAG_typedef"):
            if td.offset in seen or "DW_AT_type" not in td.attributes:
                return False
            seen.add(td.offset)
            td = td.get_DIE_from_attribute("DW_AT_type")
        if td.tag != "DW_TAG_structure_type":
            return False
        nm = td.attributes.get("DW_AT_name")
        return nm is not None and self._decode_str(nm.value) == "rte_mbuf"

    def get_cu_info(self, cu_off):
        if cu_off is None:
            return None
        if cu_off in self.cu_cache:
            return self.cu_cache[cu_off]
        cu = self.di.get_CU_at(cu_off)
        top = cu.get_top_DIE()
        cu_name = self._decode_str(top.attributes["DW_AT_name"].value) if "DW_AT_name" in top.attributes else ""
        low_pc = top.attributes["DW_AT_low_pc"].value if "DW_AT_low_pc" in top.attributes else None
        high_pc = None
        if low_pc is not None and "DW_AT_high_pc" in top.attributes:
            hp = top.attributes["DW_AT_high_pc"]
            high_pc = low_pc + hp.value if hp.form != "DW_FORM_addr" else hp.value

        subprogs = {}  # low_pc -> {"name": str, "mbuf_first": bool}
        for die in top.iter_children():
            if die.tag != "DW_TAG_subprogram":
                continue
            if "DW_AT_low_pc" not in die.attributes:
                continue
            sp_addr = die.attributes["DW_AT_low_pc"].value
            sp_name = self._decode_str(die.attributes["DW_AT_name"].value) if "DW_AT_name" in die.attributes else ""
            mbuf_first = False
            for ch in die.iter_children():
                if ch.tag == "DW_TAG_formal_parameter":
                    mbuf_first = self._is_rte_mbuf_ptr(ch)
                    break
            subprogs[sp_addr] = {"name": sp_name, "mbuf_first": mbuf_first}

        info = {
            "cu_off": cu_off,
            "cu_name": cu_name,
            "low_pc": low_pc,
            "high_pc": high_pc,
            "subprogs": subprogs,
        }
        self.cu_cache[cu_off] = info
        return info

    def is_mbuf_first_arg(self, vaddr):
        cu_off = self.cu_offset_for_addr(vaddr)
        info = self.get_cu_info(cu_off)
        if not info:
            return False
        sp = info["subprogs"].get(vaddr)
        return bool(sp and sp["mbuf_first"])

    def cu_name_for_addr(self, vaddr):
        cu_off = self.cu_offset_for_addr(vaddr)
        info = self.get_cu_info(cu_off)
        return info["cu_name"] if info else ""

    def find_pmd_burst_funcs(self, pmd_hint, sym_by_addr):
        """Find PMD RX/TX burst functions whose CU path matches drivers/net/<pmd_hint>."""
        matches = []
        # Fast pre-filter by symbol name pattern before touching DWARF
        rx_tx_pat = re.compile(r"(rx|tx).*burst", re.IGNORECASE)
        pmd_dir_pat = re.compile(r"(^|/)drivers/net/[^/]*%s[^/]*/" % re.escape(pmd_hint), re.IGNORECASE)
        for vaddr, (name, size, bind) in sym_by_addr.items():
            if not rx_tx_pat.search(name):
                continue
            if name.startswith("rte_eth_") or "trace" in name or "callback" in name:
                continue
            cu_name = self.cu_name_for_addr(vaddr)
            if pmd_dir_pat.search(cu_name):
                matches.append((vaddr, name, cu_name))
        # Prefer plain pmd_rx_burst / pmd_tx_burst (non-vector/non-alt) first
        matches.sort(key=lambda x: (len(x[1]), x[1], x[0]))
        return matches

# ---------------------------------------------------------------------------
# 4. Targeted per-CU objdump -d call-graph extraction
# ---------------------------------------------------------------------------
class CallGraphCache:
    def __init__(self, bin_path, sym_by_addr, dwarf):
        self.bin_path = bin_path
        self.sym_by_addr = sym_by_addr
        self.dwarf = dwarf
        self.disasm_cus = set()   # cu_off already disassembled
        self.callees = {}         # func_vaddr -> list of callee_vaddr (in disassembly order)

    def _disasm_range(self, lo, hi):
        out = subprocess.check_output(
            ["objdump", "-d", "--no-show-raw-insn",
             f"--start-address={hex(lo)}", f"--stop-address={hex(hi)}",
             self.bin_path],
            text=True, stderr=subprocess.DEVNULL
        )
        hdr_re = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:")
        # Direct call/jmp target: "call   2c672a9 <rte_pktmbuf_alloc>" (excludes indirect "call *%rax")
        br_re = re.compile(r"^\s*[0-9a-fA-F]+:\s+(?:callq?|jmpq?)\s+([0-9a-fA-F]+)\s+<([^+>]+)>")
        cur_func = None
        for ln in out.splitlines():
            mh = hdr_re.match(ln)
            if mh:
                addr = int(mh.group(1), 16)
                cur_func = addr if addr in self.sym_by_addr else None
                if cur_func is not None and cur_func not in self.callees:
                    self.callees[cur_func] = []
                continue
            if cur_func is None:
                continue
            mb = br_re.match(ln)
            if mb:
                tgt = int(mb.group(1), 16)
                if tgt != cur_func and tgt in self.sym_by_addr:
                    if tgt not in self.callees[cur_func]:
                        self.callees[cur_func].append(tgt)

    def get_callees(self, vaddr):
        if vaddr in self.callees:
            return self.callees[vaddr]
        cu_off = self.dwarf.cu_offset_for_addr(vaddr)
        info = self.dwarf.get_cu_info(cu_off)
        if info and info["low_pc"] is not None and info["high_pc"] is not None:
            if cu_off not in self.disasm_cus:
                self.disasm_cus.add(cu_off)
                self._disasm_range(info["low_pc"], info["high_pc"])
        if vaddr not in self.callees:
            # Fallback: disassemble single function range
            _, size, _ = self.sym_by_addr[vaddr]
            self._disasm_range(vaddr, vaddr + size)
        return self.callees.get(vaddr, [])

# ---------------------------------------------------------------------------
# 5. Main pipeline
# ---------------------------------------------------------------------------
exec_segs = load_exec_segments(binary)
sym_by_addr, addrs_by_name = load_func_symbols(binary, exec_segs)

with open(binary, "rb") as fobj:
    dwarf = DwarfIndex(fobj)
    cg = CallGraphCache(binary, sym_by_addr, dwarf)

    def resolve_seed_addrs(name, prefer_cu_substr=None):
        addrs = addrs_by_name.get(name, [])
        if len(addrs) <= 1 or not prefer_cu_substr:
            return addrs
        filtered = [a for a in addrs if prefer_cu_substr in dwarf.cu_name_for_addr(a)]
        return filtered if filtered else addrs[:1]

    # Discover PMD RX/TX burst functions for indirect dispatch bridge
    pmd_funcs = dwarf.find_pmd_burst_funcs(pmd_norm, sym_by_addr)
    if not pmd_funcs:
        print(f"warning: no PMD rx/tx burst functions matched -p '{pmd_arg}'", file=sys.stderr)

    # Mandatory filter anchor
    anchor_addrs = resolve_seed_addrs("rte_net_get_ptype")
    if not anchor_addrs:
        sys.exit(f"error: default filter anchor 'rte_net_get_ptype' not found in {binary}")
    anchor_addr = anchor_addrs[0]

    # Build prioritized seed lists:
    #   Tier 1: filter anchor + active forwarding engine + PMD RX/TX burst + user -s seeds
    #   Tier 2: EAL worker thread loop + testpmd forwarding startup/flush helpers
    tier1_seeds = [(anchor_addr, 0)]
    for sname, cu_hint in [
        ("start_pkt_forward_on_core", "test-pmd"),
        ("run_pkt_fwd_on_lcore", "test-pmd"),
        (fwd_func, "test-pmd"),
    ]:
        for a in resolve_seed_addrs(sname, cu_hint):
            tier1_seeds.append((a, 0))

    # Add up to 2 primary PMD burst functions (1 RX + 1 TX) to Tier 1
    rx_added = tx_added = 0
    for vaddr, name, cu_name in pmd_funcs:
        low = name.lower()
        if "rx" in low and not rx_added:
            tier1_seeds.append((vaddr, 0))
            rx_added = 1
        elif "tx" in low and not tx_added:
            tier1_seeds.append((vaddr, 0))
            tx_added = 1
        if rx_added and tx_added:
            break

    if extra_seeds_s:
        for raw in extra_seeds_s.split(","):
            sname = raw.strip()
            if not sname:
                continue
            saddrs = resolve_seed_addrs(sname)
            if not saddrs:
                print(f"warning: seed function '{sname}' not found in {binary}", file=sys.stderr)
            for a in saddrs:
                tier1_seeds.append((a, 0))

    tier2_seeds = []
    for sname, cu_hint in [
        ("eal_worker_thread_create", "eal"),
        ("eal_thread_loop", "eal"),
        ("eal_thread_wait_command", "eal"),
        ("eal_thread_ack_command", "eal"),
        ("start_packet_forwarding", "test-pmd"),
        ("launch_packet_forwarding", "test-pmd"),
        ("flush_fwd_rx_queues", "test-pmd"),
        ("rte_pktmbuf_free_bulk", "mbuf"),
        ("__rte_pktmbuf_free_seg_via_array", "mbuf"),
    ]:
        for a in resolve_seed_addrs(sname, cu_hint):
            tier2_seeds.append((a, 0))

    # BFS reachability traversal: vaddr -> (tier, dist, order_idx)
    visited = {}
    order_seq = 0

    def bfs_expand(seeds, tier, depth_limit):
        global order_seq
        q = deque()
        for a, d in seeds:
            if a not in visited:
                visited[a] = (tier, d, order_seq)
                order_seq += 1
                q.append((a, d))
        while q:
            cur, d = q.popleft()
            if d >= depth_limit:
                continue
            for tgt in cg.get_callees(cur):
                tname = sym_by_addr[tgt][0]
                if tname in SKIP_NAMES or any(tname.startswith(p) for p in SKIP_PREFIXES):
                    continue
                if tgt not in visited:
                    visited[tgt] = (tier, d + 1, order_seq)
                    order_seq += 1
                    q.append((tgt, d + 1))

    # Expand Tier 1 up to max_depth, and Tier 2 shallowly (depth 1) so hot-path wins budget
    bfs_expand(tier1_seeds, tier=1, depth_limit=max_depth)
    bfs_expand(tier2_seeds, tier=2, depth_limit=1)

    # Classify each reachable address via DWARF and convert vaddr -> file offset
    records = []  # (vaddr, file_off, name, is_mbuf, tier, dist, order_seq)
    for vaddr, (tier, dist, seq) in visited.items():
        file_off = vaddr_to_file_off(vaddr, exec_segs)
        if file_off is None or file_off == 0:
            continue
        name = sym_by_addr[vaddr][0]
        is_mbuf = dwarf.is_mbuf_first_arg(vaddr)
        records.append((vaddr, file_off, name, is_mbuf, tier, dist, seq))

    # Selection priority under the max_offsets cap:
    #   1. rte_net_get_ptype (anchor_addr)
    #   2. Tier-1 reachable functions ordered by BFS distance (so seeds and immediate
    #      hot-path callees are never evicted by deep cold helpers), breaking ties
    #      in favor of mbuf-first-arg candidates
    #   3. Tier-2 reachable functions ordered by BFS distance
    def priority_key(rec):
        vaddr, file_off, name, is_mbuf, tier, dist, seq = rec
        if vaddr == anchor_addr:
            return (0, 0, 0, 0)
        return (tier, dist, 0 if is_mbuf else 1, seq)

    records.sort(key=priority_key)

    selected = []
    dropped = []
    seen_offs = set()
    for rec in records:
        file_off = rec[1]
        if file_off in seen_offs:
            continue
        if len(selected) < max_offsets:
            seen_offs.add(file_off)
            selected.append(rec)
        else:
            dropped.append(rec)

    # Group selected offsets by function name, preserving ordering rule:
    #   Group 0: rte_net_get_ptype (Line 1, Offset 1)
    #   Group 1: all other struct rte_mbuf * 1st-arg filter candidates
    #   Group 2: remaining traced functions
    grouped = {}  # name -> {"group": int, "min_prio": tuple, "offs": list[int]}
    for rec in selected:
        vaddr, file_off, name, is_mbuf, tier, dist, seq = rec
        if name == "rte_net_get_ptype":
            grp = 0
        elif is_mbuf:
            grp = 1
        else:
            grp = 2
        prio = priority_key(rec)
        entry = grouped.get(name)
        if entry is None:
            grouped[name] = {"group": grp, "min_prio": prio, "offs": [file_off]}
        else:
            entry["group"] = min(entry["group"], grp)
            if prio < entry["min_prio"]:
                entry["min_prio"] = prio
            if file_off not in entry["offs"]:
                entry["offs"].append(file_off)

    ordered_funcs = sorted(
        grouped.items(),
        key=lambda kv: (kv[1]["group"], kv[1]["min_prio"], kv[0])
    )

    # Ensure rte_net_get_ptype's anchor offset is literally first on line 1
    anchor_off = vaddr_to_file_off(anchor_addr, exec_segs)
    if ordered_funcs and ordered_funcs[0][0] == "rte_net_get_ptype":
        offs = ordered_funcs[0][1]["offs"]
        if anchor_off in offs and offs[0] != anchor_off:
            offs.remove(anchor_off)
            offs.insert(0, anchor_off)

    # Write funcs.conf (no leading zeros after 0x, space-separated)
    with open(out_path, "w", encoding="utf-8") as outf:
        for fname, meta in ordered_funcs:
            hex_offs = " ".join(f"0x{o:x}" for o in meta["offs"])
            outf.write(f"{fname} {hex_offs}\n")

    # Concise summary to stderr
    total_funcs = len(ordered_funcs)
    total_offs = sum(len(m["offs"]) for _, m in ordered_funcs)
    mbuf_funcs = sum(1 for _, m in ordered_funcs if m["group"] in (0, 1))
    mbuf_offs = sum(len(m["offs"]) for _, m in ordered_funcs if m["group"] in (0, 1))
    pmd_summary = ", ".join(f"{n} ({os.path.basename(c)})" for _, n, c in pmd_funcs[:2]) or "none"

    print(f"gen_funcs.sh: wrote {out_path} from {binary}", file=sys.stderr)
    print(f"  seeds: fwd={fwd_func}, pmd={pmd_summary}, max_depth={max_depth}", file=sys.stderr)
    print(f"  functions: {total_funcs}, offsets: {total_offs}/{max_offsets}", file=sys.stderr)
    print(f"  mbuf-first-arg filter candidates at top: {mbuf_funcs} functions ({mbuf_offs} offsets)", file=sys.stderr)
    if dropped:
        drop_names = sorted({r[2] for r in dropped})
        preview = ", ".join(drop_names[:8])
        more = f" (+{len(drop_names) - 8} more)" if len(drop_names) > 8 else ""
        print(f"  pruned due to {max_offsets}-offset cap: {len(dropped)} offsets ({len(drop_names)} functions: {preview}{more})", file=sys.stderr)
    else:
        print(f"  pruned due to {max_offsets}-offset cap: 0", file=sys.stderr)
PYEOF
