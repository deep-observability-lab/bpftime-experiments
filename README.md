# Tracing DPDK `testpmd` with bpftime (userspace eBPF)

This project uses **[bpftime](https://github.com/eunomia-bpf/bpftime)**, a userspace eBPF runtime, to instrument the DPDK test application **`dpdk-testpmd`** while it forwards packets. A libbpf-based loader attaches a **uprobe** and a **uretprobe** to a list of function offsets in the `dpdk-testpmd` binary. The eBPF programs then:

* **count calls** per probed address in a per-CPU hash map,
* **read packet headers** (Ethernet, optional 802.1Q/802.1ad VLAN tags, IPv4 with variable `IHL`, IPIP/GRE inner IPv4, IPv6 `nexthdr`, and TCP/UDP/SCTP ports, plus a zero-read wildcard fast path when all filter fields are `0`) from the `struct rte_mbuf` passed as the first argument to the first offset (`offs[0]`),
* **trace conditionally**: only flows whose packet matches a user-supplied 5-tuple filter are counted and reported,
* **choose between two tracing modes (`-m callgraph` default, or `-m stack`):**
  * **Call graph mode (`-m callgraph`, default):** active pre-filter caller frames open before the filter hook (such as `start_pkt_forward_on_core` → `run_pkt_fwd_on_lcore` → `pkt_burst_io_forward` → `common_fwd_stream_receive` → `rte_eth_rx_burst` → `pmd_rx_burst`) are staged per CPU in a lock-free `BPF_MAP_TYPE_PERCPU_ARRAY` with their original timestamps via one unified probe pair, flushed retroactively into `floor` on a kept match so only the filter (`offs[0]`) and its descendants are recorded, and popped in O(1) without timestamping on idle exits or mismatches (zero `save_path()` overhead).
  * **Stack tracing mode (`-m stack`):** skips idle-poll pre-filter staging completely and walks frame pointers (`save_path()`, up to `STACK_FRAMES = 32` frames) on every matched filter entry and its nested callees, aggregating unique caller chains into a `paths` per-CPU hash map dumped to `rstacks.bin` and symbolized via `libelf` into `----<caller graph>----` in `post`.
* **sample** those matches deterministically: a `sample_rate` of `N` keeps every `N`-th matching filter hit (`0` or `1` keeps every match) via a per-CPU counter (`st->sample_cnt`), and a kept hit enables nested tracing under the filter subtree,
* **stream entry/exit events** to userspace through a **perf event buffer** (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`).

The loader writes the raw results to binary files (`revents.bin`, `rcounts.bin`, and `rstacks.bin` in `-m stack` mode). A separate **post-processing tool** (`post`, linked with `-lelf`) turns them into per-function call counts, an ENTER/EXIT event trace, a shadow-stack `----<function graph>----`, and/or an ELF-symbolized `----<caller graph>----`.

**Why userspace eBPF?** DPDK bypasses the kernel network stack and runs in busy-polling userspace threads. Kernel uprobes cost a trap into the kernel on every hit, which is expensive on a hot packet path. bpftime runs the same libbpf/clang-built eBPF programs inside the target process by rewriting its binary, so the probe overhead is lower and the toolchain stays the same.

---

## Table of contents

1. [Repository layout](#1-repository-layout)
2. [Prerequisites and installation](#2-prerequisites-and-installation)
3. [What was done](#3-what-was-done)
4. [How to run](#4-how-to-run)
5. [Post-processing and interpreting results](#5-post-processing-and-interpreting-results)
6. [Troubleshooting and known limitations](#6-troubleshooting-and-known-limitations)
7. [References](#7-references)

---

## 1. Repository layout

```
bpftime-experiments/
├── README.md        # Description of the project (Current file) 
├── Makefile         # Builds libbpf, bpftool, the eBPF object, the skeleton, `uprobe` and `post` (set BPFTROOT via env or CLI)
├── uprobe.bpf.c     # eBPF programs: call-graph probes (do_uprobe_match / do_uretprobe_match / do_uprobe / do_uretprobe), stack-tracing probes (do_uprobe_match_stack / do_uprobe_stack / do_uretprobe_stack + save_path() / paths map), coalesced packet filter + deterministic sampler, maps
├── uprobe.c         # libbpf loader: parses optional -m callgraph|stack + 6 filter/sample args, parses & deduplicates flat funcs.conf (up to FUNC=64 offsets), attaches mode-specific probes, installs sigaction() handlers, polls perf buffer, writes revents.bin, rcounts.bin, and (in stack mode) rstacks.bin
├── uprobe.h         # Shared constants & helpers: filenames (revents.bin, rcounts.bin, rstacks.bin), MAX_LINE, FUNC (=64), MAX_DEPTH (=1024), MAX_PRE_DEPTH (=16), STACK_FRAMES (=32), enum trace_mode, struct path_key / flow / staged_event / thread_stage, KEY_* macros, parse_u64(), reentrant parse_conf()
├── post.c           # Post-processor (linked with -lelf): decodes rcounts.bin, revents.bin, and rstacks.bin into call counts, UTC (-a, default) or boot-relative (-r) ENTER/EXIT trace, shadow-stack function graph, and ELF-symbolized caller graph (auto-detects or takes -m callgraph|stack; defaults to funcs.conf)
├── gen_funcs.sh     # Static funcs.conf generator: extracts ELF FUNC symbols (VirtAddr->file offset via PT_LOAD), traces direct calls per CU via objdump -d, classifies struct rte_mbuf * 1st-arg filter candidates via DWARF (pyelftools), and enforces the 64-offset cap
├── funcs.conf       # Input: flat "<function_name> <offset> [<offset> ...]" lines (40 functions, 46 offsets; line 1 is the filter) inside dpdk-testpmd (tracked in git despite *.conf in .gitignore)
└── .gitignore       # Ignores .output/, uprobe, post, *.txt, *.bin (run outputs) and *.conf
```

Generated at build/run time (not in the repository):

```
.output/               # Build directory: libbpf.a, bpftool, uprobe.bpf.o, uprobe.skel.h, uprobe.o
uprobe                 # Loader binary
post                   # Post-processing binary
revents.bin            # Binary event stream, written by uprobe
rcounts.bin            # Binary base address + per-address counts, written by uprobe
rstacks.bin            # Binary base address + frame-pointer caller chains, written by uprobe -m stack
```
---

## 2. Prerequisites and installation

### 2.1 Tested environment

The experiments were run in this environment:

| Component | Version / details |
|---|---|
| OS | Ubuntu 24.04.3 LTS (Noble) |
| Kernel | 7.0.0-31-generic |
| Machine | QEMU VM (machine type "Standard PC Q35 + ICH9 2009"), 6 lcores, 1 NUMA node |
| Compilers / build tools | clang 18.1.3 (Ubuntu 1ubuntu1), llvm-config 18.1.3, gcc 13.3.0, cmake 3.28.3, meson 1.3.2, ninja 1.11.1 |
| DPDK | 24.11.5 (as reported by `pkg-config --modversion libdpdk`); testpmd installed at `/usr/local/bin/dpdk-testpmd` |
| bpftime | v0.9.0, commit `6bde654` (2026-08-14), built from source and installed to `~/.bpftime` |
| libbpf (bpftime `third_party`) | v1.6.0-25-g3f07747 |
| bpftool (bpftime `third_party`) | v7.6.0-22-g53c1852 |
| Virtual devices | Two DPDK TAP PMD ports (`net_tap0` → `tap0`, `net_tap1` → `tap1`), each moved into its own network namespace |
| Traffic generator | `iperf3` |

### 2.2 What the project itself assumes (from the source)

| Assumption | Where |
|---|---|
| `dpdk-testpmd` is installed at **`/usr/local/bin/dpdk-testpmd`**. The path is hard-coded as `BINARY`. | `uprobe.c` |
| `dpdk-testpmd` is **already running** when `uprobe` starts. The loader runs `pidof dpdk-testpmd` and reads `/proc/<pid>/maps` to find the binary's load base. | `uprobe.c` |
| `funcs.conf` is in the **current working directory**. | `uprobe.c`, `post.c` (`#define CONF "funcs.conf"`, default when omitted) |
| `revents.bin` / `rcounts.bin` are written to and read from the **current working directory**. | `uprobe.h`, `uprobe.c`, `post.c` |
| The bpftime source tree provides `third_party/libbpf`, `third_party/bpftool` and `third_party/vmlinux/<arch>/vmlinux.h`. | `Makefile` (`BPFTROOT`) |
| Build tools: `clang` (BPF target), `gcc`, `make`, `libelf` and `zlib` (link flags `-lelf -lz`). | `Makefile` |
| The offsets in `funcs.conf` belong to the exact `dpdk-testpmd` binary in use. They must be regenerated after every rebuild (see [3.1.1](#311-generating-funcsconf-offsets)). | `funcs.conf` |
| `pmd_rx_burst` / `pmd_tx_burst` in `funcs.conf` are the RX/TX burst functions of DPDK's **TAP PMD** (`drivers/net/tap/rte_eth_tap.c`), which is the virtual device used in the experiments. | `funcs.conf` |
| `pkt_burst_io_forward` is testpmd's **io** forwarding engine (the default forward mode). | `funcs.conf` |

### 2.3 OS packages (Ubuntu 24.04)

```bash
sudo apt-get update

# bpftime build dependencies (from bpftime's build-and-test docs);
# on Ubuntu 24.04, clang/llvm resolve to 18.1.3, gcc to 13.3.0, cmake to 3.28.3
sudo apt-get install \
    libelf1 libelf-dev libssl-dev zlib1g-dev make cmake git libboost-all-dev \
    binutils-dev libyaml-cpp-dev ca-certificates clang llvm pkg-config llvm-dev

# DPDK build dependencies; meson resolves to 1.3.2, ninja to 1.11.1
sudo apt-get install build-essential meson ninja-build python3-pyelftools libnuma-dev

# experiment tools: iperf3 for traffic, iproute2 for network namespaces,
# binutils for readelf (funcs.conf offsets)
sudo apt-get install iperf3 iproute2 binutils
```

### 2.4 Build and install bpftime (v0.9.0 → `~/.bpftime`)

The source checkout is also used as `BPFTROOT` when building this project. The example below places it at `~/Desktop/bpftime`:

```bash
mkdir -p ~/Desktop && cd ~/Desktop
git clone https://github.com/eunomia-bpf/bpftime.git
cd bpftime
git checkout v0.9.0                 # or: git checkout 6bde654
git submodule update --init --recursive
make release JOBS=$(nproc)          # builds and installs into ~/.bpftime
export PATH=$PATH:~/.bpftime
~/.bpftime/bpftime --help           # sanity check
```

The equivalent CMake path is:

```bash
cmake -Bbuild -DCMAKE_BUILD_TYPE:STRING=Release -DSPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_INFO
cmake --build build --config Release --target install
```

The bundled tool versions should match the tested environment:

```bash
git -C third_party/libbpf describe --tags    # expected: v1.6.0-25-g3f07747
git -C third_party/bpftool describe --tags   # expected: v7.6.0-22-g53c1852
```

> bpftime is installed for your user only (`~/.bpftime`). The run commands use `sudo -E ~/.bpftime/bpftime ...`. `-E` keeps your environment (including `HOME`), so bpftime uses the agent and syscall-server libraries in your `~/.bpftime` instead of looking under `/root/.bpftime`.

### 2.5 Build and install DPDK 24.11.5 / testpmd

The loader expects `/usr/local/bin/dpdk-testpmd`, which is where a default `meson install` (prefix `/usr/local`) puts it:

```bash
wget https://fast.dpdk.org/rel/dpdk-24.11.5.tar.xz
tar xJf dpdk-24.11.5.tar.xz
cd dpdk-stable-24.11.5
meson setup build -Dbuildtype=debug   # -O0 debug build (required, see note below)
cd build
ninja
sudo meson install
sudo ldconfig

pkg-config --modversion libdpdk    # expected: 24.11.5
ls -l /usr/local/bin/dpdk-testpmd
```

> **testpmd must be built in debug mode.** DPDK 24.11.5 defaults to a `release` build (`-O3`). In that build, most functions in `funcs.conf` are inlined and have no symbol, so they cannot be probed: only 6 of the 16 functions exist. The `funcs.conf` offsets assume the debug build.

Keep the symbol table (do not strip the binary). `funcs.conf` offsets are read from it with `readelf` (see [3.1.1](#311-generating-funcsconf-offsets)).

### 2.6 Hugepages

```bash
sudo sysctl -w vm.nr_hugepages=1024
grep Huge /proc/meminfo
```

testpmd is started with `--in-memory`, so no hugetlbfs mount point has to be set up.

### 2.7 Virtual devices and network namespaces

No physical NIC is needed. testpmd creates two TAP PMD ports (`--vdev='net_tap0,iface=tap0' --vdev='net_tap1,iface=tap1'`). Each port shows up as a kernel TAP interface. The helper script `vetap.sh` (section [4.2](#42-step-by-step)) moves each TAP interface into its own network namespace:

```
 ns1                          dpdk-testpmd (io forwarding)                       ns2
 tap0 10.1.1.1  <-->  port 0 (net_tap0)  <==>  port 1 (net_tap1)  <-->  tap1 10.1.1.3
```

Because the two IP addresses live in different namespaces, the kernel cannot route between them directly. Traffic from ns1 to ns2 has to go through testpmd, which forwards everything received on port 0 out of port 1 and vice versa.

> If you use another PMD (for example `net_null` or a real NIC), the PMD's RX/TX functions are different. Replace the `pmd_rx_burst` / `pmd_tx_burst` lines in `funcs.conf` with the right ones.

### 2.8 Build this project

1. Point `BPFTROOT` at your bpftime source directory (the checkout from 2.4). The `Makefile` uses `BPFTROOT ?= path/to/bpftime`, so you can edit the `Makefile`, export `BPFTROOT` in your environment, or pass it on the command line:

   ```bash
   export BPFTROOT=$HOME/Desktop/bpftime
   ```

2. Build with one of these commands:

   ```bash
   make                           # uses exported BPFTROOT; builds ./uprobe and ./post
   ```

   ```bash
   make BPFTROOT=$HOME/Desktop/bpftime V=1   # explicit override with verbose output
   ```

   To start over, run `make clean`. It deletes `.output/`, `uprobe` and `post`, so run it **before** a build, not after:

   ```bash
   make clean
   ```

   The build pipeline in the `Makefile` runs these steps:
   * `libbpf.a` is built statically from `$(BPFTROOT)/third_party/libbpf/src`.
   * A bootstrap `bpftool` is built from `$(BPFTROOT)/third_party/bpftool/src`.
   * `uprobe.bpf.c` is compiled with `clang -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)`, then passed through `bpftool gen object` to produce `.output/uprobe.bpf.o`.
   * `bpftool gen skeleton` generates `.output/uprobe.skel.h`.
   * `uprobe.c` is compiled and linked with `libbpf.a -lelf -lz` into `./uprobe`.
   * `post.c` (with `uprobe.h` prerequisite) is built with `$(CC) $(CFLAGS) $< -o $@ -lelf`.

---

## 3. What was done

All experiments share **one** eBPF object (`uprobe.bpf.c`) and **one** loader (`uprobe.c`). The features below are layers of that single pipeline, not separate programs.

### 3.0 Which features from the project description actually exist

| Feature | Present? | Where |
|---|---|---|
| Counting function calls | **Yes** | `counters` map in `uprobe.bpf.c`, dumped by `uprobe.c`, printed by `post.c` |
| Packet (header) tracing | **Yes** Headers are parsed and used for filtering| `uprobe.bpf.c` |
| Conditional tracing | **Yes**, a 5-tuple filter with `0` as a wildcard | `target` map + CLI args of `uprobe` |
| Deterministic sampling | **Yes**, keep every `N`-th match of the first probed function (`0` or `1` keeps all) | `target.sample_rate` + per-CPU `st->sample_cnt` + `sample_rate` argument of `uprobe` (section 3.10) |
| uprobe / uretprobe attachment | **Yes** | `do_uprobe_match`/`do_uretprobe_match` (offs[0]), unified `do_uprobe`/`do_uretprobe` (offs[1..]) via `bpf_program__attach_uprobe()` |
| Retroactive pre-filter tracing (call graph mode) | **Yes** (`-m callgraph`, default) | Lock-free `staging_map` (`BPF_MAP_TYPE_PERCPU_ARRAY`) + filter-only subtree isolation in `uprobe.bpf.c` (section 3.8) |
| Frame-pointer stack tracing (caller graph mode) | **Yes** (`-m stack`) | `save_path()` + `paths` per-CPU hash map (`uprobe.bpf.c`) → `rstacks.bin` (`uprobe.c`) → `libelf` `----<caller graph>----` (`post.c`) |
| Ring buffer | **No.** There is no `BPF_MAP_TYPE_RINGBUF` / `ring_buffer__*` anywhere in the code. | — |
| Perf buffer | **Yes** | `events` map (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`), `perf_buffer__new/poll` |
| Event timestamps (UTC or boot-relative, ns resolution) | **Yes** | `bpf_ktime_get_ns()` in `uprobe.bpf.c`, clock header written by `uprobe.c`, formatted by `post.c` (`-a` default UTC, `-r` boot-relative; section 3.9) |
| Post-processing | **Yes**: counts, event trace, function graph | `post.c` |
| Scripts | Only the helper `vetap.sh` (namespace setup, listed in section 4.2, not part of the repository) | — |

### 3.1 Function selection: `funcs.conf`

`funcs.conf` is a plain flat list of `<function_name> <offset> [<offset> ...]` lines inside `/usr/local/bin/dpdk-testpmd` (blank lines and `#` comments are ignored). No section headers or pre/post annotations are required:

```
rte_net_get_ptype 0x7a71d0
rte_pktmbuf_read 0x7a6d7d
rte_constant_bswap16 0x7a6d3c
rte_lcore_id 0x802749 0x256b80 0x7a9e01 0x2c65e47
...
pmd_rx_burst 0x2c6cc62
pmd_tx_burst 0x2c6d6b1
pkt_burst_io_forward 0x23b96f
...
```

The current file lists 40 functions and 46 offsets (covering the full `dpdk-testpmd` worker forwarding loop and main CLI startup/flush call graph). Both programs read it through the shared `parse_conf()` helper in `uprobe.h`:

* `uprobe` attaches a uprobe + uretprobe pair to each unique offset (up to 64 offsets, `FUNC`, matching `counters` and `post`; duplicate offsets emit a warning and are skipped, and configs exceeding `FUNC` fail explicitly rather than truncating silently):
  * **First offset (`offs[0]`, currently `rte_net_get_ptype`):** receives `do_uprobe_match` / `do_uretprobe_match`, which inspects `PT_REGS_PARM1` as `struct rte_mbuf *`, fast-paths wildcard filters (`0 0 0 0 0`) with zero packet reads or parses Ethernet/VLAN/IPv4 (variable `IHL`, IPIP/GRE inner fallback)/IPv6 headers and inline sampling, flushes staged open ancestors directly into `st->floor` on a kept match, and increments `suppressed` on mismatch/drop.
  * **All other offsets (`offs[1..]`):** receive the unified `do_uprobe` / `do_uretprobe` pair, which speculatively stages open ancestor frames in `stack[]` while `st->depth == 0` (popping in O(1) without timestamping on idle exits, and tracking `pre_overflow` above `MAX_PRE_DEPTH`), records directly while inside the filter subtree (`st->depth > 0`), and emits balanced EXITs for flushed ancestors via `st->floor--` once they unwind.
* `post` reads **name ↔ offset pairs** to turn addresses back into names (up to 64 unique pairs, `FUNC`).

> The offsets are specific to one build of `dpdk-testpmd`. Regenerate them for your own binary as described below.

#### 3.1.1 Generating `funcs.conf` offsets

You can regenerate `funcs.conf` automatically from any unstripped debug `dpdk-testpmd` binary with `./gen_funcs.sh` (requires `readelf`, `objdump`, and `python3-pyelftools`):

```bash
./gen_funcs.sh                                         # defaults: -b /usr/local/bin/dpdk-testpmd -o funcs.conf -n 64 -p net_tap -f io
./gen_funcs.sh -b /path/to/dpdk-testpmd -o funcs.conf -n 64 -p net_tap -f io
```

`gen_funcs.sh` converts symbol `VirtAddr` values to ELF file offsets using `readelf -lW` executable `PT_LOAD` segments, runs targeted per-CU `objdump -d` call-graph reachability from the forwarding engine (`-f`) and PMD RX/TX burst (`-p`, bridged via DWARF CU paths to handle DPDK's indirect function-pointer dispatch) so only reachable copies of multi-offset `static inline` functions are emitted, inspects DWARF `DW_TAG_formal_parameter` types to place `rte_net_get_ptype` on line 1 followed by all other `(const) struct rte_mbuf *` 1st-argument filter candidates, and caps total offsets at `-n` (default `64`, matching `FUNC` in `uprobe.h`).

Alternatively, to look up individual offsets manually from the ELF symbol table with `readelf`:

```bash
readelf -Ws /usr/local/bin/dpdk-testpmd | grep <func>
```

The **Value** column (the symbol address) is the offset that goes into `funcs.conf`. Example for `rte_pktmbuf_read`:

```
12797: 00000000007c01ef  5008 FUNC    GLOBAL DEFAULT   16 __rte_pktmbuf_read
 5963: 000000000026efb9   109 FUNC    LOCAL  DEFAULT   16 rte_pktmbuf_read
14175: 00000000006ce282   109 FUNC    LOCAL  DEFAULT   16 rte_pktmbuf_read
...
```

How to read this:

* `rte_pktmbuf_read` is a `static inline` function in a DPDK header. Every compilation unit that uses it and does not inline it gets its **own LOCAL copy**, so the same name appears several times with different addresses. That is why one function can have several offsets on its `funcs.conf` line, for example `rte_lcore_id 0x802749 0x256b80 0x7a9e01 0x2c65e47`. Pick the copies on the code path you want to trace, or list all of them.
* `grep` matches substrings. Check the last column for an exact name match: `__rte_pktmbuf_read` (GLOBAL) is a different function.
* Write the values as hex with a `0x` prefix, dropping the leading zeros: `000000000026efb9` → `0x26efb9`.
* Leave out lines whose Value is `0` or whose type is not `FUNC`.

A one-liner that prints all LOCAL/GLOBAL copies of an exact name in `funcs.conf` format:

```bash
f=rte_pktmbuf_read
readelf -Ws /usr/local/bin/dpdk-testpmd \
  | awk -v f="$f" '$4=="FUNC" && $8==f && $2!~/^0+$/ && !seen[$2]++ {v=$2; sub(/^0+/,"",v); printf " 0x%s", v} END {print ""}' \
  | sed "s/^/$f/"
```

> **Regenerate the offsets whenever testpmd is rebuilt or reinstalled.** Any change in DPDK version, build options or compiler moves the functions, and old offsets then point into the middle of unrelated code. The example output above comes from a different build than the committed `funcs.conf` (which lists `rte_pktmbuf_read 0x7a6d7d`), and that is exactly the reason.
>
> `bpf_program__attach_uprobe()` expects a file offset, while `readelf -s` prints a virtual address. The two are the same when the executable segment's `VirtAddr` equals its `Offset` in `readelf -lW /usr/local/bin/dpdk-testpmd`, which is the usual layout for GNU ld PIE binaries. If they differ, subtract `VirtAddr - Offset` of that segment.


### 3.2 Experiment: function call counting

**Files:** `uprobe.bpf.c` (map `counters`, helper `record()` called by `do_uprobe_match` / `do_uprobe`), `uprobe.c` (dump), `post.c` (report).

**Hook:** a uprobe on every offset in `funcs.conf`.

**How it works.** The map key is built from the instruction pointer at the probe via `KEY_ENCODE(PT_REGS_IP(ctx), 0)` in `uprobe.h`. It is shifted left by one bit so that the lowest bit marks entry (`0`) or exit (`1`). The value is a per-CPU 64-bit counter:

```c
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, FUNC);          // 64
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");
...
const __u32 key = KEY_ENCODE(PT_REGS_IP(ctx), 0);
__u64 init = 1, *val = bpf_map_lookup_elem(&counters, &key);
if (val) (*val)++;
else bpf_map_update_elem(&counters, &key, &init, BPF_ANY);
```

When the loader exits (Ctrl-C / SIGTERM), `uprobe.c` iterates the map with `bpf_map__get_next_key`, sums the per-CPU values, and writes them to `rcounts.bin`. Before the counts, it writes the testpmd load base so that `post` can turn runtime addresses back into file offsets.

> Only **entries** are counted, and only for calls that **pass the packet filter** (section 3.4) and **are kept by the sampler** (section 3.10), plus any probed functions called nested inside them while the thread's `depth` counter is above zero. The filter and sampler run on the first offset in `funcs.conf`.

### 3.3 Experiment: packet header tracing (argument tracing)

**File:** `uprobe.bpf.c`.

**Hook:** `do_uprobe_match`, attached **only to the first offset** (`offs[0]`) in `funcs.conf`. Its **first function argument** (`PT_REGS_PARM1(ctx)`) is treated as a `struct rte_mbuf *`. Subsequent offsets use `do_uprobe` and do **not** read `PT_REGS_PARM1(ctx)`.

**How it works.** When all 5 filter fields are `0` (`!tf->has_filter`), `match()` returns immediately (after checking `mbuf != NULL` and `sample_keep()`) with **zero `bpf_probe_read_user()` calls**, matching all packet types (ARP, VLAN/QinQ, IPv4, IPv6, GRE, IPIP, ICMP, short frames). When any filter field is non-zero, `match()` reads the mbuf header (`buf_addr` at offset 0, `data_off` at offset 16, and `data_len` at offset 40) in one 42-byte `bpf_probe_read_user` (`struct mbuf_hdr`), bounds-checks `data_len >= 34`, and reads `pkt + 12` into `struct eth_ipv4_fast` (26 bytes) for the untagged IPv4 fast path (2 helper calls total):

* **802.1Q (`0x8100`) / 802.1ad QinQ (`0x88a8`):** peels up to two 4-byte VLAN tags before inspecting the encapsulated L3 header.
* **IPv4 (`0x0800`):** validates `version == 4` and variable header length `ihl = (ver_ihl & 0x0f) * 4` (`>= 20`), checks `data_len` bounds, matches `proto`/`saddr`/`daddr`, and—only when `sport` or `dport` filtering is active—checks TCP/UDP/SCTP ports (reusing `fast.ip` when `ihl == 20`, or reading at `pkt + l3_off + ihl` when IP options are present). If the outer IPv4 header does not match and `proto` is `IPPROTO_IPIP` (4) or `IPPROTO_GRE` (47, RFC 2784/2890 C/K/S flags with inner `0x0800`), `match()` checks the inner IPv4 header once.
* **IPv6 (`0x86dd`):** when no IPv4 addresses are specified (`saddr == 0 && daddr == 0`), matches `nexthdr` (`proto`) and optional TCP/UDP/SCTP ports at offset `l3_off + 40`.

```c
struct mbuf_hdr mh;
if (bpf_probe_read_user(&mh, sizeof(mh), mbuf) != 0 || !mh.buf_addr)
    return 0;
if (mh.data_len < 34) return 0;

struct eth_ipv4_fast fast;
if (bpf_probe_read_user(&fast, sizeof(fast), mh.buf_addr + mh.data_off + ETHERTYPE_OFFSET) != 0)
    return 0;
```

Ports are checked only when `sport` or `dport` is non-zero and `proto` is TCP, UDP, or SCTP; non-port protocols (such as ICMP, GRE, IPIP, ESP) pass cleanly when port filters are `0` and are rejected when a non-zero port filter is configured.

### 3.4 Experiment: conditional tracing (5-tuple filter)

**Files:** `uprobe.bpf.c` (map `target`), `uprobe.c` (command-line arguments).

**How it works.** The loader takes exactly six validated arguments. The first five are the filter, stored in a one-entry array map named `target`. The sixth is `sample_rate` (section 3.10):

```
usage: ./uprobe [-m callgraph|stack] <proto> <src_addr> <dst_addr> <src_port> <dst_port> <sample_rate> (use 0 as wildcard)
```

(`-m` selects the tracing mode: `callgraph` [default] or `stack`. `0` is a wildcard for a filter field, and `0` or `1` for `sample_rate` keeps every match. All integer fields are strictly validated via `parse_u64()` in `uprobe.h`, rejecting negative, out-of-range, or non-numeric values.)

* `proto`: IP protocol number `0..255` (for example `6` = TCP, `17` = UDP, `1` = ICMP)
* `src_addr` / `dst_addr`: IPv4 dotted-quad, parsed with `inet_pton`, or `0`
* `src_port` / `dst_port`: decimal `0..65535` converted with `htons`, or `0`

```c
struct flow { __u32 sample_rate; __be32 saddr; __be32 daddr; __be16 sport; __be16 dport; __u8 proto; __u8 has_filter; __u8 mode; };
```

The loader writes the filter into the map with `bpf_map__update_elem(skel->maps.target, ...)` after `uprobe_bpf__load()` and before it attaches the probes. A field set to `0` matches anything. A call is counted and emitted only if every non-zero field matches.

### 3.5 Experiment: uprobe / uretprobe attachment

**File:** `uprobe.c`.

**How it works.** For each offset from `funcs.conf`, the loader creates two links on `/usr/local/bin/dpdk-testpmd`, for any PID (`-1`). The first offset (`offs[0]`) gets `do_uprobe_match` + `do_uretprobe_match`; every remaining offset (`offs[1..]`) gets the unified `do_uprobe` + `do_uretprobe`:

```c
links[0]     = bpf_program__attach_uprobe(skel->progs.do_uprobe_match,    false, -1, BINARY, offs[0]);
links[1]     = bpf_program__attach_uprobe(skel->progs.do_uretprobe_match, true,  -1, BINARY, offs[0]);
// i >= 1
links[2*i]   = bpf_program__attach_uprobe(skel->progs.do_uprobe,          false, -1, BINARY, offs[i]);
links[2*i+1] = bpf_program__attach_uprobe(skel->progs.do_uretprobe,       true,  -1, BINARY, offs[i]);
```

* `do_uprobe_match` / `do_uretprobe_match` apply the packet filter and inline sampler (section 3.10). A kept hit flushes the staged open ancestors (`stack[0..open_depth-1]`), increments their `counters`, adds them directly to `st->floor` (keeping `st->depth == 0` outside the filter), and then calls `record()` (`st->depth` `0 → 1`) for the filter function itself. When the filter returns, `do_uretprobe_match` decrements `st->depth` back to `0` so post-filter siblings are excluded. A mismatch or sample drop increments `st->suppressed` so callees of the dropped filter call are ignored until `do_uretprobe_match` decrements `st->suppressed`.
* `do_uprobe` / `do_uretprobe` speculatively stage open ancestor frames (with original `bpf_ktime_get_ns()` timestamps) in `stack[]` while `st->depth == 0` (popping in O(1) without timestamping on idle exits, and emitting balanced EXITs for already-flushed ancestors when `st->floor > 0` unwinds), and record directly only while inside the filter subtree (`st->depth > 0`).

The loader is a normal libbpf program. When it runs under `bpftime load`, bpftime's syscall server intercepts the BPF and perf-event syscalls, and the probes are installed in testpmd's userspace by the bpftime agent instead of the kernel.

### 3.6 Experiment: event transport (perf buffer; no ring buffer)

**Files:** `uprobe.bpf.c` (map `events`), `uprobe.c` (consumer).

```c
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(max_entries, 32); // placeholder, will be updated by userspace
    __type(key, __u32);
    __type(value, __u32);
} events SEC(".maps");
...
__u64 t = bpf_ktime_get_ns();
__u32 ev[3] = { key, (__u32)t, (__u32)(t >> 32) };
bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(ev));
```

* Before loading, the loader resizes `events` to the number of possible CPUs (`bpf_map__set_max_entries(..., libbpf_num_possible_cpus())`).
* It creates `perf_buffer__new(..., PAGEC = 2048 pages, handle_event, ...)` and polls it every 100 ms until SIGINT/SIGTERM.
* Each event payload is **12 bytes**: the `u32` key followed by the 64-bit timestamp (low half, then high half). `handle_event` appends **16 bytes per event** to `revents.bin`: `u32 key`, `u32 cpu`, `u64 ts`.
* The payload must not grow beyond 12 bytes: under bpftime v0.9.0 a 16-byte payload made `uprobe` hang on Ctrl-C (see section 6.2).

### 3.7 Experiment: post-processing (counts, trace, function graph)

**File:** `post.c`. Details are in [section 5](#5-post-processing-and-interpreting-results).

### 3.8 Per-CPU entry/exit pairing & filter-only subtree isolation (`staging_map`)

**File:** `uprobe.bpf.c` (map `staging_map`), `uprobe.h` (`struct staged_event`, `struct thread_stage`).

At return time the first-argument register no longer holds the mbuf, and functions executed *before* the filter hook run before packet headers are inspected. Because DPDK pins each forwarding lcore 1:1 to a dedicated OS CPU, all per-core state is stored in a single lock-free 1-entry `BPF_MAP_TYPE_PERCPU_ARRAY` (`staging_map`, `sizeof(struct thread_stage) == 216` bytes, pre-allocated and zero-initialized at map creation). This eliminates `bpf_get_current_pid_tgid()`, inter-process hash-map mutex locking in `bpftime`, and a separate `depths` map:

* **`st->floor` (`__u32`):** number of already-flushed (emitted) open ancestor frames currently on `post.c`'s shadow stack.
* **`st->open_depth` (`__u32`) & `st->stack[MAX_PRE_DEPTH]` (`MAX_PRE_DEPTH = 16`):** currently staged (unemitted) open ancestor frames above `st->floor`, with original `bpf_ktime_get_ns()` timestamps.
* **`st->pre_overflow` (`__u32`):** balanced counter for pre-filter frames deeper than `MAX_PRE_DEPTH` so un-staged deep frames never decrement `st->floor` prematurely when returning.
* **`st->depth` (`__u32`):** active nesting depth strictly **inside** a matched filter call (`0` outside the filter, `1` inside `offs[0]`, `2+` inside its descendants). When `st->floor + st->depth >= MAX_DEPTH`, `st->depth` still increments/decrements without emitting so ENTER/EXIT pairs remain balanced and never overflow `post.c`'s shadow stack.
* **`st->suppressed` (`__u32`):** nesting counter suppressing callees of mismatched or sampled-out filter hits.

State transitions:

* **Non-filter entry (`do_uprobe`):**
  * Returns immediately if `st->suppressed > 0`.
  * While `st->depth > 0` (inside a matched filter call): calls `record()` directly.
  * While `st->depth == 0` (outside the filter): if `st->pre_overflow == 0 && open_depth < MAX_PRE_DEPTH`, records `{ key, ts }` at `stack[open_depth]` and increments `open_depth++`; otherwise increments `pre_overflow++`.
* **Non-filter exit (`do_uretprobe`):**
  * Returns immediately if `st->suppressed > 0`.
  * While `st->depth > 0`: calls `emit_exit()`.
  * While `st->depth == 0`: decrements `pre_overflow--` if `> 0`; else decrements `open_depth--` if `> 0` (O(1), no timestamp read); else if `floor > 0` (an already-flushed ancestor unwinding), decrements `floor--` and emits its matching `EXIT`.
* **Filter hit (`do_uprobe_match` / `do_uretprobe_match`):**
  * **Match & keep:** if `st->depth == 0` and `st->open_depth > 0`, flushes `stack[0..open_depth-1]` to `events` with their original timestamps, increments `counters` for each flushed ancestor, promotes `st->floor += od`, and resets `open_depth = 0`. Then calls `record()` (`st->depth` `0 → 1`) for the filter itself. On return, `do_uretprobe_match` calls `emit_exit()` (`st->depth` `1 → 0`), immediately isolating the filter subtree so subsequent siblings (such as `rte_pktmbuf_headroom`, `rte_pktmbuf_alloc`, and the TX path) stay in staging mode and are not emitted. For multi-packet bursts inside the same `pmd_rx_burst`, `pmd_rx_burst` remains in `st->floor` (and atop `post.c`'s shadow stack), so subsequent matched packets attach cleanly under `pmd_rx_burst`.
  * **Mismatch or sample drop:** increments `st->suppressed++` so the dropped filter call's nested callees are ignored until `do_uretprobe_match` decrements `st->suppressed--`.

### 3.9 Event timestamps (UTC)

**Files:** `uprobe.bpf.c`, `uprobe.c`, `post.c`.

Every ENTER/EXIT event carries a timestamp taken inside the eBPF program with `bpf_ktime_get_ns()`, right before the event is sent. The value is nanoseconds on the kernel's monotonic clock (time since boot). bpftime reads it in userspace without a system call: a `strace -f -c` of testpmd under load showed no clock-related syscalls. (strace does not show vDSO calls, so this proves that there are no syscalls, not how the time is read.) The converted UTC times were also compared with `date -u` and agree, which confirms the clock is `CLOCK_MONOTONIC`.

A monotonic time is not a calendar time, so `uprobe` writes a 16-byte header at the start of `revents.bin`: `CLOCK_REALTIME` and `CLOCK_MONOTONIC` in ns, read back to back right before the event loop starts. By default (or with `-a`), `post` computes `offset = realtime - monotonic` and prints `ts + offset` as ISO 8601 UTC with nanosecond precision. With `-r`, `post` prints `ts` directly as seconds since last system boot (`[sssss.nnnnnnnnn]`, matching `dmesg`/`/proc/uptime`). Both modes work offline after a reboot or on another machine without changing `revents.bin`.

```
[2026-11-13T20:53:22.091394069Z] ENTER rte_pktmbuf_read on cpu=1    # default / -a (UTC)
[  123.091394069] ENTER rte_pktmbuf_read on cpu=1                   # -r (time since boot)
```

Things to know when reading these times:

* Consecutive events on one CPU are about 1.1 to 1.4 microseconds apart, even for tiny functions. This is the per-event probe cost, not the function body. In bpftime v0.9.0, `bpf_perf_event_output` pins the thread to its CPU around every call (one `sched_getaffinity` and two `sched_setaffinity` syscalls per event, seen with strace). These syscalls were already there before the timestamps were added. EXIT minus ENTER is good for comparing functions, but each difference includes roughly 1 us of probe overhead.
* The timestamp is taken just before the event is sent, not at the function entry. In `do_uprobe_match` the packet filter runs before it, so that ENTER is slightly late.
* A zero-syscall event path would need a ring buffer (`BPF_MAP_TYPE_RINGBUF`) instead of the perf buffer. That is not implemented.

### 3.10 Deterministic counting-based sampling

**Files:** `uprobe.bpf.c` (fields `target.sample_rate`, `st->sample_cnt`, helper `sample_keep()`), `uprobe.c` (the sixth argument).

**How it works.** Sampling is a second gate, after the 5-tuple filter, and it runs only in `do_uprobe_match` (via `match()`). Non-matching packets return before the counter is incremented. The other offsets use `do_uprobe`, which does not advance the sample counter.

`sample_rate` is a decimal integer:

| `sample_rate` | What is kept |
|---|---|
| `0` or `1` | Every call that passed the filter (`uprobe.c` normalizes `1` to `0` so the eBPF fast path skips the counter completely). |
| `N` ≥ 2 | Exactly every `N`-th matching packet per CPU (`N`, `2N`, `3N`, ...). |

The loader stores `tf.sample_rate = sr > 1 ? sr : 0` directly inside `struct flow` in the lock-free `target` `BPF_MAP_TYPE_ARRAY`, and each CPU tracks its own counter in `st->sample_cnt` inside `staging_map` (zero extra map lookups, zero cross-core atomics, zero `%` modulo/division, and no `bpf_get_prandom_u32()`):

```c
static __always_inline int sample_keep(struct thread_stage *st, __u32 sr) {
    if (sr == 0) return 1;
    if (++st->sample_cnt < sr) return 0;
    st->sample_cnt = 0;
    return 1;
}
```

A dropped matching call increments `st->suppressed++` and returns before flushing or updating `counters`, so all nested callees under the dropped filter hit are skipped until `do_uretprobe_match` decrements `st->suppressed--`. A kept `N`-th hit flushes its staged open ancestors into `st->floor`, updates `counters`, and traces the full filter subtree.

Counts, the event trace, and the function graph therefore represent an exact deterministic `1/N` sample per CPU of the filtered traffic.

---

## 4. How to run

Run the bpftime and post-processing commands from the project directory, because `funcs.conf` and the output files use relative paths.

### 4.1 Order of operations

`uprobe` looks up testpmd's PID and load base **when it starts**, so testpmd must be running first. Then the eBPF program is loaded with bpftime, and the bpftime agent is injected into the running testpmd:

```
[terminal 1]  dpdk-testpmd (interactive)       (must be /usr/local/bin/dpdk-testpmd)
[terminal 2]  vetap.sh                         (TAP interfaces -> namespaces ns1 / ns2)
[terminal 2]  bpftime load ./uprobe <filter> <sample_rate>   (loader + syscall server; finds testpmd via pidof)
[terminal 3]  bpftime attach <testpmd pid>     (injects the agent; probes become active)
[terminal 4]  iperf3 server in ns2
[terminal 1]  testpmd> start
[terminal 3]  iperf3 client in ns1             (traffic flows through testpmd)
[terminal 2]  Ctrl-C                           (flushes revents.bin / rcounts.bin)
              ./post funcs.conf
```

> Upstream bpftime usually runs `bpftime load` and then `bpftime start <program>`. That order does not work here, because `uprobe` exits with `pid not found` if testpmd is not already running. That is why testpmd is started first and bpftime is injected with `bpftime attach`.

### 4.2 Step by step

**1. Reserve hugepages:**

```bash
sudo sysctl -w vm.nr_hugepages=1024
```

**2. Terminal 1: start testpmd** with two TAP ports:

```bash
sudo dpdk-testpmd --lcores=0-3 -n4 --in-memory \
    --vdev='net_tap0,iface=tap0' --vdev='net_tap1,iface=tap1' \
    -- -i --record-core-cycles
testpmd>                      # do not start forwarding yet
```

* `--lcores=0-3`: run on lcores 0–3 (lcore 0 is the main/interactive core).
* `-n4`: 4 memory channels.
* `--in-memory`: keep all hugepage memory in-process, without hugetlbfs files.
* `--vdev='net_tap0,iface=tap0'`, `--vdev='net_tap1,iface=tap1'`: create TAP PMD ports 0 and 1, with kernel interfaces `tap0` and `tap1`.
* `-i`: interactive prompt.
* `--record-core-cycles`: testpmd records CPU cycles spent per forwarding core, shown in its forwarding statistics.

> Optional: add `--no-pci` to the EAL options (before `--`) so that testpmd does not probe the machine's PCI NICs. Only the two TAP ports are needed.

**3. Create the namespaces** with `vetap.sh`. This script is not in the repository; create it next to the sources with this exact content:

```bash
#!/bin/sh
ip netns del ns1 2>/dev/null
ip netns add ns1
ip link set tap0 netns ns1
ip netns exec ns1 ip addr add 10.1.1.1/24 dev tap0
ip netns exec ns1 ip link set tap0 up

ip netns del ns2 2>/dev/null
ip netns add ns2
ip link set tap1 netns ns2
ip netns exec ns2 ip addr add 10.1.1.3/24 dev tap1
ip netns exec ns2 ip link set tap1 up
```

```bash
sudo ./vetap.sh               # after: chmod +x vetap.sh   (or: sudo sh vetap.sh)
```

The script creates two network namespaces, each holding one TAP interface. It (re)creates `ns1`, moves `tap0` into it and gives it `10.1.1.1/24`. It does the same for `ns2` with `tap1` and `10.1.1.3/24`. Both interfaces are brought up. Because the addresses are in separate namespaces, iperf3 traffic from ns1 (10.1.1.1) to ns2 (10.1.1.3) cannot take a kernel shortcut. It leaves through `tap0`, is received by testpmd on port 0, is forwarded by the **io** engine (`pkt_burst_io_forward`) to port 1, and arrives on `tap1` in ns2. Replies take the reverse path. Run the script **after** testpmd has started, because the TAP interfaces only exist while testpmd runs. Run it again after every testpmd restart.

**4. Terminal 2: load the eBPF program through bpftime** (in the project directory). `uprobe` accepts an optional `-m callgraph|stack` flag (default `callgraph`) followed by six arguments: the filter `proto src_addr dst_addr src_port dst_port` (`0` = wildcard) and a `sample_rate` (`0` or `1` = keep every match, `N` ≥ 2 = keep every `N`-th match per CPU; section 3.10). It reads `funcs.conf` from the current directory by itself, so **do not pass `funcs.conf` as an argument**:

```bash
git clone <project-repo-url> bpftime-experiments   # if you do not have the project source yet
cd bpftime-experiments        # must contain funcs.conf
# Call-graph mode (default): trace all packets (all wildcards, no sampling)
sudo -E ~/.bpftime/bpftime load ./uprobe 0 0 0 0 0 0
# Call-graph mode (explicit): only TCP packets from ns1 to ns2, keeping every 100th match
sudo -E ~/.bpftime/bpftime load ./uprobe -m callgraph 6 10.1.1.1 10.1.1.3 0 5201 100
# Stack-tracing mode: frame-pointer caller chains -> rstacks.bin (+ rcounts.bin, revents.bin)
sudo -E ~/.bpftime/bpftime load ./uprobe -m stack 1 10.1.1.1 10.1.1.3 0 0 0
```

> The filter is one-directional. With `src_addr = 10.1.1.1` / `dst_addr = 10.1.1.3`, the replies from 10.1.1.3 (such as TCP ACKs) do not match. Use `0 0 0 0 0 0` or swap the addresses to see the other direction. A non-zero `sample_rate` thins the kept hits further; it does not change which 5-tuple matches.

**5. Terminal 3: attach to testpmd:**

```bash
sudo -E ~/.bpftime/bpftime attach $(pidof dpdk-testpmd)
```

**6. Terminal 4: start the iperf3 server in ns2:**

```bash
sudo ip netns exec ns2 iperf3 -s -B 10.1.1.3
```

**7. Terminal 1: start forwarding:**

```bash
testpmd> start                # default forward mode is "io" (pkt_burst_io_forward)
```

**8. Run the iperf3 client in ns1** (5-second TCP test through testpmd):

```bash
sudo ip netns exec ns1 iperf3 -c 10.1.1.3 -t 5
```

**9. Stop and collect:**

* Stop the loader with **Ctrl-C** in the `bpftime load` terminal (terminal 2). Counts are written **only on exit**, after the polling loop ends. Events are streamed to `revents.bin` while the loader runs.
* Stop iperf3 server (Ctrl-C in terminal 4) and testpmd:

```bash
ls -l revents.bin rcounts.bin
testpmd> stop                 # also prints forwarding statistics
testpmd> quit
```

**10. Post-process** (see section 5):

```bash
./post funcs.conf > post.txt
```

The output is large, because every ENTER/EXIT event is printed: about 776k lines for a 5 s iperf3 run. Open `post.txt` with `less`, or look at the counts and the graph with `head` and `sed -n '/function graph/,$p' post.txt`.

### 4.3 Sample output

Below is a real output excerpt from running the current code (`./uprobe 1 10.1.1.1 10.1.1.3 0 0 0` — unidirectional ICMP requests — with `ping -c 5 10.1.1.3` across `ns1` and `ns2`, 5 matching requests and 5 non-matching replies):

```
function                            | calls          
--------------------------------------------------
rte_pktmbuf_read                    | 10
rte_ipv4_hdr_len                    | 5
rte_net_get_ptype                   | 5
pmd_rx_burst                        | 5
rte_eth_rx_burst                    | 5
common_fwd_stream_receive           | 5
pkt_burst_io_forward                | 5
rte_constant_bswap16                | 40
run_pkt_fwd_on_lcore                | 1
start_pkt_forward_on_core           | 1

----<entry and exit events>----
[2026-12-10T00:03:40.104512340Z] ENTER start_pkt_forward_on_core on cpu=1
[2026-12-10T00:03:40.104513210Z] ENTER run_pkt_fwd_on_lcore on cpu=1
[2026-12-10T00:03:41.091440120Z] ENTER pkt_burst_io_forward on cpu=1
...
[2026-12-10T00:03:42.012881220Z] EXIT  pkt_burst_io_forward on cpu=1
[2026-12-10T00:03:42.518220110Z] EXIT  run_pkt_fwd_on_lcore on cpu=1
[2026-12-10T00:03:42.518231440Z] EXIT  start_pkt_forward_on_core on cpu=1

----<function graph>----

 start_pkt_forward_on_core (1)
 └── run_pkt_fwd_on_lcore (1)
     └── pkt_burst_io_forward (5)
         └── common_fwd_stream_receive (5)
             └── rte_eth_rx_burst (5)
                 └── pmd_rx_burst (5)
                     └── >>> rte_net_get_ptype (5) <<< [FILTER]
                         └── rte_pktmbuf_read (10)
                         └── rte_constant_bswap16 (40)
                         └── rte_ipv4_hdr_len (5)
```

Notice that the 5 non-matching ICMP replies, all intermediate empty polls, and all siblings outside the filter call (pre-filter `rte_pktmbuf_alloc`, post-filter `rte_pktmbuf_headroom`, and the TX path) produced zero events, leaving only the active ancestor chain into `rte_net_get_ptype [FILTER]` and its descendants.

---

## 5. Post-processing and interpreting results

### 5.1 File formats (binary, little-endian, native)

| File | Layout |
|---|---|
| `rcounts.bin` | `u64 base` (testpmd load base, the first mapping of `/usr/local/bin/dpdk-testpmd` in `/proc/<pid>/maps`), followed by repeated `{ u32 key; u64 count; }` (12 bytes each, unpadded) |
| `revents.bin` | A 16-byte header `{ u64 realtime_ns; u64 monotonic_ns; }` (`CLOCK_REALTIME` and `CLOCK_MONOTONIC`, read when `uprobe` started), followed by repeated 16-byte records `{ u32 key; u32 cpu; u64 ts; }` in the order the perf buffer delivered them. `ts` is `bpf_ktime_get_ns()` (ns, monotonic). |
| `rstacks.bin` | Written only in `-m stack` mode: `u64 base`, followed by repeated `{ struct path_key (272 B); u64 count; }` records capturing unique frame-pointer caller chains (`leaf`, `nframes`, `frame[32]`) and their per-chain hit counts. |

`key` is `KEY_ENCODE(runtime_IP, is_exit)` = `(u32)((runtime_IP << 1) | is_exit)`.

Older `revents.*` files (8-byte records, or no 16-byte header) cannot be read by the current `post`. `uprobe` rewrites `revents.bin` on every run, so this only matters for traces saved from older versions.

### 5.2 What `post` does

```bash
./post [-a | -r] [-m callgraph|stack] [function mappings file]
```

* **`-a`** (default when omitted): print absolute UTC timestamps (`[YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ]`).
* **`-r`**: print boot-relative `CLOCK_MONOTONIC` timestamps (`[%5s.%09ns]`, e.g. `[  123.456789012]`). `-a` and `-r` are mutually exclusive.
* **`-m callgraph|stack`**: optional mode override. When omitted (auto-detect), `post` prints every available section whose `.bin` file is present (`rcounts.bin` → `----<function call counts>----`, `revents.bin` → `----<entry and exit events>----` & `----<function graph>----`, `rstacks.bin` → `libelf`-symbolized `----<caller graph>----`). Passing `-m callgraph` restricts graph output to `----<function graph>----`; passing `-m stack` restricts graph output to `----<caller graph>----`.
* **`[function mappings file]`**: optional; defaults to `funcs.conf` in the current working directory when omitted.

1. **Mapping:** reads `name offset...` lines via `parse_conf()` into up to 64 `(offset, name)` pairs.
2. **Address decoding:** for every key it computes `is_exit = KEY_IS_EXIT(key)` and `offset = KEY_DECODE_OFF(key, base)`, which removes the ASLR base and entry/exit bit. Unmapped offsets are ignored before updating the shadow stack or graph.
3. **Call counts:** prints an aligned table (`function | calls`) for every counter whose offset is listed in the mapping file.
4. **Event trace:** reads and validates the 16-byte clock header, then prints either `[<UTC time>] ENTER/EXIT name on cpu=N` (default / `-a`, ISO 8601 UTC with nanoseconds) or `[<boot seconds>.<ns>] ENTER/EXIT name on cpu=N` (`-r`, time since last boot) in file order.
5. **Function graph:** replays mapped events against a shadow call stack (max depth `MAX_DEPTH` = 1024, max edges `MAX_EDGE = (FUNC + 1) * FUNC` = 4160):
   * on **ENTER**, it records an edge `(caller = top of stack or 0, callee)` and increments the edge's count (bounds-checked against `MAX_EDGE`), then pushes the callee;
   * on **EXIT**, it pops the stack when `st.depth > 0` (orphan EXITs at depth 0 are ignored).
   
   It prints each root call and its children recursively as an indented tree (` └── callee (count)`), highlighting the filter anchor (`maps[0]`, the first offset in `funcs.conf`) as `>>> name (count) <<< [FILTER]`, and tracking the active ancestor path to break cycles (`[cycle]`) and guard against excessive depth.

```c
if (is_exit && st.depth > 0)       // remove from stack
    st.depth--;
else if (!is_exit) {               // is entry, create edge or increment count
    e = (struct edge){ .caller = 0, .callee = key, .count = 1 };
    if (st.depth > 0) e.caller = st.addrs[st.depth - 1];
    ...
}
```

### 5.3 Interpreting the results

* **Counts** are the number of **filtered and sampled** entries per probed address, summed over all CPUs (sections 3.4 and 3.10). If a function has several offsets (inlined copies), `post` prints one row per offset, all with the same name. Add them up for a per-function total.
* **Events** are only events that passed the filter and were kept by the sampler. The `cpu` value is the CPU that emitted the event, which tells you which lcore handled the packet.
* **Timestamps** are comparable across CPUs (same clock) and increase per CPU. The file order is not global time order, because the perf buffer is drained per CPU. Sort on the time column if you need one global timeline. See section 3.9 for the probe overhead that every ENTER/EXIT difference includes.
* **The graph** is a dynamic call tree isolating the filter subtree: the retroactively flushed open ancestors leading into `offs[0]`, the filter hook (`offs[0]`) itself, and its descendants. Siblings outside the filter call (including TX-path functions) are excluded. A child edge under `A` to `B (n)` means `B` was entered `n` times while `A` was the innermost traced function still open. The stack is global, not per-CPU or per-thread. With several forwarding lcores, interleaved events from different CPUs can create artificial edges (or `[cycle]` markers), so use a single forwarding core when you want a clean tree.
* Long-lived outer loop wrappers (`start_pkt_forward_on_core`, `run_pkt_fwd_on_lcore`) are handled automatically via `st->floor` and appear once above `pkt_burst_io_forward` when `bpftime attach` runs before `testpmd> start`, without causing subsequent empty polls, siblings, or non-matching packets to leak.

---

## 6. Troubleshooting and known limitations

### 6.1 Troubleshooting

| Symptom (message printed by the tools) | Likely cause / fix |
|---|---|
| `usage: ./uprobe <proto> <src_addr> <dst_addr> <src_port> <dst_port> <sample_rate> (use 0 as wildcard)` | `uprobe` needs exactly 6 arguments. Use `0 0 0 0 0 0` for "every IPv4 packet, no sampling". |
| `invalid protocol: ...` / `invalid source port: ...` / `invalid destination port: ...` / `invalid sample rate: ...` | Numeric argument is negative, non-numeric, has trailing characters, or exceeds its integer range (`proto`: 0–255, ports: 0–65535, `sample_rate`: 0–`UINT32_MAX`). |
| `failed to fopen funcs.conf` | `funcs.conf` is not in the current directory. Run from the project directory. |
| `invalid offset '...' in funcs.conf` / `no offsets found in funcs.conf` | Malformed `funcs.conf`. It must be space/tab-separated, with non-negative offsets in hex (`0x..`) or decimal. |
| `pid not found` | testpmd is not running, or its process name is not `dpdk-testpmd`. Start testpmd **before** `uprobe`. |
| `bin base not found` | testpmd was not started from `/usr/local/bin/dpdk-testpmd`, for example `./build/app/dpdk-testpmd`. Install it with `meson install` or change `BINARY` in `uprobe.c`. |
| `usage: ...` right after `bpftime load ./uprobe funcs.conf ...` | `funcs.conf` was passed as an argument. `uprobe` reads it from the current directory; pass only the 5 filter arguments and `sample_rate`. |
| `failed to pass target flow to eBPF` | The loader could not write the 5-tuple filter and `sample_rate` into `target`. Check the libbpf message on stderr. |
| `Cannot find device "tap0"` from `vetap.sh` | testpmd is not running (the TAP interfaces exist only while it runs), or `vetap.sh` already moved them into the namespaces. |
| iperf3 client cannot connect | Forwarding not started (`testpmd> start`), or the namespaces were not recreated after a testpmd restart. Check with `sudo ip netns exec ns1 ping -c 3 10.1.1.3`. |
| bpftime looks for libraries under `/root/.bpftime` | Run it with `sudo -E` so your `HOME` (and `~/.bpftime`) is kept. |
| `<offset>: failed to attach uprobe` / `uretprobe` | The offset is not valid for your binary. Regenerate `funcs.conf` (section 3.1.1). |
| `failed to load and verify BPF skeleton` | Check the libbpf messages printed to stderr. Make sure the program was built against bpftime's libbpf/vmlinux. |
| `perf_buffer__new failed` / `perf_buffer__poll failed: <err>` | The perf event array is not available, or bpftime is not intercepting the calls. Make sure you started it with `bpftime load`. |
| Build cannot find `vmlinux.h` / bpftool sources | Ensure `BPFTROOT` points to your bpftime checkout and run `git submodule update --init --recursive` inside it. |
| `rcounts.bin` empty or missing | The loader was killed with SIGKILL, or exited on an error. Counts are written only after a clean SIGINT/SIGTERM. |
| `post`: `call stack exceeded MAX_DEPTH (1024), aborting` | Many ENTER events without matching EXIT events. Usually events were lost from the perf buffer, or the loader was stopped while many calls were still open. |
| `post`: `edge table exceeded MAX_EDGE (4160), ignoring further edges` | More than 4160 distinct `(caller, callee)` offset pairs were encountered; extra edges are safely dropped. |
| `post` prints nothing for some functions | They are called outside `offs[0]` (while `depths[tid] == 0`), or the mapping/offset does not match the decoded address. |
| `post` prints absurd times, or `could not read header from revents.bin` | `revents.bin` is truncated or comes from an older incompatible format. Capture a new trace with the current `uprobe`. |
| `uprobe` does not exit on Ctrl-C | The event payload passed to `bpf_perf_event_output` is larger than 12 bytes. Under bpftime v0.9.0 a 16-byte payload hung the loader (root cause not found). Keep the payload at 12 bytes or less, and test Ctrl-C after every change to it. |

### 6.2 Known limitations

1. **The first offset (`offs[0]`, `rte_net_get_ptype`) must take `struct rte_mbuf *` as its first argument.** All other offsets use the unified open-ancestor staging + filter-subtree probe pair. Open-ancestor staging depth per CPU is capped at `MAX_PRE_DEPTH = 16` (with balanced `pre_overflow` tracking above 16), and siblings outside the filter call are excluded.
2. **Per-CPU state assumes pinned worker threads.** `staging_map` is a lock-free 1-entry `BPF_MAP_TYPE_PERCPU_ARRAY`, which matches DPDK's pinned 1:1 lcore-to-CPU model (no thread migration or two traced threads sharing one CPU). Active call emission caps `st->floor + st->depth` at `MAX_DEPTH` (1024) while keeping ENTER/EXIT pairing balanced.
3. **Exit address decoding.** `post` assumes that the IP seen in the uretprobe decodes to the same function offset as the entry. With kernel uretprobes, the IP at return is the caller's return address. Under bpftime v0.9.0, the exit-probe address decodes to the same function as the entry; this was verified in a test run.
4. **Inlined call sites are invisible.** The `funcs.conf` offsets are real `FUNC` symbols (out-of-line LOCAL copies of `static inline` helpers, section 3.1.1), so they have a normal call and return. Calls that the compiler inlined into their caller have no symbol and are never probed, so counts cover only the out-of-line copies you listed.
5. **Packet parsing scope:** wildcard filters (`0 0 0 0 0`) match all packet types without reading packet bytes. Filtered mode supports untagged Ethernet II, up to 2 VLAN tags (`0x8100`/`0x88a8`), IPv4 with variable `IHL`, single-level `IPIP`/`GRE` (RFC 2784/2890 inner IPv4) fallback, IPv6 (`nexthdr` + L4 ports when `saddr`/`daddr` are `0`; no IPv6 extension header walking or IPv6 CLI addresses), and TCP/UDP/SCTP L4 ports, all bounds-checked against `mbuf->data_len` on the first segment (`buf_addr + data_off`).
6. **Little-endian only:** `NORD_ETH_P_IP` is hard-coded as `0x0008`.
7. **Hard-coded paths:** `/usr/local/bin/dpdk-testpmd`, `funcs.conf`, `revents.bin`, `rcounts.bin`. `pidof` takes the **first** PID when several testpmd instances are running.
8. **Size limits:** `uprobe`, `counters`, and `post` all share the same cap of 64 unique offsets (`FUNC`). `post` keeps at most `65*64` (4160, bounds-checked) graph edges. Duplicate offsets in `funcs.conf` emit a warning and are skipped; exceeding `FUNC` fails with an error rather than truncating silently.
9. **32-bit keys:** `IP << 1` is truncated to 32 bits. Decoding works only if the offset inside the binary is below 2 GiB, which holds for testpmd.
10. **Counts only on clean exit.** The map is dumped after the poll loop ends (using `sigaction()` without `SA_RESTART` to interrupt `perf_buffer__poll()` promptly).
11. **`post` allocates its edge table on the heap (`calloc`) and uses linear search.** That is fine for the small configs used here.
12. The **offsets in `funcs.conf` are build-specific.** They must be regenerated with `readelf` (section 3.1.1) whenever testpmd is rebuilt.
13. **Event payload is limited to 12 bytes.** Payloads of 4, 8 and 12 bytes were tested and work. With 16 bytes, `uprobe` hangs on Ctrl-C under bpftime v0.9.0. The cause is unknown: `bpf_perf_event_output` and bpftime's perf buffer have no size check that explains it. Adding fields to the event (for example the pid) needs this limit to be understood first.
14. **The UTC offset is fixed when the loader starts.** The two clock reads are separate calls (an error of tens of nanoseconds), and a later step of the wall clock (manual change, NTP step) is not reflected in a trace that was already written.
15. **Timestamps include probe overhead.** Each event costs about 1 us (section 3.9), and the time is taken when the event is sent, not at the function boundary.
16. **Sampling is deterministic every-`N`-th per CPU on the first function in `funcs.conf`.** Nested probes are kept or dropped atomically with their parent filter hit. `sample_rate` `0` or `1` keeps every match; `N` ≥ 2 keeps every `N`-th matching packet on each CPU via `st->sample_cnt` (section 3.10). Counts are of the sampled hits.

---

## 7. References

* bpftime: https://github.com/eunomia-bpf/bpftime
  * Build & test: https://eunomia.dev/bpftime/documents/build-and-test/
  * Usage (`load` / `start` / `attach`, LD_PRELOAD mode): https://eunomia.dev/bpftime/documents/usage
  * Y. Zheng et al., *Extending Applications Safely and Efficiently*, OSDI '25
* DPDK documentation: https://doc.dpdk.org/guides/
  * System requirements and hugepages: https://doc.dpdk.org/guides/linux_gsg/sys_reqs.html
  * Compiling DPDK: https://doc.dpdk.org/guides/linux_gsg/build_dpdk.html
  * testpmd user guide: https://doc.dpdk.org/guides/testpmd_app_ug/
  * TAP PMD: https://doc.dpdk.org/guides/nics/tap.html
  * `struct rte_mbuf` layout: `lib/mbuf/rte_mbuf_core.h` in the DPDK source tree
* libbpf: https://github.com/libbpf/libbpf (API: `bpf_program__attach_uprobe`, `perf_buffer__new`, `perf_buffer__poll`)
* bpftool skeletons: https://github.com/libbpf/bpftool
* Linux uprobe tracing: https://docs.kernel.org/trace/uprobetracer.html
