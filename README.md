# Tracing DPDK `testpmd` with bpftime (userspace eBPF)

This project uses **[bpftime](https://github.com/eunomia-bpf/bpftime)**, a userspace eBPF runtime, to instrument the DPDK test application **`dpdk-testpmd`** while it forwards packets. A libbpf-based loader attaches a **uprobe** and a **uretprobe** to a list of function offsets in the `dpdk-testpmd` binary. The eBPF programs then:

* **count calls** per probed address in a per-CPU hash map,
* **read packet headers** (Ethernet, IPv4, TCP/UDP ports) from the `struct rte_mbuf` passed as the first argument,
* **trace conditionally**: only calls whose packet matches a user-supplied 5-tuple filter are counted and reported,
* **sample** those matches: a `sample_rate` of `N` keeps about one in `N` hits of the first probed function (`0` keeps every match), and a kept hit brings the nested probes under it with it,
* **stream entry/exit events** to userspace through a **perf event buffer** (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`),
* **capture caller chains** via frame-pointer stack walking (`paths` map) on every **kept** entry (a call that passed the filter and the sampler), so the caller graph describes the filtered traffic only.

The loader writes the raw results to three binary files (`revents.bin`, `rcounts.bin`, and `rstacks.bin`). A separate **post-processing tool** (`post`, linked with `libelf`) turns them into a per-function call count table, a UTC-timestamped ENTER/EXIT event trace, and an ELF-symbolized **caller graph**.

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
├── Makefile         # Builds libbpf, bpftool, the eBPF object, the skeleton, `uprobe` and `post` (set BPFTROOT first)
├── uprobe.bpf.c     # eBPF programs: do_uprobe_match / do_uprobe / do_uretprobe, mbuf/packet parsing, 5-tuple filter, probability sampling, per-thread depth, maps
├── uprobe.c         # libbpf loader: parses the filter args, sample_rate and funcs.conf, finds the testpmd base, attaches probes, polls the perf buffer, writes `revents.bin` (clock header + timestamped events), `rcounts.bin` and `rstacks.bin`
├── uprobe.h         # Shared constants (revents.bin, rcounts.bin, rstacks.bin, MAX_LINE, FUNC=32, MAX_DEPTH=1024, STACK_FRAMES=32), structs, and key encoding/decoding helpers
├── post.c           # Post-processor (links -lelf): decodes rcounts.bin into a call count table, revents.bin into a UTC-timestamped ENTER/EXIT trace, and rstacks.bin into the caller graph tree
├── funcs.conf       # Input: "<function_name> <offset> [<offset> ...]" lines (16 functions, 22 offsets) inside dpdk-testpmd
└── .gitignore       # Ignores .output/, uprobe, post, *.bin, *.txt (run outputs) and *.conf
```

Generated at build/run time (not in the repository):

```
.output/               # Build directory: libbpf.a, bpftool, uprobe.bpf.o, uprobe.skel.h, uprobe.o
uprobe                 # Loader binary
post                   # Post-processing binary
revents.bin            # Binary event stream, written by uprobe
rcounts.bin            # Binary base address + per-address counts, written by uprobe
rstacks.bin            # Binary base address + caller chains, written by uprobe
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
| `funcs.conf` is in the **current working directory**. | `uprobe.c` (`#define CONF "funcs.conf"`) |
| `revents.bin` / `rcounts.bin` / `rstacks.bin` are written to and read from the **current working directory**. | `uprobe.h`, `uprobe.c`, `post.c` |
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

1. Point `BPFTROOT` at your bpftime source directory (the checkout from 2.4). Either edit the `Makefile`:

   ```make
   # change the following path to the root directory of bpftime
   BPFTROOT := path/to/bpftime
   ```

   or set it on the command line:

   ```bash
   export BPFTROOT=$HOME/bpftime/
   ```

2. Build with one of these commands:

   ```bash
   make BPFTROOT=$BPFTROOT        # builds ./uprobe and ./post
   ```

   ```bash
   make V=1 BPFTROOT=$BPFTROOT    # same, with verbose output
   ```

   To start over, run `make clean`. It deletes `.output/`, `uprobe` and `post`, so run it **before** a build, not after:

   ```bash
   make clean
   ```

   Pass it on the command line as shown. The `Makefile` assigns `BPFTROOT := ...` itself, which overrides a value that is only exported in the environment.

   The build pipeline in the `Makefile` runs these steps:
   * `libbpf.a` is built statically from `$(BPFTROOT)/third_party/libbpf/src`.
   * A bootstrap `bpftool` is built from `$(BPFTROOT)/third_party/bpftool/src`.
   * `uprobe.bpf.c` is compiled with `clang -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH)`, then passed through `bpftool gen object` to produce `.output/uprobe.bpf.o`.
   * `bpftool gen skeleton` generates `.output/uprobe.skel.h`.
   * `uprobe.c` is compiled with `-g -Wall -Wextra` and linked with `libbpf.a -lelf -lz` into `./uprobe`.
   * `post.c` is compiled with `-g -Wall -Wextra` and linked with `-lelf` (for ELF symbol table resolution in `caller_graph`) into `./post`.

---

## 3. What was done

All experiments share **one** eBPF object (`uprobe.bpf.c`) and **one** loader (`uprobe.c`). The features below are layers of that single pipeline, not separate programs.

### 3.0 Which features from the project description actually exist

| Feature | Present? | Where |
|---|---|---|
| Counting function calls | **Yes** | `counters` map in `uprobe.bpf.c`, dumped by `uprobe.c`, printed by `post.c` |
| Packet (header) tracing | **Yes** Headers are parsed and used for filtering| `uprobe.bpf.c` |
| Conditional tracing | **Yes**, a 5-tuple filter with `0` as a wildcard | `target` map + CLI args of `uprobe` |
| Probability sampling | **Yes**, keep about `1/N` of the matches of the first probed function (`0` keeps all) | `sthresh` map + `sample_rate` argument of `uprobe` (section 3.10) |
| uprobe / uretprobe attachment | **Yes** | `do_uprobe` / `do_uretprobe`, `bpf_program__attach_uprobe()` |
| Ring buffer | **No.** There is no `BPF_MAP_TYPE_RINGBUF` / `ring_buffer__*` anywhere in the code. | — |
| Perf buffer | **Yes** | `events` map (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`), `perf_buffer__new/poll` |
| Event timestamps (UTC, ns resolution) | **Yes** | `bpf_ktime_get_ns()` in `uprobe.bpf.c`, clock header written by `uprobe.c`, converted to UTC by `post.c` (section 3.9) |
| Caller-chain stack walking | **Yes**, upward frame-pointer walk (up to 32 frames) on entries that passed the filter and the sampler | `save_path()` / `paths` map in `uprobe.bpf.c`, dumped to `rstacks.bin` by `uprobe.c`, symbolized via `libelf` in `post.c` |
| Post-processing | **Yes**: call count table, UTC event trace, ELF caller graph | `post.c` (links `-lelf`) |
| Scripts | Only the helper `vetap.sh` (namespace setup, listed in section 4.2, not part of the repository) | — |

### 3.1 Function selection: `funcs.conf`

Each line has a function name followed by one or more **offsets inside `/usr/local/bin/dpdk-testpmd`**. A function name can have several offsets. Many of the listed functions are `static inline` DPDK helpers, so they appear in the binary as several separate copies.

```
rte_pktmbuf_read 0x7a6d7d
rte_net_get_ptype 0x7a71d0
rte_lcore_id 0x802749 0x256b80 0x7a9e01 0x2c65e47
...
pmd_rx_burst 0x2c6cc62
pmd_tx_burst 0x2c6d6b1
pkt_burst_io_forward 0x23b96f
rte_eth_rx_burst 0x23ae4e 0x256bcb
common_fwd_stream_transmit 0x23b7ea
```

The current file lists 16 functions and 22 offsets. Both programs read it:

* `uprobe` reads **only the offsets** and attaches a uprobe plus a uretprobe to each one (up to 512 offsets, `LINKS/2`).

* `post` reads **name ↔ offset pairs** to turn addresses back into names (up to 32 pairs, `FUNC`).

> The offsets are specific to one build of `dpdk-testpmd`. Regenerate them for your own binary as described below.

#### 3.1.1 Generating `funcs.conf` offsets

Offsets are taken from the ELF symbol table of the installed binary with `readelf`. For each function:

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

**Files:** `uprobe.bpf.c` (map `counters`, program `do_uprobe`), `uprobe.c` (dump), `post.c` (report).

**Hook:** a uprobe on every offset in `funcs.conf`.

**How it works.** The map key is built from the instruction pointer at the probe, which is the probed address. It is shifted left by one bit so that the lowest bit can mark entry (0) or exit (1). The value is a per-CPU 64-bit counter:

```c
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, FUNC);          // 32
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");
...
// added LSB specifies entry (0) or exit (1)
key = (__u32)(PT_REGS_IP(ctx) << 1);
__u64 init = 1, *val = bpf_map_lookup_elem(&counters, &key);
if (val) (*val)++;
else bpf_map_update_elem(&counters, &key, &init, BPF_ANY);
```

When the loader exits (Ctrl-C / SIGTERM), `uprobe.c` iterates the map with `bpf_map__get_next_key`, sums the per-CPU values, and writes them to `rcounts.bin`. Before the counts, it writes the testpmd load base so that `post` can turn runtime addresses back into file offsets. The same exit path writes `rstacks.bin` from the `paths` map (section 5.1).

> Only **entries** are counted, and only for calls that **pass the packet filter** (section 3.4) and **are kept by the sampler** (section 3.10). The filter and the sampler run on the first offset in `funcs.conf`. With all-wildcard filter arguments (`0 0 0 0 0`) and `sample_rate` `0`, this still means "every IPv4 packet". A `sample_rate` of `N` counts about `1/N` of those hits, plus the nested probes under each kept hit.

### 3.3 Experiment: packet header tracing (argument tracing)

**File:** `uprobe.bpf.c`.

**Hook:** the **first offset** in `funcs.conf` (`do_uprobe_match`). Its **first function argument** is treated as a `struct rte_mbuf *`. Subsequent offsets use `do_uprobe`, which does not inspect function arguments.

**How it works.** The program follows the mbuf to the packet data with `bpf_probe_read_user`. All offsets are hard-coded:

| Constant | Value | Meaning |
|---|---|---|
| (offset 0) | 0 | `rte_mbuf.buf_addr` (pointer to the buffer) |
| `DATA_OFF_OFFSET` | 16 | `rte_mbuf.data_off` (`u16`) |
| `ETHERTYPE_OFFSET` | 12 | Ethernet EtherType |
| `PROTO_OFFSET` | 23 | IPv4 protocol (14 + 9) |
| `SADDR_OFFSET` / `DADDR_OFFSET` | 26 / 30 | IPv4 source / destination |
| `SPORT_OFFSET` / `DPORT_OFFSET` | 34 / 36 | L4 ports (assumes a 20-byte IPv4 header) |
| `NORD_ETH_P_IP` | `0x0008` | `ETH_P_IP` (0x0800) as read from network order on a little-endian CPU |

```c
__u8 *mbuf = (__u8 *)PT_REGS_PARM1(ctx), *buf_addr, *pkt, proto;
if (!mbuf) return 0;
if (bpf_probe_read_user(&buf_addr, sizeof(buf_addr), mbuf) != 0) return 0;
__u16 data_off;
if (bpf_probe_read_user(&data_off, sizeof(data_off), mbuf + DATA_OFF_OFFSET) != 0) return 0;
pkt = buf_addr + data_off;
if (bpf_probe_read_user(&ethertype, sizeof(ethertype), pkt + ETHERTYPE_OFFSET) != 0) return 0;
if (ethertype != NORD_ETH_P_IP) return 0;
```

Ports are read only when `proto` is TCP or UDP.

### 3.4 Experiment: conditional tracing (5-tuple filter)

**Files:** `uprobe.bpf.c` (map `target`), `uprobe.c` (command-line arguments).

**How it works.** The loader takes exactly six arguments. The first five are the filter, stored in a one-entry array map named `target`. The sixth is `sample_rate` (section 3.10):

```
usage: ./uprobe <proto> <src_addr> <dst_addr> <src_port> <dst_port> <sample_rate>
```

(`0` is a wildcard for a filter field, and `0` for `sample_rate` keeps every match.)

* `proto`: IP protocol number as a decimal integer (for example `6` = TCP, `17` = UDP, `1` = ICMP)
* `src_addr` / `dst_addr`: IPv4 dotted-quad, parsed with `inet_pton`, or `0`
* `src_port` / `dst_port`: decimal and converted with `htons`, or `0`

```c
struct flow { __u8 proto; __be32 saddr; __be32 daddr; __be16 sport; __be16 dport; };
...
struct flow *tf = bpf_map_lookup_elem(&target, &key);
if (tf->proto != 0 && proto != tf->proto) return 0;
if (tf->saddr != 0 && saddr != tf->saddr) return 0;
if (tf->daddr != 0 && daddr != tf->daddr) return 0;
if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
    if (tf->sport != 0 && sport != tf->sport) return 0;
    if (tf->dport != 0 && dport != tf->dport) return 0;
}
```

The loader writes the filter into the map with `bpf_map__update_elem(skel->maps.target, ...)` after `uprobe_bpf__load()` and before it attaches the probes. A field set to `0` matches anything. A call is counted and emitted only if every non-zero field matches.

### 3.5 Experiment: uprobe / uretprobe attachment

**File:** `uprobe.c`.

**How it works.** For each offset from `funcs.conf`, the loader creates two links on `/usr/local/bin/dpdk-testpmd`, for any PID (`-1`). The first offset gets `do_uprobe_match`; every later offset gets `do_uprobe`. Every offset also gets `do_uretprobe`:

```c
links[0]     = bpf_program__attach_uprobe(skel->progs.do_uprobe_match, false, -1, BINARY, offs[0]);
links[1]     = bpf_program__attach_uprobe(skel->progs.do_uretprobe,     true,  -1, BINARY, offs[0]);
// i >= 1
links[2*i]   = bpf_program__attach_uprobe(skel->progs.do_uprobe,         false, -1, BINARY, offs[i]);
links[2*i+1] = bpf_program__attach_uprobe(skel->progs.do_uretprobe,      true,  -1, BINARY, offs[i]);
```

* `do_uprobe_match` (`SEC("uprobe")`) applies the 5-tuple filter and the sampler (section 3.10). A kept call increments the counter, raises the thread's depth, emits an **entry** event with key `IP<<1`, and only then records the caller chain.
* `do_uprobe` (`SEC("uprobe")`) does not re-read the packet. It counts, emits an entry and records a chain only while that thread's depth is above zero, which is how a kept hit of the first function pulls the nested probes in with it.
* `save_path` therefore runs only for entries that passed the filter and the sampler. A rejected call costs no stack walk, and `rstacks.bin` (the caller graph) covers exactly the calls that `rcounts.bin` and `revents.bin` also report. Functions that are only *callers* of a kept call still appear in the chain, even if they are never counted themselves (for example `rte_eth_rx_burst`). The exit probe does not record a chain.
* The chain is recorded **after** the entry event, so the ENTER timestamp does not include the up-to-32 frame walk.
* `do_uretprobe` (`SEC("uretprobe")`) does **not** re-read the packet. It emits an **exit** event with key `(IP<<1)|1` only while depth is above zero, then lowers the depth. It does not count.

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

### 3.7 Experiment: post-processing (counts, trace, caller graph)

**File:** `post.c`. Details are in [section 5](#5-post-processing-and-interpreting-results).

### 3.8 Per-thread entry/exit pairing (`depths` map)

**File:** `uprobe.bpf.c` (map `depths`).

At return time the first-argument register no longer holds the mbuf, so the exit probe cannot re-run the filter. Instead, every thread has a nesting counter in `depths`, a hash map keyed by `bpf_get_current_pid_tgid()` with a `u32` value (`max_entries` is `MAX_DEPTH`, 1024). Entries are never deleted.

* **Kept hit of the first function** (`do_uprobe_match`): create the counter at 0 if this thread has none, then add 1, then emit ENTER and record the caller chain. A call that fails the filter or the sampler returns before this, so the counter stays unchanged (section 3.10).
* **Later function** (`do_uprobe`): if the counter is missing or 0, return. Otherwise add 1 and emit ENTER + chain, unless the counter is already at or above `MAX_DEPTH`; in that case the counter is still advanced (so the matching exit stays paired) but nothing is emitted.
* **Exit** (`do_uretprobe`): if the counter is missing or 0, return. Otherwise subtract 1 first, then emit EXIT only if the depth of the matching entry was within `MAX_DEPTH`. Exit events are not counted.

Depth above zero is the whole record of "this thread is inside a kept call". Nested probes do not store a separate keep/drop bit. Every emitted EXIT comes from a thread whose counter was raised by an earlier ENTER, and an entry that was suppressed above `MAX_DEPTH` produces neither an ENTER nor an EXIT.

### 3.9 Event timestamps (UTC)

**Files:** `uprobe.bpf.c`, `uprobe.c`, `post.c`.

Every ENTER/EXIT event carries a timestamp taken inside the eBPF program with `bpf_ktime_get_ns()`, right before the event is sent. The value is nanoseconds on the kernel's monotonic clock (time since boot). bpftime reads it in userspace without a system call: a `strace -f -c` of testpmd under load showed no clock-related syscalls. (strace does not show vDSO calls, so this proves that there are no syscalls, not how the time is read.) The converted UTC times were also compared with `date -u` and agree, which confirms the clock is `CLOCK_MONOTONIC`.

A monotonic time is not a calendar time, so `uprobe` writes a 16-byte header at the start of `revents.bin`: `CLOCK_REALTIME` and `CLOCK_MONOTONIC` in ns, read back to back right before the event loop starts. `post` computes `offset = realtime - monotonic` and prints `ts + offset` as UTC with nanosecond precision. The offset is stored in the file, so a trace can be post-processed later, after a reboot, or on another machine.

```
[2026-11-13T20:53:22.091394069Z] ENTER rte_pktmbuf_read on cpu=1
[2026-11-13T20:53:22.091395154Z] EXIT  rte_pktmbuf_read on cpu=1
```

Things to know when reading these times:

* Consecutive events on one CPU are about 1.1 to 1.4 microseconds apart, even for tiny functions. This is the per-event probe cost, not the function body. In bpftime v0.9.0, `bpf_perf_event_output` pins the thread to its CPU around every call (one `sched_getaffinity` and two `sched_setaffinity` syscalls per event, seen with strace). These syscalls were already there before the timestamps were added. EXIT minus ENTER is good for comparing functions, but each difference includes roughly 1 us of probe overhead.
* The timestamp is taken just before the event is sent, not at the function entry. In `do_uprobe_match` the packet filter runs before it, so that ENTER is slightly late.
* A zero-syscall event path would need a ring buffer (`BPF_MAP_TYPE_RINGBUF`) instead of the perf buffer. That is not implemented.

### 3.10 Probability sampling

**Files:** `uprobe.bpf.c` (map `sthresh`, program `do_uprobe_match`), `uprobe.c` (the sixth argument).

**How it works.** Sampling is a second gate, after the 5-tuple filter, and it runs only in `do_uprobe_match`. That program is attached to the **first offset** in `funcs.conf` (currently `rte_net_get_ptype`). The other offsets use `do_uprobe`, which does not draw its own sample.

`sample_rate` is a decimal integer:

| `sample_rate` | What is kept |
|---|---|
| `0` | Every call that passed the filter. The `sthresh` map is left at 0, and a zero threshold disables the check. |
| `N` ≥ 1 | About `1/N` of those calls. |

For `N` ≥ 1 the loader writes the same threshold into every CPU slot of `sthresh` (`BPF_MAP_TYPE_PERCPU_ARRAY`, one `u64` per CPU so the element size matches the 8-byte per-CPU stride in both Linux BPF and bpftime v0.9.0):

```c
srray[i] = (uint64_t)(UINT32_MAX / sr);   // sr is sample_rate
```

After `match()` succeeds, the probe draws `bpf_get_prandom_u32()` and drops the call when the draw is greater than or equal to that threshold:

```c
const __u64 *sth = bpf_map_lookup_elem(&sthresh, &zkey);
if (sth && *sth != 0 && (__u64)bpf_get_prandom_u32() >= *sth) return 0;
```

`UINT32_MAX / N` divided by 2^32 is just under `1/N` (`N = 1` drops only the single value `UINT32_MAX`, so it keeps essentially everything). A dropped call returns before the counter update, before `depths` is incremented, before the ENTER event, and before its caller chain is recorded. Because the other probes emit only while that thread's depth is above zero, the nested calls under a dropped hit are omitted too. A kept hit is counted, opens a depth level, and the probes under it are traced in full. Sampling is one draw per hit of the first function, not one draw per nested event.

Counts, the event trace and the caller graph are therefore a sample of the filtered traffic. Multiply a count by `N` for a rough estimate of the full population. The estimate has the usual sampling noise, and it is exact only in expectation.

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
[terminal 2]  Ctrl-C                           (flushes revents.bin / rcounts.bin / rstacks.bin)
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

**4. Terminal 2: load the eBPF program through bpftime** (in the project directory). `uprobe` takes exactly six arguments: the filter `proto src_addr dst_addr src_port dst_port` (`0` = wildcard) and a `sample_rate` (`0` = keep every match, `N` = keep about 1/N; section 3.10). It reads `funcs.conf` from the current directory by itself, so **do not pass `funcs.conf` as an argument**: a seventh argument makes `uprobe` print its usage message and exit.

```bash
git clone <project-repo-url> bpftime-experiments   # if you do not have the project source yet
cd bpftime-experiments        # must contain funcs.conf
# trace all IPv4 packets (all wildcards, no sampling)
sudo -E ~/.bpftime/bpftime load ./uprobe 0 0 0 0 0 0
# or: only TCP packets from ns1 (10.1.1.1) to ns2 (10.1.1.3), any ports
sudo -E ~/.bpftime/bpftime load ./uprobe 6 10.1.1.1 10.1.1.3 0 0 0
# or: only the iperf3 data direction (TCP to the default iperf3 port 5201)
sudo -E ~/.bpftime/bpftime load ./uprobe 6 10.1.1.1 10.1.1.3 0 5201 0
# or: the same filter, keeping about 1 in 100 hits of the first function
sudo -E ~/.bpftime/bpftime load ./uprobe 6 10.1.1.1 10.1.1.3 0 5201 100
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

* Stop the loader with **Ctrl-C** in the `bpftime load` terminal (terminal 2). Counts and stacks are written **only on exit**, after the polling loop ends. Events are streamed to `revents.bin` while the loader runs.
* Stop iperf3 server (Ctrl-C in terminal 4) and testpmd:

```bash
ls -l revents.bin rcounts.bin rstacks.bin
testpmd> stop                 # also prints forwarding statistics
testpmd> quit
```

**10. Post-process** (see section 5):

```bash
./post funcs.conf > post.txt
```

The output is large, because every ENTER/EXIT event is printed: about 776k lines for a 5 s iperf3 run. Open `post.txt` with `less`, or look at the counts and the graph with `head` and `sed -n '/caller graph/,$p' post.txt`.

### 4.3 Sample output

The outputs below come from a test run of the procedure above. `funcs.conf` was regenerated with `readelf` for that run's testpmd build (section 3.1.1) and listed `rte_net_get_ptype`, `rte_mbuf_raw_alloc`, `rte_pktmbuf_free`, `pmd_rx_burst`, `pmd_tx_burst` and `pkt_burst_io_forward`.

**Run 1: all IPv4 packets** (`./uprobe 0 0 0 0 0`)

The commands in these two runs predate `sample_rate`. The same "keep every match" behavior is now a trailing `0` (`./uprobe 0 0 0 0 0 0` and `./uprobe 6 10.1.1.1 10.1.1.3 0 5201 0`).

iperf3 client summary:

```
[ ID] Interval           Transfer     Bitrate         Retr
[  5]   0.00-5.00   sec   175 MBytes   294 Mbits/sec   39            sender
[  5]   0.00-5.04   sec   173 MBytes   288 Mbits/sec                  receiver
```

testpmd statistics after `stop`:

```
  +++++++++++++++ Accumulated forward statistics for all ports+++++++++++++++
  RX-packets: 190051         RX-dropped: 0             RX-total: 190051
  TX-packets: 190051         TX-dropped: 0             TX-total: 190051
  ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
  CPU cycles/packet=64364.19 (busy cycles=12232477826 / total io packets=190051) at 2400 MHz Clock
```

`./post funcs.conf` (event trace shortened; `post` now prints the counts as a table, the trace with UTC timestamps, then the caller graph).

Counts from that run (shown here in the table format the current `post` prints) and its event trace (recorded before the UTC timestamps of section 3.9):

```
----<function call counts>----
function                            | calls
-----------------------------------------------------
rte_pktmbuf_free                    | 190048
rte_net_get_ptype                   | 190048

----<entry and exit events>----
ENTER rte_net_get_ptype on cpu=1
EXIT  rte_net_get_ptype on cpu=1
ENTER rte_pktmbuf_free on cpu=1
EXIT  rte_pktmbuf_free on cpu=1
EXIT  pmd_tx_burst on cpu=1
EXIT  pkt_burst_io_forward on cpu=1
...
```

The caller graph replaced the older event-replay graph (the `* --[n]--> name` listing), so the
graph of that run is not reproduced here. Its shape is the merged tree explained in section
5.2: the outermost testpmd caller at the root, one level per caller frame, and the probed
functions as nodes, each carrying the number of kept entries whose chain goes through it.
Functions that are only callers of a kept call (`pmd_rx_burst`, `pkt_burst_io_forward`)
appear in this tree even though they have no ENTER events of their own.

**Run 2: iperf3 data direction only** (`./uprobe 6 10.1.1.1 10.1.1.3 0 5201 0`, 3 s iperf3 run; testpmd forwarded 129124 packets in total)

```
----<function call counts>----
function                            | calls
-----------------------------------------------------
rte_pktmbuf_free                    | 85675
rte_net_get_ptype                   | 85675
```

The filter keeps only the ns1 → ns2 TCP data packets, so the counts are lower than the total number of forwarded packets. In both runs, `pmd_rx_burst`, `pmd_tx_burst`, `pkt_burst_io_forward` and `rte_mbuf_raw_alloc` have no ENTER events, because their first argument is not an `rte_mbuf *` (limitation 1). This sample was recorded before the per-thread pairing (section 3.8). The unmatched EXIT events in it came from the old uretprobe, and they no longer appear.

**Event lines with timestamps.** Since section 3.9, every ENTER/EXIT line starts with a UTC time in brackets. A real excerpt:

```
[2026-11-13T20:53:22.091394069Z] ENTER rte_pktmbuf_read on cpu=1
[2026-11-13T20:53:22.091395154Z] EXIT  rte_pktmbuf_read on cpu=1
[2026-11-13T20:53:22.091396344Z] ENTER rte_pktmbuf_read on cpu=1
[2026-11-13T20:53:22.091397433Z] EXIT  rte_pktmbuf_read on cpu=1
```

The event lines in the two sample runs above were recorded before this change, so they show the older format without times.

---

## 5. Post-processing and interpreting results

### 5.1 File formats (binary, little-endian, native)

| File | Layout |
|---|---|
| `rcounts.bin` | `u64 base` (testpmd load base, the first mapping of `/usr/local/bin/dpdk-testpmd` in `/proc/<pid>/maps`), followed by repeated `{ u32 key; u64 count; }` (12 bytes each, unpadded) |
| `revents.bin` | A 16-byte header `{ u64 realtime_ns; u64 monotonic_ns; }` (`CLOCK_REALTIME` and `CLOCK_MONOTONIC`, read when `uprobe` started), followed by repeated 16-byte records `{ u32 key; u32 cpu; u64 ts; }` in the order the perf buffer delivered them. `ts` is `bpf_ktime_get_ns()` (ns, monotonic). |
| `rstacks.bin` | `u64 base`, followed by repeated records `{ struct path_key; u64 count; }`. `path_key` is `{ u64 leaf; u32 nframes; u32 pad; u64 frame[32]; }` (272 bytes). `leaf` is the probed instruction pointer. `frame[0]` is the return address in the direct caller, and each later slot is one frame further up. `count` is the number of entries that had this exact chain, summed over CPUs. |

`key` is `(runtime_IP << 1) | is_exit`, truncated to 32 bits.

Older `revents` files (8-byte records, or no 16-byte header) cannot be read by the current `post`. `uprobe` rewrites `revents.bin` on every run, so this only matters for traces saved from older versions.

### 5.2 What `post` does

```bash
./post <function mappings file>      # normally: ./post funcs.conf
```

1. **Mapping:** reads every `name offset...` line into a symbol table of `(offset, name)` pairs. The very first offset in the file is the filter probe and is marked `[FILTER]` in the graph.
2. **Address decoding:** for every key it uses `decode_uprobe_offset(key, base)` (`(key - (u32)(base << 1)) >> 1`), which removes the ASLR base and the entry/exit bit, and `decode_uprobe_is_exit(key)` (`key & 1`). It then looks up the name.
3. **Call counts:** reads the base and the `{key, count}` records from `rcounts.bin`, decodes each key, and prints the `function | calls` table in `funcs.conf` order. Counters whose offset is not in the mapping file are ignored. A missing `rcounts.bin` is reported on stderr but does not stop the trace or the graph.
4. **Event trace:** reads the clock header, computes the UTC offset, and prints `[<UTC time>] ENTER name on cpu=N` / `[<UTC time>] EXIT  name on cpu=N` in file order. The time is ISO 8601 UTC with nanoseconds, for example `2026-11-13T20:53:22.091394069Z`. Events whose offset is not in the mapping (wrong base, stale files) are counted and reported on stderr.
5. **Caller graph:** if `rstacks.bin` is present and non-empty, reads the `FUNC` symbols (start and size) from `/usr/local/bin/dpdk-testpmd` using `libelf`. Each saved address is turned into a file offset by subtracting the base, then into the symbol whose range contains it. Frames that fall outside the binary are dropped, so the chain stops at the outermost testpmd function. The chain is reversed and the probed function is appended, and the path's count is added to every edge. The merged tree is printed under `----<caller graph>----`. A node that repeats on the path is printed and not expanded again. Two paths through the same root share that root:

```
A (1000000)
 ├── B (999000)
 │    └── rte_eth_rx_burst (999000)
 └── C (1000)
      └── rte_eth_rx_burst (1000)
```

An empty or truncated `rstacks.bin` (loader killed, or no packet matched the filter) only skips the graph; the counts and the trace are still printed.

### 5.3 Interpreting the results

* **Counts** are the number of **filtered and sampled** entries per probed address, summed over all CPUs (sections 3.4 and 3.10). If a function has several offsets (inlined copies), `post` prints one line per offset, all with the same name. Add them up for a per-function total. With `sample_rate` `N`, multiply by `N` for a rough estimate of the unsampled count.
* **Events** are only events that passed the filter and were kept by the sampler. The `cpu` value is the CPU that emitted the event, which tells you which lcore handled the packet.
* **Timestamps** are comparable across CPUs (same clock) and increase per CPU. The file order is not global time order, because the perf buffer is drained per CPU. Sort on the time column if you need one global timeline. See section 3.9 for the probe overhead that every ENTER/EXIT difference includes.
* **The caller graph** is built only from entries that passed the filter and the sampler, so it describes the same set of calls as the counts and the trace. A million entries of one chain are one record. The number on a node is the number of entries whose chain goes through that edge. The walk uses the frame pointer and stops after 32 frames, at a broken frame, or at the first address that is not a function in `dpdk-testpmd`. Inlined functions and tail calls leave no frame, so they do not appear. The graph is a lifetime aggregate: it has no timestamps, no CPU and no flow key, so a chain cannot be attributed to one packet.
* Functions that are not called while the first probed function (`offs[0]`, currently `rte_net_get_ptype`) is active on the same thread do not appear in `rcounts.bin`, `revents.bin`, or `----<caller graph>----` because `depths[tid] == 0` when they run. The exception is the *call chain* of a kept call: those functions appear as ancestors in `----<caller graph>----` (for example `pmd_rx_burst`, `pkt_burst_io_forward`) even though they have no events of their own.

---

## 6. Troubleshooting and known limitations

### 6.1 Troubleshooting

| Symptom (message printed by the tools) | Likely cause / fix |
|---|---|
| `usage: ./uprobe <proto> <src_addr> <dst_addr> <src_port> <dst_port> <sample_rate> (use 0 as wildcard)` | `uprobe` needs exactly 6 arguments. Use `0 0 0 0 0 0` for "every IPv4 packet, no sampling". |
| `failed to open funcs.conf: ...` | `funcs.conf` is not in the current directory. Run from the project directory. |
| `invalid offset '...' in funcs.conf` / `no offsets found in funcs.conf` | Malformed `funcs.conf`. It must be space-separated, with numbers in hex (`0x..`) or decimal. |
| `pid not found` | testpmd is not running, or its process name is not `dpdk-testpmd`. Start testpmd **before** `uprobe`. |
| `bin base not found` | testpmd was not started from `/usr/local/bin/dpdk-testpmd`, for example `./build/app/dpdk-testpmd`. Install it with `meson install` or change `BINARY` in `uprobe.c`. |
| `usage: ...` right after `bpftime load ./uprobe funcs.conf ...` | `funcs.conf` was passed as an argument. `uprobe` reads it from the current directory; pass only the 5 filter arguments and `sample_rate`. |
| `failed to pass sample_rate to eBPF` | The loader could not write the per-CPU threshold into `sthresh`. Check the libbpf message on stderr. |
| `Cannot find device "tap0"` from `vetap.sh` | testpmd is not running (the TAP interfaces exist only while it runs), or `vetap.sh` already moved them into the namespaces. |
| iperf3 client cannot connect | Forwarding not started (`testpmd> start`), or the namespaces were not recreated after a testpmd restart. Check with `sudo ip netns exec ns1 ping -c 3 10.1.1.3`. |
| bpftime looks for libraries under `/root/.bpftime` | Run it with `sudo -E` so your `HOME` (and `~/.bpftime`) is kept. |
| `<offset>: failed to attach uprobe` / `uretprobe` | The offset is not valid for your binary. Regenerate `funcs.conf` (section 3.1.1). |
| `failed to load and verify BPF skeleton` | Check the libbpf messages printed to stderr. Make sure the program was built against bpftime's libbpf/vmlinux. |
| `perf_buffer__new failed` / `perf_buffer__poll failed: <err>` | The perf event array is not available, or bpftime is not intercepting the calls. Make sure you started it with `bpftime load`. |
| Build cannot find `vmlinux.h` / bpftool sources | Run `git submodule update --init --recursive` in the bpftime checkout, and verify `BPFTROOT` points to the bpftime root directory. |
| `rcounts.bin` or `rstacks.bin` empty or missing | The loader was killed with SIGKILL, or exited on an error. Both files are written only after a clean SIGINT/SIGTERM. |
| `failed to read symbols from /usr/local/bin/dpdk-testpmd` | `post` could not open the binary, so the caller graph is skipped. The counts and the event trace are still printed. |
| caller graph shows addresses instead of names, or the first frame is not a testpmd function | The entry registers were not the caller's frame pointer and return address. The saved chain is then not a testpmd call stack. |
| `post` prints nothing for some functions | They were not invoked while a kept `offs[0]` call was active (`depths[tid] == 0`) — including calls the filter or the sampler dropped, whose chains are no longer recorded either — or the mapping/offset does not match the decoded address. |
| `post`: `could not read binary base from rstacks.bin (empty or truncated)` | The loader was killed (SIGKILL) before its clean-exit dump, so `rstacks.bin` is incomplete. The counts and the trace are still printed; capture a new run for the graph. |
| `post`: `event(s) skipped: their offset is not in the mapping file` | `revents.bin`/`rstacks.bin` and the mapping file (or the binary) come from different builds, or the base was mis-detected. Regenerate `funcs.conf` for the binary in use. |
| `post` prints absurd times, or `could not read header from revents.bin` | `revents.bin` comes from an older version (8-byte records, or no 16-byte header). Capture a new trace with the current `uprobe`. |
| `uprobe` does not exit on Ctrl-C | The event payload passed to `bpf_perf_event_output` is larger than 12 bytes. Under bpftime v0.9.0 a 16-byte payload hung the loader (root cause not found). Keep the payload at 12 bytes or less, and test Ctrl-C after every change to it. |

### 6.2 Known limitations

1. **The first probed offset (`offs[0]`) must take `struct rte_mbuf *` as its first argument.** `do_uprobe_match` is attached exclusively to `offs[0]` (currently `rte_net_get_ptype`) and reads `PT_REGS_PARM1` as an `rte_mbuf *`. All subsequent offsets (`offs[1..]`) use `do_uprobe`, which does **not** read `PT_REGS_PARM1` and works with any function signature (for example `rte_constant_bswap16` and `rte_ipv4_hdr_len`), provided they execute nested under an active matched call (`depths[tid] > 0`). Functions outside the call scope of a kept `offs[0]` call are not recorded in `rcounts.bin`, `revents.bin` or `rstacks.bin`. Functions above such a call appear in the caller graph as ancestors.
2. **Nesting and thread limits.** `depths` holds at most 1024 threads (`MAX_DEPTH`), and entries are never removed, so a long-running process with many short-lived threads can exhaust the map. Calls at nesting depth 1024 or deeper still advance the counter (so their exits stay paired) but emit no ENTER/EXIT and record no chain.
3. **A nested `offs[0]` call that fails the filter loses one exit.** The exit probe cannot re-run the filter, so if `offs[0]` is re-entered on the same thread inside an open kept window and the inner call is rejected, the inner exit probe still lowers the parent's depth: the parent's EXIT can be dropped and later events in that window are lost. The counter still returns to 0. `rte_net_get_ptype` is not re-entrant in testpmd, so this is not expected in the current setup.
4. **Exit address decoding.** `post` assumes that the IP seen in the uretprobe decodes to the same function offset as the entry. With kernel uretprobes, the IP at return is the caller's return address. Under bpftime v0.9.0, the exit-probe address decodes to the same function as the entry; this was verified in a test run.
5. **Inlined call sites are invisible.** The `funcs.conf` offsets are real `FUNC` symbols (out-of-line LOCAL copies of `static inline` helpers, section 3.1.1), so they have a normal call and return. Calls that the compiler inlined into their caller have no symbol and are never probed, so counts cover only the out-of-line copies you listed.
6. **Fixed packet layout:** untagged Ethernet + IPv4 with a 20-byte header (no IP options, no VLAN, no IPv6). Ports are read at fixed offsets 34/36. Only the first segment (`buf_addr + data_off`) is parsed.
7. **Little-endian only:** `NORD_ETH_P_IP` is hard-coded as `0x0008`.
8. **Hard-coded paths:** `/usr/local/bin/dpdk-testpmd`, `funcs.conf`, `revents.bin`, `rcounts.bin`, `rstacks.bin`. `pidof` takes the **first** PID when several testpmd instances are running.
9. **Size limits:** `counters` has 32 entries (`FUNC`). `paths` holds at most 1024 distinct caller chains; updates beyond that are dropped silently. The loader accepts at most 512 offsets (1024 links). `post` grows its symbol and edge tables dynamically, so the mapping file is no longer capped at 32 pairs.
10. **32-bit keys:** `IP << 1` is truncated to 32 bits. Decoding works only if the offset inside the binary is below 2 GiB, which holds for testpmd.
11. **Counts only on clean exit.** The map is dumped after the poll loop ends.
12. **`post` loads its whole edge list on the stack and does a linear search.** That is fine for the small configs used here.
13. The **offsets in `funcs.conf` are build-specific.** They must be regenerated with `readelf` (section 3.1.1) whenever testpmd is rebuilt.
14. **Event payload is limited to 12 bytes.** Payloads of 4, 8 and 12 bytes were tested and work. With 16 bytes, `uprobe` hangs on Ctrl-C under bpftime v0.9.0. The cause is unknown: `bpf_perf_event_output` and bpftime's perf buffer have no size check that explains it. Adding fields to the event (for example the pid) needs this limit to be understood first.
15. **The UTC offset is fixed when the loader starts.** The two clock reads are separate calls (an error of tens of nanoseconds), and a later step of the wall clock (manual change, NTP step) is not reflected in a trace that was already written.
16. **Timestamps include probe overhead.** Each event costs about 1 us (section 3.9), and the time is taken when the event is sent, not at the function boundary.
17. **Sampling is one draw on the first function in `funcs.conf`.** Nested probes are kept or dropped with that draw; they are not sampled on their own. `sample_rate` `0` keeps every match. The kept fraction for `N` ≥ 1 is `(UINT32_MAX / N) / 2^32`, just under `1/N`. Counts in `rcounts.bin`, the trace and the caller graph are all of the sample (section 3.10).
18. **The caller walk goes up only.** It records who called a probed function, not the functions that probed function calls. A chain longer than 32 frames is cut. A frame without a frame pointer, an inlined helper, or a tail call is missing. The first run should be checked: the caller directly above a probed function must be a real testpmd function.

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
