# Benchmark corpus

For new report-linked samples, use the [sample question set](SAMPLE-QUESTIONS.md).
The [email/feed intake design](EMAIL-INTAKE.md) describes a proposed isolated
queue and immutable run archive; that service is not deployed.

The manifest pins five inputs. It includes NIST Juliet C/C++ 1.3, a sparse
checkout of Trail of Bits' native DARPA CGC port, two OpenWrt firmware
releases around a known `ubusd` fix, and fzf 0.75.0 for Windows x86-64.
Raw datasets stay outside Git.

```bash
python3 scripts/corpus_intake.py list
python3 scripts/corpus_intake.py fetch fzf-0.75.0-windows-amd64
python3 scripts/corpus_intake.py fetch \
  openwrt-bpi-r3-mini-24.10.3 openwrt-bpi-r3-mini-24.10.4
python3 scripts/corpus_intake.py verify \
  openwrt-bpi-r3-mini-24.10.3 openwrt-bpi-r3-mini-24.10.4
```

`fetch` is the only command that opens the network. It accepts HTTPS from the
hosts listed in the manifest, refuses credentials in URLs, caps bytes, verifies
publisher SHA-256 values, and never unpacks or executes a download. The CGC
source is a no-prompt, no-hooks sparse checkout of one exact commit. Git's
transfer cap is checked after checkout, so run it in a quota-limited scratch
volume when a hard storage ceiling matters.

## Evidence chains

Juliet is a retrieval calibration set, not a realistic firmware set. Compile
matched good and bad variants with the same compiler, optimization, hardening,
and architecture. Keep the source case ID as ground truth. Measure whether a
top-k region leads to the labelled sink and whether `verify` finds the caller;
do not score an import name alone as a detected vulnerability. Start with the
manifest's seven memory, lifetime, arithmetic, null, and command-injection
CWEs, then stratify by flow variant and optimization level.

CGC supplies the harder middle tier. Its native port has patched and unpatched
binaries, POLLs for normal behavior, and POVs for the planted flaws. The
manifest sparse-checkouts Palindrome, basic_messaging, and a frozen stride of
seven more `linux-working.txt` names. Build those controls in a disposable
Linux builder. Compare the static brief and `handoff.next_argv` decompile
loop across each pair without reading the README first. Run POLLs or POVs
only in a throwaway VM or container with no egress, no host mounts, a
non-root user, resource limits, and core dumps kept inside the scratch volume.
The ordinary r2b benchmark should remain static.

The Kali Pi result is recorded in
[`darpa-cgc-pilot.md`](case-studies/darpa-cgc-pilot.md) and
[`darpa-cgc-pilot.json`](case-studies/darpa-cgc-pilot.json). Quick briefs of
all 18 i386 ELFs ranked only `entry:main`. Following `next_argv` decompiled
the planted site on Palindrome (`cgc_check`, 0x80 vs 0x40). It missed
basic_messaging and six other challenges under a two-hop budget. POLLs
passed both original variants. Official type 1 POVs did not register a core
under qemu-user without gdb.

The Kali Pi retrieval slice is recorded in
[`nist-juliet-pilot.md`](case-studies/nist-juliet-pilot.md) and
[`nist-juliet-pilot.json`](case-studies/nist-juliet-pilot.json). Seven
baseline `*_01` flow variants were compiled good-only and bad-only as
aarch64 Linux ELFs at `-O0 -g`. Quick ranking never isolated the labelled
sink function (`0/14` at k=1, 3, and 5). `verify` found a
dynamic/non-constant libc-sink caller when one existed, on both the good
and bad binary. Identical ranking is the expected negative control: an
import name is a place to inspect, not a detected CWE. An earlier Darwin
Mach-O smoke of CWE-121 `src_char_declare_cpy_01` showed the same two
region types and a dynamic `__strcpy_chk` caller; generated r2 and
`verify` commands now preserve fortified import names. The ELF run is
the recorded Linux calibration.

The OpenWrt pair is the firmware tier. Verify both image hashes, inventory them
without extraction, then use `--extract` only where bubblewrap is available.
Hash every extracted child, match paths across releases, and analyze changed
ELFs rather than treating the wrapper as code. The existing
[`openwrt-ubusd-release-delta.json`](case-studies/openwrt-ubusd-release-delta.json)
links the image pair, selected child, call sites, decompilation, advisory, and
fix commit. The Kali replay also briefed the other two changed ELFs: `busybox`
is rebuild noise (eight-byte banner timestamp); `odhcpd` strcpy site counts
moved and were not followed to a patched routine. Tagged `insights --tag ubusd`
did not collapse the two `ubusd` hashes.

Report at least these measures:

- region recall at 1, 3, and 5;
- caller recall after `verify`;
- patched/unpatched ranking stability and changed-function localization;
- false leads from imports, strings, and signatures without caller/data flow;
- abstention when required tools or isolation are unavailable;
- elapsed time, peak stored bytes, tool versions, input hash, and replay argv.

Large vendor collections are useful for diversity and duplicate detection, but
not as primary truth sets. The neighboring Firmware-Dataset checkout can be
sampled locally by vendor, architecture, format, size, and exact SHA-256. Its
FTP-era URLs and redistribution terms vary, so do not mirror those binaries or
label them vulnerable without an advisory and a fixed comparison image.

## Safety boundary

`brief`, `verify`, and `decompile` are static wrappers. Firmware inventory no
longer carves files unless `--extract` is explicit. Extractors fail closed when
bubblewrap and its `--unshare-net` isolation are unavailable; the
`allow_unsafe_fallback` setting exists only for trusted inputs on an already
isolated host. Frida, GEF, and web script execution remain separate opt-ins.
