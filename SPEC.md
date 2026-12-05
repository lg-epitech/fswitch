# `fswitch` — Technical Specification

> **Status:** Converged Specification (Unanimous 3/3 Council Sign-Off after 3 Rounds)  
> **Language:** Rust (2024 edition, single static musl-compatible binary, zero C FFI)  
> **Scope:** Small, high-assurance Linux CLI (`~7–10k LOC` across M0–M3) addressing two tightly linked problems with one shared pure-Rust NTFS engine.

---

## 1. Problem Statement & Dual Mission

Linux users with NTFS partitions face two compounding failures in existing tooling:

1. **Problem 1 — Poor native NTFS tooling on Linux:** `ntfs-3g` runs over FUSE with poor throughput; kernel `ntfs3` refuses dirty or damaged volumes with minimal diagnostics; `ntfsfix` only clears basic flags. Diagnosing or salvaging a damaged NTFS drive routinely forces users to spin up a Windows VM and run `chkdsk`.
2. **Problem 2 — No zero-copy in-place NTFS → ext4 migration:** Migrating an NTFS partition to ext4 normally requires a second drive of equal capacity (or slow `fstransform` physical block shuffles that rewrite 100–200% of the disk). Existing zero-copy prior art (`ntfs2btrfs`) targets Btrfs only.

`fswitch` solves both with **one shared pure-Rust NTFS engine**:

- **Pillar 1 (Native-Performance NTFS Suite — `M0`):** Fast, mount-free, read-only NTFS inspection, corruption auditing, unmounted MFT search/`du`, and LBA-sorted salvage directly on Linux.
- **Pillar 2 (Zero-Copy `ntfs → ext4` Migration + Dual-Index Probation — `M1–M3`):** Synthesizes ext4 metadata in NTFS free space, leaves eligible file data at its original physical LBAs (zero bulk copy), proves correctness against independent tools *before overwriting a single NTFS byte*, and enters **Dual-Index Probation (DIP)** for instant O(1) rollback with zero external storage.

> **Looking for Btrfs today?** Use [`ntfs2btrfs`](https://github.com/maharmstone/ntfs2btrfs).  
> **Volume >98% full or cluster size <4 KiB with no relocation room?** Use [`fstransform`](https://github.com/cosmos72/fstransform) or copy to a second disk.

---

## 2. Council Decision Record

Three independent council members (**Claude Opus 5.5**, **GPT-6.2 Astra**, **Gemini 4 Neon**) evaluated 7 candidate architectures across 3 rounds (Ideation → Review & Selection → Second Ideation & Convergence):

| # | Candidate Architecture | Round 2 Avg | Verdict |
|---|---|---:|---|
| **A** | **Zero-Copy `flex_bg` + `sparse_super2` Direct Ext4 Synthesizer** | **8.2 / 10** | **Selected (Unanimous 3/3 after Round 3)** |
| **C** | `dm-snapshot` + `snapshot-merge` Probation Envelope | 7.3 / 10 | Deferred as optional `--probation=snapshot` in **v2** |
| **E** | CoW Zero-Copy NTFS → Btrfs Transmuter | 6.3 / 10 | Rejected (duplicates `ntfs2btrfs`, misses ext4) |
| **B** | Live Convergent Pre-Copy (Reservation File + MFT Diff) | 5.3 / 10 | Rejected (`ntfs3` page-cache incoherency / torn reads) |
| **D** | `ublk` Virtual Projection / Involution Remapper | 4.7 / 10 | Rejected (mini-FTL complexity; `flex_bg` shrinks collisions to ~0.5 MiB/TiB) |
| **F** | Tail-First `dm-linear` Accordion + Union-FUSE | 4.1 / 10 | Rejected (100% data copied, no rollback, no Problem 1 synergy) |
| **G** | Physical Block Shuffle / `ntfsresize` + Tail Copy | 3.5 / 10 | Rejected (100–200% data moved, document as fallback) |

### Key Converged Decisions (Round 3)

| Decision | Outcome | Why |
|---|---|---|
| **Pre-evacuating colliding clusters inside NTFS** | **Rejected (3–0)** | Mutating live `$MFT`/`$Bitmap` before cutover breaks zero-NTFS-writes safety; `$Boot` + backup VBR remain immovable anyway. Relocating collisions into NTFS free space for ext4 achieves the same result without touching NTFS. |
| **Dual-Index Coexistence & O(1) Switch-Back** | **Adopted as Dual-Index Probation (DIP)** | Marking both `/.fswitch/ntfs-anchor` and all migrated inodes `EXT4_IMMUTABLE_FL` enforces **Invariant P** (`NTFS_allocated ⊆ ext4_allocated`) in the kernel, enabling bit-exact millisecond rollback with zero external storage. |
| **Pure-Rust `ext4_synth` vs `libext2fs` FFI** | **Pure-Rust write-once `ext4_synth` (2–1)** | Safety by construction (complete write set validated before any `pwrite`), exact `flex_bg` inode-table/backup placement, single static musl binary, and true triple-implementation verification (`ext4_synth` → C `e2fsck` → kernel `ext4`). Stock `e2fsprogs` (`tune2fs`, `e2fsck`) handles journaling and HTree directories at `finalize`. *(GPT Astra preferred guarded `libext2fs`; mitigated via M1 sparse-image + overlay CI suite.)* |
| **Btrfs vs Ext4 target** | **Ext4 flagship (3–0)** | Fills the real tooling gap; shares the fast Rust NTFS core; `ntfs2btrfs` already covers Btrfs. |

---

## 3. Crate Architecture

`fswitch` is a single Cargo package: a library whose modules are the layers below, and the `fswitch` binary on top of it. The parsing, planning, and ext4 serialization modules are `#[forbid(unsafe_code)]` and operate on abstract `BlockReader` / `BlockSink` traits so 100% of their logic runs deterministically on in-memory buffers, sparse files, and fuzzers. The crate as a whole denies `unsafe`, and only `migrate::sys` allows it.

```text
fswitch/
├── src/
│   ├── lib.rs              # #![deny(unsafe_code)] Declares the modules below
│   ├── ntfs_core/          # #[forbid(unsafe_code)] Tolerant, streaming read-only NTFS engine
│   │   ├── boot.rs         # Primary & backup $Boot BPB parser + geometry validator
│   │   ├── mft.rs          # Runlist-ordered bulk $MFT reader, USA fixup validation,
│   │   │                   # $ATTRIBUTE_LIST stitching, $DATA/$FILE_NAME/$SI/$REPARSE/$EA, LZNT1
│   │   ├── bitmap.rs       # $Bitmap reader + interval set / free-extent allocator
│   │   ├── index.rs        # $I30 ($INDEX_ROOT / $INDEX_ALLOCATION) directory verifier
│   │   ├── logfile.rs      # $LogFile RSTR/RCRD clean-shutdown check, $Volume flags, hiberfil check
│   │   └── model.rs        # Canonical VolumeModel IR + volume fingerprint (BLAKE3)
│   ├── ntfs_ops/           # #[forbid(unsafe_code)] Problem 1: audit, find, du, inspect, salvage
│   │   ├── audit.rs        # Sweeping-interval cross-link/bitmap auditor + conversion triage
│   │   ├── query.rs        # Unmounted fast find / du / ls / inspect (NDJSON + human)
│   │   └── salvage.rs      # LBA-sorted tolerant extractor + $MFTMirr fallback + lost+found
│   ├── ext4_plan/          # #[forbid(unsafe_code)] Pure deterministic VolumeModel → Plan / Refusals
│   │   ├── geometry.rs     # Block groups, inodes_per_group fitting, sparse_super2 group picker
│   │   ├── place.rs        # Collision detection, resident/VDL allocation, Invariant P anchor builder
│   │   └── budget.rs       # Exact reporting: staged, relocated, source-overwritten, undo bytes
│   ├── ext4_synth/         # #[forbid(unsafe_code)] Narrow write-once ext4 emitter (~1.5–2k LOC)
│   │   ├── super_gd.rs     # ext4_super_block + 64-byte ext4_group_desc + CRC32C
│   │   ├── inode.rs        # 256-byte ext4_inode (zeroed tables, ns timestamps, i_crtime, +i flag)
│   │   ├── extent.rs       # Bottom-up extent trees (split >32,768 blocks, UNWRITTEN past VDL)
│   │   └── dir.rs          # Linear directory blocks + metadata_csum tail, hard links, fast symlinks
│   ├── migrate/            # Linux storage orchestration (O_EXCL, write-guard, dm-linear, commit)
│   │   ├── device.rs       # BlockDevice/OsDevice (root, mountinfo, O_EXCL), disk guardrails, CommitShield
│   │   ├── guard.rs        # 50-LOC runtime write-guard: enforces writes ⊆ (NTFS_free \ H), no discard
│   │   ├── preview.rs      # R/O dm-linear assembly, e2fsck -fn, blkid/wipefs, dumpe2fs, FIEMAP/BLAKE3
│   │   ├── undo.rs         # Dual-copy CRC32C undo/redo record (host file + FSWITCH_UNDO_V1 on-disk)
│   │   ├── part.rs         # GPT/MBR partition-type change, worked out as writes before the commit
│   │   ├── seal.rs         # Mount-free reader of the synthesized ext4 + DIP seal verification
│   │   ├── commit.rs       # 5-step ordered barrier, partition-type update, recover, rollback, finalize
│   │   ├── sys.rs          # The crate's only `unsafe`: geteuid, sigprocmask, mlock, FIEMAP
│   │   └── snapshot.rs     # (v2) Optional dm-snapshot + snapshot-merge (--probation=snapshot)
│   ├── main.rs             # Single static CLI binary (exit codes: 0 ok, 1 warn, 2 corrupt or commit, rollback or finalize interrupted, 3 refused with zero writes)
│   └── cli/                # What the commands do: NTFS reports, source/target detection, migrate steps
└── tests/                  # Integration tests, one file per layer plus the binary from the outside
    └── common/             # mkntfs/Windows fixtures, corruption injector, dm-log-writes harness
```

**I/O model:** Plain `pread` with multi-MiB aligned sequential reads along `$MFT`'s runlist plus `rayon` parallel record parsing. Defer `io_uring` unless benchmarks on fragmented NVMe MFTs prove syscall overhead is the bottleneck.

---

## 4. Pillar 1 — Native-Performance NTFS Tooling (`M0`)

`M0` is **100% read-only on NTFS** and delivers standalone value on Linux without mounting `ntfs-3g` or booting a Windows VM.

### Core Commands

| Command | Behavior |
|---|---|
| `fswitch info <dev>` | Prints BPB geometry, cluster size, volume serial, `$Volume` dirty flag, `$LogFile` clean/dirty state, hibernation/Fast Startup status, `$MFT` fragmentation, and free space. |
| `fswitch audit <dev> [--json]` | Full structural check in one sequential `$MFT` pass + sorted-interval sweep (memory $O(\text{extents})$, independent of volume TB): detects USA fixup mismatches, `$MFTMirr` divergence, `$Bitmap` vs runlist leaks/unmarked allocations, cross-linked clusters (naming all claiming files), `$I30` vs parent-ref orphans/cycles, `$BadClus` mapped to exact filenames, and conversion blockers. |
| `fswitch find <dev> [filters]` / `fswitch du` / `fswitch inspect <dev> <path\|#mft>` | Unmounted MFT query engine (glob, size, mtime, extension; instant directory size tree; raw MFT record + attribute + runlist + physical byte-offset dump). Reconstructs paths directly from `$FILE_NAME` parent refs — works even when `$I30` directory B+ trees are damaged. |
| `fswitch salvage <dev> --out <dir> [--skip-bad-sectors]` | Tolerant read-only extraction. Falls back to `$MFTMirr` for records `0..3`, recovers orphans to `lost+found/`, decodes LZNT1, respects sparse holes and VDL zero-tails, **sorts extraction by physical LCN** for sequential HDD/failing-drive reads, and logs exact unreadable byte ranges rather than silently substituting zeroes. |
| `fswitch migrate plan <dev> [--json]` | Runs the full `ext4_plan` solver without writing a byte. Reports exact eligibility/refusals, bytes staged, payload bytes relocated, source-owned bytes overwritten at commit, anchor overhead, and free-space margin. |

### Benchmark Discipline (`M0` Gate)

Every performance claim is measured on reproducible cold-cache images (both contiguous and heavily fragmented MFTs, 100k–1M+ records):
- Report cold-cache scan wall time, MFT records/sec, total bytes read, and peak RSS.
- `audit` / `find` / `plan` never read file payloads (metadata-only I/O).

---

## 5. Pillar 2 — Zero-Copy NTFS → EXT4 & Dual-Index Probation (`M1–M3`)

### 5.1 Disk Partitioning & Invariant P

Let $U$ be the set of all 4 KiB blocks in the NTFS volume (`cluster_size >= 4096 && cluster_size % 4096 == 0`). `ext4_plan` partitions $U$ into strictly disjoint sets:

```text
+--------------------+--------------------------------------------------------------------+
| Region             | Contents & Ownership                                               |
+--------------------+--------------------------------------------------------------------+
| H (Fixed Header    | Block 0 (ext4 SB at 1024..2047; NTFS VBR at 0..511),               |
|    + Backup VBR)   | Blocks 1..GDT_END (64B group descriptors, ~512 KiB/TiB),           |
|                    | plus NTFS backup VBR at VBR.total_sectors * bytes_per_sector.      |
+--------------------+--------------------------------------------------------------------+
| A_shared           | Aligned, uncompressed, initialized NTFS file data outside H.       |
| (~98–99.9% data)   | Mapped 1:1 by ext4_extent at IDENTICAL physical LBAs (zero copy).  |
+--------------------+--------------------------------------------------------------------+
| A_pin              | All other NTFS-allocated clusters outside H ($MFT, $MFTMirr,       |
| (0 extra space)    | $Bitmap, $LogFile, $Secure, $I30, skipped/relocated originals).    |
|                    | Claimed by one immutable inode: /.fswitch/ntfs-anchor.             |
+--------------------+--------------------------------------------------------------------+
| F_ext4             | Strictly inside (NTFS_free \ H): ext4 bitmaps, zeroed inode        |
| (Staging pool)     | tables, extent-index blocks, linear dirs, relocated H collisions,  |
|                    | materialized resident files, sparse_super2 backup, on-disk undo.   |
+--------------------+--------------------------------------------------------------------+
```

> **Invariant P (Dual-Index Probation):** Throughout staging and probation, **every cluster NTFS considers allocated** (conservatively: `$Bitmap ∪ all MFT runlists ∪ $BadClus`) is owned by an ext4 inode marked **`EXT4_IMMUTABLE_FL`** (either a migrated file in $A_{\text{shared}}$ or `/.fswitch/ntfs-anchor` in $A_{\text{pin}}$).  
> Consequently, `NTFS_allocated ⊆ ext4_allocated`. The Linux kernel itself forbids writing, truncating, unlinking, renaming, hole-punching, or defragmenting any immutable inode (`-EPERM`), and any newly created files can only allocate blocks from `ext4_free ⊆ NTFS_free`.

### 5.2 Synthesized Ext4 Feature Profile (`ext4_synth`)

Features are set explicitly (never inherited from `/etc/mke2fs.conf`):

| Category | Features |
|---|---|
| **Enabled at synthesis** | `64bit`, `extent`, `flex_bg`, `sparse_super2`, `metadata_csum`, `filetype`, `extra_isize` (256-byte inodes), `large_file`, `huge_file`, `dir_nlink` |
| **Explicitly disabled** | `^resize_inode`, `^meta_bg`, `^sparse_super`, `^inline_data`, `^casefold`, `^bigalloc`, `^orphan_file`, `^has_journal` *(added at `finalize`)* |
| **Block size** | **4 KiB** (multi-block NTFS clusters 8–64 KiB map cleanly to 2–16 contiguous 4 KiB blocks) |
| **Backup superblock** | Single `sparse_super2` backup in the first block group whose `[sb + GDT]` span is 100% NTFS-free (0 extra commit collisions; 0 backups + warning only if none exists). Verified in M1 spike against `e2fsck`. |
| **Inode tables** | Fully zeroed (never rely on lazy init over stale NTFS free-space bytes). Planner reduces `inodes_per_group` if needed to fit contiguous runs into fragmented NTFS free gaps, or refuses cleanly if impossible. Spare inodes are one per 16 KiB of free space, capped at `max(262,144, needed / 4)` (`PlanOptions::max_extra_inodes` overrides) so that a multi-TiB volume does not zero hundreds of GiB of tables. |

### 5.3 NTFS → EXT4 Feature Mapping

| NTFS Construct | Ext4 Result (v1) |
|---|---|
| Non-resident uncompressed runs | 1:1 physical `ext4_extent` (runs `> 32,768` blocks split cleanly) |
| Sparse runs (`LCN = -1`) | Ext4 sparse holes (omitted extents) |
| Bytes beyond `ValidDataLength` (VDL) | **`EXT4_EXTENT_UNWRITTEN`** extents (reads as zero without exposing stale NTFS bytes); partial VDL boundary block copied to $F_{\text{ext4}}$ with zeroed tail |
| Partial last block of a fully initialized file (`initialized_size == data_size`) | Mapped in place, zero-copy: copying it would cost one staged block per file. **Caveat:** the bytes of that block past EOF keep whatever the NTFS cluster held. `read(2)` never returns them, though an `mmap` of the file's last page can show them, until `fswitch migrate finalize` (M3) zeroes them in place, once rollback is given up and NTFS-owned blocks may be written. |
| Resident `$DATA` (≤ ~700 B) | Materialized into standard 4 KiB block in $F_{\text{ext4}}$ (no `inline_data`) |
| Colliding data in $H$ | Copied to $F_{\text{ext4}}$; ext4 extent points to copy, NTFS original stays untouched |
| Multiple `$FILE_NAME` attrs | Hard links (`i_links_count`); `FILE_NAME_DOS` (`0x02`) 8.3 aliases dropped |
| Timestamps (100 ns since 1601) | Nanosecond `atime`/`mtime`/`ctime` + `i_crtime` (extra inode epoch bits) |
| WSL `$EA` (`LXUID`/`LXGID`/`LXMOD`) | Native `uid`/`gid`/`mode`; fallback to `--uid`/`--gid`/`--umask` |
| Relative & WSL symlinks | Native fast/block symlinks; Windows absolute symlinks/junctions reported & mapped with raw target |
| Interix symlinks (`ntfs-3g`: `FILE_ATTRIBUTE_SYSTEM` file whose `$DATA` is `IntxLNK\1` + a UTF-16LE POSIX path) | Native fast/block symlinks with the target as it stands, reported; the file's own clusters stay pinned in `ntfs-anchor` until `finalize`. Only valid UTF-16 without NUL counts, and a magic-less 0- or 1-byte system file (an Interix FIFO or socket) stays a regular file |
| `$BadClus:$Bad` | Refused by default; opt-in `--map-bad-blocks` pins into `EXT4_BAD_INO` |
| Windows system files (`System Volume Information`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`) | Excluded from ext4 namespace by default (`--include-system` overrides); clusters pinned in `ntfs-anchor` until `finalize`, then freed |
| Alternate Data Streams (ADS) | Non-trivial ADS refused by default (`--drop-zone-identifier` drops `Zone.Identifier`; `--drop-ads` logs all dropped streams; xattr mapping in v1.1) |

### 5.4 Strict Preflight & Refusal Policy (`v1`)

`fswitch migrate plan` and `fswitch migrate run` **hard-refuse** (exit code `3`, actionable diagnostic, zero writes) on any unproven condition:

- Device mounted anywhere or unable to acquire `O_RDWR | O_EXCL` (checked via `/proc/self/mountinfo` + exclusive open).
- Dirty `$Volume` flag, unclean/unreplayed `$LogFile` restart area (`RSTR`), or scheduled `chkdsk` *(remedy: clean mount/unmount on `ntfs3` or Windows `chkdsk`; `$LogFile` replay in Rust is a non-goal)*.
- Active hibernation or Windows Fast Startup (`hiberfil.sys` carrying active `HIBR`/`WAKE` signature).
- BitLocker (`-FVE-FS-`), Windows dynamic disks / Storage Spaces, or Windows boot/recovery partitions.
- Any structural corruption: cross-linked clusters, `$Bitmap` vs runlist disagreements (clusters that `$Bitmap` has allocated to nothing included), bad USA fixups in active records, parent loops, `$MFTMirr` mismatch *(direct user to `fswitch salvage`)*.
- Volumes past ~256 TiB, whose group descriptors no longer fit the first block group without `meta_bg`.
- Bad clusters under $H$, or at block `2^32 - 1` and beyond (the 32-bit bad-blocks list of e2fsprogs), even with `--map-bad-blocks`.
- More than 65,000 links to one inode: a file with as many names, or a directory with over 64,998 subdirectories (linear directories have no `dir_nlink` escape before `finalize`).
- Cluster size `< 4 KiB` or non-multiple of `4 KiB` *(relocation fallback deferred)*.
- EFS-encrypted files, Windows dedup reparse points, cloud placeholders (`IO_REPARSE_TAG_CLOUD*`), or unknown reparse tags.
- FIFOs, sockets and device nodes: `$LXMOD` modes (WSL 1, `ntfs3`), `IO_REPARSE_TAG_AF_UNIX`/`LX_FIFO`/`LX_CHR`/`LX_BLK` (WSL 2), and Interix `IntxCHR`/`IntxBLK` device nodes (`ntfs-3g`).
- LZNT1 or WOF/CompactOS compressed files in v1 *(reported with uncompressed byte count; LZNT1 inline decompression in v1.1, WOF in v2)*.
- Filenames expanding to `> 255` UTF-8 bytes, containing `/` or `\0`, or unpaired UTF-16 surrogates *(refuse with list; optional `--name-policy=escape`)*.
- Insufficient free space: require `metadata + relocated + resident + undo + reserve`, where `reserve = max(0.25 × staging_need, min(64 MiB, total / 8))`: the 64 MiB floor shrinks to an eighth of a volume smaller than 512 MiB.

### 5.5 Verification Gate (Mandatory Before Any NTFS-Owned Byte Is Touched)

Before touching $H$, all staging writes target strictly `(NTFS_free \ H)`, enforced both by construction in `ext4_plan` and by the 50-LOC runtime write-guard (which also rejects `BLKDISCARD`/TRIM). The proposed `Block 0..GDT_END` and wiped backup VBR are written to a small staging file.

`migrate` then assembles a **read-only `dm-linear` preview device** (`blockdev --setro`) mapping $H$ from the staging file and all remaining blocks 1:1 from the raw partition, and requires **every gate to pass**:

1. **`e2fsck -fn /dev/mapper/<preview>`** exits `0` (independent C structural check).
2. **`blkid -p`** and **`wipefs -n`** each report **exactly one** unambiguous signature: `ext4`.
3. **`dumpe2fs`** free-block ranges independently confirm **Invariant P** (`NTFS_allocated ⊆ ext4_allocated`).
4. **Kernel read-only mount** (`mount -t ext4 -o ro,noload`) succeeds and matches the `VolumeModel` manifest:
   - Every path, file type, logical size, hard-link group, and timestamp matches.
   - Every symlink's target, as `readlink` returns it, equals byte for byte the target re-derived from the NTFS record (reparse point or Interix file), independently of the plan. For an image file, `debugfs` stands in for the kernel: the target it prints for a fast symlink, or the block it names for a longer one.
   - **100% normalized FIEMAP interval check** on untouched files (accounting for run splitting/coalescing) proves physical LBAs match NTFS runlists 1:1, and every VDL-truncated tail reports `FIEMAP_EXTENT_UNWRITTEN`.
   - **100% BLAKE3 content hash comparison** (independent read from kernel ext4 vs `ntfs_core`) for every relocated, resident, decompressed, and VDL-truncated file, plus 1% random sample of untouched files (`--verify=full` hashes 100%).
5. **Source fingerprint re-check:** Re-hash VBR, `$MFT`, `$Bitmap`, `$LogFile` restart area, and `$Volume` flags; abort if anything changed since `PLANNED`.

Any gate failure tears down the preview and exits cleanly with **NTFS 100% untouched**.

### 5.6 Ordered Commit, Crash Recovery & Rollback State Machine

```text
PREFLIGHT (RO) ─▶ PLANNED (fingerprint) ─▶ STAGED (NTFS_free \ H only, fsync)
      ─▶ VERIFIED (dm-linear + e2fsck + blkid + dumpe2fs + kernel RO + FIEMAP + BLAKE3)
      ─▶ UNDO_SAVED (CRC32C old+new H + backup VBR + part-type → host file + FSWITCH_UNDO_V1 block, fsync)
      ─▶ GDT_WRITTEN (write blocks 1..GDT_END, fsync)
      ─▶ COMMITTED / DIP (single 4 KiB write to Block 0 [zero 0..1023, SB at 1024], fsync;
                          wipe verified backup VBR at VBR.total_sectors*bps, fsync;
                          update GPT/MBR partition type to Linux 0x83/0FC63DAF:
                          backup GPT, fsync, then primary GPT, fsync)
      ─▶ FINALIZING (both undo copies marked, fsync; only then zero EOF tails)
      ─▶ FINALIZED (chattr -i, unlink /.fswitch/ntfs-anchor, tune2fs -O has_journal, opt e2fsck -fD)
```

- **Dual Undo Storage (Mandatory):** Before `GDT_WRITTEN`, the CRC32C-verified undo/redo record (full aligned before- and after-images of $H$, verified backup VBR location & bytes, partition-type entry, and volume UUID) is persisted to **both** an external host file (`/var/lib/fswitch/<ntfs-serial>/undo.bin`; same-device-only refused without `--i-understand`) **and** a magic-tagged `FSWITCH_UNDO_V1` on-disk copy in the blocks of the immutable file `/.fswitch/undo`, which the plan reserves in NTFS free space and staging fills with zeroes (`2 + 2 × |H|` blocks: the record's header, the boot sector, and both images of $H$). The host file is created exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`): an existing file, a symlink, or the volume itself under another name is refused before staging.
- **Dual-Copy Reconciliation:** Every lookup reads **both** copies, requires them to describe one conversion (ext4 UUID + NTFS fingerprint), and takes the state that is furthest along — `Finalizing > RollingBack > Committed > Armed` — so a stale host file never reverses what the volume says has begun. Every state change is written to each copy that can be reached. The on-volume copy counts only where `/.fswitch/undo` (allocated, immutable, extents equal to the record's own location) leads to it on a filesystem that mounts; a volume that is NTFS or between the two is scanned, and a record found there must lie in NTFS free space.
- **Crash Recovery (`fswitch migrate recover <dev>`):** Never relies on `blkid` (guards against torn 4 KiB writes on 512e disks). Inspects the undo record and Block 0's ext4 UUID:
  - Crash before `GDT_WRITTEN` → clean abort, NTFS untouched.
  - Crash during `GDT_WRITTEN` / Block 0 / backup VBR wipe → deterministically **rolls back** to bit-exact NTFS or **rolls forward** to verified ext4.
  - Crash between the backup and primary GPT writes → the split pair (one copy per type, either with a stale entry checksum) is settled to the direction's type; the undo record is kept until the partition type is restored.
  - Read errors propagate; "untouched" is only reported for a volume that parses as NTFS and still has its backup boot sector. A finalized filesystem is refused outright.
- **O(1) Dual-Index Rollback (`fswitch migrate rollback <dev>`):** While in `COMMITTED / DIP`, verifies that `/.fswitch/ntfs-anchor` extents are untouched and every migrated inode still holds `EXT4_IMMUTABLE_FL` with `ctime <= commit_ts` and unchanged extents. If intact, restores $H$, the backup VBR, and the partition type from the undo record in milliseconds — returning the **bit-exact pre-commit NTFS volume**. If any seal was broken (e.g., manual `chattr -i` + write), refuses rather than corrupting NTFS. *(Any new files created during probation are discarded on rollback.)*
- **Finalization (`fswitch migrate finalize <dev>`):** Requires positive probation identity (superblock + group descriptor checksums, no journal, `/.fswitch` leading to the sealed anchor and undo inodes, and an undo record in `Committed` or `Finalizing`), then persists `Finalizing` to both undo copies **before** the first write. Zeroes in place the bytes past EOF in the last block of every file that was mapped zero-copy (§5.3), each checked to be a data block, in ascending block order with batched read-ahead (`POSIX_FADV_WILLNEED`) and an `fdatasync` at most once a second; removes `EXT4_IMMUTABLE_FL` and unlinks `/.fswitch` (reclaiming `$MFT` + anchor space) with the device still held `O_EXCL`; runs `tune2fs -O has_journal` (and optional `e2fsck -fD` for HTree directories, after releasing the claim and re-checking mounts), and prints the recommended `/etc/fstab` line. An interrupted finalize is resumed by running it again; rollback is refused from `Finalizing` on. From this point forward, the volume is a standard journaled Linux ext4 partition with no return to NTFS.

---

## 6. Honest Availability ("Live") Contract

`fswitch` does **not** perform live read-write migration of open NTFS file descriptors (Linux VFS pins `struct super_block` per open FD; swapping drivers underneath open handles without a permanent FUSE proxy is impossible on stock Linux).

Instead, `fswitch` delivers **zero bulk data movement with a seconds-scale cutover**:

| Phase | Availability | Typical Duration (1 TiB NVMe / HDD) |
|---|---|---|
| `fswitch audit` / `fswitch migrate plan` (advisory) | NTFS can stay mounted R/O (or R/W advisory) | Seconds (metadata-only scan) |
| `STAGED` + `VERIFIED` | Volume unmounted (`O_EXCL`); optional R/O `dm-linear` alias in v1.1 | Seconds to ~2 min (`e2fsck` + FIEMAP + moved-file hashes; `--verify=full` scales with disk read speed) |
| `COMMITTED` (destructive switch) | Exclusive unmount | **Milliseconds** (~0.5–2 MiB header + backup VBR write) |
| `DIP` Probation | Mount ext4 R/O (or R/W for new files; existing files kernel-immutable `+i`) | User-chosen verification window |
| `FINALIZED` | Standard full R/W journaled ext4 | Seconds on an SSD (`chattr -i`, unlink anchor, `tune2fs -O has_journal`); on a hard disk, zeroing the EOF tails costs one seek per file, so up to hours for millions of files |

*Every run reports staging time, verification time, bytes moved, and cutover downtime separately.*

---

## 7. Verification & Crash-Consistency Strategy (`tests/`)

1. **Differential Oracle Testing (`M0`):** Compare `ntfs_core` parses against `ntfs-3g`, kernel `ntfs3`, and the existing `ntfs` crate across `mkntfs` images, **real Windows-formatted reference images** (MFT at LCN 786432, MFT zone, `$UsnJrnl`, WOF, ADS), and deliberately corrupted fixtures (broken USA fixups, cross-links, stale `$Bitmap`, torn `$I30`, active `hiberfil.sys`).
2. **Fuzzing (`M0`):** `cargo-fuzz` targets on `$Boot`, `$MFT` record/fixup decoder, runlist decoder, `$ATTRIBUTE_LIST`, and LZNT1.
3. **Sparse-Image + Overlay CI Gate (`M1`):** Before touching real block devices, synthesize ext4 into sparse overlay images covering: occupied Group 0 GDTs, heavily fragmented free space, partial last block groups, deep multi-level extent trees, VDL-truncated files, and multi-TiB sparse images (`64bit` GDT). Assert `e2fsck -fn == 0`, kernel R/O mount, FIEMAP + BLAKE3 parity, and `dumpe2fs` Invariant P.
4. **Power-Loss Replay Suite (`M3` Release Blocker):** Run `convert`, `rollback`, and `recover` over Linux **`dm-log-writes`**. Replay every flush-delimited write prefix (including mid-GDT, mid-Block-0, and mid-VBR-wipe interruptions, plus torn undo records and wrong-device checks) and assert that recovery unconditionally converges to either byte-exact NTFS or verified ext4.

---

## 8. Phased Roadmap & Explicit Non-Goals

| Milestone | Deliverable | Est. Size | Exit Gate |
|---|---|---:|---|
| **M0 — Native NTFS Suite** | `ntfs_core` + `ntfs_ops` + `fswitch` (`info`, `audit`, `find`, `du`, `inspect`, `salvage`). 100% read-only. | ~3–4k LOC | Differential suite + corruption fixtures + cold-cache MFT benchmarks. |
| **M1 — Ext4 Planner & Pure-Rust Synthesizer** | `ext4_plan` + `ext4_synth` + `fswitch migrate plan`. Image-file + overlay synthesis & verification. | ~2.5–3k LOC | Fragmented & multi-TiB sparse image CI passing `e2fsck -fn`, kernel mount, FIEMAP, `dumpe2fs` Invariant P. |
| **M2 — Device Staging & Preview Gate** | `migrate` (`O_EXCL`, write-guard, R/O `dm-linear` preview, `blkid`/`wipefs`, BLAKE3 gate). | ~1.5k LOC | Loopback device end-to-end verification with zero source overwrites. |
| **M3 — Commit, DIP Rollback & Finalize (`v1.0`)** | Ordered 5-step commit, dual undo record, `recover`, `rollback`, `finalize`. | ~1.5k LOC | Full `dm-log-writes` power-loss prefix replay suite passing 100%. |
| **v1.1** | Inline LZNT1 decompression, ADS → `user.ntfs.ads.*` xattrs, R/O `dm-linear` read availability during staging. | ~1k LOC | Regression suite on compressed/ADS Windows images. |
| **v2.0** | `--probation=snapshot` (`dm-snapshot` + `snapshot-merge` for multi-day R/W probation), WOF decompression, surgical undo-logged `fswitch repair` (verified `$Boot`/`$MFTMirr`/`$Bitmap`). | ~2k LOC | Crash-replay tests across reboot-resumed `snapshot-merge`. |

### Explicit Non-Goals
- Live read-write migration of open file handles or FUSE-mounted permanent proxies.
- Bidirectional R/W synchronization between ext4 and NTFS namespaces.
- Replaying NTFS `$LogFile` transactions or repairing `$I30` B+ trees in Rust (use `fswitch salvage` instead).
- Converting Windows boot/system partitions, BitLocker/EFS encrypted volumes, or non-ext4 targets (Btrfs → `ntfs2btrfs`).
