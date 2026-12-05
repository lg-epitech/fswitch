<img src="assets/icon.svg" width="64" height="64" alt="">

# fswitch

Linux command-line tools for NTFS volumes. Inspect, audit, search, measure, and salvage files directly from a block device or image without mounting it, or convert an NTFS partition to ext4 in place with rollback.

## Install

Requires Rust 1.88 or newer:

```sh
cargo install fswitch
sudo install -m 755 ~/.cargo/bin/fswitch /usr/local/bin/fswitch
```

`sudo` strips `~/.cargo/bin` from `PATH` on most Linux distributions, so installing a copy into `/usr/local/bin` lets `sudo fswitch ...` work directly. If you prefer not to copy it, invoke it with `sudo "$(which fswitch)" ...`.

To install from git instead:

```sh
cargo install --git https://github.com/lg-epitech/fswitch
sudo install -m 755 ~/.cargo/bin/fswitch /usr/local/bin/fswitch
```

Or build from a local clone:

```sh
git clone https://github.com/lg-epitech/fswitch
cd fswitch
cargo build --release
sudo install -m 755 target/release/fswitch /usr/local/bin/fswitch
```

The read-only commands have no runtime dependencies. `fswitch migrate` uses standard Linux tools that are usually already installed: `e2fsck`, `debugfs`, and `tune2fs` (`e2fsprogs`), plus `blkid` and `wipefs` (`util-linux`).

## Read-only NTFS commands

None of these commands write to the volume or require mounting it. Block devices usually need `sudo`; image files do not.

```sh
fswitch info /dev/nvme0n1p3
fswitch audit /dev/nvme0n1p3
fswitch find /dev/nvme0n1p3 --ext mp4 --type file
fswitch du /dev/nvme0n1p3 --max-depth 2
fswitch inspect /dev/nvme0n1p3 /Users/alice/notes.txt
fswitch salvage /dev/nvme0n1p3 --out ./recovered --skip-bad-sectors
```

Every command supports `--json`. Exit codes are `0` (ok), `1` (warnings), `2` (corruption or interrupted run), and `3` (refused).

## Converting NTFS to ext4 in place

Conversions leave your file data where it sits and enter a probation state where migrated files stay read-only so you can check the result and still roll back to NTFS.

```sh
# 1. Dry run (writes nothing)
sudo fswitch migrate plan /dev/nvme0n1p3

# 2. Convert and enter probation
sudo fswitch migrate run /dev/nvme0n1p3

# 3. Mount and verify your files
sudo mount -o ro /dev/nvme0n1p3 /mnt

# 4a. Keep ext4 (unseals files, frees old NTFS space, adds journal)
sudo umount /mnt
sudo fswitch migrate finalize /dev/nvme0n1p3

# 4b. Or roll back to NTFS (only while still on probation)
sudo umount /mnt
sudo fswitch migrate rollback /dev/nvme0n1p3
```

If power drops or a run stops partway through, settle it with:

```sh
sudo fswitch migrate recover /dev/nvme0n1p3
```

In a terminal, `run` and `finalize` show the stage they are in, a progress bar and an estimate of the time left. `finalize` rewrites the last block of every file, so on a hard disk holding hundreds of thousands of files it can take an hour or more; an interrupted `finalize` is resumed by running it again.

Windows browser downloads often carry `Zone.Identifier` alternate data streams. Pass `--drop-zone-identifier` (or `--drop-ads` to drop all alternate data streams) to `plan` and `run` if they block conversion. Pass `--htree` to `finalize` if you have very large directories.

## Before migrating

- Back up anything you cannot afford to lose.
- Unmount the partition first. If Windows uses it, turn off Fast Startup and shut down cleanly (not hibernate).
- Compressed, EFS-encrypted, sparse, and BitLocker volumes are refused up front before anything is written.
- If you want Btrfs instead of ext4, see [ntfs2btrfs](https://github.com/maharmstone/ntfs2btrfs).

## License

Licensed under the [MIT License](LICENSE).
