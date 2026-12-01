//! Native NTFS tooling for Linux: inspects, audits, searches and salvages volumes without
//! mounting them, and converts them to ext4 in place.
//!
//! - [`ntfs_core`] parses a volume into a [`VolumeModel`](ntfs_core::VolumeModel), tolerantly
//!   and without ever writing to it.
//! - [`ntfs_ops`] works on that model: audit, search, disk usage, record inspection and
//!   salvage.
//! - [`ext4_plan`] lays out the ext4 filesystem that takes over the volume's blocks where
//!   they are, or says what stands in the way.
//! - [`ext4_synth`] serializes a plan into the blocks that NTFS has free and a header.
//! - [`migrate`] carries a conversion out on a device, and takes it back.
//!
//! Only [`migrate`] has any `unsafe`, in the one private module of system calls that std has
//! no wrapper for. Everything else forbids it.
#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod ext4_plan;
#[forbid(unsafe_code)]
pub mod ext4_synth;
pub mod migrate;
#[forbid(unsafe_code)]
pub mod ntfs_core;
#[forbid(unsafe_code)]
pub mod ntfs_ops;
