//! How far along a step of a conversion is, for whoever asks to be told.

use std::fmt;

/// A part of a conversion or of a finalization, in the order that they come in. A
/// finalization that stopped and is taken up again goes through those that it has left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stage {
    /// The NTFS volume is read and audited, and the ext4 filesystem is laid out.
    Planning,
    /// All of the ext4 filesystem but its header is written to what NTFS has free.
    Staging,
    /// The staged filesystem is held against the volume that it was made of.
    Verifying,
    /// The undo record and the header are written.
    Committing,
    /// The inodes are read, for the files that are sealed and the blocks that they end in.
    Inodes,
    /// What NTFS left past the ends of files is zeroed.
    Tails,
    /// The files are unsealed, and what only NTFS needed is freed.
    Freeing,
    /// The journal is added.
    Journal,
    /// The undo record is removed from the volume.
    Record,
    /// The directories are given hash trees.
    Htree,
    /// The filesystem is checked.
    Check,
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Planning => "planning the conversion",
            Self::Staging => "staging the new filesystem",
            Self::Verifying => "verifying what was staged",
            Self::Committing => "committing",
            Self::Inodes => "reading the inodes",
            Self::Tails => "zeroing the ends of files",
            Self::Freeing => "freeing what only NTFS needed",
            Self::Journal => "adding the journal",
            Self::Record => "removing the undo record",
            Self::Htree => "indexing the directories",
            Self::Check => "checking the filesystem",
        })
    }
}

/// How far along a step is: which of its stages it is in, and how much of that is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub stage: Stage,
    /// Which of the stages of this run that is, counted from 1.
    pub step: u32,
    /// How many stages this run has.
    pub steps: u32,
    /// How much of the stage is done, in whatever the stage counts: inodes, files, bytes,
    /// or thousandths of the whole.
    pub done: u64,
    /// How much there is to the stage, or 0 for a stage that cannot tell how far along it
    /// is, and only says that it has begun.
    pub total: u64,
}

/// Tells whoever asked how far along a step is, stage by stage.
pub(crate) struct Stages {
    told: Option<fn(&Progress)>,
    /// The stages that the run has, in the order that it goes through them.
    order: Vec<Stage>,
}

impl Stages {
    pub(crate) fn new(told: Option<fn(&Progress)>, order: Vec<Stage>) -> Self {
        Self { told, order }
    }

    /// Says that `done` of the `total` of `stage` is behind it.
    pub(crate) fn at(&self, stage: Stage, done: u64, total: u64) {
        let Some(told) = self.told else {
            return;
        };
        let step = self.order.iter().position(|&next| next == stage);
        told(&Progress {
            stage,
            step: step.map_or(0, |step| step as u32 + 1),
            steps: self.order.len() as u32,
            done,
            total,
        });
    }
}
