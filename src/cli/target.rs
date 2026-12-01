//! The filesystems that a volume can be converted to.

use std::fmt;

/// A filesystem that `fswitch` converts to. Every step of a conversion dispatches on it, so that
/// one more target is one more variant here and one more arm there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum TargetFs {
    Ext4,
}

impl fmt::Display for TargetFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ext4 => "ext4",
        })
    }
}
