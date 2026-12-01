//! Sets of blocks as sorted ranges, and the pool that staging allocates from.

use std::ops::Range;

pub(crate) type Blocks = Range<u64>;

/// Sorts `ranges` and joins those that overlap or touch; empty ones are dropped.
pub(crate) fn merged(mut ranges: Vec<Blocks>) -> Vec<Blocks> {
    ranges.retain(|range| range.start < range.end);
    ranges.sort_unstable_by_key(|range| range.start);
    let mut joined: Vec<Blocks> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match joined.last_mut() {
            Some(last) if last.end >= range.start => last.end = last.end.max(range.end),
            _ => joined.push(range),
        }
    }
    joined
}

/// What is left of `from` without `taken`. Both are sorted and overlap nowhere.
pub(crate) fn subtract(from: &[Blocks], taken: &[Blocks]) -> Vec<Blocks> {
    let mut left = Vec::new();
    let mut taken = taken.iter().peekable();
    for range in from {
        let mut start = range.start;
        while taken.next_if(|hole| hole.end <= start).is_some() {}
        while let Some(hole) = taken.peek().filter(|hole| hole.start < range.end) {
            if hole.start > start {
                left.push(start..hole.start);
            }
            start = hole.end;
            // A hole that reaches past this range may reach into the next one.
            if hole.end > range.end {
                break;
            }
            taken.next();
        }
        if start < range.end {
            left.push(start..range.end);
        }
    }
    left
}

/// The range of `ranges` that `block` lies in or, failing that, the next one after it.
fn at(ranges: &[Blocks], block: u64) -> Option<&Blocks> {
    ranges.get(ranges.partition_point(|range| range.end <= block))
}

/// Whether `range` lies within one of `ranges`, which [`merged`] has joined.
pub(crate) fn covers(ranges: &[Blocks], range: &Blocks) -> bool {
    at(ranges, range.start)
        .is_some_and(|found| found.start <= range.start && range.end <= found.end)
}

pub(crate) fn overlaps(ranges: &[Blocks], range: &Blocks) -> bool {
    at(ranges, range.start).is_some_and(|found| found.start < range.end)
}

pub(crate) fn len(ranges: &[Blocks]) -> u64 {
    ranges.iter().map(|range| range.end - range.start).sum()
}

/// The free blocks that staging draws on, lowest first.
///
/// A pool that runs dry keeps handing out blocks, numbered from past the end of the volume, so
/// that a layout can be carried through and say how much room it would have taken. Such a
/// layout is never used.
#[derive(Clone, Debug)]
pub(crate) struct Pool {
    free: Vec<Blocks>,
    /// Index of the first range that may still hold blocks.
    first: usize,
    left: u64,
    taken: u64,
    /// Where the blocks that do not exist are numbered from, and how many were handed out.
    end: u64,
    missing: u64,
}

impl Pool {
    pub(crate) fn new(free: Vec<Blocks>, end: u64) -> Self {
        let left = len(&free);
        Self {
            free,
            first: 0,
            left,
            taken: 0,
            end,
            missing: 0,
        }
    }

    /// Blocks still free.
    pub(crate) fn left(&self) -> u64 {
        self.left
    }

    /// Blocks handed out, those that do not exist included.
    pub(crate) fn taken(&self) -> u64 {
        self.taken
    }

    /// Whether more was taken than there was.
    pub(crate) fn overdrawn(&self) -> bool {
        self.missing != 0
    }

    /// Takes the lowest free block.
    pub(crate) fn take(&mut self) -> u64 {
        while self.free.get(self.first).is_some_and(Range::is_empty) {
            self.first += 1;
        }
        self.taken += 1;
        match self.free.get_mut(self.first) {
            Some(range) => {
                range.start += 1;
                self.left -= 1;
                range.start - 1
            }
            None => {
                self.missing += 1;
                self.end + self.missing - 1
            }
        }
    }

    /// Takes `count` runs of `len` blocks each, as low as they fit, and returns where each
    /// starts. `None` if the free space is too fragmented, which leaves the pool in no state
    /// to go on with.
    pub(crate) fn take_runs(&mut self, len: u64, count: u64) -> Option<Vec<u64>> {
        let mut starts = Vec::new();
        for range in &mut self.free[self.first..] {
            while starts.len() as u64 != count && range.end - range.start >= len {
                starts.push(range.start);
                range.start += len;
            }
            if starts.len() as u64 == count {
                break;
            }
        }
        self.left -= len * starts.len() as u64;
        self.taken += len * starts.len() as u64;
        (starts.len() as u64 == count).then_some(starts)
    }
}
