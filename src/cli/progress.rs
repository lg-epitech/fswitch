//! The line that says how far along a step of a conversion is, for whoever watches it run
//! in a terminal: the stage that it is in, a bar, and how long that stage has left to go.
//!
//! It goes to standard error, and only to a terminal: what is piped or kept in a file gets
//! none of it. A stage that is over in less than it takes to read its name leaves nothing,
//! and one that took longer leaves a line that says how long it took.

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use fswitch::migrate::{CommitShield, Progress};

/// How often the line is drawn anew, whether or not anything was told since: time passes.
const TICK: Duration = Duration::from_millis(200);
/// How long a stage has to last to be shown at all.
const SHOWN_AFTER: Duration = Duration::from_millis(500);
/// How far back the pace is measured by which a stage is reckoned to have so long left: far
/// enough to even out, and not so far that a pace that changed is believed for long.
const PACE_OVER: Duration = Duration::from_secs(60);
/// The least that is measured before anything is made of the pace.
const PACE_FROM: Duration = Duration::from_secs(5);
/// How many cells the bar has.
const CELLS: u64 = 20;

/// The stage that a step is in.
struct Line {
    progress: Progress,
    began: Instant,
    /// How much of the stage was done when, once a second, as far back as [`PACE_OVER`].
    pace: VecDeque<(Instant, u64)>,
    /// Whether the line is on the screen, to be drawn over or taken away.
    drawn: bool,
}

/// What is on the screen, if a step is watched at all.
struct Shown {
    watched: bool,
    line: Option<Line>,
}

static SHOWN: Mutex<Shown> = Mutex::new(Shown {
    watched: false,
    line: None,
});

/// What is shown is good to go on with whatever became of the thread that last drew it.
fn shown() -> MutexGuard<'static, Shown> {
    SHOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A span of time, to the precision that it is worth reading at.
fn span(time: Duration) -> String {
    let seconds = time.as_secs();
    let (hours, minutes) = (seconds / 3600, seconds / 60 % 60);
    match seconds {
        3600.. => format!("{hours}h {minutes:02}m"),
        600.. => format!("{minutes}m"),
        60.. => format!("{minutes}m {:02}s", seconds % 60),
        _ => format!("{seconds}s"),
    }
}

/// Takes the line off the screen, and leaves the cursor where it began.
fn erase() {
    let _ = io::stderr().write_all(b"\r\x1b[K");
}

impl Line {
    fn new(progress: Progress) -> Self {
        Self {
            progress,
            began: Instant::now(),
            pace: VecDeque::new(),
            drawn: false,
        }
    }

    /// `[2/7] zeroing the ends of files`, as wide as the longest of the stages.
    fn head(&self) -> String {
        let Progress {
            stage, step, steps, ..
        } = self.progress;
        format!("[{step}/{steps}] {stage:<30}")
    }

    /// How long the stage has left to go at the pace that it kept of late, if it kept one.
    fn left(&self, now: Instant) -> Option<Duration> {
        let Progress { done, total, .. } = self.progress;
        let &(then, was) = self.pace.front()?;
        let (taken, made) = (now.duration_since(then), done.checked_sub(was)?);
        if taken < PACE_FROM || made == 0 {
            return None;
        }
        let left = total.saturating_sub(done) as f64 / made as f64;
        Some(taken.mul_f64(left))
    }

    /// Draws the line over what is there of it, once the stage is worth showing.
    fn draw(&mut self) {
        let now = Instant::now();
        let lasted = now.duration_since(self.began);
        if lasted < SHOWN_AFTER {
            return;
        }
        let Progress { done, total, .. } = self.progress;
        let measured = self.pace.back().map(|&(at, _)| now.duration_since(at));
        if measured.is_none_or(|ago| ago >= Duration::from_secs(1)) {
            self.pace.push_back((now, done));
        }
        let old = |&(at, _): &(Instant, u64)| now.duration_since(at) > PACE_OVER;
        while self.pace.front().is_some_and(old) {
            self.pace.pop_front();
        }
        let head = self.head();
        let so_far = || format!("{} so far", span(lasted));
        let line = if total == 0 {
            // A stage that cannot tell how far along it is says how long it has been at it.
            format!("{head} {}", so_far())
        } else {
            let done = done.min(total);
            let filled = (done * CELLS / total) as usize;
            let bar = "#".repeat(filled) + &".".repeat(CELLS as usize - filled);
            let left = self.left(now).map(|left| format!("{} left", span(left)));
            let percent = done * 100 / total;
            format!(
                "{head} [{bar}] {percent:>3}%  {}",
                left.unwrap_or_else(so_far)
            )
        };
        // In one write, so that nothing gets in between, and without wrapping: a terminal
        // that is narrower than the line cuts it off rather than start another.
        let line = format!("\r\x1b[?7l{line}\x1b[K\x1b[?7h");
        let _ = io::stderr().write_all(line.as_bytes());
        self.drawn = true;
    }

    /// Takes the line away, and leaves one in its place that says how long the stage took
    /// if it is `done`. A stage that was never shown leaves nothing.
    fn close(self, done: bool) {
        if !self.drawn {
            return;
        }
        erase();
        if done {
            eprintln!("{} done in {}", self.head(), span(self.began.elapsed()));
        }
    }
}

/// What a step of a conversion is given to tell how far along it is, while it is watched.
fn tell(progress: &Progress) {
    let mut shown = shown();
    if !shown.watched {
        return;
    }
    match &mut shown.line {
        Some(line) if line.progress.stage == progress.stage => {
            // A stage that only now knows how much there is to it has kept no pace yet.
            if line.progress.total != progress.total {
                line.pace.clear();
            }
            line.progress = *progress;
        }
        line => {
            // A stage that begins is the end of the one before it.
            if let Some(over) = line.replace(Line::new(*progress)) {
                over.close(true);
            }
        }
    }
}

/// Prints `text` to standard error on a line of its own, above the line that says how far
/// along a step is if there is one.
pub(crate) fn say(text: &str) {
    let mut shown = shown();
    if let Some(line) = shown.line.as_mut().filter(|line| line.drawn) {
        erase();
        line.drawn = false;
    }
    eprintln!("{text}");
}

/// Held for as long as a step is watched. However the step ends, the line that says how
/// far along it is goes with this, before anything else is printed.
pub(crate) struct Watch {
    /// Whether there is a terminal to show anything in.
    shown: bool,
}

impl Watch {
    /// Starts to show how far along a step is, if standard error is a terminal to show it
    /// in.
    pub(crate) fn start() -> Self {
        if !io::stderr().is_terminal() {
            return Self { shown: false };
        }
        self::shown().watched = true;
        // The line is drawn by a thread of its own, which no signal must end the process
        // through while the step that it runs beside is shielded from them. Without such a
        // thread, nothing is shown.
        let drawn = CommitShield::spawn(|| {
            loop {
                thread::sleep(TICK);
                let mut shown = self::shown();
                if !shown.watched {
                    return;
                }
                if let Some(line) = &mut shown.line {
                    line.draw();
                }
            }
        });
        self::shown().watched = drawn.is_ok();
        Self {
            shown: drawn.is_ok(),
        }
    }

    /// What the step is given to tell how far along it is by, if anything is shown of it.
    pub(crate) fn told(&self) -> Option<fn(&Progress)> {
        self.shown.then_some(tell)
    }

    /// Stops watching a step that is over. If it is `done`, its last stage came to its end
    /// as every one before it did. If not, it stopped in that stage.
    pub(crate) fn stop(self, done: bool) {
        if let Some(line) = shown().line.take() {
            line.close(done);
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut shown = shown();
        shown.watched = false;
        // A stage that is still under way here is one that the step stopped in.
        if let Some(line) = shown.line.take() {
            line.close(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::span;

    #[test]
    fn span_is_as_precise_as_it_is_worth_reading() {
        let spans = [
            (0, "0s"),
            (59, "59s"),
            (60, "1m 00s"),
            (448, "7m 28s"),
            (600, "10m"),
            (3599, "59m"),
            (3600, "1h 00m"),
            (4330, "1h 12m"),
            (90000, "25h 00m"),
        ];
        for (seconds, text) in spans {
            assert_eq!(span(Duration::from_secs(seconds)), text);
        }
    }
}
