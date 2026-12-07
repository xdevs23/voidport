use std::io::{self, Stdout, Write, stdout};
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::JoinHandle;
use std::time::Duration;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self as terminal_event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;

use crate::event::Event;
use crate::model::Model;
use crate::render;

const POLL: Duration = Duration::from_millis(50);

#[derive(Debug)]
pub struct Terminal {
    inner: ratatui::Terminal<CrosstermBackend<Stdout>>,
    taken: bool,
}

impl Terminal {
    /// Nothing is left half-taken when this fails.
    ///
    /// # Errors
    ///
    /// Fails when raw mode, the alternate screen or the cursor cannot be set.
    pub fn acquire() -> io::Result<Self> {
        install_panic_hook();
        // The takeover below is the last step. A failure before it leaves the
        // terminal untouched, and no fallible step follows it that could return
        // while the terminal is raw.
        let inner = ratatui::Terminal::new(CrosstermBackend::new(stdout()))?;
        enable()?;
        Ok(Self { inner, taken: true })
    }

    pub(crate) fn size(&self) -> io::Result<(u16, u16)> {
        let size = self.inner.size()?;
        Ok((size.width, size.height))
    }

    /// # Errors
    ///
    /// Fails when the frame cannot be written to the terminal.
    pub fn draw(&mut self, model: &Model) -> io::Result<()> {
        self.inner
            .draw(|frame| render::draw(frame, model))
            .map(drop)
    }

    pub(crate) fn suspend(&mut self, model: &Model) -> io::Result<()> {
        self.restore()?;
        // Raising the signal on this process makes Ctrl-Z in raw mode behave like
        // Ctrl-Z anywhere else.
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TSTP)
            .map_err(io::Error::from)?;
        enable()?;
        self.taken = true;
        // A fresh terminal instead of `clear()`: ratatui's clear asks the terminal
        // where the cursor is, and the input thread would read that answer.
        self.inner = ratatui::Terminal::new(CrosstermBackend::new(stdout()))?;
        self.draw(model)
    }

    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if !self.taken {
            return Ok(());
        }
        self.taken = false;
        restore_terminal()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // A failed restore cannot be reported from a destructor.
        drop(self.restore());
    }
}

/// If the alternate screen or the cursor cannot be written, raw mode is left
/// again before the failure is returned, because no [`Terminal`] exists yet
/// to restore it on drop.
fn enable() -> io::Result<()> {
    enable_raw_mode()?;
    execute!(stdout(), EnterAlternateScreen, Hide).inspect_err(|_| {
        drop(restore_terminal());
    })
}

/// Every step runs, also after one failed, so the terminal is restored as far
/// as it can be, and the first failure is returned.
fn restore_terminal() -> io::Result<()> {
    let mut out = stdout();
    let left = execute!(out, LeaveAlternateScreen, Show);
    let cooked = disable_raw_mode();
    let flushed = out.flush();
    left.and(cooked).and(flushed)
}

fn install_panic_hook() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // The panic message is printed next and must be readable.
            drop(restore_terminal());
            previous(info);
        }));
    });
}

#[derive(Debug)]
pub(crate) struct Input {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Input {
    #[must_use]
    pub(crate) fn spawn(events: Sender<Event>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || pump(&events, &stop)
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// # Errors
    ///
    /// The panic of the input thread, whose message the panic hook printed.
    pub(crate) fn stop(&mut self) -> std::thread::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if self.stop().is_err() {
            eprintln!("the input thread of the interface panicked");
        }
    }
}

fn pump(events: &Sender<Event>, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        match terminal_event::poll(POLL) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(_) => return,
        }
        let Ok(event) = terminal_event::read() else {
            return;
        };
        let translated = match event {
            // Release events reach us only where the terminal supports the
            // kitty protocol; acting on them would double every keystroke.
            terminal_event::Event::Key(key)
                if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
            {
                Some(Event::Key(key))
            }
            terminal_event::Event::Resize(width, height) => Some(Event::Resize { width, height }),
            _ => None,
        };
        if let Some(event) = translated
            && events.send(event).is_err()
        {
            return;
        }
    }
}
