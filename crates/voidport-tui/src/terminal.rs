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
    pub fn acquire() -> io::Result<Self> {
        install_panic_hook();
        let inner = ratatui::Terminal::new(CrosstermBackend::new(stdout()))?;
        enable()?;
        Ok(Self { inner, taken: true })
    }

    pub(crate) fn size(&self) -> io::Result<(u16, u16)> {
        let size = self.inner.size()?;
        Ok((size.width, size.height))
    }

    pub fn draw(&mut self, model: &Model) -> io::Result<()> {
        self.inner
            .draw(|frame| render::draw(frame, model))
            .map(drop)
    }

    pub(crate) fn suspend(&mut self, model: &Model) -> io::Result<()> {
        self.restore()?;
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TSTP)
            .map_err(io::Error::from)?;
        enable()?;
        self.taken = true;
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
        drop(self.restore());
    }
}

fn enable() -> io::Result<()> {
    enable_raw_mode()?;
    execute!(stdout(), EnterAlternateScreen, Hide).inspect_err(|_| {
        drop(restore_terminal());
    })
}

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
