// SPDX-License-Identifier: GPL-3.0-only

use std::io::{self, Stdout, Write, stdout};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Once};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{JoinHandle, Thread};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self as terminal_event, EventStream, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures_core::Stream as _;
use ratatui::backend::CrosstermBackend;

use crate::event::Event;
use crate::model::Model;
use crate::render;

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
        if let Err(error) = self.restore() {
            tracing::debug!(%error, "terminal restore failed during drop");
        }
    }
}

fn enable() -> io::Result<()> {
    enable_raw_mode()?;
    execute!(stdout(), EnterAlternateScreen, Hide).inspect_err(|_| {
        if let Err(error) = restore_terminal() {
            tracing::debug!(%error, "terminal restore failed after enable error");
        }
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
            tracing::error!(
                thread = std::thread::current().name(),
                panic = %info,
                "TUI thread panicked"
            );
            previous(info);
        }));
    });
}

#[derive(Debug)]
pub struct Input {
    interface_log: PathBuf,
    stop: Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Input {
    #[must_use]
    pub fn spawn(events: Sender<Event>, interface_log: &Path) -> Self {
        let (stop, stopped) = channel();
        let thread = std::thread::spawn(move || pump(&events, &stopped));
        Self {
            interface_log: interface_log.to_path_buf(),
            stop,
            thread: Some(thread),
        }
    }

    pub fn stop(&mut self) -> Result<(), InputPanicked> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        if self.stop.send(()).is_err() {
            tracing::debug!("input thread stopped before shutdown signal");
        }
        thread.thread().unpark();
        thread.join().map_err(|_panic| InputPanicked {
            interface_log: self.interface_log.clone(),
        })
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if let Err(panicked) = self.stop() {
            eprintln!("{panicked}");
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error(
    "terminal input thread panicked; details logged to {}",
    interface_log.display()
)]
pub struct InputPanicked {
    pub interface_log: PathBuf,
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn pump(events: &Sender<Event>, stop: &Receiver<()>) {
    let mut terminal = EventStream::new();
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    while let Err(TryRecvError::Empty) = stop.try_recv() {
        let event = match Pin::new(&mut terminal).poll_next(&mut context) {
            Poll::Pending => {
                std::thread::park();
                continue;
            }
            Poll::Ready(Some(Ok(event))) => event,
            Poll::Ready(Some(Err(error))) => {
                tracing::error!(%error, "terminal input failed");
                if events.send(Event::InputFailed(Arc::new(error))).is_err() {
                    tracing::debug!("TUI event loop exited before terminal input failure report");
                }
                return;
            }
            Poll::Ready(None) => {
                tracing::debug!("terminal input ended");
                if events.send(Event::InputEnded).is_err() {
                    tracing::debug!("TUI event loop exited before terminal input end notice");
                }
                return;
            }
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
