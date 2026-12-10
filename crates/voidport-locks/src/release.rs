// SPDX-License-Identifier: AGPL-3.0-only

use tokio::sync::watch;

#[derive(Debug)]
pub struct HandleRelease {
    sender: watch::Sender<bool>,
    observer: Released,
}

#[derive(Clone, Debug)]
pub struct Released(watch::Receiver<bool>);

impl Default for HandleRelease {
    fn default() -> Self {
        Self::new()
    }
}

impl HandleRelease {
    #[must_use]
    pub fn new() -> Self {
        let (sender, receiver) = watch::channel(false);
        Self {
            sender,
            observer: Released(receiver),
        }
    }

    pub fn release(&self) {
        self.sender.send_modify(|released| *released = true);
    }

    #[must_use]
    pub fn is_released(&self) -> bool {
        self.observer.is_released()
    }

    #[must_use]
    pub fn observer(&self) -> Released {
        self.observer.clone()
    }
}

impl Released {
    #[must_use]
    pub fn is_released(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }

    pub async fn cancelled(&self) {
        let mut receiver = self.0.clone();
        while !*receiver.borrow_and_update() {
            if receiver.changed().await.is_err() {
                break;
            }
        }
    }
}
