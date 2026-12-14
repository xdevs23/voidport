// SPDX-License-Identifier: AGPL-3.0-only

use tokio::sync::watch;

#[derive(Clone, Debug)]
pub struct ControlChanges(watch::Sender<()>);

impl Default for ControlChanges {
    fn default() -> Self {
        Self(watch::Sender::new(()))
    }
}

impl ControlChanges {
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.0.subscribe()
    }

    pub fn changed(&self) {
        if self.0.receiver_count() > 0 {
            self.0.send_replace(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn burst_changes_coalesce_for_subscriber() -> Result<(), Box<dyn std::error::Error>> {
        let changes = ControlChanges::default();
        let mut subscriber = changes.subscribe();

        changes.changed();
        changes.changed();
        subscriber.changed().await?;
        assert!(!subscriber.has_changed()?);
        Ok(())
    }

    #[test]
    fn change_before_subscribe_is_not_pending() -> Result<(), Box<dyn std::error::Error>> {
        let changes = ControlChanges::default();
        changes.changed();
        let subscriber = changes.subscribe();
        assert!(!subscriber.has_changed()?);
        Ok(())
    }
}
