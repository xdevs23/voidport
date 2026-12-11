use tokio::sync::watch;

use super::Caller;

#[derive(Clone, Copy, Debug)]
pub struct Origin<'a> {
    pub caller: Caller,
    pub interrupt: &'a Interrupt,
}

impl Origin<'static> {
    #[must_use]
    pub fn detached(caller: Caller) -> Self {
        Self {
            caller,
            interrupt: Interrupt::NEVER,
        }
    }
}

impl Default for Origin<'static> {
    fn default() -> Self {
        Self::detached(Caller::default())
    }
}

#[derive(Clone, Debug)]
pub struct Interrupt(Option<watch::Receiver<bool>>);

#[derive(Debug)]
pub struct Raise(watch::Sender<bool>);

impl Raise {
    pub fn raise(&self) {
        self.0.send_modify(|raised| *raised = true);
    }
}

impl Interrupt {
    #[must_use]
    pub fn new() -> (Raise, Self) {
        let (raise, raised) = watch::channel(false);
        (Raise(raise), Self(Some(raised)))
    }

    const NEVER: &'static Self = &Self(None);

    pub(crate) fn raised(&self) -> bool {
        self.0.as_ref().is_some_and(|raised| *raised.borrow())
    }

    pub(crate) async fn wait(&mut self) {
        if let Some(raised) = &mut self.0
            && raised.wait_for(|raised| *raised).await.is_ok()
        {
            return;
        }
        std::future::pending::<()>().await;
    }
}
