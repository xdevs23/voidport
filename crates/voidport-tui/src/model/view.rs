#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum View<T> {
    #[default]
    Idle,
    Loading,
    Ready(T),
    Failed(String),
}

impl<T> View<T> {
    pub fn ready(&self) -> Option<&T> {
        match self {
            Self::Ready(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn requested(&mut self) {
        if !matches!(self, Self::Ready(_)) {
            *self = Self::Loading;
        }
    }

    pub(crate) fn invalidate(&mut self) {
        *self = Self::Idle;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<T> View<T> {
        pub(crate) fn failure(&self) -> Option<&str> {
            match self {
                Self::Failed(message) => Some(message),
                _ => None,
            }
        }
    }

    #[test]
    fn a_view_reports_the_state_it_is_in() {
        let mut view: View<u8> = View::default();
        view.requested();
        assert_eq!(view, View::Loading);

        view = View::Ready(7);
        assert_eq!(view.ready(), Some(&7));
        view.requested();
        assert_eq!(view.ready(), Some(&7));

        view = View::Failed("no".to_owned());
        assert_eq!(view.failure(), Some("no"));
        assert_eq!(view.ready(), None);

        view.invalidate();
        assert_eq!(view, View::Idle);
    }
}
