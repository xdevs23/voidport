#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShareMode {
    Rw,
    Ro,
    Hidden,
    Immutable,
}

impl ShareMode {
    #[must_use]
    pub fn effective(self) -> Option<EffectiveMode> {
        match self {
            Self::Rw => Some(EffectiveMode::Rw),
            Self::Ro => Some(EffectiveMode::Ro),
            Self::Hidden => None,
            Self::Immutable => Some(EffectiveMode::Immutable),
        }
    }

    #[must_use]
    pub(crate) fn admits(self) -> bool {
        self.effective().is_some()
    }
}

impl From<EffectiveMode> for ShareMode {
    fn from(mode: EffectiveMode) -> Self {
        match mode {
            EffectiveMode::Rw => Self::Rw,
            EffectiveMode::Ro => Self::Ro,
            EffectiveMode::Immutable => Self::Immutable,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectiveMode {
    Rw,
    Ro,
    Immutable,
}

impl EffectiveMode {
    pub const ALL: [Self; 3] = [Self::Rw, Self::Ro, Self::Immutable];

    #[must_use]
    pub fn is_writable(self) -> bool {
        matches!(self, Self::Rw)
    }

    #[must_use]
    pub fn is_immutable(self) -> bool {
        matches!(self, Self::Immutable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_has_no_effective_mode() {
        assert_eq!(ShareMode::Rw.effective(), Some(EffectiveMode::Rw));
        assert_eq!(ShareMode::Ro.effective(), Some(EffectiveMode::Ro));
        assert_eq!(ShareMode::Hidden.effective(), None);
        assert_eq!(
            ShareMode::Immutable.effective(),
            Some(EffectiveMode::Immutable)
        );
        assert!(ShareMode::Rw.admits());
        assert!(ShareMode::Immutable.admits());
        assert!(!ShareMode::Hidden.admits());
    }

    #[test]
    fn effective_modes_round_trip_and_report_writability() {
        assert_eq!(ShareMode::from(EffectiveMode::Rw), ShareMode::Rw);
        assert_eq!(ShareMode::from(EffectiveMode::Ro), ShareMode::Ro);
        assert_eq!(
            ShareMode::from(EffectiveMode::Immutable),
            ShareMode::Immutable
        );
        assert!(EffectiveMode::Rw.is_writable());
        assert!(!EffectiveMode::Ro.is_writable());
        assert!(!EffectiveMode::Immutable.is_writable());
        assert!(EffectiveMode::Immutable.is_immutable());
        assert!(!EffectiveMode::Ro.is_immutable());
    }
}
