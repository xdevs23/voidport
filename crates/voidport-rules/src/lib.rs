#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

pub mod allowlist;
mod children;
mod glob;
pub mod mode;
pub mod name;
pub mod ownership;
pub mod path;
pub mod pattern;
pub mod resolve;
pub mod table;
pub mod xattr;

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

pub use allowlist::ChildAllowlist;
pub use children::{RuleChild, RuleChildId, RuleChildIds};
pub use mode::{EffectiveMode, ShareMode};
pub use name::{Name, NameError};
pub use ownership::{
    ChownDenied, DEFAULT_SQUASH_ID, GuestIds, HostIds, IdMap, IdMapError, IdMapping,
    OwnerPresentation, Ownership, OwnershipError, OwnershipMode, ServerIdentity, SquashIds,
    UnmappedPolicy,
};
pub use path::{NamespacePath, PathError, PatternKey, RulePath};
pub use pattern::{Pattern, PatternError};
pub use resolve::{DirContext, DirState, Resolution};
pub use table::{HostBacking, HostTarget, LiteralRule, RuleSpec, RuleTable, TableError};
pub use xattr::{XattrGlobError, XattrRules, XattrRulesError, XattrSpec, XattrVerdict};
