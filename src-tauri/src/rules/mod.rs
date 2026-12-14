//! Cleaning rules registry, mandatory anchor checks, blacklist, and path normalization.
//! Strictly read-only: no filesystem deletion logic belongs here.

pub mod blacklist;
pub mod path_norm;
pub mod registry;

pub use blacklist::{is_blacklisted, is_blacklisted_with_home, user_home_dir};
pub use path_norm::{
    is_symlink_or_reparse, normalize_windows_long_path, normalize_windows_long_path_str,
    strip_verbatim_prefix, strip_verbatim_prefix_str, to_fs_path,
};
pub use registry::{
    default_rules, match_directory, match_directory_with_rules, AnchorSpec, CleanRule, Ecosystem,
    RuleMatch, TargetMatch, T1_RULES,
};
