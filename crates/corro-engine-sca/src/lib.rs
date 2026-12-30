//! First-party SCA analyzer: lockfile and manifest parsers (INV-14).
//!
//! Pure computation over `corro_plugin_sdk::InputFile` values. Compiled
//! natively for tests and, from milestone M5, to a `wasm32-wasip2` component
//! that only the plugin host runs.

pub mod detect;
