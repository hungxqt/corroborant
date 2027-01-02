//! Library half of the `corro` binary: the command tree, handlers and the exit-code contract.

pub mod cli;
pub mod commands;
pub mod context;
pub mod exit;
pub mod gate;
pub mod ide;
pub mod mcp;
pub mod p2_cli;
pub mod p3_cli;
pub mod p4_cli;
pub mod plugin;
pub mod push;
pub mod table;
