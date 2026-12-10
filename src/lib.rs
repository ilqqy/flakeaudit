//! flakeaudit: a read-only security audit of the NixOS configurations in a flake.
//!
//! It reads each host's *evaluated* configuration through `nix eval --json`.
//! It never parses `.nix` source, never changes configuration, and never
//! inspects a running system.

pub mod cli;
pub mod config;
pub mod loader;
pub mod model;
pub mod report;
pub mod rules;
pub mod runner;
pub mod tui;
