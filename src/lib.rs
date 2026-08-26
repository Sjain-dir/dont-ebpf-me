//! Detects when an eBPF uprobe is attached to this process's own functions.

pub mod target;

pub mod arch;
pub mod detect_artifacts;
pub mod detect_opcode;
pub mod maps;
pub mod procfs;
pub mod symbols;

// x86_64's rdtscp counterpart isn't implemented.
#[cfg(target_arch = "aarch64")]
pub mod detect_timing;
