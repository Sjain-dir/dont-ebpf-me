//! Architecture-specific breakpoint opcodes and attribution.

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use self::x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::*;

/// Who (probably) planted the breakpoint instruction found in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribution {
    /// aarch64 `brk #0x005` — the kernel's uprobe trap immediate.
    Uprobe,
    /// aarch64 `brk #0x000` — gdb/ptrace's breakpoint immediate.
    PtraceBreakpoint,
    /// aarch64 `brk #0x004` — kprobes; shouldn't appear in userspace text.
    Kprobe,
    /// aarch64: an unrecognized BRK immediate.
    UnknownBrk,
    /// x86_64 `int3` (0xCC): used by uprobes, ptrace, and padding alike —
    /// the opcode alone can't tell them apart.
    Ambiguous,
}
