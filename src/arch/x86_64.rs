use super::Attribution;

/// `int3` — `UPROBE_SWBP_INSN` in `arch/x86/include/asm/uprobes.h`.
pub const UPROBE_SWBP: &[u8] = &[0xCC];

/// x86 is a variable-length ISA: a breakpoint byte can appear as a valid
/// immediate or displacement byte inside an adjacent instruction, so we
/// must scan every byte offset, not just instruction-aligned ones. The
/// memory-vs-disk differential (see detect_opcode.rs) is what keeps this
/// from producing false positives.
pub const INSN_STRIDE: usize = 1;

/// `int3` is used by uprobes, ptrace breakpoints, and compiler int3
/// padding alike — the opcode carries no attribution info on x86.
pub fn attribute(_insn_bytes: &[u8]) -> Attribution {
    Attribution::Ambiguous
}
