use super::Attribution;

/// `brk #0x005` — `BRK64_OPCODE_UPROBES` in
/// `arch/arm64/include/asm/uprobes.h`. Not `brk #0`, which is gdb/ptrace's
/// immediate.
pub const UPROBE_SWBP: &[u8] = &[0xA0, 0x00, 0x20, 0xD4];

/// Fixed-width ISA; `/proc/self/maps` regions are page-aligned, so a
/// stride-4 walk from a region's base stays instruction-aligned.
pub const INSN_STRIDE: usize = 4;

const BREAK_MON: u32 = 0xd420_0000;
const FIXED_BITS_MASK: u32 = 0xffe0_001f;
const IMM_SHIFT: u32 = 5;
const IMM_MASK: u32 = 0xffff;

pub fn attribute(insn_bytes: &[u8]) -> Attribution {
    if insn_bytes.len() < 4 {
        return Attribution::UnknownBrk;
    }
    let insn = u32::from_le_bytes([insn_bytes[0], insn_bytes[1], insn_bytes[2], insn_bytes[3]]);
    if insn & FIXED_BITS_MASK != BREAK_MON {
        return Attribution::UnknownBrk;
    }
    let imm = (insn >> IMM_SHIFT) & IMM_MASK;
    match imm {
        0x000 => Attribution::PtraceBreakpoint,
        0x004 => Attribution::Kprobe,
        0x005 => Attribution::Uprobe,
        _ => Attribution::UnknownBrk,
    }
}

/// aarch64's substitute for `rdtsc`. `PMCCNTR_EL0` is not an option — EL0
/// access is disabled by default on Linux and raises SIGILL. The `isb` is
/// required or the read isn't ordered against surrounding instructions.
#[inline(always)]
pub fn read_counter() -> u64 {
    let v: u64;
    unsafe {
        std::arch::asm!(
            "isb",
            "mrs {v}, cntvct_el0",
            v = out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v
}

/// Ticks-per-second of `read_counter` — typically ~24MHz, hence batching
/// many calls per measurement instead of timing a single one.
#[inline(always)]
pub fn counter_hz() -> u64 {
    let v: u64;
    unsafe {
        std::arch::asm!(
            "mrs {v}, cntfrq_el0",
            v = out(reg) v,
            options(nostack, preserves_flags, nomem),
        );
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_hz_is_plausible() {
        let hz = counter_hz();
        assert!(hz > 0, "cntfrq_el0 read back zero");
    }

    #[test]
    fn read_counter_is_monotonic_and_moves() {
        let a = read_counter();
        let mut x = 0u64;
        for i in 0..10_000u64 {
            x = x.wrapping_add(i);
        }
        std::hint::black_box(x);
        let b = read_counter();
        assert!(b >= a, "cntvct_el0 went backwards: {a} -> {b}");
    }

    #[test]
    fn uprobe_swbp_bytes_decode_to_uprobe_attribution() {
        assert_eq!(attribute(UPROBE_SWBP), Attribution::Uprobe);
    }

    #[test]
    fn ptrace_brk_is_not_mistaken_for_uprobe() {
        let ptrace_brk = [0x00, 0x00, 0x20, 0xD4]; // brk #0
        assert_ne!(ptrace_brk, UPROBE_SWBP);
        assert_eq!(attribute(&ptrace_brk), Attribution::PtraceBreakpoint);
    }

    #[test]
    fn kprobe_brk_attributes_correctly() {
        assert_eq!(attribute(&[0x80, 0x00, 0x20, 0xD4]), Attribution::Kprobe);
    }

    #[test]
    fn non_brk_instruction_is_unknown() {
        let sub_sp = [0xff, 0x43, 0x00, 0xd1]; // sub sp, sp, #0x10
        assert_eq!(attribute(&sub_sp), Attribution::UnknownBrk);
    }
}
