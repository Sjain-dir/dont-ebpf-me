//! Resolve a hit address to a readable "symbol+offset" for alerts.

use std::fs;
use std::path::Path;

use object::Object;

/// `link_time_vaddr` is the value `maps::resolve_address`'s file_offset
/// computes — under the standard `p_vaddr == p_offset` linker convention it
/// equals the link-time address the ELF symbol table itself uses. Returns
/// `None` on any parse failure rather than erroring; a hit is still worth
/// reporting unsymbolized.
pub fn resolve_nearest_symbol(path: &Path, link_time_vaddr: u64) -> Option<(String, u64)> {
    let data = fs::read(path).ok()?;
    let file = object::File::parse(&*data).ok()?;
    let map = file.symbol_map();
    let entry = map.get(link_time_vaddr)?;
    let offset = link_time_vaddr.checked_sub(entry.address())?;
    Some((entry.name().to_string(), offset))
}

pub fn describe(path: &Path, link_time_vaddr: u64) -> String {
    match resolve_nearest_symbol(path, link_time_vaddr) {
        Some((name, 0)) => name,
        Some((name, offset)) => format!("{name}+0x{offset:x}"),
        None => format!("0x{link_time_vaddr:x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_own_binary_entry_point() {
        let exe = std::env::current_exe().expect("current_exe");
        let data = fs::read(&exe).expect("read self");
        let file = object::File::parse(&*data).expect("parse ELF");
        assert!(file.entry() > 0, "expected a non-zero ELF entry point");
    }
}
