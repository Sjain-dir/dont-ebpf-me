//! The probe bait, plus a reference twin used by Technique B.

use std::hint::black_box;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Order {
    pub id: u64,
    pub price_ticks: i64,
    pub qty: u32,
}

// no_mangle + extern "C": stable symbol name for the attacker to target.
// inline(never): keeps a real call site instead of getting folded away.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn process_trade_batch(orders: *const Order, len: usize) -> u64 {
    let mut acc: u64 = 0;
    // SAFETY: caller guarantees `orders` points at `len` valid `Order`s.
    let batch = unsafe { std::slice::from_raw_parts(orders, len) };
    for order in batch {
        acc = acc
            .wrapping_add(order.id)
            .wrapping_add(order.price_ticks as u64)
            .wrapping_add(order.qty as u64);
    }
    black_box(acc)
}

// Unexported so it's a harder symbol-name target than process_trade_batch —
// it needs to stay unprobed for the Technique B ratio to mean anything.
#[inline(never)]
pub fn reference_workload(orders: &[Order]) -> u64 {
    let mut acc: u64 = 0;
    for order in orders {
        acc = acc
            .wrapping_add(order.id)
            .wrapping_add(order.price_ticks as u64)
            .wrapping_add(order.qty as u64);
    }
    black_box(acc)
}
