// SPDX-License-Identifier: GPL-2.0

#[path = "../transport/compound_head.rs"]
mod compound_head;

use compound_head::{masked_head, tail_head};

/// The size of a page structure in the memory map of the kernel.
const PAGE_STRUCT: usize = 64;

#[test]
fn the_word_of_a_page_that_is_not_a_tail_leads_nowhere() {
    for word in [0, 2, 0xffff_0000] {
        assert_eq!(tail_head(word), None);
    }
}

#[test]
fn the_word_of_a_tail_leads_to_its_head() {
    let head = 0xffff_ea00_0004_0000;
    assert_eq!(tail_head(head | 1), Some(head));
}

#[test]
fn a_page_that_is_not_a_tail_is_its_own_head() {
    let address = 0xffff_ea00_0004_0040;
    for word in [0, 2, 0xffff_0000] {
        assert_eq!(masked_head(address, word), address);
    }
}

#[test]
fn the_mask_of_a_tail_leads_to_its_head() {
    for order in 1..=9 {
        let span = PAGE_STRUCT << order;
        let head = 0xffff_ea00_0000_0000 + 7 * span;
        let word = !(span - 1) | 1;
        for index in 1..1 << order {
            assert_eq!(masked_head(head + index * PAGE_STRUCT, word), head);
        }
    }
}
