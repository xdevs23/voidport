// SPDX-License-Identifier: GPL-2.0

#[path = "../voidport/readahead.rs"]
mod readahead;

use readahead::Cursor;

#[test]
fn a_request_of_mixed_orders_yields_the_first_page_of_each_folio() {
    let mut cursor = Cursor {
        index: 10,
        remaining: 15,
        batch: 0,
    };
    for (index, order, remaining) in [(10, 0, 15), (11, 2, 14), (15, 3, 10), (23, 1, 2)] {
        assert_eq!(cursor.advance(), Some(index));
        assert_eq!(cursor.remaining, remaining);
        cursor.set_order(order);
    }
    assert_eq!(cursor.advance(), None);
    assert_eq!(
        cursor,
        Cursor {
            index: 25,
            remaining: 0,
            batch: 0,
        }
    );
}

#[test]
#[should_panic]
fn a_folio_larger_than_the_rest_of_the_request_stops() {
    let mut cursor = Cursor {
        index: 0,
        remaining: 2,
        batch: 4,
    };
    cursor.advance();
}
