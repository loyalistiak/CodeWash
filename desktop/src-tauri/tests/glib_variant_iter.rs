//! F183: Exercise the desktop's GLib string iterator across its FFI boundary.
//! CI also runs this in release mode to catch RUSTSEC-2024-0429's optimized UB.

use glib::variant::ToVariant;

#[test]
fn variant_strings_forward_and_last_preserve_utf8_and_empty_values() {
    let values = ["CodeWash", "", "বাংলা", "final"];
    let variant = values.to_variant();
    let mut iter = variant.array_iter_str().unwrap();

    assert_eq!(iter.len(), values.len());
    assert_eq!(iter.next(), Some(values[0]));
    assert_eq!(iter.next(), Some(values[1]));
    assert_eq!(iter.next(), Some(values[2]));
    assert_eq!(iter.last(), Some(values[3]));
    assert_eq!(
        variant.array_iter_str().unwrap().collect::<Vec<_>>(),
        values
    );
}

#[test]
fn variant_strings_mixed_direction_and_skips_preserve_bounds() {
    let values = ["first", "skip", "বাংলা", "", "penultimate", "last"];
    let variant = values.to_variant();
    let mut iter = variant.array_iter_str().unwrap();

    assert_eq!(iter.next_back(), Some(values[5]));
    assert_eq!(iter.nth(2), Some(values[2]));
    assert_eq!(iter.nth_back(1), Some(values[3]));
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next_back(), None);
}

#[test]
fn variant_strings_empty_and_out_of_range_remain_exhausted() {
    let empty: [&str; 0] = [];
    let variant = empty.to_variant();
    let mut iter = variant.array_iter_str().unwrap();
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next_back(), None);
    assert_eq!(iter.last(), None);

    let variant = ["one"].to_variant();
    let mut iter = variant.array_iter_str().unwrap();
    assert_eq!(iter.nth(usize::MAX), None);
    assert_eq!(iter.next_back(), None);
    let mut iter = variant.array_iter_str().unwrap();
    assert_eq!(iter.nth_back(usize::MAX), None);
    assert_eq!(iter.next(), None);
}
