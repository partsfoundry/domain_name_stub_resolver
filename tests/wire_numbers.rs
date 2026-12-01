//! The wire-number newtypes: their named constants, their conversions to and from the number, their
//! `Debug` output, and every operator and method on `HeaderFlags`.

use domain_name_stub_resolver::{Class, HeaderFlags, RecordType, ResponseCode};

#[test]
fn each_named_constant_carries_its_number_on_the_wire() {
    assert_eq!(u16::from(RecordType::IPV4_ADDRESS), 1);
    assert_eq!(u16::from(RecordType::CANONICAL_NAME), 5);
    assert_eq!(u16::from(RecordType::IPV6_ADDRESS), 28);
    assert_eq!(u16::from(Class::INTERNET), 1);
    assert_eq!(u8::from(ResponseCode::NO_ERROR), 0);
    assert_eq!(u8::from(ResponseCode::NAME_ERROR), 3);
    assert_eq!(u16::from(HeaderFlags::RESPONSE), 0x8000);
    assert_eq!(u16::from(HeaderFlags::OPERATION_CODE_MASK), 0x7800);
    assert_eq!(u16::from(HeaderFlags::TRUNCATED), 0x0200);
    assert_eq!(u16::from(HeaderFlags::RECURSION_DESIRED), 0x0100);
    assert_eq!(u16::from(HeaderFlags::RESPONSE_CODE_MASK), 0x000f);
}

#[test]
fn a_number_converts_to_the_named_constant_and_back() {
    assert_eq!(RecordType::from(1), RecordType::IPV4_ADDRESS);
    assert_eq!(RecordType::from(5), RecordType::CANONICAL_NAME);
    assert_eq!(Class::from(1), Class::INTERNET);
    assert_eq!(ResponseCode::from(0), ResponseCode::NO_ERROR);
    assert_eq!(ResponseCode::from(3), ResponseCode::NAME_ERROR);
    assert_eq!(HeaderFlags::from(0x8000), HeaderFlags::RESPONSE);
    for number in [0u16, 2, 28, 255, 0xffff] {
        assert_eq!(u16::from(RecordType::from(number)), number);
        assert_eq!(u16::from(Class::from(number)), number);
        assert_eq!(u16::from(HeaderFlags::from(number)), number);
    }
    for number in [1u8, 2, 5, 15, 0xff] {
        assert_eq!(u8::from(ResponseCode::from(number)), number);
    }
}

#[test]
fn debug_prints_the_known_name_or_the_number() {
    assert_eq!(
        format!("{:?}", RecordType::IPV4_ADDRESS),
        "RecordType::IPV4_ADDRESS"
    );
    assert_eq!(
        format!("{:?}", RecordType::CANONICAL_NAME),
        "RecordType::CANONICAL_NAME"
    );
    assert_eq!(format!("{:?}", RecordType::from(16)), "RecordType(16)");
    assert_eq!(format!("{:?}", Class::INTERNET), "Class::INTERNET");
    assert_eq!(format!("{:?}", Class::from(3)), "Class(3)");
    assert_eq!(
        format!("{:?}", ResponseCode::NO_ERROR),
        "ResponseCode::NO_ERROR"
    );
    assert_eq!(
        format!("{:?}", ResponseCode::NAME_ERROR),
        "ResponseCode::NAME_ERROR"
    );
    assert_eq!(format!("{:?}", ResponseCode::from(2)), "ResponseCode(2)");
}

#[test]
fn debug_names_each_set_flag_and_prints_the_rest_in_hexadecimal() {
    assert_eq!(format!("{:?}", HeaderFlags::empty()), "HeaderFlags(0x0000)");
    assert_eq!(
        format!("{:?}", HeaderFlags::TRUNCATED),
        "HeaderFlags(TRUNCATED)"
    );
    assert_eq!(
        format!(
            "{:?}",
            HeaderFlags::RESPONSE | HeaderFlags::RECURSION_DESIRED
        ),
        "HeaderFlags(RESPONSE | RECURSION_DESIRED)"
    );
    assert_eq!(
        format!("{:?}", HeaderFlags::from(0x8183)),
        "HeaderFlags(RESPONSE | RECURSION_DESIRED | 0x0083)"
    );
    assert_eq!(
        format!("{:?}", HeaderFlags::from(0x0080)),
        "HeaderFlags(0x0080)"
    );
}

// Two operands that share one bit and differ in two others, so each operator gives its own answer:
// RESPONSE | RECURSION_DESIRED, and TRUNCATED | RECURSION_DESIRED.
fn left() -> HeaderFlags {
    HeaderFlags::from(0x8100)
}

fn right() -> HeaderFlags {
    HeaderFlags::from(0x0300)
}

#[test]
fn each_flags_operator_gives_its_own_answer() {
    assert_eq!(u16::from(left() | right()), 0x8300);
    assert_eq!(u16::from(left() & right()), 0x0100);
    assert_eq!(u16::from(left() ^ right()), 0x8200);
    assert_eq!(u16::from(left() - right()), 0x8000);
    assert_eq!(u16::from(!left()), 0x7eff);
}

#[test]
fn each_assigning_flags_operator_matches_its_plain_form() {
    let mut flags = left();
    flags |= right();
    assert_eq!(u16::from(flags), 0x8300);

    let mut flags = left();
    flags &= right();
    assert_eq!(u16::from(flags), 0x0100);

    let mut flags = left();
    flags ^= right();
    assert_eq!(u16::from(flags), 0x8200);

    let mut flags = left();
    flags -= right();
    assert_eq!(u16::from(flags), 0x8000);
}

#[test]
fn the_flags_methods_test_and_change_the_set_bits() {
    assert!(HeaderFlags::empty().is_empty());
    assert!(HeaderFlags::default().is_empty());
    assert!(!left().is_empty());
    assert_eq!(u16::from(HeaderFlags::empty()), 0);

    assert!(left().contains(HeaderFlags::RESPONSE));
    assert!(left().contains(left()));
    assert!(!left().contains(right()));
    assert!(left().intersects(right()));
    assert!(!left().intersects(HeaderFlags::TRUNCATED));

    let mut flags = left();
    flags.insert(right());
    assert_eq!(u16::from(flags), 0x8300);
    flags.remove(HeaderFlags::RECURSION_DESIRED);
    assert_eq!(u16::from(flags), 0x8200);
}
