use astra_crypto::{Plaintext, SubKey, SymmetricKey};

static_assertions::assert_not_impl_any!(SymmetricKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(SubKey: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(Plaintext: std::fmt::Debug, std::fmt::Display, Clone);

#[test]
fn suite_ids_round_trip_and_unknown_ids_are_rejected() {
    use astra_crypto::Suite;
    assert_eq!(Suite::from_id(Suite::One.id()), Some(Suite::One));
    assert_eq!(Suite::from_id(0), None);
    assert_eq!(Suite::from_id(2), None);
}

static_assertions::assert_impl_all!(sha2::Sha256: zeroize::ZeroizeOnDrop);
