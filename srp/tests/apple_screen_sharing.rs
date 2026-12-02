//! Interoperability with the SRP implementation in macOS Screen Sharing.
//!
//! Screen Sharing uses the 4096-bit group with SHA-512, an empty username, and
//! a PBKDF2-derived password. Its proofs pad `g`, `A`, and `B`, and its session
//! key is `K = H(PAD(S))`.

use sha2::Sha512;
use srp::{ClientG4096, EncodingOptions, IntegerEncoding};

#[path = "data/apple_screen_sharing.rs"]
mod vectors;

struct Vector {
    password: &'static [u8],
    salt: &'static [u8],
    a: &'static [u8],
    a_pub: &'static [u8],
    b_pub: &'static [u8],
    s: &'static [u8],
    k: &'static [u8],
    m1: &'static [u8],
    m2: &'static [u8],
}

const SCREEN_SHARING: EncodingOptions = EncodingOptions {
    username_in_x: false,
    m1_generator: IntegerEncoding::Padded,
    m1_public_values: IntegerEncoding::Padded,
    m2_public_value: IntegerEncoding::Padded,
    public_ephemeral: IntegerEncoding::Padded,
    premaster_secret: IntegerEncoding::Padded,
};

#[test]
fn padded_premaster_secret_matches_screen_sharing() {
    let v = &vectors::LEADING_ZERO_PREMASTER_SECRET;
    assert_eq!(v.s[0], 0);

    let client = ClientG4096::<Sha512>::new_with_options(SCREEN_SHARING);
    assert_eq!(client.compute_public_ephemeral(v.a), v.a_pub);

    let verifier = client
        .process_reply(v.a, b"", v.password, v.salt, v.b_pub)
        .unwrap();
    assert_eq!(verifier.key(), v.s);
    assert_eq!(verifier.proof(), v.m1);
    assert_eq!(verifier.verify_server(v.m2).unwrap(), v.k);
}
