//! Encoding of the premaster secret `S` in `K = H(S)` and `key()`.

use hex_literal::hex;
use sha2::Sha256;
use srp::{ClientG2048, EncodingOptions, IntegerEncoding, ServerG2048};

const USERNAME: &[u8] = b"alice";
const PASSWORD: &[u8] = b"password";
const SALT: &[u8] = &hex!("000102030405060708090a0b0c0d0e0f");
const A: &[u8] = &[0xa5; 32];

const PADDED: EncodingOptions = EncodingOptions {
    username_in_x: true,
    m1_generator: IntegerEncoding::Padded,
    m1_public_values: IntegerEncoding::Padded,
    m2_public_value: IntegerEncoding::Padded,
    public_ephemeral: IntegerEncoding::Padded,
    premaster_secret: IntegerEncoding::Padded,
};

// `b` was chosen so that `S` has a leading zero byte. `S` and `K` were computed
// independently with Python's integers and hashlib from the RFC 5054 formulas.
const B: &[u8] = &hex!("0172");
const PADDED_S: &[u8] = &hex!(
    "
    0014f7088a8983de2ee10a555dc630fccee760b87de420eb444c45168afb854bbe8a2d0e7cd0e3500c112d80c8e00d57
    e55f089198b2dc7f8ab191107c73d8559b92b70aaec31e95291b4a15a621a5aca018fb481365f9ef26f97e90d13eeb4c
    226c85f8e744528e3727de1a82bedc3a57457abe5146a0ca3c65ef682459e3a6c3590a1f09ceae093a411ec6aab4a0a3
    c2cd52846ff83b1840ae174b7eee730dca6baa4a8df0bbced287d28580511ca23c6f273644d05a5b18c771511d63df64
    de644711e7b6e7d20ed565c9979b628bcc5f16c8d3ff35991991e52d004493bbc9aa8fa43bf6855581b15ff1de7e6b9a
    20ca7423b29df3591726a2dc5d7d95c6
"
);
const PADDED_K: &[u8] = &hex!("0dfe12da640920578fdebe5a7d0f19155f7ccf078f29d626503a48aed14aaeb3");

const MINIMAL_K: &[u8] = &hex!("8991223c2195f6fcebf4574ae7977275c15f0ce7828c6b31a7d5296753fdd2d8");

#[test]
fn padded_premaster_secret_is_used_by_both_peers() {
    let client = ClientG2048::<Sha256>::new_with_options(PADDED);
    let server = ServerG2048::<Sha256>::new_with_options(PADDED);
    let v = client.compute_verifier(USERNAME, PASSWORD, SALT);
    let a_pub = client.compute_public_ephemeral(A);
    let b_pub = server.compute_public_ephemeral(B, &v);

    let c = client
        .process_reply(A, USERNAME, PASSWORD, SALT, &b_pub)
        .unwrap();
    let s = server.process_reply(USERNAME, SALT, B, &v, &a_pub).unwrap();
    assert_eq!(s.key(), PADDED_S);
    assert_eq!(c.key(), PADDED_S);
    assert_eq!(s.verify_client(c.proof()).unwrap(), PADDED_K);
    assert_eq!(c.verify_server(s.proof()).unwrap(), PADDED_K);
}

#[test]
fn default_premaster_secret_stays_minimal() {
    let client = ClientG2048::<Sha256>::new();
    let server = ServerG2048::<Sha256>::new();
    let v = client.compute_verifier(USERNAME, PASSWORD, SALT);
    let a_pub = client.compute_public_ephemeral(A);
    let b_pub = server.compute_public_ephemeral(B, &v);

    let c = client
        .process_reply(A, USERNAME, PASSWORD, SALT, &b_pub)
        .unwrap();
    let s = server.process_reply(USERNAME, SALT, B, &v, &a_pub).unwrap();
    assert_eq!(s.key(), &PADDED_S[1..]);
    assert_eq!(c.key(), &PADDED_S[1..]);
    assert_eq!(s.verify_client(c.proof()).unwrap(), MINIMAL_K);
    assert_eq!(c.verify_server(s.proof()).unwrap(), MINIMAL_K);
}
