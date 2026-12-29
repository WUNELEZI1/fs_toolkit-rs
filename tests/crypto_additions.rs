//! Public prelude smoke tests for CRC-32 continuation, OS CSPRNG and X25519.

use fs_toolkit::prelude::*;

#[test]
fn crc32_from_crc_and_current_via_prelude() {
    let mut c = Crc32::new();
    c.feed(b"abc");
    let mid = c.current();
    let mut cont = Crc32::from_crc(crc32_of(b"abc"));
    cont.feed(b"def");
    assert_eq!(cont.current(), crc32_of(b"abcdef"));
    assert_eq!(mid, crc32_of(b"abc"));
}

fn crc32_of(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.feed(data);
    c.finalize()
}

#[test]
fn rng_and_x25519_are_in_prelude() {
    let mut buf = [0u8; 16];
    random_fill(&mut buf).unwrap();
    assert!(buf.iter().any(|&b| b != 0));
    let mut buf2 = [0u8; 16];
    rng::fill(&mut buf2).unwrap();
    assert_ne!(buf, buf2);
    assert_eq!(random_bytes(8).unwrap().len(), 8);

    let alice = [0x11u8; 32];
    let bob = [0x22u8; 32];
    let alice_pub = public_key(&alice).unwrap();
    let bob_pub = public_key(&bob).unwrap();
    let s1 = diffie_hellman(&alice, &bob_pub).unwrap();
    let s2 = diffie_hellman(&bob, &alice_pub).unwrap();
    assert_eq!(s1, s2);
    let raw = x25519(&alice, &bob_pub).unwrap();
    assert_eq!(raw, s1);

    let mut clamped = [0xFFu8; 32];
    clamp_scalar(&mut clamped);
    assert_eq!(clamped[0], 0xF8);
    assert_eq!(clamped[31], 0x7F);

    let sk = X25519SecretKey::from_bytes(&alice).unwrap();
    assert_eq!(sk.public_key(), alice_pub);
    let generated = X25519SecretKey::generate().unwrap();
    assert_eq!(generated.public_key().len(), 32);
}
