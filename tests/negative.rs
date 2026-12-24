// Negative tests for input checking.
use fips204_rs::pre_hash;
use fips204_rs::{
    Error, KeyGen, MlDsa, MlDsa44, MlDsa44ParameterSet, MlDsa65, MlDsa65ParameterSet, MlDsa87,
    MlDsa87ParameterSet, ParameterSet, SerDes, Signer, Verifier,
};

// Sets coefficient j of polynomial `poly` of s1 || s2 in a serialized private key. skEncode stores
// each coefficient x as η − x in c = bitlen(2η) bits, low bits first, after ρ || K || tr.
fn set_s(sk: &mut [u8], c: usize, poly: usize, j: usize, field: u8) {
    let bit0 = 8 * 128 + (256 * poly + j) * c;
    for k in 0..c {
        let (byte, bit) = ((bit0 + k) / 8, (bit0 + k) % 8);
        sk[byte] = (sk[byte] & !(1 << bit)) | (((field >> k) & 1) << bit);
    }
}

// PrivateKey::try_from_bytes rejects an s1 or s2 coefficient outside [−η, η], which FIPS 204 §7.2
// notes a malformed key can encode. ±η stay valid. Each set checks the first s1 coefficient and the
// last s2 coefficient.
macro_rules! s_range_test {
    ($name:ident, $set:ident, $eta:expr, $l:expr, $k:expr) => {
        #[test]
        fn $name() {
            let c = if $eta == 2 { 3 } else { 4 };
            let (pk, sk) = $set::keygen_from_seed(&[1u8; 32]);
            let sk_bytes = sk.into_bytes();
            let msg = [2u8; 8];

            let sk = <$set as KeyGen>::PrivateKey::try_from_bytes(&sk_bytes).unwrap();
            let sig = sk.try_sign_with_seed(&[3u8; 32], &msg, &[]).unwrap();
            assert!(pk.verify(&msg, &sig, &[]));

            for (poly, j) in [(0, 0), ($l + $k - 1, 255)] {
                // Stored values 0 and 2η decode to η and −η.
                for field in [0, 2 * $eta] {
                    let mut bytes = sk_bytes;
                    set_s(&mut bytes, c, poly, j, field);
                    let sk = <$set as KeyGen>::PrivateKey::try_from_bytes(&bytes).unwrap();
                    assert!(sk.try_sign_with_seed(&[3u8; 32], &msg, &[]).is_ok());
                }

                // 2η + 1 and the largest stored value decode below −η.
                for field in [2 * $eta + 1, (1 << c) - 1] {
                    let mut bytes = sk_bytes;
                    set_s(&mut bytes, c, poly, j, field);
                    let res = <$set as KeyGen>::PrivateKey::try_from_bytes(&bytes);
                    assert_eq!(res.err(), Some(Error::InvalidPrivateKey));
                }
            }
        }
    };
}

s_range_test!(s_range_44, MlDsa44, 2, 4, 4);
s_range_test!(s_range_65, MlDsa65, 4, 5, 6);
s_range_test!(s_range_87, MlDsa87, 2, 7, 8);

// Signing stops after the FIPS 204 Appendix C limit of 814 attempts. try_from_bytes accepts any
// t0 (every 13-bit field decodes to a legal value), so a key whose t0 does not match its other parts
// can be rejected on every attempt. Here each t0 coefficient is 2^12 or −2^12 + 1 at random; with
// this signing seed every attempt fails, and before the limit signing never returned.
#[test]
fn sign_attempt_limit_44() {
    let (_pk, sk) = MlDsa44::keygen_from_seed(&[9u8; 32]);
    let mut sk_bytes = sk.into_bytes();
    let t0_start = 128 + 2 * 4 * 96; // ρ || K || tr, then s1 and s2 (4 polynomials each, 3 bits)
    sk_bytes[t0_start..].fill(0);
    let mut state: u64 = 0x1234_5678_9abc_def1;
    for i in 0..(4 * 256) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let field: u32 = if state & 1 == 0 { 0 } else { 8191 }; // t0 = 2^12 − field
        for k in 0..13 {
            let bit = t0_start * 8 + i * 13 + k;
            if (field >> k) & 1 == 1 {
                sk_bytes[bit / 8] |= 1 << (bit % 8);
            }
        }
    }
    let sk = <MlDsa44 as KeyGen>::PrivateKey::try_from_bytes(&sk_bytes).unwrap();
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(&12u32.to_le_bytes());
    assert_eq!(
        sk.try_sign_with_seed(&seed, b"m", &[]).err(),
        Some(Error::TooManyAttempts)
    );
    let digest = [5u8; 32];
    let res = sk.try_hash_sign_with_seed(&seed, &digest, &[], &pre_hash::SHA2_256);
    assert!(res.is_ok() || res.err() == Some(Error::TooManyAttempts));
}

// HashML-DSA takes the digest, not the message. Only the 12 approved NIST pre-hash OIDs are
// accepted; the digest must be exactly the function's output length and at least 2λ bits for
// the selected parameter set. Other OIDs, malformed OIDs and empty digests are rejected.
fn hash_sign_digest_and_oid_checks<P: ParameterSet>() {
    let (pk, sk) = MlDsa::<P>::keygen_from_seed(&[1u8; 32]);
    let seed = [3u8; 32];
    let ctx = b"ctx";
    let message_sig = sk.try_sign_with_seed(&seed, b"message", ctx).unwrap();

    for (oid, len) in [
        (&pre_hash::SHA2_224[..], 28),
        (&pre_hash::SHA2_256, 32),
        (&pre_hash::SHA2_384, 48),
        (&pre_hash::SHA2_512, 64),
        (&pre_hash::SHA2_512_224, 28),
        (&pre_hash::SHA2_512_256, 32),
        (&pre_hash::SHA3_224, 28),
        (&pre_hash::SHA3_256, 32),
        (&pre_hash::SHA3_384, 48),
        (&pre_hash::SHA3_512, 64),
        (&pre_hash::SHAKE_128, 32),
        (&pre_hash::SHAKE_256, 64),
    ] {
        let digest = [7u8; 65];
        if len >= P::LAMBDA / 4 {
            let sig = sk
                .try_hash_sign_with_seed(&seed, &digest[..len], ctx, oid)
                .unwrap();
            assert!(pk.hash_verify(&digest[..len], &sig, ctx, oid));
            for bad_len in [0, len - 1, len + 1] {
                assert_eq!(
                    sk.try_hash_sign_with_seed(&seed, &digest[..bad_len], ctx, oid)
                        .err(),
                    Some(Error::InvalidPreHashDigest)
                );
                assert!(!pk.hash_verify(&digest[..bad_len], &sig, ctx, oid));
            }
        } else {
            assert_eq!(
                sk.try_hash_sign_with_seed(&seed, &digest[..len], ctx, oid)
                    .err(),
                Some(Error::InvalidPreHashDigest)
            );
            assert!(!pk.hash_verify(&digest[..len], &message_sig, ctx, oid));
        }
    }

    // A message where the digest belongs (the 1.x API hashed the message itself).
    assert_eq!(
        sk.try_hash_sign_with_seed(&seed, b"hello", ctx, &pre_hash::SHA2_256)
            .err(),
        Some(Error::InvalidPreHashDigest)
    );

    // OIDs that are empty, malformed, not one of the approved constants, or a different valid
    // DER OID such as 1.2.3.4 are all rejected.
    let digest = [7u8; 64];
    let sig = sk
        .try_hash_sign_with_seed(&seed, &digest, ctx, &pre_hash::SHA2_512)
        .unwrap();
    for oid in [
        &[][..],
        &[0xffu8][..],
        &[0x06][..],
        &[0x06, 0x00][..],
        &[0x04, 0x01, 0x00][..],
        &pre_hash::SHA2_512[..10],
        &[0x06, 0x03, 0x2a, 0x03, 0x04][..], // 1.2.3.4
    ] {
        assert_eq!(
            sk.try_hash_sign_with_seed(&seed, &digest, ctx, oid).err(),
            Some(Error::InvalidPreHashOid)
        );
        assert!(!pk.hash_verify(&digest, &sig, ctx, oid));
    }

    // The same bytes of OID || digest, split elsewhere, do not verify.
    let mut shifted = vec![pre_hash::SHA2_512[10]];
    shifted.extend_from_slice(&digest);
    assert!(!pk.hash_verify(&shifted, &sig, ctx, &pre_hash::SHA2_512[..10]));
}

#[test]
fn hash_sign_digest_and_oid_checks_44() {
    hash_sign_digest_and_oid_checks::<MlDsa44ParameterSet>();
}

#[test]
fn hash_sign_digest_and_oid_checks_65() {
    hash_sign_digest_and_oid_checks::<MlDsa65ParameterSet>();
}

#[test]
fn hash_sign_digest_and_oid_checks_87() {
    hash_sign_digest_and_oid_checks::<MlDsa87ParameterSet>();
}

// Decoding slices of the wrong length reports InvalidLength, and over-long contexts report
// CtxTooLong, without consuming randomness.
#[test]
fn typed_error_variants_44() {
    let (pk, sk) = MlDsa44::keygen_from_seed(&[1u8; 32]);
    let short_pk = [0u8; 1311];
    let long_sk = [0u8; 2561];
    assert_eq!(
        <MlDsa44 as KeyGen>::PublicKey::try_from(&short_pk[..]).err(),
        Some(Error::InvalidLength)
    );
    assert_eq!(
        <MlDsa44 as KeyGen>::PrivateKey::try_from(&long_sk[..]).err(),
        Some(Error::InvalidLength)
    );
    assert!(<MlDsa44 as KeyGen>::PublicKey::try_from(pk.clone().into_bytes().as_slice()).is_ok());
    assert!(<MlDsa44 as KeyGen>::PrivateKey::try_from(sk.clone().into_bytes().as_slice()).is_ok());

    let msg = b"msg";
    let sig = sk.try_sign_with_seed(&[0u8; 32], msg, &[]).unwrap();
    assert!(pk.verify(msg, &sig, &[]));
    assert_eq!(
        sk.try_sign_with_seed(&[0u8; 32], msg, &[0u8; 256]).err(),
        Some(Error::CtxTooLong)
    );
    assert_eq!(
        sk.try_hash_sign_with_seed(&[0u8; 32], &[0u8; 32], &[0u8; 256], &pre_hash::SHA2_256)
            .err(),
        Some(Error::CtxTooLong)
    );
    assert_eq!(
        format!("{}", Error::InvalidLength),
        "input has the wrong length"
    );
}
