//! Contract tests for the public API.
//!
//! Cryptographic correctness is covered by the NIST and CCTV vector tests. These tests lock the
//! public call shapes and lifecycle behavior that downstream users rely on across the three
//! parameter sets and the supported feature combinations.

use fips204_rs::{
    pre_hash, Error, KeyGen, MlDsa, MlDsa44, MlDsa44ParameterSet, MlDsa65, MlDsa65ParameterSet,
    MlDsa87, MlDsa87ParameterSet, ParameterSet, PrivateKey, PublicKey, SerDes, Signature, Signer,
    Verifier,
};

fn assert_send_sync<T: Send + Sync>() {}

fn public_api_contract<P: ParameterSet>() {
    assert_send_sync::<PublicKey<P>>();
    assert_send_sync::<PrivateKey<P>>();

    let key_seed = [0x11u8; 32];
    let sign_seed = [0x22u8; 32];
    let message = b"public API contract";
    let ctx = b"ctx";
    let digest = [0xA5u8; 64];

    let (pk, sk) = MlDsa::<P>::keygen_from_seed(&key_seed);

    // Keys can be cloned from generic code without an extra `P: Clone` bound.
    let pk_clone = pk.clone();
    let sk_clone = sk.clone();

    // Seed-based message signing and verification.
    let sig: Signature<P> = sk.try_sign_with_seed(&sign_seed, message, ctx).unwrap();
    let sig_bytes: &[u8] = sig.as_ref();
    assert_eq!(sig_bytes.len(), P::SIG_LEN);
    let sig_clone: Signature<P> = sk_clone
        .try_sign_with_seed(&sign_seed, message, ctx)
        .unwrap();
    let sig_clone_bytes: &[u8] = sig_clone.as_ref();
    assert_eq!(sig_bytes, sig_clone_bytes);
    assert!(pk.verify(message, &sig, ctx));
    assert!(pk_clone.verify(message, &sig, ctx));
    assert!(!pk.verify(b"other message", &sig, ctx));
    assert!(!pk.verify(message, &sig, b"other ctx"));

    // Seed-based HashML-DSA signing and verification. SHA-512 is valid for all parameter sets.
    let hash_sig: Signature<P> = sk
        .try_hash_sign_with_seed(&sign_seed, &digest, ctx, &pre_hash::SHA2_512)
        .unwrap();
    let hash_sig_bytes: &[u8] = hash_sig.as_ref();
    assert_eq!(hash_sig_bytes.len(), P::SIG_LEN);
    assert!(pk.hash_verify(&digest, &hash_sig, ctx, &pre_hash::SHA2_512));
    assert!(!pk.hash_verify(&[0x5Au8; 64], &hash_sig, ctx, &pre_hash::SHA2_512));
    assert!(!pk.hash_verify(&digest, &hash_sig, b"other ctx", &pre_hash::SHA2_512));

    // The public key can be derived from the private key and verifies the same signature.
    let derived_pk = sk.get_public_key();
    assert!(derived_pk.verify(message, &sig, ctx));

    // Errors are exposed through the typed public enum.
    let long_ctx = [0u8; 256];
    assert!(matches!(
        sk.try_sign_with_seed(&sign_seed, message, &long_ctx),
        Err(Error::CtxTooLong)
    ));
    assert!(matches!(
        sk.try_hash_sign_with_seed(&sign_seed, &[], ctx, &pre_hash::SHA2_256),
        Err(Error::InvalidPreHashDigest)
    ));
    assert!(matches!(
        sk.try_hash_sign_with_seed(&sign_seed, &digest, ctx, &[]),
        Err(Error::InvalidPreHashOid)
    ));

    // Serialization roundtrips through fixed-size arrays.
    let pk_bytes = pk.into_bytes();
    let pk_bytes_slice: &[u8] = pk_bytes.as_ref();
    assert_eq!(pk_bytes_slice.len(), P::PK_LEN);
    let pk = PublicKey::<P>::try_from_bytes(&pk_bytes).unwrap();
    assert!(pk.verify(message, &sig, ctx));

    let sk_bytes = sk.into_bytes();
    let sk_bytes_slice: &[u8] = sk_bytes.as_ref();
    assert_eq!(sk_bytes_slice.len(), P::SK_LEN);
    let sk = PrivateKey::<P>::try_from_bytes(&sk_bytes).unwrap();
    let sig2 = sk.try_sign_with_seed(&sign_seed, message, ctx).unwrap();
    assert!(pk.verify(message, &sig2, ctx));

    // Zeroizing serialization roundtrips and remains usable for signing.
    let zeroizing_sk_bytes = sk.into_zeroizing_bytes();
    let sk = PrivateKey::<P>::try_from_bytes(&zeroizing_sk_bytes).unwrap();
    let sig3 = sk.try_sign_with_seed(&sign_seed, message, ctx).unwrap();
    assert!(pk.verify(message, &sig3, ctx));

    // Slice-based deserialization rejects wrong lengths with the typed error.
    assert!(matches!(
        PublicKey::<P>::try_from(&[][..]),
        Err(Error::InvalidLength)
    ));
    assert!(matches!(
        PrivateKey::<P>::try_from(&[][..]),
        Err(Error::InvalidLength)
    ));

    // Convenience OS-RNG entry points are gated by `default-rng`.
    #[cfg(feature = "default-rng")]
    {
        let (rng_pk, rng_sk) = MlDsa::<P>::try_keygen().unwrap();
        let rng_sig = rng_sk.try_sign(message, ctx).unwrap();
        assert!(rng_pk.verify(message, &rng_sig, ctx));
        let rng_hash_sig = rng_sk
            .try_hash_sign(&digest, ctx, &pre_hash::SHA2_512)
            .unwrap();
        assert!(rng_pk.hash_verify(&digest, &rng_hash_sig, ctx, &pre_hash::SHA2_512));
    }
}

#[test]
fn public_api_roundtrip_all_parameter_sets() {
    public_api_contract::<MlDsa44ParameterSet>();
    public_api_contract::<MlDsa65ParameterSet>();
    public_api_contract::<MlDsa87ParameterSet>();
}

macro_rules! concrete_contract {
    ($algo:ty, $ps:ty, $sk_len:literal, $pk_len:literal, $sig_len:literal) => {{
        assert_eq!(<$ps>::SK_LEN, $sk_len);
        assert_eq!(<$ps>::PK_LEN, $pk_len);
        assert_eq!(<$ps>::SIG_LEN, $sig_len);

        let key_seed = [0x31u8; 32];
        let sign_seed = [0x32u8; 32];
        let message = b"concrete API contract";
        let ctx = b"ctx";

        let (pk, sk) = <$algo>::keygen_from_seed(&key_seed);
        let sk_encoded: [u8; $sk_len] = sk.clone().into_bytes();
        let pk_encoded: [u8; $pk_len] = pk.clone().into_bytes();

        let sig = sk.try_sign_with_seed(&sign_seed, message, ctx).unwrap();
        let sig_again = sk.try_sign_with_seed(&sign_seed, message, ctx).unwrap();
        let _: &[u8; $sig_len] = &sig;
        assert_eq!(sig, sig_again);
        assert!(pk.verify(message, &sig, ctx));

        // The private key Debug output must not expose secret material.
        assert_eq!(format!("{sk:?}"), "PrivateKey { .. }");

        // Slice-based deserialization roundtrips keys and reproduces the signature.
        let pk2 = <$algo as KeyGen>::PublicKey::try_from(pk_encoded.as_slice()).unwrap();
        let sk2 = <$algo as KeyGen>::PrivateKey::try_from(sk_encoded.as_slice()).unwrap();
        let sig_reloaded = sk2.try_sign_with_seed(&sign_seed, message, ctx).unwrap();
        assert_eq!(sig_reloaded, sig);
        assert!(pk2.verify(message, &sig_reloaded, ctx));
    }};
}

#[test]
fn concrete_aliases_and_serialization_contract() {
    concrete_contract!(MlDsa44, MlDsa44ParameterSet, 2560, 1312, 2420);
    concrete_contract!(MlDsa65, MlDsa65ParameterSet, 4032, 1952, 3309);
    concrete_contract!(MlDsa87, MlDsa87ParameterSet, 4896, 2592, 4627);
}
