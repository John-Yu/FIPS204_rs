#![no_std]
#![forbid(unsafe_code)]

//! A pure-Rust implementation of the FIPS 204 Module-Lattice-Based Digital Signature
//! Algorithm (ML-DSA), including the HashML-DSA pre-hash variant.
//!
//! The crate is `no_std` and needs no allocator. It provides the three standard parameter
//! sets as [`MlDsa44`], [`MlDsa65`] and [`MlDsa87`]; keys are [`PublicKey`] and
//! [`PrivateKey`] values parameterized by a [`ParameterSet`], implement [`Signer`],
//! [`Verifier`] and [`SerDes`], and their signature type is named by [`Signature`]. The
//! sealed [`ParameterSet`] trait exposes the public FIPS 204 parameter constants and can be
//! used as a bound in generic code.
//!
//! The default `default-rng` feature adds the OS random number generator conveniences
//! [`KeyGen::try_keygen`], [`Signer::try_sign`] and [`Signer::try_hash_sign`]. Without that
//! feature, pass an RNG to the `*_with_rng` methods or use the `*_with_seed` methods. The
//! examples below use seeds so they also build without default features.
//!
//! # Example
//!
//! ```
//! use fips204_rs::{KeyGen, MlDsa44, SerDes, Signer, Verifier};
//!
//! let seed = [0x42u8; 32];
//! let (pk, sk) = MlDsa44::keygen_from_seed(&seed);
//!
//! let message = b"hello world";
//! let ctx: &[u8] = b"example context"; // at most 255 bytes; may be empty
//! // The 32-byte seed here is the per-signature randomness `rnd`. All zeros selects the
//! // deterministic variant (FIPS 204 Algorithm 2, rnd = 0^32).
//! let sig = sk.try_sign_with_seed(&[0u8; 32], message, ctx).unwrap();
//! assert!(pk.verify(message, &sig, ctx));
//!
//! // Keys serialize to fixed-size byte arrays and are validated on deserialization.
//! let pk_bytes = pk.clone().into_bytes(); // [u8; 1312] for ML-DSA-44
//! let pk2 = <MlDsa44 as KeyGen>::PublicKey::try_from_bytes(&pk_bytes).unwrap();
//! assert!(pk2.verify(message, &sig, ctx));
//! let sk_bytes: [u8; 2560] = sk.into_bytes();
//! ```
//!
//! # HashML-DSA
//!
//! For HashML-DSA the caller hashes the message and passes the digest together with the
//! DER-encoded OID of the pre-hash function. [`pre_hash`] provides the DER encodings of the
//! approved NIST hash and SHAKE OIDs. Only those OIDs are accepted: the digest must be exactly
//! the function's output length and at least 2λ bits (32, 48 or 64 bytes for ML-DSA-44, -65
//! or -87). Other OIDs, empty digests and wrong lengths are rejected. Signing returns an error
//! and verification returns `false` when these rules are violated.
//!
//! ```
//! use fips204_rs::{pre_hash, KeyGen, MlDsa65, Signer, Verifier};
//!
//! let (pk, sk) = MlDsa65::keygen_from_seed(&[7u8; 32]);
//! // Stand-in for a 64-byte SHA-512 digest of the message.
//! let digest = [0xA5u8; 64];
//! let sig = sk
//!     .try_hash_sign_with_seed(&[0u8; 32], &digest, b"", &pre_hash::SHA2_512)
//!     .unwrap();
//! assert!(pk.hash_verify(&digest, &sig, b"", &pre_hash::SHA2_512));
//! // The digest length must match the OID.
//! assert!(!pk.hash_verify(&digest[..32], &sig, b"", &pre_hash::SHA2_512));
//! ```
//!
//! # Errors
//!
//! The fallible methods return a typed [`Error`]: [`Error::RngFailure`] when an RNG fails,
//! [`Error::CtxTooLong`] for a context string longer than 255 bytes,
//! [`Error::InvalidPreHashOid`] / [`Error::InvalidPreHashDigest`] for invalid HashML-DSA
//! inputs, [`Error::TooManyAttempts`] after the FIPS 204 Appendix C limit of 814 rejected
//! attempts, [`Error::InvalidLength`] for a byte slice of the wrong key length, and
//! [`Error::InvalidPublicKey`] / [`Error::InvalidPrivateKey`] for malformed encodings (for
//! private keys, `s1` or `s2` coefficients outside `[−η, η]` are also rejected).
//! [`Verifier::verify`] and [`Verifier::hash_verify`] return `false` for invalid inputs or
//! signatures instead.
//!
//! # Security
//!
//! The implementation has not been independently audited. Polynomial arithmetic uses masked
//! operations to avoid data-dependent branches on secret coefficients, but the FIPS 204
//! rejection loops may repeat and reveal the number of attempts, acceptance or rejection, and
//! the check stage that rejected an attempt. No complete constant-time guarantee is claimed.
//! Secret temporaries are wiped on drop where practical, and the crate forbids `unsafe` code.
//! See the README and the upstream
//! [fips204](https://github.com/integritychain/fips204) for details.

// Implements FIPS 204 Module-Lattice-Based Digital Signature Standard.
// See <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>

// Functionality map per FIPS 204
//
// Algorithm 1 ML-DSA.KeyGen() on page 17                   --> from lib.rs to ml_dsa.rs
// Algorithm 2 ML-DSA.Sign(sk,M,ctx) on page 18             --> lib.rs
// Algorithm 3 ML-DSA.Verify(pk,M,s,ctx) on page 18         --> lib.rs
// Algorithm 4 HashML-DSA.Sign(sk,M,ctx,PH) on page 20      --> lib.rs
// Algorithm 5 HashML-DSA.Verify(sk,M,s,ctx,PH) on page 21  --> lib.rs
// Algorithm 6 ML-DSA.KeyGen_internal(x) on page 23         --> ml_dsa.rs
// Algorithm 7 ML-DSA.Sign_internal(sk,M',rnd) on page 25   --> ml_dsa.rs
// Algorithm 8 ML-DSA.Verify_internal(pk,M',s) on page 27   --> ml_dsa.rs
// Algorithm 9 IntegerToBits(x,a) one page 28               --> (optimized away) conversion.rs
// Algorithm 10 BitsToInteger(y,a) on page 28               --> (optimized away) conversion.rs
// Algorithm 11 IntegerToBytes(x,a) on page 28              --> (optimized away) conversion.rs
// Algorithm 12 BitsToBytes(y) on page 29                   --> (optimized away) conversion.rs
// Algorithm 13 BytesToBits(z) on page 29                   --> (optimized away) conversion.rs
// Algorithm 14 CoefFromThreeBytes(b0,b1,b2) on page 29     --> conversion.rs
// Algorithm 15 CoefFromHalfByte(b) on page 30              --> conversion.rs
// Algorithm 16 SimpleBitPack(w,b) on page 30               --> conversion.rs
// Algorithm 17 BitPack(w,a,b) on page 30                   --> conversion.rs
// Algorithm 18 SimpleBitUnpack(v,b) on page 31             --> conversion.rs
// Algorithm 19 BitUnpack(v,a,b) on page 31                 --> conversion.rs
// Algorithm 20 HintBitPack(h) on page 32                   --> conversion.rs
// Algorithm 21 HintBitUnpack(y) on page 32                 --> conversion.rs
// Algorithm 22 pkEncode(ρ,t1) on page 33                   --> encodings.rs
// Algorithm 23 pkDecode(pk) on page 33                     --> encodings.rs
// Algorithm 24 skEncode(ρ,K,tr,s1,s2,t0) on page 34        --> encodings.rs
// Algorithm 25 skDecode(sk) on page 34                     --> encodings.rs
// Algorithm 26 sigEncode(c˜,z,h) on page 35                --> encodings.rs
// Algorithm 27 sigDecode(σ) on page 35                     --> encodings.rs
// Algorithm 28 w1Encode(w1) on page 35                     --> encodings.rs
// Algorithm 29 SampleInBall(ρ) on page 36                  --> hashing.rs
// Algorithm 30 RejNTTPoly(ρ) on page 37                    --> hashing.rs
// Algorithm 31 RejBoundedPoly(ρ) on page 37                --> hashing.rs
// Algorithm 32 ExpandA(ρ) on page 38                       --> hashing.rs
// Algorithm 33 ExpandS(ρ) on page 38                       --> hashing.rs
// Algorithm 34 ExpandMask(ρ,µ) on page 38                  --> hashing.rs
// Algorithm 35 Power2Round(r) on page 40                   --> high_low.rs
// Algorithm 36 Decompose(r) on page 40                     --> high_low.rs
// Algorithm 37 HighBits(r) on page 40                      --> high_low.rs
// Algorithm 38 LowBits(r) on page 41                       --> high_low.rs
// Algorithm 39 MakeHint(z,r) on page 41                    --> high_low.rs
// Algorithm 40 UseHint(h,r) on page 41                     --> high_low.rs
// Algorithm 41 NTT(w) on page 43                           --> ntt.rs
// Algorithm 42 NTT−1(wˆ) on page 44                        --> ntt.rs
// Algorithm 43 BitRev8(m) on page 44                       --> not needed to to zeta table
// Algorithm 44 AddNTT(a,b)̂ on page 45                      --> helpers.rs within 46:AddVectorNTT
// Algorithm 45 MultiplyNTT(a,b)̂ on page 45                 --> helpers.rs
// Algorithm 46 AddVectorNTT(v,w) on page 45                --> helpers.rs
// Algorithm 47 ScalarVectorNTT(c,v)̂ on page 46             --> not implemented standalone
// Algorithm 48 MatrixVectorNTT(M,v) on page 46             --> not implemented standalone
// Algorithm 49 MontgomeryReduce(a) on page 50              --> helpers.rs
// Types are in types.rs, traits are in traits.rs...

use rand_core::CryptoRngCore;

mod conversion;
mod encodings;
mod error;
mod hashing;
mod helpers;
mod high_low;
mod ml_dsa;
mod ntt;
mod traits;
mod types;

pub use error::Error;
pub use traits::{KeyGen, ParameterSet, SerDes, Signer, Verifier};
pub use types::pre_hash;

/// Checks the pre-hash inputs of HashML-DSA sign and verify (Algorithms 4 and 5). Only the
/// approved NIST pre-hash OIDs in [`pre_hash`] are accepted. `hash_oid` must exactly match one
/// of those canonical DER constants, and `hash` must have that function's output length and be
/// at least `P::LAMBDA / 4` bytes (2λ bits).
fn check_pre_hash<P: ParameterSet>(hash: &[u8], hash_oid: &[u8]) -> Result<(), Error> {
    let digest_len = pre_hash::digest_len(hash_oid).ok_or(Error::InvalidPreHashOid)?;
    if hash.len() != digest_len || digest_len < P::LAMBDA / 4 {
        return Err(Error::InvalidPreHashDigest);
    }
    Ok(())
}

// Applies across all security parameter sets
pub(crate) const Q: i32 = 8_380_417; // 2^23 - 2^13 + 1 = 0x7FE001; page 15 table 1 first row
pub(crate) const D: u32 = 13; // See page 15 table 1 third row

/// Compile-time checks of the FIPS 204 parameter tables: the fixed encoded sizes must agree
/// with the formulas in the standard, and the bounded parameters must be legal values.
const fn check_parameter_set<P: ParameterSet>() {
    let bitlen_q = helpers::bit_length(Q - 1);
    assert!(
        P::PK_LEN == 32 + 32 * P::K * (bitlen_q - D as usize),
        "PK_LEN does not match the FIPS 204 formula"
    );
    assert!(
        P::SK_LEN
            == 32
                + 32
                + 64
                + 32 * ((P::L + P::K) * helpers::bit_length(2 * P::ETA) + D as usize * P::K),
        "SK_LEN does not match the FIPS 204 formula"
    );
    assert!(
        P::SIG_LEN
            == P::LAMBDA / 4
                + P::L * 32 * (1 + helpers::bit_length(P::GAMMA1 - 1))
                + P::OMEGA as usize
                + P::K,
        "SIG_LEN does not match the FIPS 204 formula"
    );
    assert!(P::ETA == 2 || P::ETA == 4, "ETA must be 2 or 4");
    assert!(
        P::GAMMA1 == 1 << 17 || P::GAMMA1 == 1 << 19,
        "GAMMA1 must be 2^17 or 2^19"
    );
    assert!(
        P::GAMMA2 == (Q - 1) / 88 || P::GAMMA2 == (Q - 1) / 32,
        "GAMMA2 must be (q - 1) / 88 or (q - 1) / 32"
    );
    assert!(
        P::K > 0 && P::L > 0 && P::LAMBDA > 0 && P::TAU > 0 && P::OMEGA > 0,
        "parameter values must be positive"
    );
}

// This common functionality is injected into each security parameter set, and is
// largely a lightweight wrapper into the ml_dsa functions.
macro_rules! functionality {
    () => {
        // hidden parameter-set constants
        const BETA: i32 = Self::TAU * Self::ETA;
        const LAMBDA_DIV4: usize = Self::LAMBDA / 4;
        const W1_LEN: usize = 32 * Self::K * helpers::bit_length((Q - 1) / (2 * Self::GAMMA2) - 1);
        const CTEST: bool = false; // Hook for external CT measurements; currently always false

        // types
        type PrivateKey = types::PrivateKey<{ Self::K }, { Self::L }>;
        type PublicKey = types::PublicKey<{ Self::K }, { Self::L }>;
        type Signature = [u8; Self::SIG_LEN];
        type PrivateKeyEncoded = [u8; Self::SK_LEN];
        type PublicKeyEncoded = [u8; Self::PK_LEN];
        //fn
        fn key_gen(
            rng: &mut impl CryptoRngCore,
        ) -> Result<(Self::PublicKey, Self::PrivateKey), Error> {
            ml_dsa::key_gen::<
                { Self::CTEST },
                { Self::K },
                { Self::L },
                { Self::PK_LEN },
                { Self::SK_LEN },
            >(rng, Self::ETA)
            .map_err(|_| Error::RngFailure)
        }
        fn key_gen_internal(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey) {
            ml_dsa::key_gen_internal::<
                { Self::CTEST },
                { Self::K },
                { Self::L },
                { Self::PK_LEN },
                { Self::SK_LEN },
            >(Self::ETA, xi)
        }
        fn sign_internal(
            esk: &Self::PrivateKey,
            mu: &[u8; 64],
            rnd: &[u8; 32],
        ) -> Result<Self::Signature, Error> {
            ml_dsa::sign_internal::<
                { Self::CTEST },
                { Self::K },
                { Self::L },
                { Self::LAMBDA_DIV4 },
                { Self::SIG_LEN },
                { Self::SK_LEN },
                { Self::W1_LEN },
            >(
                Self::BETA,
                Self::GAMMA1,
                Self::GAMMA2,
                Self::OMEGA,
                Self::TAU,
                esk,
                mu,
                rnd,
            )
            .map_err(|_| Error::TooManyAttempts)
        }
        fn verify_internal(epk: &Self::PublicKey, mu: &[u8; 64], sig: &Self::Signature) -> bool {
            ml_dsa::verify_internal::<
                { Self::CTEST },
                { Self::K },
                { Self::L },
                { Self::LAMBDA_DIV4 },
                { Self::PK_LEN },
                { Self::SIG_LEN },
                { Self::W1_LEN },
            >(
                Self::BETA,
                Self::GAMMA1,
                Self::GAMMA2,
                Self::OMEGA,
                Self::TAU,
                epk,
                mu,
                sig,
            )
        }
        fn private_key_tr(sk: &Self::PrivateKey) -> &[u8; 64] {
            &sk.tr
        }
        fn public_key_tr(pk: &Self::PublicKey) -> &[u8; 64] {
            &pk.tr
        }
        fn expand_private(sk: &Self::PrivateKeyEncoded) -> Result<Self::PrivateKey, Error> {
            ml_dsa::expand_private::<{ Self::K }, { Self::L }, { Self::SK_LEN }>(Self::ETA, sk)
                .map_err(|_| Error::InvalidPrivateKey)
        }
        fn expand_public(pk: &Self::PublicKeyEncoded) -> Result<Self::PublicKey, Error> {
            ml_dsa::expand_public::<{ Self::K }, { Self::L }, { Self::PK_LEN }>(pk)
                .map_err(|_| Error::InvalidPublicKey)
        }
        fn encode_private(sk: &Self::PrivateKey) -> Self::PrivateKeyEncoded {
            ml_dsa::encode_private::<{ Self::K }, { Self::L }, { Self::SK_LEN }, { Self::ETA }>(sk)
        }
        fn encode_public(pk: &Self::PublicKey) -> Self::PublicKeyEncoded {
            ml_dsa::encode_public::<{ Self::K }, { Self::L }, { Self::PK_LEN }>(pk)
        }
        fn private_to_public_key(sk: &Self::PrivateKey) -> Self::PublicKey {
            ml_dsa::private_to_public_key::<{ Self::K }, { Self::L }>(sk)
        }
        fn public_try_from(v: &[u8]) -> Result<Self::PublicKey, Error> {
            let pk: Self::PublicKeyEncoded = v.try_into().map_err(|_| Error::InvalidLength)?;
            Self::expand_public(&pk)
        }
        fn private_try_from(v: &[u8]) -> Result<Self::PrivateKey, Error> {
            let sk: Self::PrivateKeyEncoded = v.try_into().map_err(|_| Error::InvalidLength)?;
            Self::expand_private(&sk)
        }
    };
}

/// The `MlDsa44ParameterSet` struct defines the parameters for the ML-DSA-44 security level.
#[derive(Clone, Debug)]
pub struct MlDsa44ParameterSet;

impl ParameterSet for MlDsa44ParameterSet {
    // const
    const TAU: i32 = 39;
    const LAMBDA: usize = 128;
    const GAMMA1: i32 = 1 << 17;
    const GAMMA2: i32 = (Q - 1) / 88;
    const K: usize = 4;
    const L: usize = 4;
    const ETA: i32 = 2;
    const OMEGA: i32 = 80;
    const SK_LEN: usize = 2560;
    const PK_LEN: usize = 1312;
    const SIG_LEN: usize = 2420;
}

impl traits::sealed::Sealed for MlDsa44ParameterSet {
    functionality!();
}

/// The `MlDsa65ParameterSet` struct defines the parameters for the ML-DSA-65 security level.
#[derive(Clone, Debug)]
pub struct MlDsa65ParameterSet;

impl ParameterSet for MlDsa65ParameterSet {
    // const
    const TAU: i32 = 49;
    const LAMBDA: usize = 192;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = (Q - 1) / 32;
    const K: usize = 6;
    const L: usize = 5;
    const ETA: i32 = 4;
    const OMEGA: i32 = 55;
    const SK_LEN: usize = 4032;
    const PK_LEN: usize = 1952;
    const SIG_LEN: usize = 3309;
}

impl traits::sealed::Sealed for MlDsa65ParameterSet {
    functionality!();
}

/// The `MlDsa87ParameterSet` struct defines the parameters for the ML-DSA-87 security level.
#[derive(Clone, Debug)]
pub struct MlDsa87ParameterSet;

impl ParameterSet for MlDsa87ParameterSet {
    // const
    const TAU: i32 = 60;
    const LAMBDA: usize = 256;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = (Q - 1) / 32;
    const K: usize = 8;
    const L: usize = 7;
    const ETA: i32 = 2;
    const OMEGA: i32 = 75;
    const SK_LEN: usize = 4896;
    const PK_LEN: usize = 2592;
    const SIG_LEN: usize = 4627;
}

impl traits::sealed::Sealed for MlDsa87ParameterSet {
    functionality!();
}

/// The `Signature` type alias names the signature type for a given [`ParameterSet`].
///
/// For the built-in parameter sets this is a fixed-size `[u8; SIG_LEN]` array.
pub type Signature<P> = <PrivateKey<P> as Signer>::Signature;

// Evaluate the parameter table checks for each built-in parameter set at compile time.
const _: () = check_parameter_set::<MlDsa44ParameterSet>();
const _: () = check_parameter_set::<MlDsa65ParameterSet>();
const _: () = check_parameter_set::<MlDsa87ParameterSet>();

/// The `PublicKey` struct is a container for a public key specific to a given `ParameterSet`.
pub struct PublicKey<P: ParameterSet> {
    pub(crate) pk: <P as traits::sealed::Sealed>::PublicKey,
}
/// The `PrivateKey` struct is a container for a private key specific to a given `ParameterSet`.
///
/// Serializing with [`SerDes::into_bytes`] consumes the key and wipes the expanded secret key in
/// memory on drop, but the returned byte array is not wiped automatically. Prefer
/// [`PrivateKey::into_zeroizing_bytes`] when serializing secret key material.
pub struct PrivateKey<P: ParameterSet> {
    pub(crate) sk: <P as traits::sealed::Sealed>::PrivateKey,
}

impl<P: ParameterSet> Clone for PublicKey<P> {
    fn clone(&self) -> Self {
        Self {
            pk: self.pk.clone(),
        }
    }
}

impl<P: ParameterSet> Clone for PrivateKey<P> {
    fn clone(&self) -> Self {
        Self {
            sk: self.sk.clone(),
        }
    }
}

impl<P: ParameterSet> core::fmt::Debug for PublicKey<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey").finish_non_exhaustive()
    }
}

impl<P: ParameterSet> core::fmt::Debug for PrivateKey<P> {
    /// Redacted: secret key material is never printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey").finish_non_exhaustive()
    }
}

/// The `MlDsa` struct is a container for ML-DSA operations parameterized by a specific
/// `ParameterSet`.
#[derive(Debug)]
pub struct MlDsa<P: ParameterSet> {
    _params: core::marker::PhantomData<P>,
}

// ----- SUPPORT FOR THE NIST ACVP INTERNAL TEST GROUPS ---

/// Hidden, semver-exempt hook for the NIST ACVP internal test groups; not part of the public API.
/// Algorithm 7 `ML-DSA.Sign_internal(sk, 𝑀′, rnd)`: sign a caller-formatted 𝑀′.
/// With `hedged` false, `rnd` is {0}^32 and `rng` is not used.
///
/// The NIST internal groups in `tests/nist_vectors` call this hook. `cargo test --test` does not
/// set `cfg(test)` on this library, so the crate's tests enable the `acvp-internal` feature
/// through a dev-dependency on the crate itself. This feature is test-only and bypasses the public
/// domain-separation formatting.
///
/// # Errors
/// Returns [`Error::RngFailure`] when the random number generator fails, or
/// [`Error::TooManyAttempts`] after the FIPS 204 Appendix C limit of 814 rejected attempts.
#[cfg(feature = "acvp-internal")]
impl<P: ParameterSet> PrivateKey<P> {
    #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
    #[doc(hidden)]
    pub fn sign_internal(
        &self,
        rng: &mut impl CryptoRngCore,
        m: &[u8],
        hedged: bool,
    ) -> Result<P::Signature, Error> {
        // 6: µ ← H(BytesToBits(tr)||𝑀′, 64)
        let mu = ml_dsa::mu(&[P::private_key_tr(&self.sk), m]);
        #[allow(deprecated)]
        self.sign_mu(rng, &mu, hedged)
    }

    /// Algorithm 7 from step 7 on, with the message representative µ given by the caller
    /// (the NIST `externalMu` groups). See [`PrivateKey::sign_internal`].
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, or
    /// [`Error::TooManyAttempts`] after the FIPS 204 Appendix C limit of 814 rejected attempts.
    #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
    #[doc(hidden)]
    pub fn sign_mu(
        &self,
        rng: &mut impl CryptoRngCore,
        mu: &[u8; 64],
        hedged: bool,
    ) -> Result<P::Signature, Error> {
        // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
        let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
        if hedged {
            rng.try_fill_bytes(&mut rnd[..])
                .map_err(|_| Error::RngFailure)?;
        }
        P::sign_internal(&self.sk, mu, &rnd)
    }
}

/// Algorithm 8 `ML-DSA.Verify_internal(pk, 𝑀′, 𝜎)`: verify a caller-formatted 𝑀′.
///
/// See [`PrivateKey::sign_internal`].
#[cfg(feature = "acvp-internal")]
impl<P: ParameterSet> PublicKey<P> {
    #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
    #[doc(hidden)]
    #[must_use]
    pub fn verify_internal(&self, m: &[u8], sig: &P::Signature) -> bool {
        // 7: µ ← H(BytesToBits(tr)||𝑀′, 64)
        let mu = ml_dsa::mu(&[P::public_key_tr(&self.pk), m]);
        #[allow(deprecated)]
        self.verify_mu(&mu, sig)
    }

    /// Algorithm 8 from step 8 on, with the message representative µ given by the caller
    /// (the NIST `externalMu` groups). See [`PrivateKey::sign_internal`].
    #[deprecated = "Hook for the NIST ACVP internal test groups; do not use elsewhere"]
    #[doc(hidden)]
    #[must_use]
    pub fn verify_mu(&self, mu: &[u8; 64], sig: &P::Signature) -> bool {
        P::verify_internal(&self.pk, mu, sig)
    }
}

// Implement the KeyGen traits for MlDsa
impl<P: ParameterSet> KeyGen for MlDsa<P> {
    type PublicKey = PublicKey<P>;
    type PrivateKey = PrivateKey<P>;

    fn try_keygen_with_rng(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::PublicKey, Self::PrivateKey), Error> {
        let (pk, sk) = P::key_gen(rng)?;
        Ok((PublicKey { pk }, PrivateKey { sk }))
    }

    fn keygen_from_seed(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey) {
        let (pk, sk) = P::key_gen_internal(xi);
        (PublicKey { pk }, PrivateKey { sk })
    }
}

// Implement the Signer traits for PrivateKey
fn check_ctx(ctx: &[u8]) -> Result<(), Error> {
    if ctx.len() > 255 {
        Err(Error::CtxTooLong)
    } else {
        Ok(())
    }
}

/// Build `mu` for ML-DSA.Sign (Algorithm 2) and sign with the given `rnd`.
fn sign_with_rnd<P: ParameterSet>(
    sk: &PrivateKey<P>,
    message: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Result<P::Signature, Error> {
    // 10: 𝑀 ′ ← BytesToBits(IntegerToBytes(0, 1) ∥ IntegerToBytes(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥) ∥ 𝑀
    // Step 6 of Sign_internal is done here: µ ← H(BytesToBits(tr)||𝑀′, 64)
    let mu = ml_dsa::mu(&[
        P::private_key_tr(&sk.sk),
        &[0u8],
        &[ctx.len().to_le_bytes()[0]],
        ctx,
        message,
    ]);

    // 11: 𝜎 ← ML-DSA.Sign_internal(𝑠𝑘, 𝑀 ′ , 𝑟𝑛𝑑)
    P::sign_internal(&sk.sk, &mu, rnd)
}

/// Build `mu` for HashML-DSA.Sign (Algorithm 4) and sign with the given `rnd`.
fn hash_sign_with_rnd<P: ParameterSet>(
    sk: &PrivateKey<P>,
    hash: &[u8],
    ctx: &[u8],
    hash_oid: &[u8],
    rnd: &[u8; 32],
) -> Result<P::Signature, Error> {
    // 23: 𝑀 ′ ← BytesToBits(IntegerToBytes(1, 1) ∥ IntegerToBytes(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ OID ∥ PH𝑀)
    // Step 6 of Sign_internal is done here: µ ← H(BytesToBits(tr)||𝑀′, 64)
    let mu = ml_dsa::mu(&[
        P::private_key_tr(&sk.sk),
        &[1u8],
        &[ctx.len().to_le_bytes()[0]],
        ctx,
        hash_oid,
        hash,
    ]);

    // 24: 𝜎 ← ML-DSA.Sign_internal(𝑠𝑘, 𝑀 ′ , 𝑟𝑛𝑑)
    P::sign_internal(&sk.sk, &mu, rnd)
}

impl<P: ParameterSet> Signer for PrivateKey<P> {
    type Signature = P::Signature;
    type PublicKey = PublicKey<P>;

    fn try_sign_with_rng(
        &self,
        rng: &mut impl CryptoRngCore,
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Self::Signature, Error> {
        check_ctx(ctx)?;

        // 5: rnd ← 𝔹^{32}
        // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
        let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut rnd[..])
            .map_err(|_| Error::RngFailure)?;

        sign_with_rnd::<P>(self, message, ctx, &rnd)
    }

    fn try_sign_with_seed(
        &self,
        seed: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Self::Signature, Error> {
        check_ctx(ctx)?;
        sign_with_rnd::<P>(self, message, ctx, seed)
    }

    fn try_hash_sign_with_rng(
        &self,
        rng: &mut impl CryptoRngCore,
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error> {
        check_ctx(ctx)?;
        // The OID must be approved, and the digest must fit it. Checked before drawing randomness.
        check_pre_hash::<P>(hash, hash_oid)?;

        // 5: rnd ← 𝔹^{32}
        // rnd is wiped when it goes out of scope (FIPS 204 §3.6.3)
        let mut rnd = zeroize::Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut rnd[..])
            .map_err(|_| Error::RngFailure)?;

        hash_sign_with_rnd::<P>(self, hash, ctx, hash_oid, &rnd)
    }

    fn try_hash_sign_with_seed(
        &self,
        seed: &[u8; 32],
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error> {
        check_ctx(ctx)?;
        check_pre_hash::<P>(hash, hash_oid)?;
        hash_sign_with_rnd::<P>(self, hash, ctx, hash_oid, seed)
    }

    fn get_public_key(&self) -> Self::PublicKey {
        let pk = P::private_to_public_key(&self.sk);
        PublicKey { pk }
    }
}

// Implement the Verifier traits for PublicKey
impl<P: ParameterSet> Verifier for PublicKey<P> {
    type Signature = P::Signature;

    fn verify(&self, message: &[u8], signature: &Self::Signature, ctx: &[u8]) -> bool {
        // 1: if |ctx| > 255 then
        // 2:   return false    ▷ return an error indication if the context string is too long
        // 3: end if
        if ctx.len() > 255 {
            return false;
        }

        // 4:  (blank line in spec)

        // 5: 𝑀′ ← BytesToBits(IntegerToBytes(0, 1) ∥ IntegerToBytes(|ctx|, 1) ∥ ctx) ∥ 𝑀
        // Note: step 7 of verify_internal() is done here, as µ ← H(BytesToBits(tr)||𝑀′, 64)
        let mu = ml_dsa::mu(&[
            P::public_key_tr(&self.pk),
            &[0u8],
            &[ctx.len().to_le_bytes()[0]],
            ctx,
            message,
        ]);

        // 6: return ML-DSA.Verify_internal(pk, 𝑀′, 𝜎)
        P::verify_internal(&self.pk, &mu, signature)
    }
    fn hash_verify(&self, hash: &[u8], sig: &Self::Signature, ctx: &[u8], hash_oid: &[u8]) -> bool {
        // 1: if |ctx| > 255 then
        // 2:   return false    ▷ return an error indication if the context string is too long
        // 3: end if
        if ctx.len() > 255 {
            return false;
        }
        // Same checks as HashML-DSA.Sign: an approved OID, and a digest that fits it.
        if check_pre_hash::<P>(hash, hash_oid).is_err() {
            return false;
        }

        // 4:  (blank line in spec)
        // steps 5-18 are performed outside of this module.

        // 18: 𝑀′ ← BytesToBits(IntegerToBytes(1, 1) ∥ IntegerToBytes(|ctx|, 1) ∥ ctx ∥ OID ∥ PH𝑀)
        // Note: step 7 of verify_internal() is done here, as µ ← H(BytesToBits(tr)||𝑀′, 64)
        let mu = ml_dsa::mu(&[
            P::public_key_tr(&self.pk),
            &[1u8],
            &[ctx.len().to_le_bytes()[0]],
            ctx,
            hash_oid,
            hash,
        ]);

        // 19: return ML-DSA.Verify_internal(𝑝𝑘, 𝑀′ , 𝜎)
        P::verify_internal(&self.pk, &mu, sig)
    }
}

// Implement serialization/deserialization for PublicKey and PrivateKey
impl<P: ParameterSet> SerDes for PublicKey<P> {
    type ByteArray = P::PublicKeyEncoded;

    fn into_bytes(self) -> Self::ByteArray {
        P::encode_public(&self.pk)
    }

    fn try_from_bytes(ba: &Self::ByteArray) -> Result<Self, Error> {
        let pk = P::expand_public(ba)?;
        Ok(PublicKey { pk })
    }
}

impl<P: ParameterSet> SerDes for PrivateKey<P> {
    type ByteArray = P::PrivateKeyEncoded;

    fn into_bytes(self) -> Self::ByteArray {
        P::encode_private(&self.sk)
    }

    fn try_from_bytes(ba: &Self::ByteArray) -> Result<Self, Error> {
        let sk = P::expand_private(ba)?;
        Ok(PrivateKey { sk })
    }
}

impl<P: ParameterSet> PrivateKey<P> {
    /// Consumes the private key and returns its encoded bytes wrapped in [`zeroize::Zeroizing`].
    ///
    /// The wrapper zeroizes the byte array when dropped. This only clears the returned buffer;
    /// it cannot prevent copies made elsewhere by callers or intermediate transport.
    #[must_use = "the returned bytes contain secret key material"]
    pub fn into_zeroizing_bytes(self) -> zeroize::Zeroizing<<Self as SerDes>::ByteArray> {
        zeroize::Zeroizing::new(self.into_bytes())
    }
}

// Implement TryFrom<&[u8]> for PublicKey and PrivateKey
impl<P: ParameterSet> TryFrom<&[u8]> for PublicKey<P> {
    type Error = Error;

    fn try_from(v: &[u8]) -> Result<Self, Self::Error> {
        let pk = P::public_try_from(v)?;
        Ok(PublicKey { pk })
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for PrivateKey<P> {
    type Error = Error;

    fn try_from(v: &[u8]) -> Result<Self, Self::Error> {
        let sk = P::private_try_from(v)?;
        Ok(PrivateKey { sk })
    }
}

/// Type alias for the ml-dsa-44 security parameter set
pub type MlDsa44 = MlDsa<MlDsa44ParameterSet>;
/// Type alias for the ml-dsa-65 security parameter set
pub type MlDsa65 = MlDsa<MlDsa65ParameterSet>;
/// Type alias for the ml-dsa-87 security parameter set
pub type MlDsa87 = MlDsa<MlDsa87ParameterSet>;

//----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use pre_hash::{SHA2_256, SHA2_512, SHAKE_128, SHAKE_256};
    use rand_chacha::rand_core::SeedableRng;
    use sha2::{Digest, Sha256, Sha512};
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    use sha3::{Shake128, Shake256};

    // The caller hashes the message; the library only signs the digest and OID
    fn digest(message: &[u8], hash_oid: &[u8], hash: &mut [u8; 64]) -> Result<usize, &'static str> {
        if *hash_oid == SHA2_256 {
            let mut hasher = Sha256::new();
            Digest::update(&mut hasher, message);
            hash[0..32].copy_from_slice(&hasher.finalize());
            Ok(32)
        } else if *hash_oid == SHA2_512 {
            let mut hasher = Sha512::new();
            Digest::update(&mut hasher, message);
            hash.copy_from_slice(&hasher.finalize());
            Ok(64)
        } else if *hash_oid == SHAKE_128 {
            let mut hasher = Shake128::default();
            hasher.update(message);
            let mut reader = hasher.finalize_xof();
            reader.read(&mut hash[0..32]);
            Ok(32)
        } else if *hash_oid == SHAKE_256 {
            let mut hasher = Shake256::default();
            hasher.update(message);
            let mut reader = hasher.finalize_xof();
            reader.read(&mut hash[0..64]);
            Ok(64)
        } else {
            Err("Did not recognize hash_oid")
        }
    }

    macro_rules! smoke_test {
        ($name:ident, $ml_dsa:ty, $pk_len:expr, $first_byte:expr, $phs:expr) => {
            #[test]
            fn $name() {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(123);
                let message1 = [0u8, 1, 2, 3, 4, 5, 6, 7];
                let message2 = [7u8, 7, 7, 7, 7, 7, 7, 7];
                let phs = $phs;

                for _i in 0..32 {
                    let (pk, sk) = <$ml_dsa>::try_keygen_with_rng(&mut rng).unwrap();
                    let sig = sk.try_sign_with_rng(&mut rng, &message1, &[]).unwrap();
                    assert!(pk.verify(&message1, &sig, &[]));
                    assert!(!pk.verify(&message2, &sig, &[]));
                    for &ph in phs {
                        let mut hash = [0u8; 64];
                        let hashlen = digest(&message1, ph, &mut hash).unwrap();
                        let sig = sk
                            .try_hash_sign_with_rng(&mut rng, &hash[0..hashlen], &[], ph)
                            .unwrap();
                        let v = pk.hash_verify(&hash[0..hashlen], &sig, &[], ph);
                        assert!(v);
                    }
                    assert_eq!(pk.clone().into_bytes(), sk.get_public_key().into_bytes());
                }

                // try_keygen / try_sign / try_hash_sign need the OS RNG
                #[cfg(feature = "default-rng")]
                {
                    let (pk, sk) = <$ml_dsa>::try_keygen().unwrap();
                    let sig = sk.try_sign(&message1, &[]).unwrap();
                    assert!(pk.verify(&message1, &sig, &[]));
                    assert!(!pk.verify(&message2, &sig, &[]));
                    assert!(!pk.verify(&message1, &sig, &[0u8; 257]));
                    assert_eq!(
                        sk.try_sign(&message1, &[0u8; 257]).err(),
                        Some(Error::CtxTooLong)
                    );

                    for &ph in phs {
                        let mut hash = [0u8; 64];
                        let hashlen = digest(&message1, ph, &mut hash).unwrap();
                        let sig = sk.try_hash_sign(&hash[0..hashlen], &[], ph).unwrap();
                        let v = pk.hash_verify(&hash[0..hashlen], &sig, &[], ph);
                        assert!(v);
                        assert_eq!(
                            sk.try_hash_sign(&hash[0..hashlen], &[], &[]).err(),
                            Some(Error::InvalidPreHashOid)
                        );
                        assert!(!pk.hash_verify(&hash[0..hashlen], &sig, &[], &[]));
                        // a message where its digest belongs is caught for the known OIDs
                        assert_eq!(
                            sk.try_hash_sign(&message1, &[], ph).err(),
                            Some(Error::InvalidPreHashDigest)
                        );
                        assert!(!pk.hash_verify(&message1, &sig, &[], ph));
                    }
                    let too_long = [0u8; 65];
                    assert_eq!(
                        sk.try_hash_sign(&too_long, &[], &SHA2_256).err(),
                        Some(Error::InvalidPreHashDigest)
                    );
                    assert!(!pk.hash_verify(&too_long, &sig, &[], &SHA2_256));
                    assert_eq!(pk.clone().into_bytes(), sk.get_public_key().into_bytes());
                }

                let (pk, sk) = <$ml_dsa>::keygen_from_seed(&[0x11u8; 32]);
                let sig = sk.try_sign_with_seed(&[12u8; 32], &message1, &[]).unwrap();
                assert!(pk.verify(&message1, &sig, &[]));
                let mut hash = [0u8; 64];
                let hashlen = digest(&message1, &SHA2_512, &mut hash).unwrap();
                let sig = sk
                    .try_hash_sign_with_seed(&[34u8; 32], &hash[0..hashlen], &[], &SHA2_512)
                    .unwrap();
                assert!(pk.hash_verify(&hash[0..hashlen], &sig, &[], &SHA2_512));

                let pk_bytes = pk.into_bytes();
                assert!(pk_bytes.len() == $pk_len);
                assert_eq!(pk_bytes[0], $first_byte);
            }
        };
    }

    // 28-byte functions are below 2λ for every parameter set; 32-byte functions are
    // valid only for ML-DSA-44; 48-byte functions for ML-DSA-44/65; 64 bytes for all.
    smoke_test!(
        ml_dsa_44_smoke_test,
        MlDsa44,
        1312,
        197,
        &[&SHA2_256[..], &SHA2_512, &SHAKE_128, &SHAKE_256]
    );
    smoke_test!(
        ml_dsa_65_smoke_test,
        MlDsa65,
        1952,
        177,
        &[&SHA2_512[..], &SHAKE_256]
    );
    smoke_test!(
        ml_dsa_87_smoke_test,
        MlDsa87,
        2592,
        16,
        &[&SHA2_512[..], &SHAKE_256]
    );
}
