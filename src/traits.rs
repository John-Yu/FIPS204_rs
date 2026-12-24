use crate::Error;
use rand_core::CryptoRngCore;
#[cfg(feature = "default-rng")]
use rand_core::OsRng;

/// The `KeyGen` trait is implemented by the algorithm type of each security parameter set
/// (for example [`crate::MlDsa44`]).
pub trait KeyGen {
    /// An expanded public key containing precomputed elements to increase (repeated)
    /// verify performance. Derived from the public key.
    type PublicKey;

    /// An expanded private key containing precomputed elements to increase (repeated)
    /// signing performance. Derived from the private key.
    type PrivateKey;

    /// Generates a public and private key pair specific to this security parameter set.
    /// This function utilizes the **provided** random number generator. Sampling `s_1` and `s_2`
    /// in FIPS 204 `ExpandS` (Algorithm 33) may repeat and reveals the sampling outcomes and the
    /// number of attempts. Polynomial arithmetic uses masked operations to avoid data-dependent
    /// branches on secret coefficients. The provided random number generator and `rho` (stored in
    /// the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails.
    fn try_keygen_with_rng(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::PublicKey, Self::PrivateKey), Error>;
    /// Generates a public and private key pair specific to this security parameter set.
    /// This function utilizes the **OS default** random number generator. Sampling `s_1` and `s_2`
    /// in FIPS 204 `ExpandS` (Algorithm 33) may repeat and reveals the sampling outcomes and the
    /// number of attempts. Polynomial arithmetic uses masked operations to avoid data-dependent
    /// branches on secret coefficients. The OS random number generator and `rho` (stored in the
    /// public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails.
    #[cfg(feature = "default-rng")]
    fn try_keygen() -> Result<(Self::PublicKey, Self::PrivateKey), Error> {
        Self::try_keygen_with_rng(&mut OsRng)
    }
    /// Generates a public and private key pair specific to this security parameter set
    /// based on a provided seed. Sampling `s_1` and `s_2` in FIPS 204 `ExpandS` (Algorithm 33)
    /// may repeat and reveals the sampling outcomes and the number of attempts. Polynomial
    /// arithmetic uses masked operations to avoid data-dependent branches on secret
    /// coefficients. `rho`, stored in the public key, is not treated as secret.
    #[must_use]
    fn keygen_from_seed(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey);
}

/// The Signer trait is implemented for the `PrivateKey` struct on each of the security parameter sets.
pub trait Signer {
    /// The signature is specific to the chosen security parameter set, e.g., ml-dsa-44, ml-dsa-65 or ml-dsa-87
    type Signature: Clone + AsRef<[u8]>;
    /// The public key that corresponds to the private/secret key
    type PublicKey;

    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **OS default** random number generator.
    /// Polynomial arithmetic uses masked operations to avoid data-dependent branches on secret
    /// coefficients. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may
    /// repeat; each attempt reveals acceptance or rejection, the failed check stage and the total
    /// number of attempts. No complete constant-time guarantee is claimed. The OS random number
    /// generator and `rho` (stored in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, or [`Error::TooManyAttempts`] when signing exceeds the
    /// FIPS 204 Appendix C limit of 814 attempts (only a malformed private key reaches this).
    ///
    #[cfg(feature = "default-rng")]
    fn try_sign(&self, message: &[u8], ctx: &[u8]) -> Result<Self::Signature, Error> {
        self.try_sign_with_rng(&mut OsRng, message, ctx)
    }
    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. This function utilizes the **provided** random number generator.
    /// Polynomial arithmetic uses masked operations to avoid data-dependent branches on secret
    /// coefficients. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may
    /// repeat; each attempt reveals acceptance or rejection, the failed check stage and the total
    /// number of attempts. No complete constant-time guarantee is claimed. The provided random
    /// number generator and `rho` (stored in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, or [`Error::TooManyAttempts`] when signing exceeds the
    /// FIPS 204 Appendix C limit of 814 attempts (only a malformed private key reaches this).
    fn try_sign_with_rng(
        &self,
        rng: &mut impl CryptoRngCore,
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Self::Signature, Error>;
    /// Attempt to sign the given message, returning a digital signature on success, or an error if
    /// something went wrong. The 32-byte `seed` is used directly as the per-signature randomness
    /// `rnd` (FIPS 204 Algorithm 2): an all-zero seed selects the deterministic variant, while any
    /// other value supplies caller-chosen hedging randomness. It is not a private-key seed.
    /// Polynomial arithmetic uses masked operations to avoid data-dependent branches on secret
    /// coefficients. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may
    /// repeat; each attempt reveals acceptance or rejection, the failed check stage and the total
    /// number of attempts. No complete constant-time guarantee is claimed. `rho`, stored in the
    /// public key, is not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::CtxTooLong`] when `ctx` is longer than 255 bytes, or
    /// [`Error::TooManyAttempts`] when signing exceeds the FIPS 204 Appendix C limit of 814
    /// attempts (only a malformed private key reaches this).
    fn try_sign_with_seed(
        &self,
        seed: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
    ) -> Result<Self::Signature, Error>;
    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is one of the approved
    /// DER-encoded pre-hash OIDs in [`crate::pre_hash`]. The digest must have that function's
    /// output length and meet the selected parameter set's `2λ`-bit minimum; other OIDs and
    /// digests are rejected. This function does not hash `hash` again.
    /// It utilizes the **default OS** random number generator. Polynomial arithmetic uses masked
    /// operations to avoid data-dependent branches on secret coefficients. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat; each attempt reveals acceptance
    /// or rejection, the failed check stage and the total number of attempts. No complete
    /// constant-time guarantee is claimed. The OS random number generator and `rho` (stored in the
    /// public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, [`Error::InvalidPreHashOid`] when `hash_oid` is empty,
    /// malformed or not an approved pre-hash OID, [`Error::InvalidPreHashDigest`] when `hash` has
    /// the wrong length for its OID or is shorter than the parameter set's `2λ`-bit minimum, or
    /// [`Error::TooManyAttempts`] when signing exceeds its attempt limit.
    #[cfg(feature = "default-rng")]
    fn try_hash_sign(
        &self,
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error> {
        self.try_hash_sign_with_rng(&mut OsRng, hash, ctx, hash_oid)
    }
    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is one of the approved
    /// DER-encoded pre-hash OIDs in [`crate::pre_hash`]. The digest must have that function's
    /// output length and meet the selected parameter set's `2λ`-bit minimum; other OIDs and
    /// digests are rejected. This function does not hash `hash` again.
    /// It utilizes the **provided** random number generator. Polynomial arithmetic uses masked
    /// operations to avoid data-dependent branches on secret coefficients. The rejection loop in
    /// FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may repeat; each attempt reveals acceptance
    /// or rejection, the failed check stage and the total number of attempts. No complete
    /// constant-time guarantee is claimed. The provided random number generator and `rho` (stored
    /// in the public key) are not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::RngFailure`] when the random number generator fails, [`Error::CtxTooLong`]
    /// when `ctx` is longer than 255 bytes, [`Error::InvalidPreHashOid`] when `hash_oid` is empty,
    /// malformed or not an approved pre-hash OID, [`Error::InvalidPreHashDigest`] when `hash` has
    /// the wrong length for its OID or is shorter than the parameter set's `2λ`-bit minimum, or
    /// [`Error::TooManyAttempts`] when signing exceeds its attempt limit.
    fn try_hash_sign_with_rng(
        &self,
        rng: &mut impl CryptoRngCore,
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error>;
    /// Attempt to sign a precomputed digest, returning a HashML-DSA signature on success, or an
    /// error if something went wrong. `hash` is `PH(M)` and `hash_oid` is one of the approved
    /// DER-encoded pre-hash OIDs in [`crate::pre_hash`]. The digest must have that function's
    /// output length and meet the selected parameter set's `2λ`-bit minimum; other OIDs and
    /// digests are rejected. This function does not hash `hash` again.
    /// The 32-byte `seed` is used directly as the per-signature randomness `rnd`: an all-zero seed
    /// selects the deterministic variant, while any other value supplies caller-chosen hedging
    /// randomness. It is not a private-key seed.
    /// Polynomial arithmetic uses masked operations to avoid data-dependent branches on secret
    /// coefficients. The rejection loop in FIPS 204 Algorithm 7, `ML-DSA.Sign_internal`, may
    /// repeat; each attempt reveals acceptance or rejection, the failed check stage and the total
    /// number of attempts. No complete constant-time guarantee is claimed. `rho`, stored in the
    /// public key, is not treated as secret.
    ///
    /// # Errors
    /// Returns [`Error::CtxTooLong`] when `ctx` is longer than 255 bytes,
    /// [`Error::InvalidPreHashOid`] when `hash_oid` is empty, malformed or not an approved
    /// pre-hash OID, [`Error::InvalidPreHashDigest`] when `hash` has the wrong length for its OID
    /// or is shorter than the parameter set's `2λ`-bit minimum, or [`Error::TooManyAttempts`] when
    /// signing exceeds its attempt limit.
    fn try_hash_sign_with_seed(
        &self,
        seed: &[u8; 32],
        hash: &[u8],
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> Result<Self::Signature, Error>;
    /// Retrieves the public key associated with this private/secret key
    #[must_use]
    fn get_public_key(&self) -> Self::PublicKey;
}

/// The Verifier trait is implemented for `PublicKey` on each of the security parameter sets.
pub trait Verifier {
    /// The signature is specific to the chosen security parameter set, e.g., ml-dsa-44, ml-dsa-65
    /// or ml-dsa-87
    type Signature: Clone + AsRef<[u8]>;

    /// Verifies a digital signature on a message with respect to a `PublicKey`. As this function
    /// operates on purely public data, it does not provide constant-time assurances.
    #[must_use]
    fn verify(&self, message: &[u8], signature: &Self::Signature, ctx: &[u8]) -> bool;

    /// Verifies a HashML-DSA signature over a precomputed digest. `hash` is `PH(M)` and `hash_oid`
    /// is an approved DER-encoded pre-hash OID from [`crate::pre_hash`]; the digest must have that
    /// function's output length and meet the parameter set's `2λ`-bit minimum. The caller must
    /// supply the same digest and OID that were signed. As this function operates on purely public
    /// data, it does not provide constant-time assurances. Returns `false` when `ctx` is longer
    /// than 255 bytes, `hash_oid` is not an approved pre-hash OID, `hash` has the wrong length or
    /// is too short, or the signature does not verify.
    #[must_use]
    fn hash_verify(
        &self,
        hash: &[u8],
        signature: &Self::Signature,
        ctx: &[u8],
        hash_oid: &[u8],
    ) -> bool;
}

/// The `SerDes` trait provides for validated serialization and deserialization of fixed- and correctly-size elements.
///
/// Note that FIPS 204 (section 3.6.2) specifies only exact length checks for the public key and signature, which the
/// fixed-size byte arrays enforce. Nonetheless, a `Result()` is returned during all deserialization operations to
/// preserve the ability to add future checks (and for symmetry across structures). Private key deserialization also
/// rejects a key whose `s1` or `s2` has a coefficient outside `[−η, η]`, which a malformed key can encode
/// (FIPS 204 section 7.2). Public key deserialization catches over-sized coefficients (for early detection).
pub trait SerDes {
    /// The fixed-size byte array to be serialized or deserialized
    type ByteArray: AsRef<[u8]>;

    /// Produces a byte array of fixed-size specific to the struct being serialized.
    ///
    /// This consumes the key. For [`PrivateKey`](crate::PrivateKey), the expanded secret key in
    /// memory is wiped when `self` is dropped after encoding; use
    /// `PrivateKey::into_zeroizing_bytes` to wrap the returned bytes for wiping on drop as well.
    ///
    /// The returned byte array is owned by the caller and is **not** wiped automatically. When
    /// serializing a private key, place the result in a `zeroize::Zeroizing` container or wipe
    /// it explicitly after use. Copies made outside the returned value cannot be cleared by this
    /// crate.
    ///
    /// Encoding undoes the cached transform. Encode a key once when the bytes are
    /// needed, and verify from the `PublicKey` rather than serializing it on each verify.
    fn into_bytes(self) -> Self::ByteArray;

    /// Consumes a byte array of fixed-size specific to the struct being deserialized; performs validation.
    ///
    /// The input array is borrowed and is not wiped by this method. Callers deserializing secret
    /// key material remain responsible for wiping the input buffer after use.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPublicKey`] or [`Error::InvalidPrivateKey`] on malformed input.
    fn try_from_bytes(ba: &Self::ByteArray) -> Result<Self, Error>
    where
        Self: Sized;
}

/// Parameters of a FIPS 204 ML-DSA parameter set.
///
/// This trait is sealed and implemented only by [`MlDsa44ParameterSet`](crate::MlDsa44ParameterSet),
/// [`MlDsa65ParameterSet`](crate::MlDsa65ParameterSet) and
/// [`MlDsa87ParameterSet`](crate::MlDsa87ParameterSet). Use it as a bound for code generic over
/// [`MlDsa<P>`](crate::MlDsa), [`PublicKey<P>`](crate::PublicKey) or
/// [`PrivateKey<P>`](crate::PrivateKey).
///
/// The constants are the public FIPS 204 parameter values. Implementation details used by the
/// built-in parameter sets remain private to this crate.
pub trait ParameterSet: sealed::Sealed {
    /// Number of nonzero values in the polynomial c
    const TAU: i32;
    /// Security parameter λ in bits; the commitment hash `c_tilde` is λ/4 bytes long
    const LAMBDA: usize;
    /// Error size bound for y
    const GAMMA1: i32;
    /// Low-order rounding range
    const GAMMA2: i32;
    /// Number of rows in the A matrix
    const K: usize;
    /// Number of columns in the A matrix
    const L: usize;
    /// Private key range
    const ETA: i32;
    /// Max number of true values in the hint
    const OMEGA: i32;
    /// Private (secret) key length in bytes.
    const SK_LEN: usize;
    /// Public key length in bytes.
    const PK_LEN: usize;
    /// Signature length in bytes.
    const SIG_LEN: usize;
}

pub(crate) mod sealed {
    use crate::Error;
    use rand_core::CryptoRngCore;

    /// Implementation details shared by the built-in parameter sets.
    ///
    /// This is the private supertrait of [`super::ParameterSet`], so callers can use it as a
    /// generic bound without naming or implementing these internal items.
    pub trait Sealed {
        const BETA: i32;
        const LAMBDA_DIV4: usize;
        const W1_LEN: usize;
        const CTEST: bool;

        type PrivateKey: Clone + Send + Sync;
        type PublicKey: Clone + Send + Sync;
        type Signature: Clone + AsRef<[u8]>;
        type PrivateKeyEncoded: zeroize::Zeroize + AsRef<[u8]>;
        type PublicKeyEncoded: AsRef<[u8]>;

        fn key_gen(
            rng: &mut impl CryptoRngCore,
        ) -> Result<(Self::PublicKey, Self::PrivateKey), Error>;
        fn key_gen_internal(xi: &[u8; 32]) -> (Self::PublicKey, Self::PrivateKey);
        fn sign_internal(
            esk: &Self::PrivateKey,
            mu: &[u8; 64],
            rnd: &[u8; 32],
        ) -> Result<Self::Signature, Error>;
        fn verify_internal(epk: &Self::PublicKey, mu: &[u8; 64], sig: &Self::Signature) -> bool;
        fn private_key_tr(sk: &Self::PrivateKey) -> &[u8; 64];
        fn public_key_tr(pk: &Self::PublicKey) -> &[u8; 64];
        fn expand_private(sk: &Self::PrivateKeyEncoded) -> Result<Self::PrivateKey, Error>;
        fn expand_public(pk: &Self::PublicKeyEncoded) -> Result<Self::PublicKey, Error>;
        fn public_try_from(v: &[u8]) -> Result<Self::PublicKey, Error>;
        fn private_try_from(v: &[u8]) -> Result<Self::PrivateKey, Error>;
        fn encode_private(sk: &Self::PrivateKey) -> Self::PrivateKeyEncoded;
        fn encode_public(pk: &Self::PublicKey) -> Self::PublicKeyEncoded;
        fn private_to_public_key(sk: &Self::PrivateKey) -> Self::PublicKey;
    }
}
