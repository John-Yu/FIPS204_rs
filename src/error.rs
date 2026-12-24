use core::fmt;

/// Errors returned by the fallible operations of this crate.
///
/// The enum is marked `#[non_exhaustive]`: more variants may be added in a minor release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The random number generator failed to produce random bytes.
    RngFailure,
    /// The context string is longer than 255 bytes.
    CtxTooLong,
    /// A byte slice has the wrong length for the key it should decode into.
    InvalidLength,
    /// An encoded public key is malformed (a `t1` coefficient is out of range).
    InvalidPublicKey,
    /// An encoded private key is malformed (`s1` or `s2` is out of range).
    InvalidPrivateKey,
    /// A pre-hash OID is empty, malformed or not a supported NIST pre-hash OID.
    InvalidPreHashOid,
    /// A pre-hash digest has the wrong length for its OID or is shorter than the parameter set's
    /// `2λ`-bit minimum.
    InvalidPreHashDigest,
    /// Signing exceeded the FIPS 204 Appendix C limit of 814 rejected attempts.
    TooManyAttempts,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::RngFailure => "random number generator failed",
            Self::CtxTooLong => "context string is longer than 255 bytes",
            Self::InvalidLength => "input has the wrong length",
            Self::InvalidPublicKey => "invalid encoded public key",
            Self::InvalidPrivateKey => "invalid encoded private key",
            Self::InvalidPreHashOid => "pre-hash OID is empty, malformed or not supported",
            Self::InvalidPreHashDigest => "pre-hash digest length is invalid for its OID",
            Self::TooManyAttempts => "signing exceeded the FIPS 204 limit of 814 attempts",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;

    fn assert_error<E: core::error::Error>() {}

    #[test]
    fn error_implements_core_error() {
        assert_error::<Error>();
    }
}
