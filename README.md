# fips204_rs

**Pure Rust, `no_std` implementation of [FIPS 204] ML-DSA (ML-DSA-44 / ML-DSA-65 / ML-DSA-87) and HashML-DSA.**

[![CI](https://github.com/John-Yu/FIPS204_rs/actions/workflows/rust.yml/badge.svg)](https://github.com/John-Yu/FIPS204_rs/actions/workflows/rust.yml)
[![crates.io](https://img.shields.io/crates/v/fips204_rs.svg)](https://crates.io/crates/fips204_rs)
[![docs.rs](https://docs.rs/fips204_rs/badge.svg)](https://docs.rs/fips204_rs)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-blue.svg)](#feature-flags-and-requirements)
[![no_std](https://img.shields.io/badge/no__std-compatible-brightgreen.svg)](#highlights)

## Highlights

- **All three standard parameter sets** through one generic API: `MlDsa44`, `MlDsa65` and `MlDsa87`.
- **Object-oriented, type-safe interface**: `PrivateKey<P>` implements `Signer`, `PublicKey<P>` implements
  `Verifier`, and both implement `SerDes`. Keys know their parameter set at compile time.
- **`no_std`, no allocator, no `unsafe`**: the crate is `#![no_std]` and `#![forbid(unsafe_code)]`, and
  only needs `sha3`, `zeroize` and `rand_core` at runtime (`sha2` is not required by the library).
- **Includes the upstream security fixes**: the core implementation and security fixes are synced with
  [fips204](https://github.com/integritychain/fips204) 0.5.2, including the fixes for
  `GHSA-qm6h-6xvj-x26r`, `GHSA-76g4-mq38-7mcv` and `GHSA-p9j3-gfcv-m6fg` (see
  [Security properties](#security-properties)).
- **HashML-DSA ready**: pass a message digest and its DER-encoded OID; 12 standard OID constants
  (`SHA2_224` ... `SHAKE_256`) are provided in [`pre_hash`](#hashml-dsa).
- **Memory hygiene**: secret seeds, signing randomness and secret hash intermediates are wiped on drop.

> **Warning**
>
> This implementation has never been independently audited. **Use at your own risk.**

## Why fips204_rs?

`fips204_rs` is a focused FIPS 204 implementation: ML-DSA and HashML-DSA only, with a typed,
parameter-generic API over `MlDsa44`, `MlDsa65` and `MlDsa87`.

| If you need... | Choose |
| :-- | :-- |
| Typed `PrivateKey<P>` / `PublicKey<P>` API, HashML-DSA digest + DER OID, zeroizing private-key export, `no_std` and no `unsafe` | `fips204_rs` |
| The module-per-parameter-set API of `integritychain/fips204` or its existing dependency ecosystem | `fips204` |
| RustCrypto's `ml-dsa` API conventions or integration with the wider RustCrypto ecosystem | RustCrypto `ml-dsa` |

`fips204_rs` is not a drop-in replacement for either crate; see
[Relationship to upstream fips204](#relationship-to-upstream-fips204) and
[Relationship to RustCrypto ml-dsa](#relationship-to-rustcrypto-ml-dsa).

## Parameter sets

| Parameter set | NIST security category | Public key | Private key | Signature |
| :-: | :-: | --: | --: | --: |
| `MlDsa44` | 2 | 1312 B | 2560 B | 2420 B |
| `MlDsa65` | 3 | 1952 B | 4032 B | 3309 B |
| `MlDsa87` | 5 | 2592 B | 4896 B | 4627 B |

The three sets share the same API; switching is a one-word change (`MlDsa44` -> `MlDsa65` -> `MlDsa87`).
The parameter sets implement the sealed `ParameterSet` trait, so generic code can be written over
`MlDsa<P>`, `PublicKey<P>` and `PrivateKey<P>`. The trait exposes only the public FIPS 204
parameter constants; implementation details remain private. `Signature<P>` names the corresponding
fixed-size signature array for generic code.

## Installation

```toml
[dependencies]
fips204_rs = "2"
```

The `default-rng` feature is enabled by default and provides the OS-RNG convenience methods
(`try_keygen`, `try_sign`, `try_hash_sign`). To bring your own RNG, disable default features:

```toml
fips204_rs = { version = "2", default-features = false }
```

On `no_std` targets, disable default features and use the seed-based or caller-supplied RNG APIs:

```rust
use fips204_rs::{KeyGen, MlDsa44, Signer, Verifier};

let (pk, sk) = MlDsa44::keygen_from_seed(&[0x42u8; 32]);
let sig = sk.try_sign_with_seed(&[0u8; 32], b"message", b"ctx").unwrap();
assert!(pk.verify(b"message", &sig, b"ctx"));
```

The `*_with_rng` methods accept any `rand_core` 0.6 RNG when a target provides its own entropy
source; the seed-based methods need no RNG at all.

## Quick start

```rust
use fips204_rs::{KeyGen, MlDsa44, SerDes, Signer, Verifier};

let message = b"hello world";
let ctx: &[u8] = b"example context"; // up to 255 bytes; may be empty

// 1. Generate a key pair with the OS random number generator.
let (pk, sk) = MlDsa44::try_keygen().unwrap();

// 2. Sign a message (hedged signing with fresh randomness).
let sig = sk.try_sign(message, ctx).unwrap();

// 3. Verify.
assert!(pk.verify(message, &sig, ctx));

// 4. Serialize and deserialize keys (fixed-size byte arrays, validated on deserialization).
let pk_bytes = pk.clone().into_bytes(); // [u8; 1312]
let pk2 = <MlDsa44 as KeyGen>::PublicKey::try_from_bytes(&pk_bytes).unwrap();
assert!(pk2.verify(message, &sig, ctx));

// Private key bytes are secret: consume the key when done and keep the bytes in a
// zeroizing wrapper. This wipes the returned buffer on drop, but not any copies you make.
let sk_bytes = sk.into_zeroizing_bytes(); // Zeroizing<[u8; 2560]>
let sk2 = <MlDsa44 as KeyGen>::PrivateKey::try_from_bytes(&sk_bytes).unwrap();
let sig2 = sk2.try_sign_with_seed(&[0u8; 32], message, ctx).unwrap();
assert!(pk2.verify(message, &sig2, ctx));
```

`sk.try_sign` and `pk.verify` take a context string of at most 255 bytes. For deterministic
signing, use `try_sign_with_seed(&[0u8; 32], message, ctx)`: an all-zero 32-byte seed is the
FIPS 204 deterministic variant (`rnd = 0^32`), while any other value supplies caller-chosen
hedging randomness.

## HashML-DSA

HashML-DSA (FIPS 204 Algorithms 4 and 5) signs a digest of the message. The caller hashes the
message and passes the digest together with the DER-encoded OID of the pre-hash function:

```rust
use fips204_rs::{pre_hash, KeyGen, MlDsa44, Signer, Verifier};
use sha2::{Digest, Sha256}; // add `sha2 = "0.10"` to your dependencies

let message = b"message";
let (pk, sk) = MlDsa44::try_keygen().unwrap();
let digest = Sha256::digest(message);

let sig = sk.try_hash_sign(&digest[..], b"ctx", &pre_hash::SHA2_256).unwrap();
assert!(pk.hash_verify(&digest[..], &sig, b"ctx", &pre_hash::SHA2_256));
```

`pre_hash` contains DER-encoded OIDs for `SHA2_224`, `SHA2_256`, `SHA2_384`, `SHA2_512`,
`SHA2_512_224`, `SHA2_512_256`, `SHA3_224`, `SHA3_256`, `SHA3_384`, `SHA3_512`, `SHAKE_128` and
`SHAKE_256`. Only these OIDs are accepted, and the digest must be exactly the function's full
output length. FIPS 204 §5.4 also requires at least `2λ` bits of pre-hash strength: the 28-byte
functions are rejected for all parameter sets, 32-byte functions are allowed only for ML-DSA-44,
48-byte functions for ML-DSA-44/65, and 64-byte functions for all three. Other OIDs, empty
digests and wrong lengths are rejected; signing returns an error and verification returns
`false` when these rules are violated.

> **Behavior change in 2.0.1:** HashML-DSA now rejects any OID outside the 12 approved NIST
> pre-hash OIDs, empty digests, and digests below the selected parameter set's `2λ`-bit minimum.
> Previously, an arbitrary DER-like OID could be used with a digest of up to 1024 bytes.

> **Upgrading from 1.x:** the 2.0 HashML-DSA API replaces the old `Ph` enum with the digest +
> OID form shown above.

## Security properties

- **Masked arithmetic with explicit rejection leakage.** Key generation and signing use masked
  arithmetic (`neg_mask` with `black_box`, mask-based norms and hints, wrapping arithmetic on
  secret values) so that polynomial arithmetic does not introduce data-dependent branches on
  secret coefficients. The rejection loops in `ExpandS` and `ML-DSA.Sign_internal` may repeat
  and reveal acceptance or rejection, the failed check stage, and the number of attempts; no
  complete constant-time guarantee is claimed. `rho` (stored in the public key) and the random
  number generator are not treated as secret. Verification operates on public data only.
- **Bounded work on malformed keys.** Signing stops after the FIPS 204 Appendix C limit of 814
  attempts and returns an error. Deserializing a private key rejects `s1` or `s2` coefficients
  outside `[−η, η]`.
- **Secret wiping.** Seeds and signing randomness (`xi`, `rnd`), secret hash intermediates (`h2`,
  `rho_prime`) and rejection-sampling / mask buffers are wiped on drop (`Zeroizing`,
  `shake256_wiped`, `scrub_hash_stack`, and `sha3`'s `zeroize` feature), following FIPS 204 §3.6.3.
- **Serialized private keys.** `SerDes::into_bytes` consumes the key and wipes the expanded
  in-memory key on drop, but the returned byte array is not wiped automatically. Use
  `PrivateKey::into_zeroizing_bytes` (returns `zeroize::Zeroizing<...>`) or wipe the bytes
  explicitly after use. Input buffers passed to `try_from_bytes` or `TryFrom<&[u8]>` remain the
  caller's responsibility. Wiping is best-effort: the crate cannot clear copies made outside the
  returned value.
- **No overflow on unreduced inputs.** `NTT−1` reduces its inputs with `partial_reduce32`, so
  unreduced coefficients cannot overflow an `i32` (`GHSA-qm6h-6xvj-x26r`).
- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.

The fixes for `GHSA-qm6h-6xvj-x26r`, `GHSA-76g4-mq38-7mcv` and `GHSA-p9j3-gfcv-m6fg` come from
upstream fips204 0.5.1 / 0.5.2; see its CHANGELOG for the full details.

## Verification and status

| Area | Status |
| :-- | :-- |
| Algorithms | ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (pure ML-DSA) and HashML-DSA with digest + DER OID |
| NIST ACVP vectors | Key generation, signature generation and signature verification vectors from the NIST ACVP-Server are exercised by `tests/nist_vectors` |
| C2SP CCTV | Accumulated key-generation and signing tests: 10,000 iterations in release builds and 100 in debug builds (`tests/accumulated.rs`) |
| Public API contracts | `tests/public_api.rs` covers the main call shapes and lifecycle across parameter sets and supported feature combinations |
| CI | Formatting, Clippy with `-D warnings`, tests (default features, all features, release, release with overflow checks, no default features), docs with `-D warnings`, bare-metal `no_std` target check, `cargo-semver-checks` against 2.0.0, and MSRV 1.85 |
| Memory safety | `#![forbid(unsafe_code)]`, `#![no_std]`, no allocator required; secret material is wiped on drop as described above |
| Formal verification | **Not performed**; see [Related verification work](#related-verification-work) |
| Independent audit | **Not performed** |
| FIPS 140 / CMVP validation | **Not claimed** |

### Related verification work

Anthropic's [crypto-notes 000007](https://github.com/anthropics/crypto-notes/tree/main/notes/000007-verified-ml-dsa)
gives a Lean security proof for machine-code implementations of FIPS 204 Algorithms 6–8 on
x86-64 and AArch64. That work explicitly excludes HashML-DSA and verification from μ, has a
processor-model and key-generation scope, and is not a general-purpose Rust/`no_std` API.
`fips204_rs` does not claim to inherit that proof; we cite it as a reference for the security
boundary and side-channel leakage described above.

Known limitations:

- Polynomial arithmetic is masked, but signing rejection loops reveal acceptance/rejection, the
  failed check stage, and the number of attempts (see [Security properties](#security-properties)).
- `SerDes::into_bytes` returns a plain fixed-size array; callers must use `into_zeroizing_bytes`
  or wipe copies themselves.
- The crate does not provide SIMD acceleration or claim formal verification; performance is a
  figure of merit, not a hardened property.

## Feature flags and requirements

- **MSRV:** Rust 1.85 (the same as upstream fips204 0.5.x). `cargo +1.85.0 test` passes.
- **`default-rng`** *(enabled by default)*: adds `KeyGen::try_keygen`, `Signer::try_sign` and
  `Signer::try_hash_sign`, which use `rand_core::OsRng`. Without it, use the `*_with_rng` methods
  or the `*_with_seed` methods.
- **`acvp-internal`** *(disabled by default)*: exposes hidden hooks used only by the crate's own
  NIST ACVP internal compliance tests (`sign_internal`, `sign_mu`, `verify_internal`,
  `verify_mu`). Test-only and semver-exempt: not part of the public API.

## Upgrading from 1.x to 2.0

- **HashML-DSA:** `Ph` and the old message-based `try_hash_sign*` / `hash_verify` signatures are
  replaced by the digest + DER OID API shown in [HashML-DSA](#hashml-dsa); `pre_hash` replaces `Ph`.
- **ParameterSet:** the public trait now exposes only the FIPS 204 parameter constants; its
  previous associated types and internal methods are private implementation details.
- **Signer:** custom `Signer` implementations must now implement `try_sign_with_seed` and
  `try_hash_sign_with_seed`; the built-in keys implement them directly without an RNG adapter.
  The method signatures are unchanged.
- **Trait bounds:** `Signer::Signature` and `Verifier::Signature` require `Clone + AsRef<[u8]>`,
  and `SerDes::ByteArray` requires `AsRef<[u8]>`. Built-in implementations are unchanged, but
  custom implementations must satisfy these bounds.
- **Errors:** fallible APIs now return the typed `fips204_rs::Error` enum instead of
  `&'static str`; match on its variants rather than comparing messages. `verify` and
  `hash_verify` still return `bool`.
- **Internal hooks:** `_internal_sign` / `_internal_verify` are removed and replaced by the
  `acvp-internal` feature hooks listed above.
- **MSRV:** raised from 1.70 to 1.85 (`zeroize_derive` 1.5 already requires edition 2024).
- **Dependencies:** `sha2` is no longer a runtime dependency.
- **New error paths:** signing can return an error after 814 rejected attempts, and private key
  deserialization rejects out-of-range `s1` / `s2` coefficients.
- **Security:** includes the upstream 0.5.1 / 0.5.2 constant-time, overflow and zeroization fixes.

### Coming from upstream `fips204`

The call shapes are intentionally close, but the types are organized differently: `fips204_rs` uses
the marker types `MlDsa44` / `MlDsa65` / `MlDsa87` instead of one module per parameter set, returns
a typed `Error`, and provides `into_zeroizing_bytes()` for private-key export.

| Task | `fips204` 0.5.x | `fips204_rs` 2.x |
| :-- | :-- | :-- |
| Key generation | `fips204::ml_dsa_44::try_keygen()?` | `MlDsa44::try_keygen()?` |
| Sign / verify | `sk.try_sign(msg, ctx)?`, `pk.verify(msg, &sig, ctx)` | Same method names on `PrivateKey<P>` / `PublicKey<P>` |
| HashML-DSA | `sk.try_hash_sign(&digest, ctx, &pre_hash::SHA2_256)?` | Same, with `fips204_rs::pre_hash` |
| Public key bytes | `pk.into_bytes()` / `ml_dsa_44::PublicKey::try_from_bytes(&bytes)?` | `pk.into_bytes()` / `<MlDsa44 as KeyGen>::PublicKey::try_from_bytes(&bytes)?` |
| Private key bytes | `sk.into_bytes()` (wipe manually) | `sk.into_zeroizing_bytes()` (wrapped in `Zeroizing`) |
| Errors | `&'static str` | `fips204_rs::Error` |

```rust
// Before: fips204 0.5.x
use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer, Verifier};

let (pk, sk) = ml_dsa_44::try_keygen()?;
let sig = sk.try_sign(msg, ctx)?;
assert!(pk.verify(msg, &sig, ctx));
let hash_sig = sk.try_hash_sign(&digest[..], ctx, &fips204::pre_hash::SHA2_256)?;
assert!(pk.hash_verify(&digest[..], &hash_sig, ctx, &fips204::pre_hash::SHA2_256));
let pk_bytes = pk.into_bytes();
let pk2 = ml_dsa_44::PublicKey::try_from_bytes(&pk_bytes)?;
let sk_bytes = sk.into_bytes(); // plain array: wipe it after use

// After: fips204_rs 2.x
use fips204_rs::{pre_hash, KeyGen, MlDsa44, SerDes, Signer, Verifier};

let (pk, sk) = MlDsa44::try_keygen()?;
let sig = sk.try_sign(msg, ctx)?;
assert!(pk.verify(msg, &sig, ctx));
let hash_sig = sk.try_hash_sign(&digest[..], ctx, &pre_hash::SHA2_256)?;
assert!(pk.hash_verify(&digest[..], &hash_sig, ctx, &pre_hash::SHA2_256));
let pk_bytes = pk.into_bytes();
let pk2 = <MlDsa44 as KeyGen>::PublicKey::try_from_bytes(&pk_bytes)?;
let sk_bytes = sk.into_zeroizing_bytes(); // Zeroizing<[u8; 2560]>
let sk2 = <MlDsa44 as KeyGen>::PrivateKey::try_from_bytes(&sk_bytes)?;
```

## Performance

Measured on 2026-12-21: Windows 11 26H2, Intel® Core™ i7-8700K CPU @ 3.70GHz, `cargo bench`
(see `benches/benchmark.rs`). Values are Criterion medians.

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| :-: | --: | --: | --: |
| Key generation | 117.4 µs | 201.8 µs | 300.0 µs |
| Signing | 393.1 µs | 618.3 µs | 723.6 µs |
| Verification | 85.3 µs | 137.8 µs | 233.9 µs |

<details>
<summary>Criterion intervals [low median high]</summary>

| Function | Time |
| :-: | :-: |
| `ml_dsa_44 keygen` | `[115.89 µs 117.43 µs 119.80 µs]` |
| `ml_dsa_65 keygen` | `[199.72 µs 201.80 µs 205.49 µs]` |
| `ml_dsa_87 keygen` | `[297.63 µs 300.03 µs 303.82 µs]` |
| `ml_dsa_44 sk sign` | `[387.96 µs 393.13 µs 398.51 µs]` |
| `ml_dsa_65 sk sign` | `[607.34 µs 618.28 µs 630.07 µs]` |
| `ml_dsa_87 sk sign` | `[713.29 µs 723.57 µs 733.90 µs]` |
| `ml_dsa_44 pk verify` | `[84.893 µs 85.252 µs 85.642 µs]` |
| `ml_dsa_65 pk verify` | `[137.37 µs 137.80 µs 138.30 µs]` |
| `ml_dsa_87 pk verify` | `[232.69 µs 233.89 µs 235.45 µs]` |

</details>

Relative to a same-day measurement of the pre-2.0.0 baseline (`b7ca0fb`) on the same machine,
signing is about 15-23% slower; key generation and verification are unchanged within run-to-run
variance. The cost comes from the upstream fips204 0.5.x hardening ported into 2.0.0: branch-free
masking with `black_box`, wrapping arithmetic on secret data, and wiping secret intermediates
(`rho_prime`, `h2`, rejection-sampling and mask buffers) through `Zeroizing`, `shake256_wiped` /
`scrub_hash_stack` and `sha3`'s `zeroize` feature.

## Relationship to upstream fips204

This crate was inspired by [fips204](https://github.com/integritychain/fips204), an outstanding
project by [Eric Schorn](<eschorn@integritychain.com>). Its low-level implementation tracks
upstream (currently 0.5.2), while this crate adds a different, object-oriented interface:
parameter-set-generic key types that implement the signing, verification and serialization
traits, with `MlDsa44` / `MlDsa65` / `MlDsa87` as entry points. Thanks to Eric Schorn.

## Relationship to RustCrypto ml-dsa

[RustCrypto's `ml-dsa`](https://github.com/RustCrypto/signatures/tree/master/ml-dsa) is a useful
reference for ML-DSA API conventions in the Rust ecosystem, but this crate does not aim to be a
drop-in replacement for it. `fips204_rs` keeps its own object-oriented API centered on
`PrivateKey<P>` and `PublicKey<P>`, exposes the FIPS 204 context string and the HashML-DSA
digest + OID interface directly, returns a typed `Error` enum, and keeps a `no_std` core with an
MSRV of Rust 1.85.

In particular, this crate does not implement the `signature` crate's `Signer` and `Verifier`
traits, does not use RustCrypto's `SigningKey` / `VerifyingKey` names or seed-only private-key
representation, and keeps internal signing hooks out of the stable API. If integration with the
RustCrypto `signature` ecosystem is needed, a future 2.x release can add an optional adapter
without changing the core API.

## Authors

- [John-Yu](https://github.com/John-Yu)

## License

Licensed under either of

- [MIT license](https://opensource.org/licenses/MIT)
- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)

at your option.

Copyright 2025 [John-Yu](https://github.com/John-Yu).

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.

[FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
