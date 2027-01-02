#![cfg_attr(not(test), no_std)]

//! ECDSA signature verification on `modmath`, over short-Weierstrass
//! curves: NIST P-256 ([`p256`]), secp256k1 ([`k256`]), and NIST
//! P-384 ([`p384`]).
//!
//! `no_std`, no-alloc, generic over the bigint backend: any type satisfying
//! [`FieldFor`] + [`ScalarBytes`] and at least as wide as the curve can carry
//! the arithmetic. This crate names no backend — the consumer brings one (a
//! 256-bit type for P-256 / secp256k1, 384-bit for P-384; narrower fails the
//! build). Verification is the core; constant-time signing lives in the
//! [`signing`] module (see its side-channel scope notes):
//!
//! ```
//! use krabiecdsa::p256::VerifyingKey;
//! use signature::hazmat::PrehashVerifier;
//! # type Backend = fixed_bigint::FixedUInt<u32, 8>; // dev-dependency backend for this doctest
//!
//! let pubkey = [4u8; 65]; // SEC1 uncompressed: 0x04 || X || Y
//! let digest = [0u8; 32]; // SHA-256 of the message
//! let sig = [1u8; 64]; // P1363 signature: r || s
//!
//! let key = VerifyingKey::<Backend>::from_sec1_bytes(pubkey);
//! // garbage inputs are rejected (a real pubkey/signature verifies `Ok`)
//! assert!(key.verify_prehash(&digest, &sig).is_err());
//! ```
//!
//! The verifiers take an unpacked `(r, s)` pair — DER decoding
//! belongs to the certificate layer. Verify operates on public data,
//! so it needs no constant-time arithmetic and is generic over the
//! modmath field backend — the `Nct` surface by default, or `Ct` to
//! share one carrier with a signer.

pub use modmath::{FieldFor, FieldOps};

// The `FieldFor`/`ScalarBytes`/`ConstantTimeInt` bounds, the `Ct` backend
// marker, and the `SchoolbookFieldRef` carrier live in these crates'
// vocabularies, so their versions are part of this crate's public contract.
// Re-exported so downstream code names exactly the copies krabiecdsa was
// built against instead of adding separately-versioned dependencies that may
// fail to unify. (`subtle`/`zeroize` are not re-exported — they appear only
// as supertraits satisfied by the backend's own blanket impls, never in a
// public signature, so a consumer that needs them depends on them directly.)
pub use const_num_traits;
pub use modmath;

#[cfg(feature = "krabi-crypto-hal")]
pub mod crypto_hal;

/// The byte-and-shift surface the personality-agnostic scalar helpers
/// (`from_be`, `to_be`, `hash_to_scalar`, `lt`, `bit`) need. Both the
/// Nct verify backend and the Ct signing backend
/// ([`signing::ConstantTimeInt`]) carry these, so the helpers are
/// written once against this subset and reused by both.
pub trait ScalarBytes:
    Clone
    + PartialEq
    + PartialOrd
    + const_num_traits::Zero
    + const_num_traits::One
    + const_num_traits::FromByteSlice
    + core::ops::Shr<usize, Output = Self>
    + core::ops::ShrAssign<usize>
    + core::ops::BitAnd<Output = Self>
{
}

impl<T> ScalarBytes for T where
    T: Clone
        + PartialEq
        + PartialOrd
        + const_num_traits::Zero
        + const_num_traits::One
        + const_num_traits::FromByteSlice
        + core::ops::Shr<usize, Output = Self>
        + core::ops::ShrAssign<usize>
        + core::ops::BitAnd<Output = Self>
{
}

/// Load big-endian bytes into `T`, failing closed.
///
/// `FromByteSlice::from_be_slice` zero-extends short input and rejects
/// empty or wider-than-`T` input. Every call site in this crate feeds
/// it at most `ELEM_BYTES ≤ size_of::<T>()` bytes (compile-time
/// guard in `verify_for_curve`) and never an empty slice (empty
/// digests are rejected at the input gate), so the `Err` branch is
/// structurally unreachable; mapping it to zero rather than
/// unwrapping avoids linking a panic path.
fn from_be<T: ScalarBytes>(bytes: &[u8]) -> T {
    T::from_be_slice(bytes).unwrap_or_else(|_| T::zero())
}

/// Short-Weierstrass curve `y² = x³ + ax + b` over a prime field.
///
/// All constants are big-endian and exactly `ELEM_BYTES` long —
/// `verify_for_curve` checks the lengths at compile time, so a
/// mis-sized constant in a downstream `Curve` impl fails the build
/// instead of verifying on a silently wrong curve.
///
/// # Implementor contract — the verifier assumes, and cannot check:
///
/// - `P` is an odd **prime** (field arithmetic, on-curve check).
/// - `N` is an odd **prime** — load-bearing: `s⁻¹ mod n` uses
///   Fermat's little theorem, so a composite `N` yields silently
///   wrong inverses, not an error.
/// - `(GX, GY)` lies on the curve and generates a group of order
///   exactly `N` with **cofactor 1** (no subgroup check is performed).
/// - `A` and `B` are already reduced mod `P`.
///
/// The curves shipped by this crate satisfy all of this; a downstream impl
/// (e.g. P-521) is asserting it.
pub trait Curve {
    /// Field-element / scalar width in bytes (e.g. 32 or 48).
    const ELEM_BYTES: usize;
    /// Field prime `p`.
    const P: &'static [u8];
    /// Curve coefficient `a` (reduced mod p, e.g. `p − 3`).
    const A: &'static [u8];
    /// Curve coefficient `b`.
    const B: &'static [u8];
    /// Group order `n` (prime; cofactor must be 1).
    const N: &'static [u8];
    /// Generator affine x.
    const GX: &'static [u8];
    /// Generator affine y.
    const GY: &'static [u8];
}

/// Decode a `2·N`-char lowercase-hex string into `N` big-endian
/// bytes. Const so the curve constants stay readable; panics at
/// compile time on malformed input.
const fn hx<const N: usize>(s: &str) -> [u8; N] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex digit in curve constant"),
        }
    }
    let s = s.as_bytes();
    assert!(s.len() == 2 * N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = nib(s[2 * i]) << 4 | nib(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// Stamp out a curve module: constants, marker type, `Curve` impl, and the
/// `VerifyingKey` / `RefVerifyingKey` types with their RustCrypto verifier
/// trait impls. The per-curve module/marker docs stay at the invocation site.
macro_rules! define_curve {
    (
        $(#[$mod_doc:meta])*
        pub mod $m:ident {
            $(#[$marker_doc:meta])*
            marker: $marker:ident,
            elem_bytes: $eb:expr,
            digest_bytes: $db:expr,
            p: $p:expr,
            a: $a:expr,
            b: $b:expr,
            n: $n:expr,
            gx: $gx:expr,
            gy: $gy:expr,
        }
    ) => {
        $(#[$mod_doc])*
        pub mod $m {
            use super::*;

            /// SEC1 uncompressed public key: `0x04 || X || Y`.
            pub const PUBKEY_BYTES: usize = 1 + 2 * $eb;

            const P_B: [u8; $eb] = hx($p);
            const A_B: [u8; $eb] = hx($a);
            const B_B: [u8; $eb] = hx($b);
            const N_B: [u8; $eb] = hx($n);
            const GX_B: [u8; $eb] = hx($gx);
            const GY_B: [u8; $eb] = hx($gy);

            $(#[$marker_doc])*
            pub enum $marker {}
            impl Curve for $marker {
                const ELEM_BYTES: usize = $eb;
                const P: &'static [u8] = &P_B;
                const A: &'static [u8] = &A_B;
                const B: &'static [u8] = &B_B;
                const N: &'static [u8] = &N_B;
                const GX: &'static [u8] = &GX_B;
                const GY: &'static [u8] = &GY_B;
            }

            /// SEC1-uncompressed verifying key, carrying the bigint backend
            /// as a type parameter. The primary verification interface: it
            /// implements the RustCrypto
            /// [`signature::hazmat::PrehashVerifier`] and
            /// [`signature::DigestVerifier`] traits.
            #[derive(Copy, Clone, PartialEq, Eq)]
            pub struct VerifyingKey<T: FieldFor + ScalarBytes> {
                sec1: [u8; PUBKEY_BYTES],
                // fn() -> T rather than T: the key names a backend,
                // it doesn't own one, so auto traits (Send/Sync) hold
                // unconditionally. Same marker convention as
                // modmath's Field personality parameter.
                _backend: core::marker::PhantomData<fn() -> T>,
            }

            impl<T: FieldFor + ScalarBytes> VerifyingKey<T> {
                /// Wrap SEC1 uncompressed bytes (`0x04 || X || Y`).
                /// No validation happens here — the point is checked
                /// on every verify, which returns `Err` for a key
                /// that is malformed or off-curve.
                pub const fn from_sec1_bytes(sec1: [u8; PUBKEY_BYTES]) -> Self {
                    Self {
                        sec1,
                        _backend: core::marker::PhantomData,
                    }
                }

                /// The wrapped SEC1 bytes.
                pub const fn as_sec1_bytes(&self) -> &[u8; PUBKEY_BYTES] {
                    &self.sec1
                }
            }

            /// `prehash` is the message digest (see
            /// `verify_for_curve` for the truncation rule);
            /// `signature` is IEEE P1363 `r || s`, fixed-width. Any
            /// other signature length is an error.
            impl<T: FieldFor + ScalarBytes, S: AsRef<[u8]>>
                signature::hazmat::PrehashVerifier<S> for VerifyingKey<T>
            {
                fn verify_prehash(
                    &self,
                    prehash: &[u8],
                    signature: &S,
                ) -> Result<(), signature::Error> {
                    let sig = signature.as_ref();
                    if sig.len() != 2 * $eb {
                        return Err(signature::Error::new());
                    }
                    let (r, s) = sig.split_at($eb);
                    if verify_for_curve::<$marker, T>(&self.sec1, prehash, r, s) {
                        Ok(())
                    } else {
                        Err(signature::Error::new())
                    }
                }
            }

            /// SEC1-uncompressed verifying key for a **heap / non-`Copy`**
            /// carrier — the [`RefVerifyingKey`] analog of [`VerifyingKey`],
            /// verifying through `verify_for_curve_ref` (the variable-time
            /// schoolbook field). Same RustCrypto
            /// [`signature::hazmat::PrehashVerifier`] surface, for a
            /// verify-only single-carrier build.
            #[derive(Clone, PartialEq, Eq)]
            pub struct RefVerifyingKey<T>
            where
                T: ScalarBytes,
                modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
            {
                sec1: [u8; PUBKEY_BYTES],
                _backend: core::marker::PhantomData<fn() -> T>,
            }

            impl<T> RefVerifyingKey<T>
            where
                T: ScalarBytes,
                modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
            {
                /// Wrap SEC1 uncompressed bytes (`0x04 || X || Y`).
                pub const fn from_sec1_bytes(sec1: [u8; PUBKEY_BYTES]) -> Self {
                    Self {
                        sec1,
                        _backend: core::marker::PhantomData,
                    }
                }

                /// The wrapped SEC1 bytes.
                pub const fn as_sec1_bytes(&self) -> &[u8; PUBKEY_BYTES] {
                    &self.sec1
                }
            }

            impl<T, S: AsRef<[u8]>> signature::hazmat::PrehashVerifier<S>
                for RefVerifyingKey<T>
            where
                T: ScalarBytes,
                modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
            {
                fn verify_prehash(
                    &self,
                    prehash: &[u8],
                    signature: &S,
                ) -> Result<(), signature::Error> {
                    let sig = signature.as_ref();
                    if sig.len() != 2 * $eb {
                        return Err(signature::Error::new());
                    }
                    let (r, s) = sig.split_at($eb);
                    if verify_for_curve_ref::<$marker, T>(&self.sec1, prehash, r, s) {
                        Ok(())
                    } else {
                        Err(signature::Error::new())
                    }
                }
            }

            /// Hash-and-verify for the heap / non-`Copy` verify carrier;
            /// the [`RefVerifyingKey`] mirror of [`VerifyingKey`]'s
            /// [`signature::DigestVerifier`].
            impl<T, D, S> signature::DigestVerifier<D, S> for RefVerifyingKey<T>
            where
                T: ScalarBytes,
                modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
                D: digest::Digest + digest::Update,
                S: AsRef<[u8]>,
            {
                fn verify_digest<F: Fn(&mut D) -> Result<(), signature::Error>>(
                    &self,
                    f: F,
                    signature: &S,
                ) -> Result<(), signature::Error> {
                    let mut digest = D::new();
                    f(&mut digest)?;
                    let hash = digest.finalize();
                    <Self as signature::hazmat::PrehashVerifier<S>>::verify_prehash(
                        self, &hash, signature,
                    )
                }
            }

            /// RustCrypto signer: `sign_prehash` returns the P1363
            /// `r || s` (fixed `2·ELEM_BYTES`), RFC 6979-deterministic.
            /// The whole deterministic sign — nonce derivation included —
            /// is constant-time up to RFC 6979's inherent rejection-loop
            /// count.
            impl<Tct, Tv, M> signature::hazmat::PrehashSigner<[u8; 2 * $eb]>
                for crate::signing::PrehashSigningKey<$marker, Tct, Tv, M>
            where
                Tct: crate::signing::ConstantTimeInt,
                Tv: FieldFor + ScalarBytes,
                M: digest::KeyInit + digest::Mac,
            {
                fn sign_prehash(
                    &self,
                    prehash: &[u8],
                ) -> Result<[u8; 2 * $eb], signature::Error> {
                    let mut sig = [0u8; 2 * $eb];
                    let (r, s) = sig.split_at_mut($eb);
                    if self.sign_prehashed(prehash, r, s) {
                        Ok(sig)
                    } else {
                        Err(signature::Error::new())
                    }
                }
            }

            /// [`signature::Keypair`]: the deterministic signer's
            /// associated verifying key (over the `Tv` verify backend).
            impl<Tct, Tv, M> signature::Keypair
                for crate::signing::PrehashSigningKey<$marker, Tct, Tv, M>
            where
                Tct: crate::signing::ConstantTimeInt,
                Tv: FieldFor + ScalarBytes,
                M: digest::KeyInit + digest::Mac,
            {
                type VerifyingKey = VerifyingKey<Tv>;
                fn verifying_key(&self) -> VerifyingKey<Tv> {
                    // Valid by construction (from_bytes rejects d ∉ [1, n-1]),
                    // so the SEC1 derivation cannot fail here.
                    let mut sec1 = [0u8; PUBKEY_BYTES];
                    let _ = self.verifying_key_sec1(&mut sec1);
                    VerifyingKey::from_sec1_bytes(sec1)
                }
            }

            /// [`signature::Keypair`]: the randomized signer's associated
            /// verifying key (over the `Tv` verify backend).
            impl<Tct, Tv, M> signature::Keypair
                for crate::signing::RandomizedSigningKey<$marker, Tct, Tv, M>
            where
                Tct: crate::signing::ConstantTimeInt,
                Tv: FieldFor + ScalarBytes,
                M: digest::KeyInit + digest::Mac,
            {
                type VerifyingKey = VerifyingKey<Tv>;
                fn verifying_key(&self) -> VerifyingKey<Tv> {
                    // Valid by construction (from_bytes derives and caches
                    // the public key, returning None on a degenerate scalar).
                    let mut sec1 = [0u8; PUBKEY_BYTES];
                    let _ = self.verifying_key_sec1(&mut sec1);
                    VerifyingKey::from_sec1_bytes(sec1)
                }
            }

            /// RustCrypto randomized signer: draws fresh entropy from
            /// `rng`, hedges the RFC 6979 nonce with it (§3.6), and runs a
            /// verify-after-sign fault check before returning the P1363
            /// `r || s`.
            impl<Tct, Tv, M> signature::hazmat::RandomizedPrehashSigner<[u8; 2 * $eb]>
                for crate::signing::RandomizedSigningKey<$marker, Tct, Tv, M>
            where
                Tct: crate::signing::ConstantTimeInt,
                Tv: FieldFor + ScalarBytes,
                M: digest::KeyInit + digest::Mac,
            {
                fn sign_prehash_with_rng<R: signature::rand_core::TryCryptoRng + ?Sized>(
                    &self,
                    rng: &mut R,
                    prehash: &[u8],
                ) -> Result<[u8; 2 * $eb], signature::Error> {
                    // 256 bits of hedge entropy for the RFC 6979 §3.6 nonce,
                    // one field element of coordinate-blinding λ, and a
                    // 64-bit scalar-blinding factor `r`. All wiped after use. A
                    // weak or all-zero hedge draw degrades to RFC 6979
                    // determinism, never to nonce reuse (key + digest still
                    // seed the DRBG); a weak λ or `r` only weakens the DPA
                    // blinding, never correctness. Fallible fills mapped to an
                    // error — the RNG must not panic.
                    let mut z = zeroize::Zeroizing::new([0u8; 32]);
                    let mut lambda = zeroize::Zeroizing::new([0u8; $eb]);
                    let mut sblind =
                        zeroize::Zeroizing::new([0u8; crate::signing::SCALAR_BLIND_BYTES]);
                    signature::rand_core::TryRng::try_fill_bytes(rng, &mut z[..])
                        .map_err(|_| signature::Error::new())?;
                    signature::rand_core::TryRng::try_fill_bytes(rng, &mut lambda[..])
                        .map_err(|_| signature::Error::new())?;
                    signature::rand_core::TryRng::try_fill_bytes(rng, &mut sblind[..])
                        .map_err(|_| signature::Error::new())?;
                    let mut sig = [0u8; 2 * $eb];
                    let (r, s) = sig.split_at_mut($eb);
                    if self.sign_prehashed_hedged(&z[..], &lambda[..], &sblind[..], prehash, r, s) {
                        Ok(sig)
                    } else {
                        Err(signature::Error::new())
                    }
                }
            }

            /// [`signature::DigestSigner`]: hash the message into `D`
            /// internally (the closure feeds it), then deterministically
            /// sign the digest. Needs `signature`'s `digest` feature, which
            /// `signing` enables.
            impl<Tct, Tv, M, D> signature::DigestSigner<D, [u8; 2 * $eb]>
                for crate::signing::PrehashSigningKey<$marker, Tct, Tv, M>
            where
                D: digest::Digest + digest::Update,
                Tct: crate::signing::ConstantTimeInt,
                Tv: FieldFor + ScalarBytes,
                M: digest::KeyInit + digest::Mac,
            {
                fn try_sign_digest<F: Fn(&mut D) -> Result<(), signature::Error>>(
                    &self,
                    f: F,
                ) -> Result<[u8; 2 * $eb], signature::Error> {
                    let mut digest = D::new();
                    f(&mut digest)?;
                    let hash = digest.finalize();
                    let mut sig = [0u8; 2 * $eb];
                    let (r, s) = sig.split_at_mut($eb);
                    if self.sign_prehashed(&hash, r, s) {
                        Ok(sig)
                    } else {
                        Err(signature::Error::new())
                    }
                }
            }

            /// [`signature::RandomizedDigestSigner`]: the hedged analogue —
            /// hash into `D`, then hedged-sign the digest with entropy from
            /// `rng`.
            impl<Tct, Tv, M, D> signature::RandomizedDigestSigner<D, [u8; 2 * $eb]>
                for crate::signing::RandomizedSigningKey<$marker, Tct, Tv, M>
            where
                D: digest::Digest + digest::Update,
                Tct: crate::signing::ConstantTimeInt,
                Tv: FieldFor + ScalarBytes,
                M: digest::KeyInit + digest::Mac,
            {
                fn try_sign_digest_with_rng<
                    R: signature::rand_core::TryCryptoRng + ?Sized,
                    F: Fn(&mut D) -> Result<(), signature::Error>,
                >(
                    &self,
                    rng: &mut R,
                    f: F,
                ) -> Result<[u8; 2 * $eb], signature::Error> {
                    let mut digest = D::new();
                    f(&mut digest)?;
                    let hash = digest.finalize();
                    <Self as signature::hazmat::RandomizedPrehashSigner<[u8; 2 * $eb]>>::sign_prehash_with_rng(
                        self, rng, &hash,
                    )
                }
            }

            /// [`signature::DigestVerifier`]: hash the message into `D`
            /// internally, then verify the P1363 `signature` over the
            /// digest. Rides the `digest` feature enabled by
            /// `signing`.
            impl<T, D, S> signature::DigestVerifier<D, S> for VerifyingKey<T>
            where
                T: FieldFor + ScalarBytes,
                D: digest::Digest + digest::Update,
                S: AsRef<[u8]>,
            {
                fn verify_digest<F: Fn(&mut D) -> Result<(), signature::Error>>(
                    &self,
                    f: F,
                    signature: &S,
                ) -> Result<(), signature::Error> {
                    let mut digest = D::new();
                    f(&mut digest)?;
                    let hash = digest.finalize();
                    <Self as signature::hazmat::PrehashVerifier<S>>::verify_prehash(
                        self, &hash, signature,
                    )
                }
            }
        }
    };
}

define_curve! {
    /// NIST P-256 / secp256r1 (TLS `ecdsa_secp256r1_sha256`, X.509
    /// `ecdsa-with-SHA256`).
    pub mod p256 {
        /// Curve marker for `verify_for_curve`.
        marker: P256,
        elem_bytes: 32,
        digest_bytes: 32,
        p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        a: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
        b: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        gx: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        gy: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    }
}

define_curve! {
    /// secp256k1 (Bitcoin/Ethereum's curve; `a = 0`).
    pub mod k256 {
        /// Curve marker for `verify_for_curve`.
        marker: K256,
        elem_bytes: 32,
        digest_bytes: 32,
        p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        a: "0000000000000000000000000000000000000000000000000000000000000000",
        b: "0000000000000000000000000000000000000000000000000000000000000007",
        n: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        gx: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        gy: "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    }
}

define_curve! {
    /// NIST P-384 / secp384r1 (TLS `ecdsa_secp384r1_sha384`, X.509
    /// `ecdsa-with-SHA384`).
    pub mod p384 {
        /// Curve marker for `verify_for_curve`.
        marker: P384,
        elem_bytes: 48,
        digest_bytes: 48,
        p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        a: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
        b: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        n: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        gx: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        gy: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    }
}

/// Jacobian projective point over the field `F`. The identity is
/// encoded as `Z == 0` (X, Y then carry no information).
// Manual `Clone` (not derived): the derive would demand `F: Clone` on
// the field type, but only the residues are cloned and they carry the
// `Clone` bound via the `Residue` GAT.
struct Point<'f, F: FieldOps + 'f> {
    x: F::Residue<'f>,
    y: F::Residue<'f>,
    z: F::Residue<'f>,
}

impl<'f, F: FieldOps + 'f> Clone for Point<'f, F> {
    fn clone(&self) -> Self {
        Point {
            x: self.x.clone(),
            y: self.y.clone(),
            z: self.z.clone(),
        }
    }
}

fn infinity<F: FieldOps>(f: &F) -> Point<'_, F> {
    Point {
        x: f.one(),
        y: f.one(),
        z: f.zero(),
    }
}

fn is_infinity<'f, F: FieldOps>(f: &'f F, pt: &Point<'f, F>) -> bool {
    pt.z == f.zero()
}

/// Strict `a < b` that fails closed: an incomparable pair (a broken
/// `PartialOrd` on a third-party backend) reads as "not less", so
/// every range check that gates on this rejects rather than accepts.
fn lt<T: ScalarBytes>(a: &T, b: &T) -> bool {
    matches!(a.partial_cmp(b), Some(core::cmp::Ordering::Less))
}

/// `y² == x³ + ax + b`, for an affine point (`z` assumed 1).
fn is_on_curve<'f, F: FieldOps>(
    f: &'f F,
    pt: &Point<'f, F>,
    a: &F::Residue<'f>,
    b: &F::Residue<'f>,
) -> bool {
    let y2 = f.mul(&pt.y, &pt.y);
    let x2 = f.mul(&pt.x, &pt.x);
    let x3 = f.mul(&x2, &pt.x);
    let ax = f.mul(a, &pt.x);
    let rhs = f.add(&f.add(&x3, &ax), b);
    y2 == rhs
}

/// Jacobian doubling for public points. When Y is zero the result
/// has Z = 2YZ = 0, the identity.
fn double<'f, F: FieldOps>(f: &'f F, a: &F::Residue<'f>, pt: &Point<'f, F>) -> Point<'f, F> {
    double_inner(f, a, pt, is_minus_three(f, a))
}

fn is_minus_three<'f, F: FieldOps>(f: &'f F, a: &F::Residue<'f>) -> bool {
    let one = f.one();
    let three = f.add(&one, &f.add(&one, &one));
    *a == f.sub(&f.zero(), &three)
}

fn double_inner<'f, F: FieldOps>(
    f: &'f F,
    a: &F::Residue<'f>,
    pt: &Point<'f, F>,
    minus_three: bool,
) -> Point<'f, F> {
    if is_infinity(f, pt) {
        return infinity(f);
    }
    let yy = f.mul(&pt.y, &pt.y);
    let yyyy = f.mul(&yy, &yy);
    let zz = f.mul(&pt.z, &pt.z);

    // S = 4X·Y². Squaring and multiplication cost the same here.
    let t = f.mul(&pt.x, &yy);
    let two = f.add(&t, &t);
    let s = f.add(&two, &two);

    // M = 3X² + aZ⁴ factors as 3(X − Z²)(X + Z²) when a = −3.
    let m = if minus_three {
        let t = f.mul(&f.sub(&pt.x, &zz), &f.add(&pt.x, &zz));
        f.add(&f.add(&t, &t), &t)
    } else {
        let xx = f.mul(&pt.x, &pt.x);
        let xx3 = f.add(&f.add(&xx, &xx), &xx);
        f.add(&xx3, &f.mul(a, &f.mul(&zz, &zz)))
    };

    // X3 = M² − 2S
    let x3 = f.sub(&f.sub(&f.mul(&m, &m), &s), &s);

    // Y3 = M·(S − X3) − 8·YYYY
    let yyyy8 = {
        let y2_ = f.add(&yyyy, &yyyy);
        let y4 = f.add(&y2_, &y2_);
        f.add(&y4, &y4)
    };
    let y3 = f.sub(&f.mul(&m, &f.sub(&s, &x3)), &yyyy8);

    let yz = f.mul(&pt.y, &pt.z);
    let z3 = f.add(&yz, &yz);

    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Jacobian addition for public points. Handle the identity, equal
/// points and opposite points before applying the general formula.
fn add<'f, F: FieldOps>(
    f: &'f F,
    curve_a: &F::Residue<'f>,
    a: &Point<'f, F>,
    b: &Point<'f, F>,
) -> Point<'f, F> {
    if is_infinity(f, a) {
        return b.clone();
    }
    if is_infinity(f, b) {
        return a.clone();
    }
    let z1z1 = f.mul(&a.z, &a.z);
    // Both G and Q enter the joint multiplication with Z = 1.
    let (u1, s1, zz) = if b.z == f.one() {
        (a.x.clone(), a.y.clone(), a.z.clone())
    } else {
        let z2z2 = f.mul(&b.z, &b.z);
        (
            f.mul(&a.x, &z2z2),
            f.mul(&f.mul(&a.y, &b.z), &z2z2),
            f.mul(&a.z, &b.z),
        )
    };
    let u2 = f.mul(&b.x, &z1z1);
    let s2 = f.mul(&f.mul(&b.y, &a.z), &z1z1);
    let h = f.sub(&u2, &u1);
    let sd = f.sub(&s2, &s1);
    if h == f.zero() {
        return if sd == f.zero() {
            double(f, curve_a, a)
        } else {
            infinity(f)
        };
    }
    // Use H and S₂ − S₁ directly, with Z₃ = Z₁Z₂H.
    let i = f.mul(&h, &h);
    let j = f.mul(&h, &i);
    let v = f.mul(&u1, &i);
    let x3 = f.sub(&f.sub(&f.mul(&sd, &sd), &j), &f.add(&v, &v));
    let y3 = f.sub(&f.mul(&sd, &f.sub(&v, &x3)), &f.mul(&s1, &j));
    let z3 = f.mul(&zz, &h);

    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn bit<T: ScalarBytes>(v: &T, i: usize) -> bool {
    // `v.clone() >> i` rather than `*v >> i`: the shift is by-value but
    // must not move out of the `&T` borrow (a heap carrier isn't `Copy`).
    (v.clone() >> i) & T::one() != T::zero()
}

/// `u1·G + u2·Q` via Shamir's trick: one shared double-and-add pass
/// with a precomputed `G + Q`. Variable-time — both scalars are
/// public on the verify path. Both scalars are `< n < 2^bits`, so
/// `bits` iterations cover them regardless of the backend's width.
fn double_scalar_mul<'f, F: FieldOps>(
    f: &'f F,
    curve_a: &F::Residue<'f>,
    bits: usize,
    u1: &F::Backend,
    g: &Point<'f, F>,
    u2: &F::Backend,
    q: &Point<'f, F>,
) -> Point<'f, F>
where
    F::Backend: ScalarBytes,
{
    // The curve coefficient is fixed across the entire scalar walk.
    let minus_three = is_minus_three(f, curve_a);
    let gq = add(f, curve_a, g, q);
    let mut acc = infinity(f);
    for i in (0..bits).rev() {
        acc = double_inner(f, curve_a, &acc, minus_three);
        match (bit(u1, i), bit(u2, i)) {
            (true, true) => acc = add(f, curve_a, &acc, &gq),
            (true, false) => acc = add(f, curve_a, &acc, g),
            (false, true) => acc = add(f, curve_a, &acc, q),
            (false, false) => {}
        }
    }
    acc
}

/// Affine x-coordinate `X/Z²`, or `None` for the identity.
fn to_affine_x<'f, F: FieldOps>(f: &'f F, pt: &Point<'f, F>) -> Option<F::Backend> {
    let zinv = f.inv(&pt.z)?;
    let zinv2 = f.mul(&zinv, &zinv);
    Some(f.into_raw(&f.mul(&pt.x, &zinv2)))
}

/// Number of significant bits in a big-endian byte string.
fn bitlen_be(bytes: &[u8]) -> usize {
    let mut i = 0;
    while i < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    if i == bytes.len() {
        return 0;
    }
    (bytes.len() - i) * 8 - bytes[i].leading_zeros() as usize
}

/// The ECDSA hash-to-scalar rule (FIPS 186-4 §6.4 / SEC1 §4.1.4):
/// `e` is the integer formed by the **leftmost `min(bitlen(digest),
/// n_bits)` bits** of the digest. A digest no longer than `n` is used
/// whole (zero-extending on the left); a longer one is truncated to
/// its leading `n_bits` bits — whole bytes first, then a right shift
/// for the sub-byte remainder when `n_bits` is not a multiple of 8
/// (all shipped curves are byte-aligned, so their shift is 0, but the
/// rule is encoded in full for downstream `Curve` impls).
fn hash_to_scalar<T: ScalarBytes>(digest: &[u8], n_bits: usize) -> T {
    // len <= n_bits/8 is the overflow-free spelling of len*8 <= n_bits
    // (equivalent for integers): a pathological digest length must not
    // wrap the multiplication on 32-bit targets.
    if digest.len() <= n_bits / 8 {
        return from_be::<T>(digest);
    }
    let nb = n_bits.div_ceil(8);
    let mut e = from_be::<T>(&digest[..nb]);
    let excess = nb * 8 - n_bits;
    if excess > 0 {
        e >>= excess;
    }
    e
}

/// Verify an ECDSA signature over curve `C` with backend `T`.
///
/// `pubkey` is SEC1 uncompressed (`0x04 || X || Y`); `r` and `s` are
/// the unpacked big-endian signature halves, `C::ELEM_BYTES` each
/// (DER decoding is the caller's job). `digest` is the message hash
/// — pass the hash, never the raw message. An empty digest is
/// rejected; any non-empty length is accepted, mapped to a scalar by
/// the standard ECDSA rule
/// (FIPS 186-4 §6.4 / SEC1 §4.1.4): the leftmost
/// `min(bitlen(digest), bitlen(n))` bits, so a digest longer than
/// `n` is truncated and a shorter one zero-extends on the left.
/// Returns `false` on any malformed
/// input — wrong lengths or point prefix, coordinates ≥ p, off-curve
/// point, `r`/`s` outside `[1, n−1]` — and never panics.
///
/// A backend narrower than `C::ELEM_BYTES` or a `Curve` impl whose
/// constants are not `ELEM_BYTES` long is rejected at compile time
/// (post-monomorphization error).
///
/// High-`s` signatures are accepted: `(r, n−s)` verifying alongside
/// `(r, s)` is inherent ECDSA malleability and TLS does not require
/// low-`s`.
#[must_use]
/// `test-vectors` only: public under the `test-vectors` feature (raw
/// byte-slice verify, for the known-answer / robustness suites). Production
/// verifies through the per-curve `VerifyingKey` + the RustCrypto
/// `PrehashVerifier` / `DigestVerifier` traits.
#[cfg(feature = "test-vectors")]
pub fn verify_for_curve<C: Curve, T: FieldFor + ScalarBytes>(
    pubkey: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> bool {
    verify_for_curve_impl::<C, T>(pubkey, digest, r, s)
}

/// Internal raw-slice verify — the always-compiled implementation the
/// `VerifyingKey` `PrehashVerifier` impls delegate to; public only under
/// `test-vectors` (above).
#[cfg(not(feature = "test-vectors"))]
pub(crate) fn verify_for_curve<C: Curve, T: FieldFor + ScalarBytes>(
    pubkey: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> bool {
    verify_for_curve_impl::<C, T>(pubkey, digest, r, s)
}

fn verify_for_curve_impl<C: Curve, T: FieldFor + ScalarBytes>(
    pubkey: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> bool {
    const {
        assert!(
            core::mem::size_of::<T>() >= C::ELEM_BYTES,
            "backend type narrower than the curve's field element"
        );
    }
    // Both moduli are odd curve constants; `None` is unreachable but
    // maps to a clean reject rather than a panic path.
    let (Some(fp), Some(fn_)) = (T::field(from_be::<T>(C::P)), T::field(from_be::<T>(C::N))) else {
        return false;
    };
    verify_inner::<C, T::Field>(&fp, &fn_, pubkey, digest, r, s)
}

/// Like `verify_for_curve`, for a **heap / `Clone` (non-`Copy`)**
/// carrier — a verify-only path over modmath's variable-time schoolbook
/// field ([`modmath::SchoolbookFieldRef`]) instead of the `Copy`-gated
/// Montgomery field. Verify is public data, so the variable-time field
/// is a correctness-equivalent footprint/allocation trade. The carrier
/// physically cannot reach any constant-time (sign) path — it isn't
/// `Copy`, so it can never be a [`signing::ConstantTimeInt`].
/// `test-vectors` only: the heap/`Ref`-carrier analogue of
/// `verify_for_curve`, public only under the `test-vectors` feature.
/// Production uses the per-curve `RefVerifyingKey` + the RustCrypto verifier
/// traits.
#[cfg(feature = "test-vectors")]
#[must_use]
pub fn verify_for_curve_ref<C: Curve, T>(pubkey: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool
where
    T: ScalarBytes,
    modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
{
    verify_for_curve_ref_impl::<C, T>(pubkey, digest, r, s)
}

#[cfg(not(feature = "test-vectors"))]
pub(crate) fn verify_for_curve_ref<C: Curve, T>(
    pubkey: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> bool
where
    T: ScalarBytes,
    modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
{
    verify_for_curve_ref_impl::<C, T>(pubkey, digest, r, s)
}

fn verify_for_curve_ref_impl<C: Curve, T>(pubkey: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool
where
    T: ScalarBytes,
    modmath::SchoolbookFieldRef<T>: FieldOps<Backend = T>,
{
    let (Some(fp), Some(fn_)) = (
        modmath::SchoolbookFieldRef::new(from_be::<T>(C::P)),
        modmath::SchoolbookFieldRef::new(from_be::<T>(C::N)),
    ) else {
        return false;
    };
    verify_inner::<C, modmath::SchoolbookFieldRef<T>>(&fp, &fn_, pubkey, digest, r, s)
}

/// Shared verify core over a caller-built field pair (`fp` mod p, `fn_`
/// mod n), generic over any [`FieldOps`]. The two public entries differ
/// only in how they build the field: `verify_for_curve` via the
/// `Copy` Montgomery [`FieldFor`] selector, `verify_for_curve_ref` via
/// the `Clone` schoolbook field.
fn verify_inner<C: Curve, F: FieldOps>(
    fp: &F,
    fn_: &F,
    pubkey: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> bool
where
    F::Backend: ScalarBytes,
{
    const {
        assert!(
            C::P.len() == C::ELEM_BYTES
                && C::A.len() == C::ELEM_BYTES
                && C::B.len() == C::ELEM_BYTES
                && C::N.len() == C::ELEM_BYTES
                && C::GX.len() == C::ELEM_BYTES
                && C::GY.len() == C::ELEM_BYTES,
            "Curve constants must all be exactly ELEM_BYTES long"
        );
    }
    let eb = C::ELEM_BYTES;
    if pubkey.len() != 1 + 2 * eb || pubkey[0] != 0x04 || r.len() != eb || s.len() != eb {
        return false;
    }
    // An empty digest is always API misuse (the argument is a hash);
    // reject it outright rather than letting it map to e = 0.
    if digest.is_empty() {
        return false;
    }
    let p = fp.modulus();
    let n = fn_.modulus();
    let zero = <F::Backend as const_num_traits::Zero>::zero();

    let qx = from_be::<F::Backend>(&pubkey[1..1 + eb]);
    let qy = from_be::<F::Backend>(&pubkey[1 + eb..1 + 2 * eb]);
    if !(lt(&qx, p) && lt(&qy, p)) {
        return false;
    }

    let r_int = from_be::<F::Backend>(r);
    let s_int = from_be::<F::Backend>(s);
    if r_int == zero || !lt(&r_int, n) || s_int == zero || !lt(&s_int, n) {
        return false;
    }

    let a_res = fp.reduce(&from_be::<F::Backend>(C::A));
    let b_res = fp.reduce(&from_be::<F::Backend>(C::B));
    let q = Point {
        x: fp.reduce(&qx),
        y: fp.reduce(&qy),
        z: fp.one(),
    };
    // SEC1-uncompressed can't encode the identity, so on-curve is the
    // whole point-validation story (cofactor 1: no subgroup check).
    if !is_on_curve(fp, &q, &a_res, &b_res) {
        return false;
    }

    let e = fn_.reduce(&hash_to_scalar(digest, bitlen_be(C::N)));
    let s_res = fn_.reduce(&s_int);
    let Some(s_inv) = fn_.inv(&s_res) else {
        return false;
    };
    let r_res = fn_.reduce(&r_int);
    let u1 = fn_.into_raw(&fn_.mul(&e, &s_inv));
    let u2 = fn_.into_raw(&fn_.mul(&r_res, &s_inv));

    let g = Point {
        x: fp.reduce(&from_be::<F::Backend>(C::GX)),
        y: fp.reduce(&from_be::<F::Backend>(C::GY)),
        z: fp.one(),
    };
    let rp = double_scalar_mul(fp, &a_res, eb * 8, &u1, &g, &u2, &q);

    // R == identity → reject; otherwise r ≟ R.x mod n (reduce()
    // lands both sides in canonical mod-n form).
    let Some(x_affine) = to_affine_x(fp, &rp) else {
        return false;
    };
    fn_.reduce(&x_affine) == r_res
}

/// Constant-time ECDSA signing. Every signer runs the secret operations on
/// the constant-time (`Ct`) modmath surface — RCB
/// complete formulas, a branch-free double-and-add-always ladder, and a
/// Fermat inverse — via [`signing::PrehashSigningKey`] and the hedged
/// [`signing::RandomizedSigningKey`]. The deterministic paths are
/// constant-time up to RFC 6979's inherent rejection-loop count, validated
/// against the RFC/CAVP vectors, cross-checked with openssl, and attested by
/// the repository's ct-verify harness (ctgrind taint + asm-ladder audit).
///
/// # Side-channel scope
///
/// The constant-time guarantee is **timing only**. It does NOT cover:
///
/// - **Power / EM side channels (DPA/CPA).** [`signing::RandomizedSigningKey`]
///   applies both standard blinding countermeasures per signature:
///   **projective-coordinate randomization** (a random λ scales the base point
///   `(X:Y:Z) → (λX:λY:λZ)`) and **scalar blinding** (the nonce is multiplied
///   as `k + r·n` for a 64-bit random `r`, `n·G = O` so the signature is
///   unchanged). Together they make every scalar-multiply trace run on
///   different field values *and* a different scalar, defeating trace
///   averaging (DPA/CPA). It also hedges the nonce (RFC 6979 §3.6) and
///   fault-checks the output. Two caveats: **(1)** the deterministic
///   [`signing::PrehashSigningKey`] path has no RNG and is therefore
///   *unblinded* — power/EM-exposed deployments should use the randomized
///   signer; **(2)** the blinding's effectiveness has not yet been validated
///   on hardware (power-trace TVLA is the remaining follow-up), so treat the
///   DPA resistance as designed-in but not-yet-measured.
/// - **Comprehensive fault attacks.** Only the randomized path re-verifies
///   its own output.
pub mod signing {
    use super::*;
    use zeroize::{Zeroize, Zeroizing};

    /// Branch-free big-endian serialization for a **secret** scalar on the
    /// Ct backend. A naive per-bit serializer's `if` would leak the value's
    /// bits in variable time; here the bit selects via `subtle`'s
    /// branch-free `conditional_select` instead. Used for the secret nonce
    /// and the signature scalars so the constant-time sign never serializes
    /// a secret through a data-dependent branch.
    #[inline(never)]
    fn to_be_ct<T: ConstantTimeInt>(v: &T, out: &mut [u8]) {
        use subtle::ConditionallySelectable;
        let mut acc = *v;
        for slot in out.iter_mut().rev() {
            let mut b = 0u8;
            for j in 0..8 {
                // The mask is public. Only the bit selection depends on the
                // scalar, so we can shift the full carrier once per byte.
                let mask = 1u8 << j;
                let set = !(acc & from_be::<T>(&[mask])).ct_is_zero();
                b |= u8::conditional_select(&0u8, &mask, set);
            }
            acc >>= 8;
            *slot = b;
        }
    }

    // RFC 6979 §3.2 HMAC-DRBG. `MAX_HLEN` covers SHA-512 output;
    // `MAX_QLEN_BYTES` covers the widest curve order this crate would
    // carry (P-521 = 66 bytes). Fixed stack buffers keep it no-alloc;
    // the generic HMAC output length is read at runtime and bounded
    // against MAX_HLEN.
    const MAX_HLEN: usize = 64;
    const MAX_QLEN_BYTES: usize = 66;

    /// Copy `src` into the front of `dst`, panic-free; `None` if `dst` is
    /// too short. A byte loop, not `copy_from_slice`: the latter's
    /// `self.len() == src.len()` assert isn't reliably elided when `dst`
    /// is sliced on a runtime `hlen`, leaving a reachable `len_mismatch`
    /// panic in the DRBG. `zip` needs no such proof.
    fn copy_prefix(dst: &mut [u8], src: &[u8]) -> Option<()> {
        let d = dst.get_mut(..src.len())?;
        for (di, si) in d.iter_mut().zip(src.iter()) {
            *di = *si;
        }
        Some(())
    }

    /// `HMAC_key(parts…)` into `out`, returning the tag length. `key`
    /// and `out` must not alias (the K-update steps copy K aside).
    fn hmac_into<M: digest::KeyInit + digest::Mac>(
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Option<usize> {
        let mut mac = <M as digest::KeyInit>::new_from_slice(key).ok()?;
        for p in parts {
            mac.update(p);
        }
        let tag = mac.finalize().into_bytes();
        copy_prefix(out, &tag)?;
        Some(tag.len())
    }

    /// RFC 6979 §3.2 deterministic nonce: the HMAC-DRBG seeded by the
    /// private key octets and `bits2octets(H(m))`, yielding the first
    /// candidate in `[1, n−1]`. `M` is the HMAC (e.g. `Hmac<Sha256>`);
    /// its hash MUST match the one that produced `digest`.
    ///
    /// Constant-time-ness follows the caller's `in_range` predicate; the
    /// only secret-dependent branch is the rejection-loop count, RFC
    /// 6979's inherent signal.
    // Distinct symbol so the ct-verify taint gate can scope the
    // rejection-loop-count declassification to this frame — see `add_rcb`.
    #[inline(never)]
    fn rfc6979_nonce<C: Curve, T: ScalarBytes, M: digest::KeyInit + digest::Mac>(
        x_octets: &[u8],
        h1_octets: &[u8],
        // RFC 6979 §3.6 additional data, appended to the two DRBG seeding
        // HMACs. Empty for the pure-deterministic derivation (yields the
        // RFC's `k` byte-for-byte); the hedged signer passes fresh entropy
        // here so repeated signatures over one message differ. Public, not
        // secret — the DRBG stays data-oblivious either way.
        added: &[u8],
        n: &T,
        qlen: usize,
        // Candidate acceptance test `1 <= cand < n`, supplied by the
        // caller so one HMAC-DRBG loop serves both derivations without
        // drift — the Nct caller passes a `<`-based test, the Ct caller a
        // `ct_lt`/`ct_is_zero` one it keeps constant-time.
        in_range: impl Fn(&T, &T) -> bool,
    ) -> Option<T> {
        let hlen = <M as digest::OutputSizeUser>::output_size();
        if hlen > MAX_HLEN {
            return None;
        }
        let eb = C::ELEM_BYTES;
        // Secret DRBG state — wiped on every return (incl. `?`) via
        // Zeroizing's Drop.
        let mut v = Zeroizing::new([0x01u8; MAX_HLEN]);
        let mut k = Zeroizing::new([0x00u8; MAX_HLEN]);
        // Scratch so no HMAC output aliases its own input: the K-update
        // key is copied here, and V-updates land here before copy-back
        // (input and output V would otherwise be the same buffer).
        let mut scratch = Zeroizing::new([0u8; MAX_HLEN]);

        // V = HMAC_K(V) via scratch. Fallible slicing keeps the whole
        // DRBG panic-free (see `copy_prefix`).
        let update_v = |k: &[u8], v: &mut [u8], scratch: &mut [u8]| -> Option<()> {
            hmac_into::<M>(k, &[v.get(..hlen)?], scratch)?;
            copy_prefix(v, scratch.get(..hlen)?)
        };

        // K = HMAC_K(V || 0x00 || x || h1 || added); V = HMAC_K(V)
        copy_prefix(&mut scratch[..], k.get(..hlen)?)?;
        hmac_into::<M>(
            scratch.get(..hlen)?,
            &[v.get(..hlen)?, &[0x00], x_octets, h1_octets, added],
            &mut k[..],
        )?;
        update_v(k.get(..hlen)?, &mut v[..], &mut scratch[..])?;
        // K = HMAC_K(V || 0x01 || x || h1 || added); V = HMAC_K(V)
        copy_prefix(&mut scratch[..], k.get(..hlen)?)?;
        hmac_into::<M>(
            scratch.get(..hlen)?,
            &[v.get(..hlen)?, &[0x01], x_octets, h1_octets, added],
            &mut k[..],
        )?;
        update_v(k.get(..hlen)?, &mut v[..], &mut scratch[..])?;

        loop {
            // T = leftmost qlen bits, accumulated hlen bytes at a time.
            let mut t = Zeroizing::new([0u8; MAX_QLEN_BYTES]);
            let mut tlen = 0usize;
            while tlen < eb {
                update_v(k.get(..hlen)?, &mut v[..], &mut scratch[..])?;
                let take = core::cmp::min(hlen, eb - tlen);
                copy_prefix(t.get_mut(tlen..)?, v.get(..take)?)?;
                tlen += take;
            }
            let cand = hash_to_scalar::<T>(t.get(..eb)?, qlen);
            if in_range(&cand, n) {
                return Some(cand);
            }
            // Candidate out of range (astronomically rare): reseed.
            copy_prefix(&mut scratch[..], k.get(..hlen)?)?;
            hmac_into::<M>(scratch.get(..hlen)?, &[v.get(..hlen)?, &[0x00]], &mut k[..])?;
            update_v(k.get(..hlen)?, &mut v[..], &mut scratch[..])?;
        }
    }

    /// **Constant-time** RFC 6979 nonce derivation, written big-endian to
    /// `out_k`. Reproduces the RFC's deterministic `k` byte-for-byte
    /// (validated against the RFC vectors), but the secret-dependent
    /// candidate range check runs on `subtle`'s constant-time
    /// comparisons instead of the vartime `<`. The HMAC-DRBG is
    /// data-oblivious to begin with (SHA-2/HMAC branch on neither key
    /// nor message), so this closes the derivation's timing gap up to
    /// the RFC's inherent rejection-loop count (reject probability
    /// ~2⁻³², i.e. effectively always one iteration).
    ///
    /// **`test-vectors` only.** Exposing the derived nonce is a
    /// known-answer-test aid, not a production operation (a signer never
    /// needs the raw `k`); gated behind the `test-vectors` feature.
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn derive_nonce_rfc6979_ct<
        C: Curve,
        Tct: ConstantTimeInt,
        M: digest::KeyInit + digest::Mac,
    >(
        private_key: &[u8],
        digest: &[u8],
        out_k: &mut [u8],
    ) -> bool {
        derive_nonce_rfc6979_ct_added::<C, Tct, M>(private_key, digest, &[], out_k)
    }

    /// Constant-time RFC 6979 nonce derivation with RFC 6979 §3.6 additional
    /// data `added` mixed into the DRBG seed, so the derived `k` varies per
    /// call while the derivation stays constant-time. With `added` empty
    /// this reproduces the plain RFC 6979 `k` byte-for-byte. The always-
    /// compiled core behind the hedged sign and the `test-vectors`
    /// nonce-derivation entrypoint.
    fn derive_nonce_rfc6979_ct_added<
        C: Curve,
        Tct: ConstantTimeInt,
        M: digest::KeyInit + digest::Mac,
    >(
        private_key: &[u8],
        digest: &[u8],
        added: &[u8],
        out_k: &mut [u8],
    ) -> bool {
        const {
            assert!(
                C::ELEM_BYTES <= MAX_QLEN_BYTES,
                "Curve's ELEM_BYTES exceeds MAX_QLEN_BYTES"
            );
        }
        let eb = C::ELEM_BYTES;
        if private_key.len() != eb || out_k.len() != eb || digest.is_empty() {
            return false;
        }
        let n = from_be::<Tct>(C::N);
        let d = from_be::<Tct>(private_key);
        // d is secret — its validity folds into the returned `Choice`
        // rather than an early branch, so this frame stays branch-free
        // (nothing suppressed). The derivation below runs regardless; on
        // an invalid `d` the caller sees `false` and ignores `out_k`.
        let d_valid = !d.ct_is_zero() & d.ct_lt(&n);
        // `n` is `Copy` (ConstantTimeInt: Copy), so building the field
        // leaves the local `n` live for the range predicate below.
        let Some(fn_) = FieldCt::new(n) else {
            return false;
        };
        let qlen = bitlen_be(C::N);

        // h1 = bits2octets(digest) = int2octets(bits2int(digest) mod n).
        // The digest is public, so this reduction carries no secret; it
        // runs on the Ct field only for uniformity with the sign path.
        let mut h1 = Zeroizing::new([0u8; MAX_QLEN_BYTES]);
        let e = fn_.into_raw(&fn_.reduce(&hash_to_scalar::<Tct>(digest, qlen)));
        let Some(h1_slot) = h1.get_mut(..eb) else {
            return false;
        };
        to_be_ct::<Tct>(&e, h1_slot);
        let Some(h1_octets) = h1.get(..eb) else {
            return false;
        };

        let Some(mut k) =
            rfc6979_nonce::<C, Tct, M>(private_key, h1_octets, added, &n, qlen, |cand, n| {
                bool::from(!cand.ct_is_zero() & cand.ct_lt(n))
            })
        else {
            return false;
        };
        to_be_ct::<Tct>(&k, out_k);
        k.zeroize();
        bool::from(d_valid)
    }

    // ===================================================================
    // Constant-time signing (RCB complete formulas on the Ct surface)
    // ===================================================================

    use const_num_traits::CtIsZero;
    use modmath::{FieldCt, ResidueCt};

    /// Constant-time bigint backend for signing: the Ct-personality
    /// analog of the verify backend's [`FieldFor`] + [`ScalarBytes`]
    /// bundle. Blanket-implemented for every conforming type; in practice
    /// `fixed_bigint::FixedUInt<_, _, Ct>`.
    /// The Nct verify backend does **not** qualify — the personalities
    /// are distinct types by design, so secret signing arithmetic runs
    /// on this `Ct` backend, separate from the `Nct` one.
    ///
    /// The bounds are what `modmath::FieldCt` needs for its
    /// constant-time `mul`/`add`/`sub`/`inv_fermat` plus the
    /// branchless point selection in the scalar-multiply ladder.
    pub trait ConstantTimeInt:
        ScalarBytes
        + const_num_traits::WrappingMul<Output = Self>
        + const_num_traits::WrappingAdd<Output = Self>
        + const_num_traits::WrappingSub<Output = Self>
        + const_num_traits::ops::overflowing::OverflowingAdd<Output = Self>
        + const_num_traits::BitsPrecision
        + const_num_traits::WithPrecision
        + CtIsZero
        + modmath::Parity
        + modmath::WideMul
        + modmath::CiosMontMulCt
        + subtle::ConditionallySelectable
        + subtle::ConstantTimeLess
        + zeroize::DefaultIsZeroes
    {
    }

    impl<T> ConstantTimeInt for T where
        T: ScalarBytes
            + const_num_traits::WrappingMul<Output = Self>
            + const_num_traits::WrappingAdd<Output = Self>
            + const_num_traits::WrappingSub<Output = Self>
            + const_num_traits::ops::overflowing::OverflowingAdd<Output = Self>
            + const_num_traits::BitsPrecision
            + const_num_traits::WithPrecision
            + CtIsZero
            + modmath::Parity
            + modmath::WideMul
            + modmath::CiosMontMulCt
            + subtle::ConditionallySelectable
            + subtle::ConstantTimeLess
            + zeroize::DefaultIsZeroes
    {
    }

    /// Standard (homogeneous) projective point for the RCB formulas —
    /// `(X:Y:Z)` maps to affine `(X/Z, Y/Z)`, identity is `(0:1:0)`.
    /// **Not** the Jacobian convention the verify path uses.
    struct PointCt<'f, T: ConstantTimeInt> {
        x: ResidueCt<'f, T>,
        y: ResidueCt<'f, T>,
        z: ResidueCt<'f, T>,
    }

    fn identity_ct<T: ConstantTimeInt>(f: &FieldCt<T>) -> PointCt<'_, T> {
        PointCt {
            x: f.zero(),
            y: f.one(),
            z: f.zero(),
        }
    }

    /// Renes–Costello–Batina 2015 complete addition (Algorithm 1,
    /// arbitrary `a`), translated step-for-step from RustCrypto's
    /// `primeorder`. Exception-free: correct for equal points,
    /// inverses, and the identity, with **no data-dependent branches**
    /// — which is what makes the ladder constant-time. `b3` is `3·b`.
    #[allow(clippy::many_single_char_names)]
    // Kept a distinct symbol (never inlined into the sign) so the
    // ct-verify gates can attest it in isolation: the taint gate's
    // declassification suppressions for the public pass/fail outcomes are
    // scoped to the sign frame, and a real leak in this branchless
    // primitive must surface here, not there.
    #[inline(never)]
    fn add_rcb<'f, T: ConstantTimeInt>(
        f: &'f FieldCt<T>,
        a: &ResidueCt<'f, T>,
        b3: &ResidueCt<'f, T>,
        p: &PointCt<'f, T>,
        q: &PointCt<'f, T>,
    ) -> PointCt<'f, T> {
        let t0 = f.mul(&p.x, &q.x);
        let t1 = f.mul(&p.y, &q.y);
        let t2 = f.mul(&p.z, &q.z);
        let t3 = f.add(&p.x, &p.y);
        let t4 = f.add(&q.x, &q.y);
        let t3 = f.mul(&t3, &t4);
        let t4 = f.add(&t0, &t1);
        let t3 = f.sub(&t3, &t4);
        let t4 = f.add(&p.x, &p.z);
        let t5 = f.add(&q.x, &q.z);
        let t4 = f.mul(&t4, &t5);
        let t5 = f.add(&t0, &t2);
        let t4 = f.sub(&t4, &t5);
        let t5 = f.add(&p.y, &p.z);
        let x3 = f.add(&q.y, &q.z);
        let t5 = f.mul(&t5, &x3);
        let x3 = f.add(&t1, &t2);
        let t5 = f.sub(&t5, &x3);
        let z3 = f.mul(a, &t4);
        let x3 = f.mul(b3, &t2);
        let z3 = f.add(&x3, &z3);
        let x3 = f.sub(&t1, &z3);
        let z3 = f.add(&t1, &z3);
        let y3 = f.mul(&x3, &z3);
        let t1 = f.add(&t0, &t0);
        let t1 = f.add(&t1, &t0);
        let t2 = f.mul(a, &t2);
        let t4 = f.mul(b3, &t4);
        let t1 = f.add(&t1, &t2);
        let t2 = f.sub(&t0, &t2);
        let t2 = f.mul(a, &t2);
        let t4 = f.add(&t4, &t2);
        let t0 = f.mul(&t1, &t4);
        let y3 = f.add(&y3, &t0);
        let t0 = f.mul(&t5, &t4);
        let x3 = f.mul(&t3, &x3);
        let x3 = f.sub(&x3, &t0);
        let t0 = f.mul(&t3, &t1);
        let z3 = f.mul(&t5, &z3);
        let z3 = f.add(&z3, &t0);
        PointCt {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `scalar · base`, constant-time: fixed `bits` iterations,
    /// double-and-add-*always* with a branchless `cswap` selecting the
    /// add result on set bits. Every iteration does the same two
    /// complete additions and one conditional swap regardless of the
    /// scalar, so timing carries no information about it.
    ///
    /// `scalar` is big-endian bytes — a slice rather than a backend integer
    /// so a blinded scalar `k + r·n` can be wider than one field element
    /// while the point math stays at the native curve width. It is walked
    /// MSB-first by iterator (no indexing, so no bounds-check panic), one
    /// bit per iteration; the walk order depends only on the public length.
    // Distinct symbol for the ct-verify gates — see `add_rcb`.
    #[inline(never)]
    fn scalar_mul_ct<'f, T: ConstantTimeInt>(
        f: &'f FieldCt<T>,
        a: &ResidueCt<'f, T>,
        b3: &ResidueCt<'f, T>,
        scalar: &[u8],
        base: &PointCt<'f, T>,
    ) -> PointCt<'f, T> {
        let mut r = identity_ct(f);
        // One `cswap`-selected double-and-add-always step per scalar bit.
        macro_rules! step {
            ($bit:expr) => {{
                r = add_rcb(f, a, b3, &r, &r);
                let mut r_add = add_rcb(f, a, b3, &r, base);
                let bit = subtle::Choice::from($bit);
                ResidueCt::cswap(bit, &mut r.x, &mut r_add.x);
                ResidueCt::cswap(bit, &mut r.y, &mut r_add.y);
                ResidueCt::cswap(bit, &mut r.z, &mut r_add.z);
            }};
        }
        // The 8 bits per byte are unrolled so the byte iterator stays the
        // loop's single branch (the ct-verify ladder's budget) and the inner
        // work stays branch-free.
        for &byte in scalar {
            step!((byte >> 7) & 1);
            step!((byte >> 6) & 1);
            step!((byte >> 5) & 1);
            step!((byte >> 4) & 1);
            step!((byte >> 3) & 1);
            step!((byte >> 2) & 1);
            step!((byte >> 1) & 1);
            step!(byte & 1);
        }
        r
    }

    /// Scalar blinding factor width in bytes: a 64-bit `r`, so `k' = k + r·n`
    /// is only a partial word wider than the field element and the added
    /// ladder cost stays small.
    pub(crate) const SCALAR_BLIND_BYTES: usize = 8;

    /// Big-endian `out = k + r·n`, where `k`/`n` are the field width and `r`
    /// is [`SCALAR_BLIND_BYTES`]; `out` must be `ELEM_BYTES + SCALAR_BLIND_BYTES
    /// + 1` bytes. `r·n` reuses the backend's widening multiply (`wide_mul`
    /// → `(lo, hi)`) — modmath's CT-tested primitive rather than a hand-rolled
    /// multiply — so it requires `T` to be exactly the field width (the split
    /// between `lo` and `hi` lands at the field boundary; the caller asserts
    /// this). `k` is secret and the arithmetic is data-oblivious; the caller
    /// zeroizes `out`.
    fn blind_scalar<T: ConstantTimeInt>(k: &[u8], r: &[u8], n: &[u8], out: &mut [u8]) {
        let n_t = from_be::<T>(n);
        let r_t = from_be::<T>(r);
        let k_t = from_be::<T>(k);
        // r·n = hi·2^(ELEM_BYTES·8) + lo (hi < 2^(SCALAR_BLIND_BYTES·8) since
        // r < 2^(SCALAR_BLIND_BYTES·8)); fold k into lo, carrying into hi.
        let (lo, hi) = n_t.wide_mul(&r_t);
        let (lo, carry) = lo.overflowing_add(k_t);
        let inc = T::conditional_select(&T::zero(), &T::one(), subtle::Choice::from(carry as u8));
        let hi = hi.wrapping_add(inc);
        // Big-endian `out`: the top `SCALAR_BLIND_BYTES + 1` bytes are `hi`, the
        // rest are `lo`. `split_first_chunk_mut` is a fallible split (returns
        // `Option`, never panics) with a const chunk width — no bounds-check
        // panic, unlike a `[..n]` slice.
        if let Some((hi_bytes, lo_bytes)) =
            out.split_first_chunk_mut::<{ SCALAR_BLIND_BYTES + 1 }>()
        {
            to_be_ct::<T>(&hi, hi_bytes);
            to_be_ct::<T>(&lo, lo_bytes);
        }
    }

    /// Affine x-coordinate `X/Z` (RCB projective) and whether the point
    /// is non-identity, as `(x, valid)`. Branch-free: `Z⁻¹` is a
    /// `CtOption` whose `is_some` becomes `valid`, and the `unwrap_or`
    /// default keeps the multiply running even at the identity (where `x`
    /// is meaningless and `valid` is false). The caller folds `valid`
    /// into its accumulated `Choice` rather than branching here.
    /// The Fermat inversion exponent `m − 2` (so `a⁻¹ ≡ a^(m−2) mod m`
    /// for prime `m`). The exponent is public, so callers raise to it with
    /// `exp_public_exp`, which is constant-time in the base and branches
    /// only on the bits of `m − 2`. It is always defined — it yields 0 at
    /// `a = 0` — so it replaces the `CtOption`-returning `inv_fermat` on
    /// the sign path, where the `a = 0` case is folded into a validity
    /// `Choice` instead.
    fn fermat_exp<T: ConstantTimeInt>(modulus: &T) -> T {
        (*modulus).wrapping_sub(T::one().wrapping_add(T::one()))
    }

    fn affine_x_ct<T: ConstantTimeInt>(f: &FieldCt<T>, pt: &PointCt<'_, T>) -> (T, subtle::Choice) {
        // `valid` is false at the identity (`Z = 0`); the caller folds it
        // into its accumulated `Choice` rather than branching here.
        let valid = !f.into_raw(&pt.z).ct_is_zero();
        let zinv = f.exp_public_exp(&pt.z, &fermat_exp(f.modulus()));
        let x = f.into_raw(&f.mul(&pt.x, &zinv));
        (x, valid)
    }

    #[cfg(any(
        feature = "ecdh",
        feature = "test-vectors",
        feature = "krabi-crypto-hal"
    ))]
    /// ECDH core: validate the peer's SEC1-uncompressed point and write the
    /// shared secret `x(d·P)` (affine X, big-endian, `C::ELEM_BYTES`) into
    /// `out`. Returns `false` — zeroing `out` — on a malformed, out-of-range,
    /// off-curve, or identity peer point, or an out-of-range `d`.
    ///
    /// The peer point is public (a cleartext `key_share`), so its validation
    /// branches freely. Only `d` is secret: its range check folds into a
    /// `Choice` and `d·P` runs the same taint-gated [`scalar_mul_ct`] ladder,
    /// with no `d`-dependent branch. **The on-curve check is load-bearing** —
    /// without it a crafted off-curve/small-order point recovers `d` (the
    /// invalid-curve attack). Cofactor is 1 on every supported curve and SEC1
    /// uncompressed cannot encode the identity, so on-curve + in-range is the
    /// complete point validation (no separate subgroup check).
    pub(crate) fn ecdh_shared_x_ct<C: Curve, T: ConstantTimeInt>(
        d: &[u8],
        peer_sec1: &[u8],
        blind: &[u8],
        scalar_blind: &[u8],
        out: &mut [u8],
    ) -> bool {
        const {
            assert!(
                core::mem::size_of::<T>() >= C::ELEM_BYTES,
                "backend type narrower than the curve's field element"
            );
        }
        let eb = C::ELEM_BYTES;
        if out.len() != eb {
            return false;
        }
        // Zero `out` up front so every failure path leaves it cleared (the
        // documented contract) — the secret-validity outcome is masked in
        // branchlessly at the end, never used to pick a failure branch.
        out.iter_mut().for_each(|b| *b = 0);
        // Blinder shapes are public/config, so these branch freely. A nonempty
        // `blind` (coordinate λ) is one field element; a nonempty
        // `scalar_blind` (r for d + r·n) is `SCALAR_BLIND_BYTES` and additionally
        // requires `T` to be exactly the field width — `blind_scalar`'s widening
        // multiply splits at the field boundary only then (see the sign core).
        // Fail closed rather than silently mis-blind.
        if d.len() != eb
            || peer_sec1.len() != 1 + 2 * eb
            || peer_sec1[0] != 0x04
            || (!blind.is_empty() && blind.len() != eb)
            || (!scalar_blind.is_empty()
                && (scalar_blind.len() != SCALAR_BLIND_BYTES || core::mem::size_of::<T>() != eb))
        {
            return false;
        }
        let p = from_be::<T>(C::P);
        let n = from_be::<T>(C::N);
        let d_int = from_be::<T>(d);
        // Secret `d` range check — no early branch on `d`, folded into `ok`.
        let ok = !d_int.ct_is_zero() & d_int.ct_lt(&n);

        let Some(fp) = FieldCt::new(p) else {
            return false;
        };
        // Peer coordinates (public): reject `X ≥ p` / `Y ≥ p`.
        let qx = from_be::<T>(&peer_sec1[1..1 + eb]);
        let qy = from_be::<T>(&peer_sec1[1 + eb..1 + 2 * eb]);
        if !(bool::from(qx.ct_lt(&p)) && bool::from(qy.ct_lt(&p))) {
            return false;
        }
        let a_res = fp.reduce(&from_be::<T>(C::A));
        let b_res = fp.reduce(&from_be::<T>(C::B));
        let b3 = fp.add(&fp.add(&b_res, &b_res), &b_res);
        let qx_r = fp.reduce(&qx);
        let qy_r = fp.reduce(&qy);
        // On-curve (public): y² == x³ + a·x + b.
        let y2 = fp.mul(&qy_r, &qy_r);
        let x3 = fp.mul(&fp.mul(&qx_r, &qx_r), &qx_r);
        let ax = fp.mul(&a_res, &qx_r);
        let rhs = fp.add(&fp.add(&x3, &ax), &b_res);
        if fp.into_raw(&y2) != fp.into_raw(&rhs) {
            return false;
        }

        // Coordinate randomization: (X:Y:Z) ~ (λX:λY:λZ) leaves the affine
        // result X/Z (the shared x) unchanged but runs every ladder trace on
        // different field values, defeating DPA/CPA averaging on `d·P`. λ is
        // public randomness (empty => unblinded z = 1); λ = 0 collapses the
        // point, so guard it (that branch is on public λ, reveals no secret).
        let peer = if blind.is_empty() {
            PointCt {
                x: qx_r,
                y: qy_r,
                z: fp.one(),
            }
        } else {
            let lambda = fp.reduce(&from_be::<T>(blind));
            let lambda = if bool::from(fp.into_raw(&lambda).ct_is_zero()) {
                fp.one()
            } else {
                lambda
            };
            PointCt {
                x: fp.mul(&qx_r, &lambda),
                y: fp.mul(&qy_r, &lambda),
                z: lambda,
            }
        };
        // Scalar blinding: multiply by d' = d + r·n instead of d. The peer point
        // has order n (on-curve + cofactor 1 on every supported curve), so
        // n·P = O and d'·P = d·P — same shared secret, but a different, wider
        // scalar each handshake. The blinded d' is secret, so zeroize it.
        let shared = if scalar_blind.is_empty() {
            scalar_mul_ct(&fp, &a_res, &b3, d, &peer)
        } else {
            let l = eb + SCALAR_BLIND_BYTES + 1;
            let mut dp = zeroize::Zeroizing::new([0u8; MAX_ELEM + SCALAR_BLIND_BYTES + 1]);
            blind_scalar::<T>(d, scalar_blind, C::N, &mut dp[..l]);
            scalar_mul_ct(&fp, &a_res, &b3, &dp[..l], &peer)
        };
        let (sx, sx_ok) = affine_x_ct(&fp, &shared);
        // `ok` (secret `d` range) and `sx_ok` (identity result) are secret-
        // dependent, so never branch on them: serialize unconditionally, then
        // mask the bytes to zero on failure with a branchless select and fold
        // validity into the return value — the shape the sign path uses.
        let valid = ok & sx_ok;
        to_be_ct::<T>(&sx, out);
        for b in out.iter_mut() {
            let enc = *b;
            *b = subtle::ConditionallySelectable::conditional_select(&0u8, &enc, valid);
        }
        bool::from(valid)
    }

    #[cfg(feature = "ecdh")]
    /// Validate a peer's SEC1-uncompressed point — length, `0x04` prefix,
    /// coordinate range (`X,Y < p`), on-curve (`y² = x³ + ax + b`). Public
    /// input only (no secret); the KEM `EncapsulationKey` constructor uses it
    /// to reject bad `key_share`s up front. Same checks as the front of
    /// [`ecdh_shared_x_ct`].
    pub(crate) fn validate_peer_sec1<C: Curve, T: ConstantTimeInt>(sec1: &[u8]) -> bool {
        let eb = C::ELEM_BYTES;
        if sec1.len() != 1 + 2 * eb || sec1[0] != 0x04 {
            return false;
        }
        let p = from_be::<T>(C::P);
        let Some(fp) = FieldCt::new(p) else {
            return false;
        };
        let qx = from_be::<T>(&sec1[1..1 + eb]);
        let qy = from_be::<T>(&sec1[1 + eb..1 + 2 * eb]);
        if !(bool::from(qx.ct_lt(&p)) && bool::from(qy.ct_lt(&p))) {
            return false;
        }
        let a_res = fp.reduce(&from_be::<T>(C::A));
        let b_res = fp.reduce(&from_be::<T>(C::B));
        let qx_r = fp.reduce(&qx);
        let qy_r = fp.reduce(&qy);
        let y2 = fp.mul(&qy_r, &qy_r);
        let x3 = fp.mul(&fp.mul(&qx_r, &qx_r), &qx_r);
        let ax = fp.mul(&a_res, &qx_r);
        let rhs = fp.add(&fp.add(&x3, &ax), &b_res);
        fp.into_raw(&y2) == fp.into_raw(&rhs)
    }

    /// **Constant-time** ECDSA signing over curve `C` with the Ct backend
    /// `T`, given a caller-supplied nonce `k`. The secret scalar multiply
    /// `k·G` uses RCB complete formulas on the `Ct` modmath surface, and
    /// `k⁻¹`, `s` run through `FieldCt` — no secret-dependent branches. All
    /// scalars are big-endian, `C::ELEM_BYTES` long; returns `false` on
    /// malformed input, an out-of-range `d`/`k`, or the degenerate
    /// `r == 0` / `s == 0`.
    ///
    /// **`test-vectors` only, hazmat.** Signing with a caller-supplied nonce
    /// is unsafe — a reused or predictable `k` leaks the private key — so
    /// this exists to reproduce known-answer vectors and is gated behind the
    /// `test-vectors` feature. Production signs via the `PrehashSigner` /
    /// `RandomizedPrehashSigner` traits (RFC 6979, nonce derived internally).
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn sign_prehashed_ct_with_k<C: Curve, T: ConstantTimeInt>(
        private_key: &[u8],
        digest: &[u8],
        k: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        sign_prehashed_ct_with_k_inner::<C, T>(private_key, digest, k, &[], &[], out_r, out_s)
    }

    /// As [`sign_prehashed_ct_with_k`], but with explicit coordinate (`blind`)
    /// and scalar (`scalar_blind`) blinding — the fully-blinded sign path with
    /// a caller-supplied nonce, exposed for the ct-verify blinded fixtures.
    ///
    /// **`test-vectors` only, hazmat.** Same caveat as
    /// [`sign_prehashed_ct_with_k`]; production draws the nonce and both
    /// blinds internally via `RandomizedPrehashSigner`.
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn sign_prehashed_ct_with_k_blinded<C: Curve, T: ConstantTimeInt>(
        private_key: &[u8],
        digest: &[u8],
        k: &[u8],
        blind: &[u8],
        scalar_blind: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        sign_prehashed_ct_with_k_inner::<C, T>(
            private_key,
            digest,
            k,
            blind,
            scalar_blind,
            out_r,
            out_s,
        )
    }

    /// ECDH shared-secret core with a caller-supplied secret scalar `d` —
    /// validates the peer's SEC1 point and writes the affine X of `d·P`.
    ///
    /// **`test-vectors` only, hazmat.** Production agrees via the `ecdh`
    /// module (`ecdh::EphemeralSecret`, which draws `d` from an RNG); this
    /// raw-`d` entry point exists to reproduce known-answer vectors and to
    /// pin the CT surface for the ct-verify taint fixtures.
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn ecdh_diffie_hellman_ct<C: Curve, T: ConstantTimeInt>(
        private_key: &[u8],
        peer_sec1: &[u8],
        out: &mut [u8],
    ) -> bool {
        // KAT entry: unblinded (empty blinders) to reproduce the deterministic
        // openssl ECDH vectors. Blinding never changes the shared secret; the
        // DecapsulationKey decapsulate path is the one that applies it.
        ecdh_shared_x_ct::<C, T>(private_key, peer_sec1, &[], &[], out)
    }

    /// Core RCB signature math given the nonce `k` — always compiled; the
    /// implementation behind the deterministic/hedged sign and the
    /// `test-vectors` sign-with-`k` entrypoint.
    pub(crate) fn sign_prehashed_ct_with_k_inner<C: Curve, T: ConstantTimeInt>(
        private_key: &[u8],
        digest: &[u8],
        k: &[u8],
        blind: &[u8],
        scalar_blind: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        const {
            // Exactly field-width (not just `>=`): scalar blinding's `k' = k +
            // r·n` uses the backend's widening multiply, whose `(lo, hi)` split
            // lands at the field boundary only when `T` is the field width.
            // Every signing backend already satisfies this (u8/u32/u64 limbs
            // all sum to `ELEM_BYTES`); an oversized sign backend is unused.
            assert!(
                core::mem::size_of::<T>() == C::ELEM_BYTES,
                "signing backend must be exactly the curve's field width"
            );
            assert!(
                C::P.len() == C::ELEM_BYTES
                    && C::A.len() == C::ELEM_BYTES
                    && C::B.len() == C::ELEM_BYTES
                    && C::N.len() == C::ELEM_BYTES
                    && C::GX.len() == C::ELEM_BYTES
                    && C::GY.len() == C::ELEM_BYTES,
                "Curve constants must all be exactly ELEM_BYTES long"
            );
        }
        let eb = C::ELEM_BYTES;
        // A nonempty `blind` must be exactly one field element wide: a wider
        // slice would silently truncate to zero in `from_be` and collapse to
        // the unblinded path, disabling the DPA protection the caller asked
        // for. Fail closed instead. (Empty = deliberately unblinded.)
        if private_key.len() != eb
            || k.len() != eb
            || out_r.len() != eb
            || out_s.len() != eb
            || digest.is_empty()
            || (!blind.is_empty() && blind.len() != eb)
            || (!scalar_blind.is_empty() && scalar_blind.len() != SCALAR_BLIND_BYTES)
        {
            return false;
        }
        let p = from_be::<T>(C::P);
        let n = from_be::<T>(C::N);
        let d = from_be::<T>(private_key);
        let k_int = from_be::<T>(k);

        // Every secret-derived validity test folds into one `Choice`,
        // returned once at the end — no secret-dependent early return, so
        // the taint gate checks this whole frame with nothing suppressed.
        // The key/nonce range, `r`/`s == 0`, the RCB identity, and
        // `k⁻¹`-exists are all public-by-design outcomes (the signer
        // returns `false`), but declassifying them branch-free instead of
        // by early return keeps a real secret branch from ever hiding here.
        let mut ok = !d.ct_is_zero() & d.ct_lt(&n) & !k_int.ct_is_zero() & k_int.ct_lt(&n);

        let (Some(fp), Some(fn_)) = (FieldCt::new(p), FieldCt::new(n)) else {
            return false;
        };
        let a_res = fp.reduce(&from_be::<T>(C::A));
        let b_res = fp.reduce(&from_be::<T>(C::B));
        let b3 = fp.add(&fp.add(&b_res, &b_res), &b_res);
        // Projective-coordinate randomization: (X:Y:Z) ~ (λX:λY:λZ), so the
        // affine result x(k·G) = X/Z is unchanged, but every ladder trace runs
        // on different field values — defeating DPA/CPA averaging on the point
        // arithmetic. `blind` is public random bytes (the caller's RNG); empty
        // => unblinded (z = 1). λ = 0 would collapse the point, so guard it —
        // λ is public, so that branch reveals nothing secret.
        let gx = fp.reduce(&from_be::<T>(C::GX));
        let gy = fp.reduce(&from_be::<T>(C::GY));
        let g = if blind.is_empty() {
            PointCt {
                x: gx,
                y: gy,
                z: fp.one(),
            }
        } else {
            let lambda = fp.reduce(&from_be::<T>(blind));
            let lambda = if bool::from(fp.into_raw(&lambda).ct_is_zero()) {
                fp.one()
            } else {
                lambda
            };
            PointCt {
                x: fp.mul(&gx, &lambda),
                y: fp.mul(&gy, &lambda),
                z: lambda,
            }
        };

        // r = x(k·G) mod n. Scalar blinding: multiply by k' = k + r·n instead
        // of k — since n·G = O, k'·G = k·G, so `r` (and the whole signature)
        // is unchanged, but the ladder processes a different, wider scalar
        // each signature. `s` below still uses the true nonce `k` (k' ≡ k mod
        // n). Empty `scalar_blind` => the plain nonce. The blinded `k'` is
        // secret, so it is zeroized after the multiply.
        let kg = if scalar_blind.is_empty() {
            scalar_mul_ct(&fp, &a_res, &b3, k, &g)
        } else {
            let l = eb + SCALAR_BLIND_BYTES + 1;
            let mut kp = zeroize::Zeroizing::new([0u8; MAX_ELEM + SCALAR_BLIND_BYTES + 1]);
            blind_scalar::<T>(k, scalar_blind, C::N, &mut kp[..l]);
            scalar_mul_ct(&fp, &a_res, &b3, &kp[..l], &g)
        };
        let (rx, rx_ok) = affine_x_ct(&fp, &kg);
        ok &= rx_ok;
        let r = fn_.into_raw(&fn_.reduce(&rx));
        ok &= !r.ct_is_zero();

        // s = k⁻¹ · (e + r·d) mod n.
        let e = fn_.reduce(&hash_to_scalar::<T>(digest, bitlen_be(C::N)));
        // k⁻¹ via Fermat exp over the public exponent `n − 2`; `k ≠ 0` is
        // already folded into `ok`, and the exp yields 0 at k = 0 (making
        // `s = 0`, also rejected).
        let k_inv = fn_.exp_public_exp(&fn_.reduce(&k_int), &fermat_exp(fn_.modulus()));
        let rd = fn_.mul(&fn_.reduce(&r), &fn_.reduce(&d));
        let s = fn_.into_raw(&fn_.mul(&k_inv, &fn_.add(&e, &rd)));
        ok &= !s.ct_is_zero();

        to_be_ct::<T>(&r, out_r);
        to_be_ct::<T>(&s, out_s);
        bool::from(ok)
    }

    /// **Constant-time** ECDSA signing with an RFC 6979 deterministic
    /// nonce. Both halves run on the Ct backend `Tct`: the nonce is
    /// derived via the constant-time RFC 6979 DRBG, then the secret
    /// signature math (RCB scalar multiply + `k⁻¹`) runs constant-time.
    /// `M` is the HMAC whose hash matches
    /// the digest's (e.g. `Hmac<Sha256>` for a SHA-256 digest).
    ///
    /// **`test-vectors` only.** The raw byte-slice sign entry point exists
    /// for known-answer-test harnesses; production code signs through the
    /// key types + RustCrypto traits (`SigningKey` / `PrehashSigningKey`).
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn sign_prehashed_ct<C: Curve, Tct: ConstantTimeInt, M: digest::KeyInit + digest::Mac>(
        private_key: &[u8],
        digest: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        sign_prehashed_ct_added::<C, Tct, M>(private_key, digest, &[], &[], &[], out_r, out_s)
    }

    /// **Hedged** constant-time ECDSA signing: identical to
    /// [`sign_prehashed_ct`] but mixes `added` (fresh entropy) into the
    /// RFC 6979 nonce per §3.6, so repeated signatures over the same
    /// `(private_key, digest)` differ. This keeps RFC 6979's
    /// no-catastrophic-RNG-failure property — a weak or empty `added`
    /// degrades to the deterministic nonce, never to nonce reuse — while
    /// adding the per-signature variability that defeats same-message
    /// trace averaging and the deterministic-ECDSA fault break. The
    /// entropy is public (not secret), so the derivation stays
    /// constant-time.
    ///
    /// **`test-vectors` only.** Raw byte-slice entry point for KAT
    /// harnesses; production hedged signing goes through
    /// [`RandomizedSigningKey`] / `RandomizedPrehashSigner`.
    #[cfg(feature = "test-vectors")]
    #[must_use]
    pub fn sign_prehashed_ct_hedged<
        C: Curve,
        Tct: ConstantTimeInt,
        M: digest::KeyInit + digest::Mac,
    >(
        private_key: &[u8],
        digest: &[u8],
        added: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        sign_prehashed_ct_added::<C, Tct, M>(private_key, digest, added, &[], &[], out_r, out_s)
    }

    fn sign_prehashed_ct_added<C: Curve, Tct: ConstantTimeInt, M: digest::KeyInit + digest::Mac>(
        private_key: &[u8],
        digest: &[u8],
        added: &[u8],
        blind: &[u8],
        scalar_blind: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        let eb = C::ELEM_BYTES;
        let mut k = Zeroizing::new([0u8; MAX_QLEN_BYTES]);
        // Both halves run unconditionally and their validity bools combine
        // branch-free. The derivation returns a *tainted* validity bool
        // (folded from the secret key), so branching on it would just move
        // the leak up into this frame; `&` keeps it branch-free.
        let derived =
            derive_nonce_rfc6979_ct_added::<C, Tct, M>(private_key, digest, added, &mut k[..eb]);
        let signed = sign_prehashed_ct_with_k_inner::<C, Tct>(
            private_key,
            digest,
            &k[..eb],
            blind,
            scalar_blind,
            out_r,
            out_s,
        );
        derived & signed
    }

    /// The verify-after-sign core behind [`RandomizedSigningKey`]:
    /// hedged-sign, then verify `(r, s)` against the **already-derived**
    /// SEC1 public key `pubkey_sec1` on the variable-time backend `Tv`. On
    /// any failure both output slices are zeroed and `false` returned, so a
    /// faulted signature is never released. Taking the public key as an
    /// argument lets a repeat signer derive `d·G` once instead of per
    /// signature.
    #[allow(clippy::too_many_arguments)] // three blinding/entropy inputs + key/digest/outputs
    pub(crate) fn sign_hedged_verified_with_pubkey<
        C: Curve,
        Tct: ConstantTimeInt,
        Tv: FieldFor + ScalarBytes,
        M: digest::KeyInit + digest::Mac,
    >(
        private_key: &[u8],
        pubkey_sec1: &[u8],
        digest: &[u8],
        added: &[u8],
        blind: &[u8],
        scalar_blind: &[u8],
        out_r: &mut [u8],
        out_s: &mut [u8],
    ) -> bool {
        let eb = C::ELEM_BYTES;
        if out_r.len() != eb || out_s.len() != eb {
            out_r.iter_mut().for_each(|b| *b = 0);
            out_s.iter_mut().for_each(|b| *b = 0);
            return false;
        }
        let signed = sign_prehashed_ct_added::<C, Tct, M>(
            private_key,
            digest,
            added,
            blind,
            scalar_blind,
            out_r,
            out_s,
        );
        // A fault in the sign math fails this verify. `pubkey_sec1` is
        // derived from the same secret key (freshly, or once at key
        // construction), so no caller-supplied key can mask a mismatch.
        let verified = verify_for_curve::<C, Tv>(pubkey_sec1, digest, out_r, out_s);
        if !(signed && verified) {
            out_r.iter_mut().for_each(|b| *b = 0);
            out_s.iter_mut().for_each(|b| *b = 0);
            return false;
        }
        true
    }

    /// Affine `(X/Z, Y/Z)` (RCB projective), or `None` at the
    /// identity. Constant-time inversion via Fermat.
    fn affine_xy_ct<T: ConstantTimeInt>(f: &FieldCt<T>, pt: &PointCt<'_, T>) -> Option<(T, T)> {
        let zinv = Option::from(f.inv_fermat(&pt.z))?;
        Some((
            f.into_raw(&f.mul(&pt.x, &zinv)),
            f.into_raw(&f.mul(&pt.y, &zinv)),
        ))
    }

    /// Widest curve scalar this crate carries (P-384 = 48 bytes); the
    /// `SigningKey` byte buffer is sized to it and sliced per curve.
    pub(crate) const MAX_ELEM: usize = 48;

    /// Internal ECDSA private-scalar holder that **wipes itself on drop**
    /// (`Zeroizing` for its whole lifetime). Curve-fixed (`C`); the
    /// arithmetic backends are chosen per call, so the scalar is stored as
    /// bytes and the struct stays free of a backend type parameter.
    ///
    /// Not public: the public signing keys ([`PrehashSigningKey`],
    /// [`RandomizedSigningKey`]) wrap this and bind the backends in the type
    /// so they can carry the RustCrypto trait impls.
    pub(crate) struct SigningKey<C: Curve> {
        d: Zeroizing<[u8; MAX_ELEM]>,
        _c: core::marker::PhantomData<fn() -> C>,
    }

    impl<C: Curve> SigningKey<C> {
        /// Wrap a private scalar (big-endian, `C::ELEM_BYTES` long).
        /// Returns `None` on the wrong length. The `[1, n−1]` range is
        /// checked at sign / verifying-key time (it needs a backend).
        #[must_use]
        pub fn from_bytes(private_key: &[u8]) -> Option<Self> {
            const {
                assert!(
                    C::ELEM_BYTES <= MAX_ELEM,
                    "Curve's ELEM_BYTES exceeds MAX_ELEM"
                );
            }
            if private_key.len() != C::ELEM_BYTES {
                return None;
            }
            let mut d = Zeroizing::new([0u8; MAX_ELEM]);
            d[..C::ELEM_BYTES].copy_from_slice(private_key);
            Some(Self {
                d,
                _c: core::marker::PhantomData,
            })
        }

        /// Sign `digest` with an RFC 6979 deterministic nonce. `Tct` is the
        /// Ct backend for both the nonce derivation and the secret signature
        /// math; `M` the HMAC. The whole deterministic sign is constant-time
        /// up to RFC 6979's inherent rejection-loop count.
        #[must_use]
        pub fn sign_prehashed<Tct: ConstantTimeInt, M: digest::KeyInit + digest::Mac>(
            &self,
            digest: &[u8],
            out_r: &mut [u8],
            out_s: &mut [u8],
        ) -> bool {
            sign_prehashed_ct_added::<C, Tct, M>(
                &self.d[..C::ELEM_BYTES],
                digest,
                &[],
                &[],
                &[],
                out_r,
                out_s,
            )
        }

        /// Derive the SEC1-uncompressed public key `0x04 || X || Y`
        /// into `out` (`1 + 2·C::ELEM_BYTES` bytes) via a constant-time
        /// `d·G`. Returns `false` on the wrong output length or an
        /// out-of-range scalar.
        #[must_use]
        pub fn verifying_key_sec1<Tct: ConstantTimeInt>(&self, out: &mut [u8]) -> bool {
            const {
                assert!(
                    core::mem::size_of::<Tct>() >= C::ELEM_BYTES,
                    "backend type narrower than the curve's field element"
                );
            }
            let eb = C::ELEM_BYTES;
            if out.len() != 1 + 2 * eb {
                return false;
            }
            let p = from_be::<Tct>(C::P);
            let n = from_be::<Tct>(C::N);
            let d = from_be::<Tct>(&self.d[..eb]);
            if !bool::from(!d.ct_is_zero() & d.ct_lt(&n)) {
                return false;
            }
            let Some(fp) = FieldCt::new(p) else {
                return false;
            };
            let a_res = fp.reduce(&from_be::<Tct>(C::A));
            let b_res = fp.reduce(&from_be::<Tct>(C::B));
            let b3 = fp.add(&fp.add(&b_res, &b_res), &b_res);
            let g = PointCt {
                x: fp.reduce(&from_be::<Tct>(C::GX)),
                y: fp.reduce(&from_be::<Tct>(C::GY)),
                z: fp.one(),
            };
            let q = scalar_mul_ct(&fp, &a_res, &b3, &self.d[..eb], &g);
            let Some((qx, qy)) = affine_xy_ct(&fp, &q) else {
                return false;
            };
            out[0] = 0x04;
            to_be_ct::<Tct>(&qx, &mut out[1..1 + eb]);
            to_be_ct::<Tct>(&qy, &mut out[1 + eb..1 + 2 * eb]);
            true
        }
    }

    /// `d·G` as SEC1 `0x04 || X || Y`, with the multiplication masked as
    /// [`ecdh_shared_x_ct`] masks `d·P`: `blind` randomizes the base point's
    /// projective coordinates and `scalar_blind` replaces `d` by `d + r·n`.
    /// Returns `false` for a scalar outside `[1, n-1]` or blinders of the
    /// wrong length.
    #[cfg(feature = "krabi-crypto-hal")]
    pub(crate) fn public_point_blinded_ct<C: Curve, T: ConstantTimeInt>(
        d: &[u8],
        blind: &[u8],
        scalar_blind: &[u8],
        out: &mut [u8],
    ) -> bool {
        const {
            assert!(
                core::mem::size_of::<T>() == C::ELEM_BYTES,
                "a blinded backend must be exactly the curve's field width"
            );
        }
        let eb = C::ELEM_BYTES;
        if d.len() != eb
            || out.len() != 1 + 2 * eb
            || blind.len() != eb
            || scalar_blind.len() != SCALAR_BLIND_BYTES
        {
            return false;
        }
        let p = from_be::<T>(C::P);
        let n = from_be::<T>(C::N);
        let d_int = from_be::<T>(d);
        if !bool::from(!d_int.ct_is_zero() & d_int.ct_lt(&n)) {
            return false;
        }
        let Some(fp) = FieldCt::new(p) else {
            return false;
        };
        let a_res = fp.reduce(&from_be::<T>(C::A));
        let b_res = fp.reduce(&from_be::<T>(C::B));
        let b3 = fp.add(&fp.add(&b_res, &b_res), &b_res);
        let lambda = fp.reduce(&from_be::<T>(blind));
        // λ = 0 would collapse the point. λ carries nothing about `d`, so the
        // branch reveals nothing about the key.
        let lambda = if bool::from(fp.into_raw(&lambda).ct_is_zero()) {
            fp.one()
        } else {
            lambda
        };
        let g = PointCt {
            x: fp.mul(&fp.reduce(&from_be::<T>(C::GX)), &lambda),
            y: fp.mul(&fp.reduce(&from_be::<T>(C::GY)), &lambda),
            z: lambda,
        };
        let l = eb + SCALAR_BLIND_BYTES + 1;
        let mut dp = Zeroizing::new([0u8; MAX_ELEM + SCALAR_BLIND_BYTES + 1]);
        blind_scalar::<T>(d, scalar_blind, C::N, &mut dp[..l]);
        let q = scalar_mul_ct(&fp, &a_res, &b3, &dp[..l], &g);
        let Some((qx, qy)) = affine_xy_ct(&fp, &q) else {
            return false;
        };
        out[0] = 0x04;
        to_be_ct::<T>(&qx, &mut out[1..1 + eb]);
        to_be_ct::<T>(&qy, &mut out[1 + eb..1 + 2 * eb]);
        true
    }

    /// Zero-size marker binding the backends/HMAC without owning them (so
    /// auto traits stay unconditional), factored out to keep the signing-key
    /// struct fields readable. `Tct` Ct sign / `Tv` vartime verify / `M` HMAC.
    type RandBackendMarker<Tct, Tv, M> = core::marker::PhantomData<fn() -> (Tct, Tv, M)>;

    /// A `SigningKey` with its backend and HMAC bound, so it can
    /// carry the RustCrypto `signature::hazmat::PrehashSigner` impl
    /// (which has no room for per-call type parameters). The impl is
    /// emitted per curve because the signature is a fixed
    /// `[u8; 2·ELEM_BYTES]` — the same reason
    /// [`PrehashVerifier`](signature::hazmat::PrehashVerifier) lives
    /// in the curve modules. `Tct` is the Ct backend (nonce derivation
    /// and secret math both), `Tv` the variable-time verify backend (used
    /// only by the [`signature::Keypair`] impl to name the public-key
    /// type), and `M` the HMAC.
    pub struct PrehashSigningKey<C: Curve, Tct, Tv, M> {
        key: SigningKey<C>,
        _p: RandBackendMarker<Tct, Tv, M>,
    }

    impl<
        C: Curve,
        Tct: ConstantTimeInt,
        Tv: FieldFor + ScalarBytes,
        M: digest::KeyInit + digest::Mac,
    > PrehashSigningKey<C, Tct, Tv, M>
    {
        /// Wrap a private scalar (see `SigningKey::from_bytes`).
        ///
        /// Unlike `SigningKey` — whose backend is bound late, at sign
        /// time — this key is fully monomorphized over the Ct backend
        /// `Tct`, so it can reject `d ∉ [1, n-1]` eagerly here. The check
        /// runs in constant time (the scalar is secret); it returns
        /// `None` for out-of-range keys instead of deferring to the
        /// use-time rejection the raw signing functions already perform.
        #[must_use]
        pub fn from_bytes(private_key: &[u8]) -> Option<Self> {
            let key = SigningKey::from_bytes(private_key)?;
            let d = from_be::<Tct>(private_key);
            let n = from_be::<Tct>(C::N);
            if !bool::from(!d.ct_is_zero() & d.ct_lt(&n)) {
                return None;
            }
            Some(Self {
                key,
                _p: core::marker::PhantomData,
            })
        }

        /// Sign into `out_r` / `out_s` (see `SigningKey::sign_prehashed`).
        #[must_use]
        pub fn sign_prehashed(&self, digest: &[u8], out_r: &mut [u8], out_s: &mut [u8]) -> bool {
            self.key.sign_prehashed::<Tct, M>(digest, out_r, out_s)
        }

        /// Derive the SEC1 public key (see
        /// `SigningKey::verifying_key_sec1`).
        #[must_use]
        pub fn verifying_key_sec1(&self, out: &mut [u8]) -> bool {
            self.key.verifying_key_sec1::<Tct>(out)
        }
    }

    /// A `SigningKey` bound to a Ct signing backend `Tct`, a
    /// variable-time verify backend `Tv`, and an HMAC `M`, carrying the
    /// RustCrypto [`signature::hazmat::RandomizedPrehashSigner`] impl.
    /// Its sign path is **hedged** (fresh entropy folded into the RFC
    /// 6979 nonce, §3.6) and **verify-after-sign** fault-checked — the
    /// hardened counterpart to the deterministic [`PrehashSigningKey`].
    /// `Tv` is a normal (non-Ct) backend, used only for the post-sign
    /// verification whose inputs are public.
    pub struct RandomizedSigningKey<C: Curve, Tct, Tv, M> {
        key: SigningKey<C>,
        // SEC1 `0x04 || X || Y` for the verify-after-sign check, derived
        // once here so repeated signing skips a per-signature `d·G`. Public
        // material — no zeroization needed. Only `1 + 2·ELEM_BYTES` bytes
        // are live.
        pubkey: [u8; 1 + 2 * MAX_ELEM],
        _p: RandBackendMarker<Tct, Tv, M>,
    }

    impl<
        C: Curve,
        Tct: ConstantTimeInt,
        Tv: FieldFor + ScalarBytes,
        M: digest::KeyInit + digest::Mac,
    > RandomizedSigningKey<C, Tct, Tv, M>
    {
        /// Wrap a private scalar, rejecting `d ∉ [1, n-1]` eagerly in
        /// constant time (see [`PrehashSigningKey::from_bytes`]) and
        /// precomputing the public key for the verify-after-sign check.
        #[must_use]
        pub fn from_bytes(private_key: &[u8]) -> Option<Self> {
            let key = SigningKey::from_bytes(private_key)?;
            let d = from_be::<Tct>(private_key);
            let n = from_be::<Tct>(C::N);
            if !bool::from(!d.ct_is_zero() & d.ct_lt(&n)) {
                return None;
            }
            let mut pubkey = [0u8; 1 + 2 * MAX_ELEM];
            if !key.verifying_key_sec1::<Tct>(&mut pubkey[..1 + 2 * C::ELEM_BYTES]) {
                return None;
            }
            Some(Self {
                key,
                pubkey,
                _p: core::marker::PhantomData,
            })
        }

        /// Hedged constant-time sign with a verify-after-sign fault check:
        /// derives the signature under a nonce hedged with `added`, then
        /// verifies it against the public key cached at construction before
        /// releasing it (zeroing the outputs on a fault). `added` is fresh
        /// entropy — distinct entropy per call makes repeated signatures
        /// over one digest differ; empty `added` is the plain RFC 6979
        /// deterministic nonce. `blind` is public random bytes that
        /// projective-randomize the base point (DPA coordinate blinding);
        /// empty `blind` leaves the point unblinded. `scalar_blind` is an
        /// 8-byte (64-bit) random factor `r` that blinds the nonce as
        /// `k + r·n` for the scalar multiply (DPA scalar blinding); empty
        /// leaves the scalar unblinded.
        #[must_use]
        pub fn sign_prehashed_hedged(
            &self,
            added: &[u8],
            blind: &[u8],
            scalar_blind: &[u8],
            digest: &[u8],
            out_r: &mut [u8],
            out_s: &mut [u8],
        ) -> bool {
            sign_hedged_verified_with_pubkey::<C, Tct, Tv, M>(
                &self.key.d[..C::ELEM_BYTES],
                &self.pubkey[..1 + 2 * C::ELEM_BYTES],
                digest,
                added,
                blind,
                scalar_blind,
                out_r,
                out_s,
            )
        }

        /// Derive the SEC1 public key (see
        /// `SigningKey::verifying_key_sec1`).
        #[must_use]
        pub fn verifying_key_sec1(&self, out: &mut [u8]) -> bool {
            self.key.verifying_key_sec1::<Tct>(out)
        }
    }
}

#[cfg(feature = "ecdh")]
pub mod ecdh {
    //! Elliptic-curve Diffie–Hellman as a RustCrypto [`kem`] KEM — the TLS 1.3
    //! `key_share` path over P-256 / P-384 / secp256k1.
    //!
    //! P-256 ECDHE is exposed through the same [`kem`] traits ML-KEM uses, so a
    //! hybrid key exchange drives both uniformly. A [`DecapsulationKey`] is an
    //! ephemeral secret scalar whose [`EncapsulationKey`] is `d·G` (the SEC1
    //! `key_share`). [`Encapsulate::encapsulate_with_rng`] against a peer's key
    //! yields `(ciphertext = e·G, shared = x(e·peer))`;
    //! [`TryDecapsulate::try_decapsulate`] recovers `x(d·ct)`. The agreed value
    //! is the raw affine X — no KDF is applied (TLS derives keys with HKDF).
    //!
    //! The secret scalar multiply always runs the same constant-time, taint-gated
    //! ladder as signing, and peer points are fully validated (SEC1 decode,
    //! coordinate range, on-curve) before use. DPA blinding is an opt-in
    //! [`Blinding`] tag: the default [`Unblinded`] is constant-time only;
    //! [`Blinded`] layers projective-coordinate and scalar (`d + r·n`) blinding
    //! on top, drawn at keygen and spent once (a second `Blinded` decapsulate
    //! fails closed). Chosen per instantiation, like `PrehashSigningKey` vs
    //! `RandomizedSigningKey`.
    //!
    //! The `kem` [`SharedKey`] is a plain `hybrid-array` buffer
    //! (the trait's return type — not wrappable in `Zeroizing` without leaving
    //! the standard interface), so **the caller must zeroize it** after
    //! deriving keying material, as with any `kem` implementation. The secret
    //! scalar inside a [`DecapsulationKey`] is zeroized on drop.
    use crate::signing::{
        ConstantTimeInt, MAX_ELEM, SCALAR_BLIND_BYTES, SigningKey, ecdh_shared_x_ct,
        validate_peer_sec1,
    };
    use crate::{Curve, from_be, k256, p256, p384};
    use core::marker::PhantomData;
    use kem::common::array::typenum::Unsigned;
    use kem::common::array::{Array, ArraySize};
    use kem::consts::{U32, U48, U65, U97};
    use kem::{
        Ciphertext, Decapsulator, Encapsulate, Generate, InvalidKey, Kem, Key, KeyExport,
        KeySizeUser, SharedKey, TryDecapsulate, TryKeyInit,
    };
    use zeroize::Zeroizing;

    /// Per-curve KEM array sizes, bridging the runtime `ELEM_BYTES` to the
    /// `hybrid-array` sizes the [`kem`] traits require: `SharedSize` is the
    /// affine-X width (`= ELEM_BYTES`), `Sec1Size` the SEC1-uncompressed
    /// encoding (`1 + 2·ELEM_BYTES`), used for both the public key and the
    /// ciphertext.
    pub trait EcdhCurve: Curve {
        /// Shared-secret / affine-X size (`ELEM_BYTES`).
        type SharedSize: ArraySize;
        /// SEC1-uncompressed public-key / ciphertext size (`1 + 2·ELEM_BYTES`).
        type Sec1Size: ArraySize;
    }
    impl EcdhCurve for p256::P256 {
        type SharedSize = U32;
        type Sec1Size = U65;
    }
    impl EcdhCurve for k256::K256 {
        type SharedSize = U32;
        type Sec1Size = U65;
    }
    impl EcdhCurve for p384::P384 {
        type SharedSize = U48;
        type Sec1Size = U97;
    }

    mod sealed {
        pub trait Sealed {}
        impl Sealed for super::Unblinded {}
        impl Sealed for super::Blinded {}
    }

    /// Blinding personality of an ECDH KEM — a compile-time tag on
    /// [`EcdhKem`]/[`DecapsulationKey`], not a feature. The base primitive is
    /// always constant-time; [`Blinded`] adds power/EM-DPA hardening on top.
    /// Sealed to [`Unblinded`] and [`Blinded`]. `BLIND` is a const, so the
    /// unblinded monomorphization strips the blinder draws and single-use guard
    /// at compile time — no runtime branch.
    pub trait Blinding: sealed::Sealed {
        /// Whether the secret scalar multiply is DPA-blinded — both the
        /// ephemeral multiply in encapsulation and the long-term one in
        /// decapsulation. Under `Blinded`, decapsulation also enforces single-use.
        const BLIND: bool;
    }
    /// Constant-time ECDH with no DPA blinding — the default, footprint-minimal
    /// personality.
    pub enum Unblinded {}
    /// Constant-time ECDH plus projective-coordinate and scalar (`d + r·n`)
    /// blinding for power/EM-DPA resistance, drawn at keygen and spent once
    /// (single-use: a second decapsulate fails closed). ~2× the scalar-mult cost.
    pub enum Blinded {}
    impl Blinding for Unblinded {
        const BLIND: bool = false;
    }
    impl Blinding for Blinded {
        const BLIND: bool = true;
    }

    /// KEM marker for ECDH over curve `C` with constant-time backend `T` and
    /// [`Blinding`] personality `B` (default [`Unblinded`]).
    #[allow(clippy::type_complexity)] // phantom variance marker, not a real type
    pub struct EcdhKem<C, T, B = Unblinded>(PhantomData<fn() -> (C, T, B)>);
    // A ZST: every impl is bound-free (it never touches `C`/`T`), so `EcdhKem`
    // satisfies `Kem`'s `Copy + … + Ord` supertraits without constraining the
    // markers.
    impl<C, T, B> Clone for EcdhKem<C, T, B> {
        fn clone(&self) -> Self {
            *self
        }
    }
    impl<C, T, B> Copy for EcdhKem<C, T, B> {}
    impl<C, T, B> core::fmt::Debug for EcdhKem<C, T, B> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("EcdhKem")
        }
    }
    impl<C, T, B> Default for EcdhKem<C, T, B> {
        fn default() -> Self {
            Self(PhantomData)
        }
    }
    impl<C, T, B> PartialEq for EcdhKem<C, T, B> {
        fn eq(&self, _: &Self) -> bool {
            true
        }
    }
    impl<C, T, B> Eq for EcdhKem<C, T, B> {}
    impl<C, T, B> PartialOrd for EcdhKem<C, T, B> {
        fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl<C, T, B> Ord for EcdhKem<C, T, B> {
        fn cmp(&self, _: &Self) -> core::cmp::Ordering {
            core::cmp::Ordering::Equal
        }
    }

    impl<C: EcdhCurve + 'static, T: ConstantTimeInt + 'static, B: Blinding + 'static> Kem
        for EcdhKem<C, T, B>
    {
        type DecapsulationKey = DecapsulationKey<C, T, B>;
        type EncapsulationKey = EncapsulationKey<C, T, B>;
        type SharedKeySize = C::SharedSize;
        type CiphertextSize = C::Sec1Size;
    }

    /// KEM encapsulation key: a peer's SEC1-uncompressed point (`0x04 || X ||
    /// Y`), also the TLS `key_share` bytes. Validated on construction.
    pub struct EncapsulationKey<C: EcdhCurve, T, B = Unblinded> {
        point: Array<u8, C::Sec1Size>,
        _p: PhantomData<fn() -> (T, B)>,
    }
    impl<C: EcdhCurve, T, B> Clone for EncapsulationKey<C, T, B> {
        fn clone(&self) -> Self {
            Self {
                point: self.point.clone(),
                _p: PhantomData,
            }
        }
    }
    impl<C: EcdhCurve, T, B> core::fmt::Debug for EncapsulationKey<C, T, B> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("EncapsulationKey").finish_non_exhaustive()
        }
    }
    impl<C: EcdhCurve, T, B> PartialEq for EncapsulationKey<C, T, B> {
        fn eq(&self, other: &Self) -> bool {
            self.point == other.point
        }
    }
    impl<C: EcdhCurve, T, B> Eq for EncapsulationKey<C, T, B> {}

    impl<C: EcdhCurve, T: ConstantTimeInt, B> KeySizeUser for EncapsulationKey<C, T, B> {
        type KeySize = C::Sec1Size;
    }
    impl<C: EcdhCurve, T: ConstantTimeInt, B> KeyExport for EncapsulationKey<C, T, B> {
        fn to_bytes(&self) -> Key<Self> {
            self.point.clone()
        }
    }
    impl<C: EcdhCurve, T: ConstantTimeInt, B> TryKeyInit for EncapsulationKey<C, T, B> {
        fn new(key: &Key<Self>) -> Result<Self, InvalidKey> {
            if validate_peer_sec1::<C, T>(key.as_slice()) {
                Ok(Self {
                    point: key.clone(),
                    _p: PhantomData,
                })
            } else {
                Err(InvalidKey)
            }
        }
    }
    impl<C: EcdhCurve + 'static, T: ConstantTimeInt + 'static, B: Blinding + 'static> Encapsulate
        for EncapsulationKey<C, T, B>
    {
        type Kem = EcdhKem<C, T, B>;
        fn encapsulate_with_rng<R>(
            &self,
            rng: &mut R,
        ) -> (Ciphertext<Self::Kem>, SharedKey<Self::Kem>)
        where
            R: signature::rand_core::CryptoRng + ?Sized,
        {
            // Fresh ephemeral e; ciphertext = e·G, shared = x(e·peer).
            let eph = DecapsulationKey::<C, T, B>::generate_from_rng(rng);
            let ct = eph.ek.point.clone();
            let mut shared = SharedKey::<Self::Kem>::default();
            // Under `Blinded`, blind e·peer with the fresh ephemeral's own keygen
            // blinders — generated and consumed right here, so single-use is
            // exact. `Unblinded` passes empty blinders.
            let (blind, scalar_blind): (&[u8], &[u8]) = if B::BLIND {
                (&eph.blind[..C::ELEM_BYTES], &eph.scalar_blind[..])
            } else {
                (&[], &[])
            };
            let ok = ecdh_shared_x_ct::<C, T>(
                &eph.scalar[..C::ELEM_BYTES],
                self.point.as_slice(),
                blind,
                scalar_blind,
                shared.as_mut_slice(),
            );
            // `self` was validated at `TryKeyInit` and `eph` carries a valid
            // `d·G`, so the agreement cannot fail — a zeroed `shared` is never
            // returned as valid. Asserted in debug (compiled out in release, so
            // the path stays panic-free); `Encapsulate` has no error channel.
            debug_assert!(ok, "encapsulation against a validated key must succeed");
            (ct, shared)
        }
    }

    /// KEM decapsulation key: an ephemeral ECDH secret scalar. Its
    /// [`EncapsulationKey`] is `d·G`. The scalar is zeroized on drop. The
    /// [`Blinding`] personality `B` selects whether decapsulation is DPA-blinded.
    pub struct DecapsulationKey<C: EcdhCurve, T, B = Unblinded> {
        scalar: Zeroizing<[u8; MAX_ELEM]>,
        // Per-key DPA blinders, used only under `Blinded`: coordinate λ (one
        // field element) and scalar r (for d + r·n), drawn at keygen — the one
        // randomness slot in the `kem` lifecycle, since `try_decapsulate` is
        // `&self` with no RNG. Carried unconditionally rather than made a
        // `B`-associated store to keep the generics simple (~40 bytes on an
        // ephemeral key); zero and unread under `Unblinded`.
        blind: Zeroizing<[u8; MAX_ELEM]>,
        scalar_blind: Zeroizing<[u8; SCALAR_BLIND_BYTES]>,
        // `Blinded` single-use guard: a fixed mask reused across ciphertexts
        // would let power traces be averaged against one constant scalar, so the
        // first `Blinded` decapsulate claims this and a second fails closed.
        // Atomic (not `Cell`) so the key stays `Sync`; every target that compiles
        // `ecdh` has atomic RMW. Unused under `Unblinded` (nothing to protect).
        spent: core::sync::atomic::AtomicBool,
        ek: EncapsulationKey<C, T, B>,
    }

    impl<C: EcdhCurve, T: ConstantTimeInt, B: Blinding> Generate for DecapsulationKey<C, T, B> {
        fn try_generate_from_rng<R: signature::rand_core::TryCryptoRng + ?Sized>(
            rng: &mut R,
        ) -> Result<Self, R::Error> {
            const {
                assert!(C::ELEM_BYTES <= MAX_ELEM, "ELEM_BYTES exceeds MAX_ELEM");
                // Under `Blinded`, the scalar blinder d + r·n uses the backend's
                // widening multiply, whose limb split lands at the field boundary
                // only at exact field width (see the sign core); require it there.
                // `Unblinded` never runs that multiply, so it needs only `>=`.
                assert!(
                    !B::BLIND || core::mem::size_of::<T>() == C::ELEM_BYTES,
                    "Blinded ECDH backend must be exactly the curve's field width"
                );
                assert!(
                    core::mem::size_of::<T>() >= C::ELEM_BYTES,
                    "backend type narrower than the curve's field element"
                );
                assert!(
                    <C::SharedSize as Unsigned>::USIZE == C::ELEM_BYTES,
                    "SharedSize must equal ELEM_BYTES"
                );
                assert!(
                    <C::Sec1Size as Unsigned>::USIZE == 1 + 2 * C::ELEM_BYTES,
                    "Sec1Size must equal 1 + 2·ELEM_BYTES"
                );
            }
            let eb = C::ELEM_BYTES;
            let n = from_be::<T>(C::N);
            let mut scalar = Zeroizing::new([0u8; MAX_ELEM]);
            let mut point = Array::<u8, C::Sec1Size>::default();
            // Rejection sampling: accept only a scalar in [1, n-1] whose public
            // key `d·G` also derives, so the `EncapsulationKey` is never left
            // all-zero (a failed derivation drops the draw rather than yielding
            // an invalid key). A draw qualifies with probability ≥ 1/2, so the
            // loop exits on the first valid one; the RNG is the sole error path.
            loop {
                signature::rand_core::TryRng::try_fill_bytes(rng, &mut scalar[..eb])?;
                let d = from_be::<T>(&scalar[..eb]);
                if !bool::from(!d.ct_is_zero() & d.ct_lt(&n)) {
                    continue;
                }
                let derived = SigningKey::<C>::from_bytes(&scalar[..eb])
                    .map(|k| k.verifying_key_sec1::<T>(point.as_mut_slice()))
                    .unwrap_or(false);
                if derived {
                    break;
                }
            }
            // Under `Blinded`, draw the DPA blinders from the same generation RNG
            // to be spent at decapsulate. A weak λ or r only weakens the masking,
            // never correctness, so no rejection is needed (λ = 0 is re-guarded in
            // the scalar mult). `Unblinded` skips the draws, leaving them zero.
            let mut blind = Zeroizing::new([0u8; MAX_ELEM]);
            let mut scalar_blind = Zeroizing::new([0u8; SCALAR_BLIND_BYTES]);
            if B::BLIND {
                signature::rand_core::TryRng::try_fill_bytes(rng, &mut blind[..eb])?;
                signature::rand_core::TryRng::try_fill_bytes(rng, &mut scalar_blind[..])?;
            }
            Ok(Self {
                scalar,
                blind,
                scalar_blind,
                spent: core::sync::atomic::AtomicBool::new(false),
                ek: EncapsulationKey {
                    point,
                    _p: PhantomData,
                },
            })
        }
    }

    impl<C: EcdhCurve + 'static, T: ConstantTimeInt + 'static, B: Blinding + 'static> Decapsulator
        for DecapsulationKey<C, T, B>
    {
        type Kem = EcdhKem<C, T, B>;
        fn encapsulation_key(&self) -> &EncapsulationKey<C, T, B> {
            &self.ek
        }
    }
    impl<C: EcdhCurve + 'static, T: ConstantTimeInt + 'static, B: Blinding + 'static> TryDecapsulate
        for DecapsulationKey<C, T, B>
    {
        type Error = InvalidKey;
        fn try_decapsulate(
            &self,
            ct: &Ciphertext<Self::Kem>,
        ) -> Result<SharedKey<Self::Kem>, InvalidKey> {
            // Validate the (public) peer point first, non-consuming — a
            // malformed ciphertext must not burn a `Blinded` one-shot key.
            if !validate_peer_sec1::<C, T>(ct.as_slice()) {
                return Err(InvalidKey);
            }
            // Under `Blinded`: claim the key atomically before running the ladder
            // — a second decapsulate finds it spent and refuses, rather than
            // rerun under the same (λ, r), which would let traces be averaged
            // against one constant scalar and void the blinding. The swap gates
            // the ladder even if `&self` is shared. `Unblinded` has no mask to
            // protect, so it stays reusable and passes empty blinders.
            let (blind, scalar_blind): (&[u8], &[u8]) = if B::BLIND {
                if self.spent.swap(true, core::sync::atomic::Ordering::Relaxed) {
                    return Err(InvalidKey);
                }
                (&self.blind[..C::ELEM_BYTES], &self.scalar_blind[..])
            } else {
                (&[], &[])
            };
            let mut shared = SharedKey::<Self::Kem>::default();
            if ecdh_shared_x_ct::<C, T>(
                &self.scalar[..C::ELEM_BYTES],
                ct.as_slice(),
                blind,
                scalar_blind,
                shared.as_mut_slice(),
            ) {
                Ok(shared)
            } else {
                Err(InvalidKey)
            }
        }
    }
}

#[cfg(test)]
mod tests;
