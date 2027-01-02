//! This crate's P-256 and P-384 as a software machine for
//! `krabi-crypto-hal`: [`Verify`], [`Sign`] and [`KeyExchange`].
//!
//! A consumer written against those traits can use [`Soft`] or any other
//! machine that implements them. `Soft` is zero-sized and its methods call
//! the same functions the key types do.
//!
//! ```
//! use fixed_bigint::FixedUInt;
//! use krabi_crypto_hal::{Verify, VerifyError};
//! use krabiecdsa::crypto_hal::Soft;
//!
//! let mut machine = Soft::<FixedUInt<u32, 8>>::new();
//! // Not a point on the curve: reported as `VerifyError::Invalid`.
//! assert_eq!(machine.verify(&[0; 32], &[4; 64], &[1; 64]), Err(VerifyError::Invalid));
//! ```

use core::marker::PhantomData;

use digest::typenum::Unsigned;
use digest::{KeyInit, Mac, OutputSizeUser};
use krabi_crypto_hal::alg::{ByteArray, DhAlg, EcdsaP256, EcdsaP384, P256, P384, SigAlg};
use krabi_crypto_hal::{
    ErrorKind, ErrorType, KeyExchange, KxParams, Secret, Sign, SignParams, SigningKey, Verify,
    VerifyError,
};
use zeroize::{Zeroize, Zeroizing};

use crate::signing::{
    self, ConstantTimeInt, SCALAR_BLIND_BYTES, ecdh_shared_x_ct, public_point_blinded_ct,
    sign_hedged_verified_with_pubkey,
};
use crate::{Curve, FieldFor, ScalarBytes, p256, p384, verify_for_curve_impl};

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Plain {}
    impl Sealed for super::Blinded {}

    pub trait CurveSealed {}
    impl CurveSealed for crate::p256::P256 {}
    impl CurveSealed for crate::p384::P384 {}

    /// Keeps other crates from implementing `Masking<M>` for `Blinded`
    /// with a MAC that the masking impl does not cover.
    pub trait MaskingSealed<M> {}
    impl<M> MaskingSealed<M> for super::Plain {}
    impl<M: super::KeyInit + super::Mac> MaskingSealed<M> for super::Blinded {}
}

/// A curve [`Soft`] runs, [`p256::P256`] or [`p384::P384`], and the
/// `krabi-crypto-hal` algorithm markers it implements the traits for. Sealed.
pub trait SoftCurve: Curve + sealed::CurveSealed {
    /// The ECDSA marker.
    type Ecdsa: SigAlg<
            Input = Self::Scalar,
            PublicKey = Self::Pair,
            Signature = Self::Pair,
            Entropy = Self::Scalar,
        >;
    /// The key-exchange marker.
    type Group: DhAlg<Entropy = Self::Scalar, Public = Self::Pair, Shared = Self::Scalar>;
    /// One field element or scalar.
    #[doc(hidden)]
    type Scalar: ByteArray + Zeroize + Copy;
    /// Two field elements: `x || y` or `r || s`.
    #[doc(hidden)]
    type Pair: ByteArray;
    /// A SEC1 uncompressed point.
    #[doc(hidden)]
    type Sec1: ByteArray;
}

impl SoftCurve for p256::P256 {
    type Ecdsa = EcdsaP256;
    type Group = P256;
    type Scalar = [u8; 32];
    type Pair = [u8; 64];
    type Sec1 = [u8; 65];
}

impl SoftCurve for p384::P384 {
    type Ecdsa = EcdsaP384;
    type Group = P384;
    type Scalar = [u8; 48];
    type Pair = [u8; 96];
    type Sec1 = [u8; 97];
}

/// Whether a machine masks its secret scalar multiplications against
/// power and EM analysis. Sealed to [`Plain`] and [`Blinded`].
pub trait Hardening: sealed::Sealed {
    const BLIND: bool;
}

/// Constant-time, unmasked.
pub enum Plain {}

/// Constant-time, with projective-coordinate and scalar masks on the
/// scalar multiplications of key exchange and signing: `d·G` in `generate`
/// and [`Soft::import_signing_key`], `d·P` in `agree`, `k·G` in `sign`.
///
/// The masks are derived with the MAC `M`, so the machine needs no
/// generator of its own: from the entropy for an import or a signature, and
/// from the ephemeral scalar for a key exchange, whose entropy is that
/// scalar. They are as unpredictable as that entropy, which must be secret and fresh for
/// each operation. The carrier `Tct` must be exactly as wide as the field:
///
/// ```compile_fail
/// use fixed_bigint::FixedUInt;
/// use krabi_crypto_hal::alg::P256;
/// use krabi_crypto_hal::{KeyExchange, Secret};
/// use krabiecdsa::crypto_hal::{Blinded, Soft};
///
/// type Wide = FixedUInt<u32, 12, const_num_traits::Ct>;
/// let mut machine = Soft::<Wide, Wide, hmac::Hmac<sha2::Sha256>, Blinded>::new();
/// let secret: Secret<P256, _> = machine.generate(&[1; 32], &mut [0; 64]).unwrap();
/// machine.agree(secret, &[0; 64], &mut [0; 32]);
/// ```
pub enum Blinded {}

impl Hardening for Plain {
    const BLIND: bool = false;
}

impl Hardening for Blinded {
    const BLIND: bool = true;
}

/// Stands in for the MAC on a machine that only verifies or only does
/// unmasked key exchange.
pub enum NoMac {}

/// One curve, `C`, in software: P-256 by default, or [`p384::P384`].
///
/// - `Tv` carries verification, which works on public data.
/// - `Tct` is the constant-time carrier for signing and key exchange.
///   Signing needs it exactly as wide as the field; unmasked key exchange
///   accepts a wider one.
/// - `M` is the HMAC for the RFC 6979 nonce and the masks, with a hash at
///   least as wide as the field: `Hmac<Sha256>` for P-256, `Hmac<Sha384>`
///   for P-384. It is keyed with secrets, so it should wipe its state when
///   dropped: `hmac` and `sha2` do with their `zeroize` features.
/// - `H` is [`Plain`] or [`Blinded`].
///
/// To use both curves, hold one `Soft` per curve.
#[allow(clippy::type_complexity)] // a variance marker
pub struct Soft<Tv, Tct = Tv, M = NoMac, H = Plain, C = p256::P256>(
    PhantomData<fn() -> (Tv, Tct, M, H, C)>,
);

impl<Tv, Tct, M, H, C> Soft<Tv, Tct, M, H, C> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<Tv, Tct, M, H, C> Default for Soft<Tv, Tct, M, H, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Tv, Tct, M, H, C> Clone for Soft<Tv, Tct, M, H, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Tv, Tct, M, H, C> Copy for Soft<Tv, Tct, M, H, C> {}

impl<Tv, Tct, M, H, C> core::fmt::Debug for Soft<Tv, Tct, M, H, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Soft")
    }
}

fn sec1<C: SoftCurve>(point: &C::Pair) -> C::Sec1 {
    let mut sec1 = C::Sec1::zeroed();
    let (tag, xy) = sec1.as_mut().split_at_mut(1);
    tag[0] = 4;
    xy.copy_from_slice(point.as_ref());
    sec1
}

/// The public point of `scalar`, or `None` when it is outside `[1, n-1]`.
fn public_point<C: SoftCurve, Tct: ConstantTimeInt>(scalar: &C::Scalar) -> Option<C::Sec1> {
    let mut point = C::Sec1::zeroed();
    signing::SigningKey::<C>::from_bytes(scalar.as_ref())?
        .verifying_key_sec1::<Tct>(point.as_mut())
        .then_some(point)
}

/// [`public_point`] with the multiplication masked by `masks`.
fn masked_public_point<C: SoftCurve, Tct: ConstantTimeInt>(
    scalar: &C::Scalar,
    masks: &Masks<C>,
) -> Option<C::Sec1> {
    let mut point = C::Sec1::zeroed();
    public_point_blinded_ct::<C, Tct>(
        scalar.as_ref(),
        masks.coordinate.as_ref(),
        &masks.scalar[..],
        point.as_mut(),
    )
    .then_some(point)
}

const SIGN_MASK: &[u8] = b"krabiecdsa sign mask";
const IMPORT_MASK: &[u8] = b"krabiecdsa import mask";
const GENERATE_MASK: &[u8] = b"krabiecdsa ecdh gen mask";
const AGREE_MASK: &[u8] = b"krabiecdsa ecdh agree mask";

struct Masks<C: SoftCurve> {
    coordinate: Zeroizing<C::Scalar>,
    scalar: Zeroizing<[u8; SCALAR_BLIND_BYTES]>,
}

impl<C: SoftCurve> Masks<C> {
    /// The masks for one scalar multiplication: `MAC(key, domain || index
    /// || context)` for each. `context` is of fixed length per `domain`, so
    /// the input needs no framing.
    fn derive<M: KeyInit + Mac>(
        key: &[u8],
        domain: &[u8],
        context: &[u8],
    ) -> Result<Self, ErrorKind> {
        const {
            assert!(
                <M as OutputSizeUser>::OutputSize::USIZE >= C::ELEM_BYTES,
                "the MAC's output is narrower than a field element"
            );
        }
        let mut masks = Self {
            coordinate: Zeroizing::new(C::Scalar::zeroed()),
            scalar: Zeroizing::new([0; SCALAR_BLIND_BYTES]),
        };
        let outputs: [&mut [u8]; 2] = [masks.coordinate.as_mut(), &mut masks.scalar[..]];
        for (index, out) in (0u8..).zip(outputs) {
            let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| ErrorKind::Backend)?;
            mac.update(domain);
            mac.update(&[index]);
            mac.update(context);
            let mut tag = mac.finalize().into_bytes();
            out.copy_from_slice(&tag[..out.len()]);
            tag.as_mut_slice().zeroize();
        }
        Ok(masks)
    }

    fn parts(masks: &Option<Self>) -> (&[u8], &[u8]) {
        match masks {
            Some(masks) => (masks.coordinate.as_ref(), &masks.scalar[..]),
            None => (&[], &[]),
        }
    }
}

impl<Tv, Tct, M, H, C> ErrorType for Soft<Tv, Tct, M, H, C> {
    type Error = ErrorKind;
}

impl<Tv: FieldFor + ScalarBytes, Tct, M, H, C: SoftCurve> Verify<C::Ecdsa>
    for Soft<Tv, Tct, M, H, C>
{
    fn verify(
        &mut self,
        input: &C::Scalar,
        public_key: &C::Pair,
        signature: &C::Pair,
    ) -> Result<(), VerifyError<ErrorKind>> {
        let (r, s) = signature.as_ref().split_at(C::ELEM_BYTES);
        if verify_for_curve_impl::<C, Tv>(sec1::<C>(public_key).as_ref(), input.as_ref(), r, s) {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

/// A signing key held by [`Soft`]: the scalar, wiped on drop, and its
/// public point.
pub struct SoftSigningKey<C: SoftCurve = p256::P256> {
    scalar: Zeroizing<C::Scalar>,
    public: C::Sec1,
}

impl<C: SoftCurve> core::fmt::Debug for SoftSigningKey<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SoftSigningKey").finish_non_exhaustive()
    }
}

impl<Tv, Tct, M, H, C> Soft<Tv, Tct, M, H, C>
where
    Tct: ConstantTimeInt,
    H: Masking<M>,
    C: SoftCurve,
{
    /// Takes the big-endian private scalar `raw` and computes the public
    /// key. A [`Blinded`] machine masks `d·G` with `entropy`, which must be
    /// fresh as for [`Sign::sign`]; a [`Plain`] one ignores it.
    /// [`ErrorKind::InvalidInput`] when `raw` is outside `[1, n-1]`.
    pub fn import_signing_key(
        &mut self,
        raw: &C::Scalar,
        entropy: &C::Scalar,
    ) -> Result<SigningKey<C::Ecdsa, SoftSigningKey<C>>, ErrorKind> {
        let public = H::import_point::<C, Tct>(raw, entropy)?.ok_or(ErrorKind::InvalidInput)?;
        Ok(SigningKey::new(SoftSigningKey {
            scalar: Zeroizing::new(*raw),
            public,
        }))
    }
}

impl<Tv, Tct, M, H, C: SoftCurve> SignParams<C::Ecdsa> for Soft<Tv, Tct, M, H, C> {
    type SigningKey = SoftSigningKey<C>;
}

impl<Tv, Tct, M, H, C> Sign<C::Ecdsa> for Soft<Tv, Tct, M, H, C>
where
    Tv: FieldFor + ScalarBytes,
    Tct: ConstantTimeInt,
    M: KeyInit + Mac,
    H: Hardening,
    C: SoftCurve,
{
    fn public_key(
        &mut self,
        key: &SigningKey<C::Ecdsa, SoftSigningKey<C>>,
        out: &mut C::Pair,
    ) -> Result<(), ErrorKind> {
        out.as_mut()
            .copy_from_slice(&key.as_inner().public.as_ref()[1..]);
        Ok(())
    }

    /// The nonce is RFC 6979's with `entropy` as its additional input, and
    /// the signature is verified before it is returned. On any error
    /// `signature` is zeroed; [`ErrorKind::Backend`] is that check failing.
    fn sign(
        &mut self,
        key: &SigningKey<C::Ecdsa, SoftSigningKey<C>>,
        input: &C::Scalar,
        entropy: &C::Scalar,
        signature: &mut C::Pair,
    ) -> Result<(), ErrorKind> {
        const {
            assert!(
                core::mem::size_of::<Tct>() == C::ELEM_BYTES,
                "signing needs a carrier exactly as wide as the field"
            );
        }
        signature.as_mut().zeroize();
        let key = key.as_inner();
        // Keyed with the entropy and not the signing key, so the long-term
        // scalar enters no MAC but RFC 6979's. The masks are as unpredictable
        // as the entropy.
        let masks = if H::BLIND {
            Some(Masks::<C>::derive::<M>(
                entropy.as_ref(),
                SIGN_MASK,
                input.as_ref(),
            )?)
        } else {
            None
        };
        let (coordinate, scalar) = Masks::parts(&masks);
        let (r, s) = signature.as_mut().split_at_mut(C::ELEM_BYTES);
        if sign_hedged_verified_with_pubkey::<C, Tct, Tv, M>(
            key.scalar.as_ref(),
            key.public.as_ref(),
            input.as_ref(),
            entropy.as_ref(),
            coordinate,
            scalar,
            r,
            s,
        ) {
            Ok(())
        } else {
            Err(ErrorKind::Backend)
        }
    }
}

/// An ephemeral scalar held by [`Soft`], wiped on drop.
pub struct SoftSecret<C: SoftCurve = p256::P256>(Zeroizing<C::Scalar>);

impl<C: SoftCurve> core::fmt::Debug for SoftSecret<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SoftSecret").finish_non_exhaustive()
    }
}

impl<Tv, Tct, M, H, C: SoftCurve> KxParams<C::Group> for Soft<Tv, Tct, M, H, C> {
    type Secret = SoftSecret<C>;
}

/// What differs between a [`Plain`] and a [`Blinded`] key import or key
/// exchange. A plain one needs no MAC. Sealed.
pub trait Masking<M>: Hardening + sealed::MaskingSealed<M> {
    #[doc(hidden)]
    fn import_point<C: SoftCurve, Tct: ConstantTimeInt>(
        scalar: &C::Scalar,
        entropy: &C::Scalar,
    ) -> Result<Option<C::Sec1>, ErrorKind>;
    #[doc(hidden)]
    fn public_point<C: SoftCurve, Tct: ConstantTimeInt>(
        scalar: &C::Scalar,
    ) -> Result<Option<C::Sec1>, ErrorKind>;
    #[doc(hidden)]
    fn agree_masks<C: SoftCurve>(
        scalar: &C::Scalar,
        peer: &C::Pair,
    ) -> Result<Option<MaskSet<C>>, ErrorKind>;
}

#[doc(hidden)]
pub struct MaskSet<C: SoftCurve>(Masks<C>);

impl<M> Masking<M> for Plain {
    fn import_point<C: SoftCurve, Tct: ConstantTimeInt>(
        scalar: &C::Scalar,
        _: &C::Scalar,
    ) -> Result<Option<C::Sec1>, ErrorKind> {
        Ok(public_point::<C, Tct>(scalar))
    }

    fn public_point<C: SoftCurve, Tct: ConstantTimeInt>(
        scalar: &C::Scalar,
    ) -> Result<Option<C::Sec1>, ErrorKind> {
        Ok(public_point::<C, Tct>(scalar))
    }

    fn agree_masks<C: SoftCurve>(
        _: &C::Scalar,
        _: &C::Pair,
    ) -> Result<Option<MaskSet<C>>, ErrorKind> {
        Ok(None)
    }
}

impl<M: KeyInit + Mac> Masking<M> for Blinded {
    fn import_point<C: SoftCurve, Tct: ConstantTimeInt>(
        scalar: &C::Scalar,
        entropy: &C::Scalar,
    ) -> Result<Option<C::Sec1>, ErrorKind> {
        // Keyed with the entropy, so the long-term scalar enters no MAC.
        let masks = Masks::<C>::derive::<M>(entropy.as_ref(), IMPORT_MASK, &[])?;
        Ok(masked_public_point::<C, Tct>(scalar, &masks))
    }

    fn public_point<C: SoftCurve, Tct: ConstantTimeInt>(
        scalar: &C::Scalar,
    ) -> Result<Option<C::Sec1>, ErrorKind> {
        let masks = Masks::<C>::derive::<M>(scalar.as_ref(), GENERATE_MASK, &[])?;
        Ok(masked_public_point::<C, Tct>(scalar, &masks))
    }

    fn agree_masks<C: SoftCurve>(
        scalar: &C::Scalar,
        peer: &C::Pair,
    ) -> Result<Option<MaskSet<C>>, ErrorKind> {
        // `agree` consumes the secret, so each scalar is used with one peer.
        // The peer point goes into the masks in case a caller generates twice
        // from the same entropy.
        Masks::derive::<M>(scalar.as_ref(), AGREE_MASK, peer.as_ref())
            .map(|masks| Some(MaskSet(masks)))
    }
}

impl<Tv, Tct, M, H, C> KeyExchange<C::Group> for Soft<Tv, Tct, M, H, C>
where
    Tct: ConstantTimeInt,
    H: Masking<M>,
    C: SoftCurve,
{
    /// `entropy` is the scalar. [`ErrorKind::InvalidInput`] when it is outside
    /// `[1, n-1]`; the caller retries with fresh entropy.
    fn generate(
        &mut self,
        entropy: &C::Scalar,
        public: &mut C::Pair,
    ) -> Result<Secret<C::Group, SoftSecret<C>>, ErrorKind> {
        let point = H::public_point::<C, Tct>(entropy)?.ok_or(ErrorKind::InvalidInput)?;
        public.as_mut().copy_from_slice(&point.as_ref()[1..]);
        Ok(Secret::new(SoftSecret(Zeroizing::new(*entropy))))
    }

    /// [`ErrorKind::InvalidInput`] when `peer` is not a point on the curve;
    /// `shared` is then zeroed.
    fn agree(
        &mut self,
        secret: Secret<C::Group, SoftSecret<C>>,
        peer: &C::Pair,
        shared: &mut C::Scalar,
    ) -> Result<(), ErrorKind> {
        const {
            assert!(
                !H::BLIND || core::mem::size_of::<Tct>() == C::ELEM_BYTES,
                "a blinded machine needs a carrier exactly as wide as the field"
            );
        }
        shared.zeroize();
        let scalar = secret.into_inner().0;
        let masks = H::agree_masks::<C>(&scalar, peer)?.map(|MaskSet(masks)| masks);
        let (coordinate, scalar_mask) = Masks::parts(&masks);
        if ecdh_shared_x_ct::<C, Tct>(
            scalar.as_ref(),
            sec1::<C>(peer).as_ref(),
            coordinate,
            scalar_mask,
            shared.as_mut(),
        ) {
            Ok(())
        } else {
            shared.zeroize();
            Err(ErrorKind::InvalidInput)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AGREE_MASK, GENERATE_MASK, IMPORT_MASK, Masks, SIGN_MASK};
    use crate::p256::P256;

    type Hmac = hmac::Hmac<sha2::Sha256>;

    fn masks(key: u8, domain: &[u8], context: &[u8]) -> ([u8; 32], [u8; 8]) {
        let masks = Masks::<P256>::derive::<Hmac>(&[key; 32], domain, context).unwrap();
        (*masks.coordinate, *masks.scalar)
    }

    #[test]
    fn masks_are_set_and_follow_every_input() {
        let base = masks(1, SIGN_MASK, &[7; 32]);
        assert_ne!(base.0, [0; 32]);
        assert_ne!(base.1, [0; 8]);
        assert_ne!(base.0[..8], base.1);
        assert_eq!(base, masks(1, SIGN_MASK, &[7; 32]));
        for other in [
            masks(2, SIGN_MASK, &[7; 32]),
            masks(1, SIGN_MASK, &[8; 32]),
            masks(1, GENERATE_MASK, &[7; 32]),
            masks(1, AGREE_MASK, &[7; 32]),
            masks(1, IMPORT_MASK, &[7; 32]),
        ] {
            assert_ne!(base.0, other.0);
            assert_ne!(base.1, other.1);
        }
    }
}
