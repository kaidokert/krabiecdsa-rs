#![cfg(feature = "krabi-crypto-hal")]

use core::cell::Cell;

use digest::common::{InvalidLength, Key, KeySizeUser};
use digest::{FixedOutput, KeyInit, MacMarker, Output, OutputSizeUser, Update};
use fixed_bigint::FixedUInt;
use krabi_crypto_hal::alg::{EcdsaP256, EcdsaP384, P256, P384};
use krabi_crypto_hal::{
    Error as _, ErrorKind, KeyExchange, Secret, Sign, SigningKey, Verify, VerifyError,
};
use krabiecdsa::crypto_hal::{self, Blinded, Soft, SoftSigningKey};
use krabiecdsa::p256::VerifyingKey;
use sha2::Digest;
use signature::hazmat::PrehashVerifier;

type U256 = FixedUInt<u32, 8>;
type U256Ct = FixedUInt<u32, 8, const_num_traits::Ct>;
type Hmac = hmac::Hmac<sha2::Sha256>;
type Plain = Soft<U256, U256Ct, Hmac>;
type Masked = Soft<U256, U256Ct, Hmac, Blinded>;
/// Wider than the field, like the single carrier a consumer uses for every
/// algorithm.
type Wide = FixedUInt<u32, 12>;
type WideCt = FixedUInt<u32, 12, const_num_traits::Ct>;

thread_local! {
    static KEYINGS: Cell<usize> = const { Cell::new(0) };
}

/// HMAC-SHA-256 that counts how often it is keyed.
struct Counted(Hmac);

impl KeySizeUser for Counted {
    type KeySize = <Hmac as KeySizeUser>::KeySize;
}

impl KeyInit for Counted {
    fn new(key: &Key<Self>) -> Self {
        KEYINGS.set(KEYINGS.get() + 1);
        Self(<Hmac as KeyInit>::new(key))
    }

    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength> {
        KEYINGS.set(KEYINGS.get() + 1);
        <Hmac as KeyInit>::new_from_slice(key).map(Self)
    }
}

impl Update for Counted {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.0, data);
    }
}

impl OutputSizeUser for Counted {
    type OutputSize = <Hmac as OutputSizeUser>::OutputSize;
}

impl FixedOutput for Counted {
    fn finalize_into(self, out: &mut Output<Self>) {
        self.0.finalize_into(out);
    }
}

impl MacMarker for Counted {}

fn keyings(run: impl FnOnce()) -> usize {
    KEYINGS.set(0);
    run();
    KEYINGS.get()
}

/// The P-256 key of RFC 6979 A.2.5.
const D: [u8; 32] = hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
const UX: [u8; 32] = hex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
const UY: [u8; 32] = hex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
/// The group order, the smallest scalar that is out of range.
const N: [u8; 32] = hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

const fn hex<const N: usize>(text: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("not upper-case hex"),
        }
    }
    let text = text.as_bytes();
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = nibble(text[2 * i]) << 4 | nibble(text[2 * i + 1]);
        i += 1;
    }
    out
}

fn digest(message: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(message).into()
}

/// A consumer of any two machines that do P-256 key exchange.
fn handshake<A, B>(mut a: A, mut b: B) -> Result<([u8; 32], [u8; 32]), ErrorKind>
where
    A: KeyExchange<P256>,
    B: KeyExchange<P256>,
{
    let (mut a_public, mut b_public) = ([0; 64], [0; 64]);
    let a_secret = a
        .generate(&[0x11; 32], &mut a_public)
        .map_err(|e| e.kind())?;
    let b_secret = b
        .generate(&[0x22; 32], &mut b_public)
        .map_err(|e| e.kind())?;
    let (mut a_shared, mut b_shared) = ([0; 32], [0; 32]);
    a.agree(a_secret, &b_public, &mut a_shared)
        .map_err(|e| e.kind())?;
    b.agree(b_secret, &a_public, &mut b_shared)
        .map_err(|e| e.kind())?;
    Ok((a_shared, b_shared))
}

fn sign<M: Sign<EcdsaP256, SigningKey = SoftSigningKey>>(
    machine: &mut M,
    key: &SigningKey<EcdsaP256, SoftSigningKey>,
    message: &[u8],
    entropy: u8,
) -> [u8; 64] {
    let mut signature = [0; 64];
    machine
        .sign(key, &digest(message), &[entropy; 32], &mut signature)
        .unwrap();
    signature
}

#[test]
fn the_public_key_of_a_known_scalar() {
    let mut machine = Plain::new();
    let key = machine.import_signing_key(&D, &[1; 32]).unwrap();
    let mut public = [0; 64];
    machine.public_key(&key, &mut public).unwrap();
    assert_eq!(public[..32], UX);
    assert_eq!(public[32..], UY);

    let secret: Secret<P256, _> = machine.generate(&D, &mut public).unwrap();
    assert_eq!(public[..32], UX);
    assert_eq!(public[32..], UY);
    machine.discard_secret(secret).unwrap();
}

#[test]
fn signs_what_it_and_the_key_types_verify() {
    for masked in [false, true] {
        let (mut plain, mut blinded) = (Plain::new(), Masked::new());
        let key = plain.import_signing_key(&D, &[1; 32]).unwrap();
        let signature = if masked {
            sign(&mut blinded, &key, b"sample", 1)
        } else {
            sign(&mut plain, &key, b"sample", 1)
        };
        let mut public = [0; 64];
        plain.public_key(&key, &mut public).unwrap();
        assert_eq!(
            plain.verify(&digest(b"sample"), &public, &signature),
            Ok(())
        );
        assert_eq!(
            plain.verify(&digest(b"other"), &public, &signature),
            Err(VerifyError::Invalid)
        );
        let mut sec1 = [4; 65];
        sec1[1..].copy_from_slice(&public);
        VerifyingKey::<U256>::from_sec1_bytes(sec1)
            .verify_prehash(&digest(b"sample"), &signature)
            .unwrap();
    }
}

#[test]
fn entropy_hedges_the_nonce_and_masks_do_not_change_the_signature() {
    let (mut plain, mut blinded) = (Plain::new(), Masked::new());
    let key = plain.import_signing_key(&D, &[1; 32]).unwrap();
    let first = sign(&mut plain, &key, b"sample", 1);
    assert_eq!(first, sign(&mut plain, &key, b"sample", 1));
    assert_ne!(first, sign(&mut plain, &key, b"sample", 2));
    assert_eq!(first, sign(&mut blinded, &key, b"sample", 1));
}

#[test]
fn a_scalar_out_of_range_is_invalid_input() {
    let mut machine = Plain::new();
    for scalar in [[0; 32], N, [0xff; 32]] {
        assert_eq!(
            machine.import_signing_key(&scalar, &[1; 32]).err(),
            Some(ErrorKind::InvalidInput)
        );
        let mut public = [0xaa; 64];
        assert_eq!(
            KeyExchange::<P256>::generate(&mut machine, &scalar, &mut public).err(),
            Some(ErrorKind::InvalidInput)
        );
    }
}

#[test]
fn two_machines_agree_masked_or_not() {
    let plain = handshake(Plain::new(), Plain::new()).unwrap();
    assert_eq!(plain.0, plain.1);
    assert_ne!(plain.0, [0; 32]);
    assert_eq!(handshake(Masked::new(), Plain::new()), Ok(plain));
    assert_eq!(handshake(&mut Plain::new(), &mut Masked::new()), Ok(plain));
    // Key exchange alone needs no MAC on an unmasked machine.
    assert_eq!(
        handshake(Soft::<U256, U256Ct>::new(), Plain::new()),
        Ok(plain)
    );
}

#[test]
fn a_peer_that_is_not_on_the_curve_is_invalid_input() {
    let mut machine = Plain::new();
    let mut public = [0; 64];
    let secret = machine.generate(&[0x11; 32], &mut public).unwrap();
    public[63] ^= 1;
    let mut shared = [0xaa; 32];
    assert_eq!(
        machine.agree(secret, &public, &mut shared),
        Err(ErrorKind::InvalidInput)
    );
    assert_eq!(shared, [0; 32]);
}

#[test]
fn a_blinded_machine_derives_masks_where_a_plain_one_does_not() {
    type Plain = Soft<U256, U256Ct, Counted>;
    type Masked = Soft<U256, U256Ct, Counted, Blinded>;
    let mut public = [0; 64];

    assert_eq!(
        keyings(|| {
            let _ = handshake(Plain::new(), Plain::new());
        }),
        0
    );
    // Two masks for each of two `generate` and two `agree` calls.
    assert_eq!(
        keyings(|| {
            let _ = handshake(Masked::new(), Masked::new());
        }),
        8
    );
    let (mut plain_public, mut masked_public) = ([0; 64], [0; 64]);
    let plain: Secret<P256, _> = Plain::new().generate(&D, &mut plain_public).unwrap();
    let masked: Secret<P256, _> = Masked::new().generate(&D, &mut masked_public).unwrap();
    assert_eq!(plain_public, masked_public);
    drop((plain, masked));

    let key = Plain::new().import_signing_key(&D, &[1; 32]).unwrap();
    Plain::new().public_key(&key, &mut public).unwrap();
    let nonce_only = keyings(|| {
        sign(&mut Plain::new(), &key, b"sample", 1);
    });
    let with_masks = keyings(|| {
        sign(&mut Masked::new(), &key, b"sample", 1);
    });
    assert_eq!(with_masks, nonce_only + 2);

    let mut masked_public = [0; 64];
    let mut imported = None;
    assert_eq!(
        keyings(|| {
            imported = Some(Masked::new().import_signing_key(&D, &[2; 32]).unwrap());
        }),
        2
    );
    Masked::new()
        .public_key(&imported.unwrap(), &mut masked_public)
        .unwrap();
    assert_eq!(masked_public, public);
}

#[test]
fn a_plain_machine_imports_verifies_and_agrees_on_a_wide_carrier() {
    let mut wide = Soft::<Wide, WideCt>::new();
    assert!(wide.import_signing_key(&D, &[1; 32]).is_ok());
    let mut narrow = Plain::new();
    let key = narrow.import_signing_key(&D, &[1; 32]).unwrap();
    let signature = sign(&mut narrow, &key, b"sample", 1);
    let mut public = [0; 64];
    narrow.public_key(&key, &mut public).unwrap();
    assert_eq!(wide.verify(&digest(b"sample"), &public, &signature), Ok(()));
    assert_eq!(handshake(wide, narrow), handshake(narrow, narrow));
}

#[test]
fn malformed_keys_and_signatures_are_verdicts() {
    let mut machine = Plain::new();
    let key = machine.import_signing_key(&D, &[1; 32]).unwrap();
    let good = sign(&mut machine, &key, b"sample", 1);
    let mut public = [0; 64];
    machine.public_key(&key, &mut public).unwrap();
    let input = digest(b"sample");

    assert_eq!(
        machine.verify(&input, &[0; 64], &good),
        Err(VerifyError::Invalid)
    );
    assert_eq!(
        machine.verify(&input, &[0xff; 64], &good),
        Err(VerifyError::Invalid)
    );
    let mut zero_r = good;
    zero_r[..32].fill(0);
    assert_eq!(
        machine.verify(&input, &public, &zero_r),
        Err(VerifyError::Invalid)
    );
    let mut s_is_n = good;
    s_is_n[32..].copy_from_slice(&N);
    assert_eq!(
        machine.verify(&input, &public, &s_is_n),
        Err(VerifyError::Invalid)
    );
}

#[test]
fn a_peer_outside_the_field_is_invalid_input() {
    for peer in [[0; 64], [0xff; 64]] {
        for masked in [false, true] {
            let mut shared = [0xaa; 32];
            let outcome = if masked {
                let mut machine = Masked::new();
                let secret = machine.generate(&[0x11; 32], &mut [0; 64]).unwrap();
                machine.agree(secret, &peer, &mut shared)
            } else {
                let mut machine = Plain::new();
                let secret = machine.generate(&[0x11; 32], &mut [0; 64]).unwrap();
                machine.agree(secret, &peer, &mut shared)
            };
            assert_eq!(outcome, Err(ErrorKind::InvalidInput));
            assert_eq!(shared, [0; 32]);
        }
    }
}

#[cfg(feature = "ecdh")]
mod against_the_kem_types {
    use core::convert::Infallible;

    use kem::{Decapsulator, Generate, KeyExport, TryDecapsulate};
    use krabi_crypto_hal::KeyExchange;
    use krabiecdsa::ecdh::DecapsulationKey;
    use signature::rand_core::{TryCryptoRng, TryRng};

    use super::{Masked, U256Ct};

    /// A generator that hands out fixed octets, to give the KEM types the
    /// scalar a machine was given as entropy.
    struct Fixed<'a>(&'a [u8]);

    impl TryRng for Fixed<'_> {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
            let (head, rest) = self.0.split_at(out.len());
            out.copy_from_slice(head);
            self.0 = rest;
            Ok(())
        }
    }

    impl TryCryptoRng for Fixed<'_> {}

    #[test]
    fn agrees_with_the_kem_types_on_the_same_scalar() {
        let ours = DecapsulationKey::<krabiecdsa::p256::P256, U256Ct>::try_generate_from_rng(
            &mut Fixed(&[0x11; 32]),
        )
        .unwrap();
        let theirs = DecapsulationKey::<krabiecdsa::p256::P256, U256Ct>::try_generate_from_rng(
            &mut Fixed(&[0x22; 32]),
        )
        .unwrap();
        let expected = ours
            .try_decapsulate(&theirs.encapsulation_key().to_bytes())
            .unwrap();

        let mut machine = Masked::new();
        let mut public = [0; 64];
        let secret = machine.generate(&[0x11; 32], &mut public).unwrap();
        assert_eq!(public, ours.encapsulation_key().to_bytes()[1..]);
        let peer: [u8; 64] = theirs.encapsulation_key().to_bytes()[1..]
            .try_into()
            .unwrap();
        let mut shared = [0; 32];
        machine.agree(secret, &peer, &mut shared).unwrap();
        assert_eq!(shared, expected[..]);
    }
}

mod p384 {
    use krabiecdsa::p384::{P384 as Curve, VerifyingKey};

    use super::*;

    type Hmac384 = hmac::Hmac<sha2::Sha384>;
    type Plain = Soft<Wide, WideCt, Hmac384, crypto_hal::Plain, Curve>;
    type Masked = Soft<Wide, WideCt, Hmac384, Blinded, Curve>;

    /// The P-384 key of RFC 6979 A.2.6.
    const D: [u8; 48] = hex(
        "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
    );
    const UX: [u8; 48] = hex(
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
    );
    const UY: [u8; 48] = hex(
        "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
    );
    const N: [u8; 48] = hex(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    );

    fn digest(message: &[u8]) -> [u8; 48] {
        sha2::Sha384::digest(message).into()
    }

    fn handshake<A, B>(mut a: A, mut b: B) -> Result<([u8; 48], [u8; 48]), ErrorKind>
    where
        A: KeyExchange<P384>,
        B: KeyExchange<P384>,
    {
        let (mut a_public, mut b_public) = ([0; 96], [0; 96]);
        let a_secret = a
            .generate(&[0x11; 48], &mut a_public)
            .map_err(|e| e.kind())?;
        let b_secret = b
            .generate(&[0x22; 48], &mut b_public)
            .map_err(|e| e.kind())?;
        let (mut a_shared, mut b_shared) = ([0; 48], [0; 48]);
        a.agree(a_secret, &b_public, &mut a_shared)
            .map_err(|e| e.kind())?;
        b.agree(b_secret, &a_public, &mut b_shared)
            .map_err(|e| e.kind())?;
        Ok((a_shared, b_shared))
    }

    fn sign<M: Sign<EcdsaP384, SigningKey = SoftSigningKey<Curve>>>(
        machine: &mut M,
        key: &SigningKey<EcdsaP384, SoftSigningKey<Curve>>,
        message: &[u8],
        entropy: u8,
    ) -> [u8; 96] {
        let mut signature = [0; 96];
        machine
            .sign(key, &digest(message), &[entropy; 48], &mut signature)
            .unwrap();
        signature
    }

    #[test]
    fn the_public_key_of_a_known_scalar() {
        let mut machine = Plain::new();
        let key = machine.import_signing_key(&D, &[1; 48]).unwrap();
        let mut public = [0; 96];
        machine.public_key(&key, &mut public).unwrap();
        assert_eq!(public[..48], UX);
        assert_eq!(public[48..], UY);

        for masked in [false, true] {
            let mut public = [0; 96];
            let secret: Secret<P384, _> = if masked {
                Masked::new().generate(&D, &mut public).unwrap()
            } else {
                machine.generate(&D, &mut public).unwrap()
            };
            assert_eq!(public[..48], UX);
            assert_eq!(public[48..], UY);
            drop(secret);
        }
    }

    #[test]
    fn signs_what_it_and_the_key_types_verify() {
        let (mut plain, mut blinded) = (Plain::new(), Masked::new());
        let key = plain.import_signing_key(&D, &[1; 48]).unwrap();
        let mut public = [0; 96];
        plain.public_key(&key, &mut public).unwrap();
        let mut sec1 = [4; 97];
        sec1[1..].copy_from_slice(&public);

        let signature = sign(&mut plain, &key, b"sample", 1);
        assert_eq!(signature, sign(&mut blinded, &key, b"sample", 1));
        assert_ne!(signature, sign(&mut plain, &key, b"sample", 2));
        assert_eq!(
            plain.verify(&digest(b"sample"), &public, &signature),
            Ok(())
        );
        assert_eq!(
            plain.verify(&digest(b"other"), &public, &signature),
            Err(VerifyError::Invalid)
        );
        VerifyingKey::<Wide>::from_sec1_bytes(sec1)
            .verify_prehash(&digest(b"sample"), &signature)
            .unwrap();
    }

    #[test]
    fn a_scalar_out_of_range_is_invalid_input() {
        let mut machine = Plain::new();
        for scalar in [[0; 48], N, [0xff; 48]] {
            assert_eq!(
                machine.import_signing_key(&scalar, &[1; 48]).err(),
                Some(ErrorKind::InvalidInput)
            );
            assert_eq!(
                KeyExchange::<P384>::generate(&mut machine, &scalar, &mut [0; 96]).err(),
                Some(ErrorKind::InvalidInput)
            );
        }
    }

    #[test]
    fn two_machines_agree_masked_or_not() {
        let plain = handshake(Plain::new(), Plain::new()).unwrap();
        assert_eq!(plain.0, plain.1);
        assert_ne!(plain.0, [0; 48]);
        assert_eq!(handshake(Masked::new(), Plain::new()), Ok(plain));
        assert_eq!(handshake(&mut Plain::new(), &mut Masked::new()), Ok(plain));
    }

    #[test]
    fn a_peer_that_is_not_on_the_curve_is_invalid_input() {
        let mut machine = Masked::new();
        let mut public = [0; 96];
        let secret = machine.generate(&[0x11; 48], &mut public).unwrap();
        public[95] ^= 1;
        let mut shared = [0xaa; 48];
        assert_eq!(
            machine.agree(secret, &public, &mut shared),
            Err(ErrorKind::InvalidInput)
        );
        assert_eq!(shared, [0; 48]);
    }

    /// The two curves on one carrier pair, as a consumer that verifies on both
    /// curves would hold them.
    #[test]
    fn one_carrier_verifies_both_curves() {
        let mut p256 = Soft::<Wide>::new();
        let mut p384 = Soft::<Wide, Wide, crypto_hal::NoMac, crypto_hal::Plain, Curve>::new();
        let key = Plain::new().import_signing_key(&D, &[1; 48]).unwrap();
        let signature = sign(&mut Plain::new(), &key, b"sample", 1);
        let mut public = [0; 96];
        Plain::new().public_key(&key, &mut public).unwrap();
        assert_eq!(p384.verify(&digest(b"sample"), &public, &signature), Ok(()));
        assert_eq!(
            Verify::<EcdsaP256>::verify(&mut p256, &[0; 32], &[4; 64], &[1; 64]),
            Err(VerifyError::Invalid)
        );
    }
}
