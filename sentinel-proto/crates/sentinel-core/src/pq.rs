//! Post-quantum protection (spec section 18): hybrids, so a message or a
//! signature is safe as long as *either* the classical or the post-quantum
//! algorithm holds.
//!
//! - **Key exchange:** X25519 + ML-KEM (FIPS 203). Someone recording
//!   traffic today to decrypt with a quantum computer later ("harvest now,
//!   decrypt later") also has to break ML-KEM. New keys are ML-KEM-1024
//!   (the level the NSA's CNSA 2.0 asks for), published next to the
//!   ML-KEM-768 key older apps use; both come from the same seed, and
//!   [`encapsulate`] / [`decapsulate`] tell them apart by size.
//! - **Signatures:** Ed25519 + ML-DSA-65 (FIPS 204), for things that must
//!   stay trustworthy for years, like signed updates. Room admin entries,
//!   moderator actions and Apps carry ML-DSA-87 (the level the NSA's CNSA
//!   2.0 asks for) next to Ed25519: see [`PqSig`].
//!
//! Symmetric parts (XChaCha20-Poly1305, BLAKE3, Argon2id, all with 256-bit
//! keys) already hold up against quantum computers.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_dsa::{MlDsa65, MlDsa87, Signature, SigningKey as DsaSigningKey, VerifyingKey as DsaVerifyingKey};
use ml_kem::{Decapsulate as _, KeyExport as _, MlKem1024, MlKem768};
use zeroize::Zeroizing;

/// ML-KEM-768 public key size.
pub const KEM_PUBLIC: usize = 1184;
/// ML-KEM-768 ciphertext size.
pub const KEM_CT: usize = 1088;
/// ML-KEM-1024 public key and ciphertext sizes.
pub const KEM1024_PUBLIC: usize = 1568;
pub const KEM1024_CT: usize = 1568;
/// ML-DSA-65 public key and signature sizes.
pub const DSA_PUBLIC: usize = 1952;
pub const DSA_SIG: usize = 3309;

/// ML-DSA-87 public key and signature sizes.
pub const DSA87_PUBLIC: usize = 2592;
pub const DSA87_SIG: usize = 4627;

type Dk = ml_kem::DecapsulationKey<MlKem768>;
type Ek = ml_kem::EncapsulationKey<MlKem768>;
type Dk1024 = ml_kem::DecapsulationKey<MlKem1024>;
type Ek1024 = ml_kem::EncapsulationKey<MlKem1024>;

/// A new ML-KEM key: its 64-byte seed (the secret).
pub fn kem_seed() -> Zeroizing<[u8; 64]> {
    let mut s = Zeroizing::new([0u8; 64]);
    s[..32].copy_from_slice(&crate::random_bytes::<32>());
    s[32..].copy_from_slice(&crate::random_bytes::<32>());
    s
}

fn dk(seed: &[u8; 64]) -> Dk {
    Dk::from_seed((*seed).into())
}

/// The ML-KEM-768 public key for a seed (what older apps can use).
pub fn kem_public(seed: &[u8; 64]) -> Vec<u8> {
    dk(seed).encapsulation_key().to_bytes().to_vec()
}

/// The ML-KEM-1024 public key for the same seed.
pub fn kem1024_public(seed: &[u8; 64]) -> Vec<u8> {
    Dk1024::from_seed((*seed).into()).encapsulation_key().to_bytes().to_vec()
}

/// An ML-KEM public key of either size.
pub fn is_kem_public(k: &[u8]) -> bool {
    k.len() == KEM_PUBLIC || k.len() == KEM1024_PUBLIC
}

/// The strongest usable key of a pair: the ML-KEM-1024 one when there is
/// one, else the ML-KEM-768 one.
pub fn best_kem<'a>(k1024: Option<&'a [u8]>, k768: Option<&'a [u8]>) -> Option<&'a [u8]> {
    k1024.filter(|k| k.len() == KEM1024_PUBLIC).or(k768.filter(|k| k.len() == KEM_PUBLIC))
}

/// Encapsulate to a public key of either size: (ciphertext, shared secret).
pub fn encapsulate(public: &[u8]) -> Option<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    // FIPS 203 encapsulation with fresh randomness from the OS.
    let m = Zeroizing::new(crate::random_bytes::<32>());
    let mut out = Zeroizing::new([0u8; 32]);
    let ct = if public.len() == KEM1024_PUBLIC {
        let key: &ml_kem::Key<Ek1024> = public.try_into().ok()?;
        let (ct, ss) = Ek1024::new(key).ok()?.encapsulate_deterministic(&(*m).into());
        out.copy_from_slice(&ss);
        ct.to_vec()
    } else {
        let key: &ml_kem::Key<Ek> = public.try_into().ok()?;
        let (ct, ss) = Ek::new(key).ok()?.encapsulate_deterministic(&(*m).into());
        out.copy_from_slice(&ss);
        ct.to_vec()
    };
    Some((ct, out))
}

/// Decapsulate a ciphertext of either size (the seed makes both keys).
pub fn decapsulate(seed: &[u8; 64], ct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if ct.len() == KEM1024_CT {
        let ct: &ml_kem::Ciphertext<MlKem1024> = ct.try_into().ok()?;
        out.copy_from_slice(&Dk1024::from_seed((*seed).into()).decapsulate(ct));
    } else {
        let ct: &ml_kem::Ciphertext<MlKem768> = ct.try_into().ok()?;
        out.copy_from_slice(&dk(seed).decapsulate(ct));
    }
    Some(out)
}

/// An ML-KEM seed derived from a secret this device already keeps (so no
/// new key needs storing), for period `n` (e.g. a month, for rotation).
pub fn kem_seed_from(label: &str, secret: &[u8; 32], n: u64) -> Zeroizing<[u8; 64]> {
    let mut m = Zeroizing::new(secret.to_vec());
    m.extend_from_slice(&n.to_le_bytes());
    let mut s = Zeroizing::new([0u8; 64]);
    s[..32].copy_from_slice(&blake3::derive_key(&format!("{label}/d"), &m));
    s[32..].copy_from_slice(&blake3::derive_key(&format!("{label}/z"), &m));
    s
}

fn hybrid_key(context: &str, bind: &[u8], x: &[u8; 32], eph_pub: &[u8; 32], kem: Option<&[u8; 32]>, kem_ct: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut m = Zeroizing::new(Vec::with_capacity(96 + bind.len() + kem_ct.len()));
    m.extend_from_slice(bind);
    m.extend_from_slice(x);
    m.extend_from_slice(eph_pub);
    if let Some(k) = kem {
        m.extend_from_slice(k);
        m.extend_from_slice(kem_ct);
    }
    Zeroizing::new(blake3::derive_key(context, &m))
}

/// Seal `plain` to someone's X25519 key and (when they have one) ML-KEM key.
/// `context` binds it to its purpose (and e.g. a room ID).
/// Format: eph_pub(32) | kem_ct_len(2) | kem_ct | nonce(24) | ciphertext.
/// `bind` ties it to something (e.g. a room ID): opening needs the same.
pub fn seal(context: &str, bind: &[u8], to_x25519: &[u8; 32], to_kem: Option<&[u8]>, plain: &[u8]) -> Option<Vec<u8>> {
    let eph = x25519_dalek::StaticSecret::from(crate::random_bytes::<32>());
    let eph_pub = x25519_dalek::PublicKey::from(&eph);
    let x = eph.diffie_hellman(&x25519_dalek::PublicKey::from(*to_x25519));
    let (kem_ct, kem_ss) = match to_kem {
        Some(pk) => {
            let (ct, ss) = encapsulate(pk)?;
            (ct, Some(ss))
        }
        None => (Vec::new(), None),
    };
    let key = hybrid_key(context, bind, x.as_bytes(), eph_pub.as_bytes(), kem_ss.as_deref(), &kem_ct);
    let nonce = crate::random_bytes::<24>();
    let ct = XChaCha20Poly1305::new(key.as_ref().into()).encrypt(XNonce::from_slice(&nonce), plain).ok()?;
    let mut out = Vec::with_capacity(32 + 2 + kem_ct.len() + 24 + ct.len());
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&(kem_ct.len() as u16).to_le_bytes());
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Some(out)
}

/// Open a [`seal`]. A sealed blob that used ML-KEM needs the KEM seed.
pub fn open(context: &str, bind: &[u8], my_x25519: &[u8; 32], my_kem: Option<&[u8; 64]>, b: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let eph_pub: [u8; 32] = b.get(..32)?.try_into().ok()?;
    let n = u16::from_le_bytes(b.get(32..34)?.try_into().ok()?) as usize;
    let kem_ct = b.get(34..34 + n)?;
    let rest = b.get(34 + n..)?;
    if rest.len() < 24 + 16 {
        return None;
    }
    let x = x25519_dalek::StaticSecret::from(*my_x25519).diffie_hellman(&x25519_dalek::PublicKey::from(eph_pub));
    let kem_ss = if n == 0 { None } else { Some(decapsulate(my_kem?, kem_ct)?) };
    let key = hybrid_key(context, bind, x.as_bytes(), &eph_pub, kem_ss.as_deref(), kem_ct);
    XChaCha20Poly1305::new(key.as_ref().into()).decrypt(XNonce::from_slice(&rest[..24]), &rest[24..]).ok().map(Zeroizing::new)
}

// ---- signatures ----

/// An ML-DSA-65 public key for a 32-byte seed.
pub fn dsa_public(seed: &[u8; 32]) -> Vec<u8> {
    let sk = DsaSigningKey::<MlDsa65>::from_seed(&(*seed).into());
    sk.expanded_key().verifying_key().encode().to_vec()
}

/// Sign with ML-DSA-65 (deterministic; `ctx` separates purposes).
pub fn dsa_sign(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let sk = DsaSigningKey::<MlDsa65>::from_seed(&(*seed).into());
    sk.expanded_key().sign_deterministic(msg, ctx).ok().map(|s| s.encode().to_vec())
}

pub fn dsa_verify(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = <&ml_dsa::EncodedVerifyingKey<MlDsa65>>::try_from(public) else { return false };
    let vk = DsaVerifyingKey::<MlDsa65>::decode(enc);
    let Ok(sig) = Signature::<MlDsa65>::try_from(sig) else { return false };
    vk.verify_with_context(msg, ctx, &sig)
}

/// An account's ML-DSA-65 key, derived from its Ed25519 seed. Nothing new
/// to store; and a quantum computer that recovers the Ed25519 secret scalar
/// from the public key still can't get the seed (it's behind a hash), so
/// it can't get this key either.
pub fn identity_dsa_seed(id: &ed25519_dalek::SigningKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key("sentinel/v0/identity-mldsa65", id.as_bytes()))
}

pub fn identity_dsa_public(id: &ed25519_dalek::SigningKey) -> Vec<u8> {
    dsa_public(&identity_dsa_seed(id))
}

/// A hybrid signing key: Ed25519 + ML-DSA-65 from one 32-byte secret.
pub struct HybridSigner {
    ed: ed25519_dalek::SigningKey,
    dsa_seed: Zeroizing<[u8; 32]>,
}

/// Its public half: Ed25519 key and ML-DSA-65 key.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HybridPublic {
    pub ed: [u8; 32],
    pub dsa: Vec<u8>,
}

impl HybridSigner {
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        let ed = ed25519_dalek::SigningKey::from_bytes(&blake3::derive_key("sentinel/v0/hybrid-ed25519", secret));
        let dsa_seed = Zeroizing::new(blake3::derive_key("sentinel/v0/hybrid-mldsa65", secret));
        HybridSigner { ed, dsa_seed }
    }

    pub fn public(&self) -> HybridPublic {
        HybridPublic { ed: self.ed.verifying_key().to_bytes(), dsa: dsa_public(&self.dsa_seed) }
    }

    /// The Ed25519 half (e.g. to sign an envelope filed under this key).
    pub fn ed_key(&self) -> &ed25519_dalek::SigningKey {
        &self.ed
    }

    /// Both signatures over `msg` (in context `ctx`).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use ed25519_dalek::Signer;
        let mut m = ctx.to_vec();
        m.extend_from_slice(msg);
        (self.ed.sign(&m).to_bytes().to_vec(), dsa_sign(&self.dsa_seed, msg, ctx).unwrap_or_default())
    }
}

impl HybridPublic {
    /// Both must verify.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], ed_sig: &[u8], dsa_sig: &[u8]) -> bool {
        use ed25519_dalek::Verifier;
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&self.ed) else { return false };
        let Ok(sig) = ed25519_dalek::Signature::from_slice(ed_sig) else { return false };
        let mut m = ctx.to_vec();
        m.extend_from_slice(msg);
        vk.verify(&m, &sig).is_ok() && dsa_verify(&self.dsa, msg, ctx, dsa_sig)
    }
}

// ---- ML-DSA-87 halves for room signatures ----

/// An ML-DSA-87 public key for a 32-byte seed.
pub fn dsa87_public(seed: &[u8; 32]) -> Vec<u8> {
    let sk = DsaSigningKey::<MlDsa87>::from_seed(&(*seed).into());
    sk.expanded_key().verifying_key().encode().to_vec()
}

pub fn dsa87_sign(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let sk = DsaSigningKey::<MlDsa87>::from_seed(&(*seed).into());
    sk.expanded_key().sign_deterministic(msg, ctx).ok().map(|s| s.encode().to_vec())
}

pub fn dsa87_verify(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = <&ml_dsa::EncodedVerifyingKey<MlDsa87>>::try_from(public) else { return false };
    let vk = DsaVerifyingKey::<MlDsa87>::decode(enc);
    let Ok(sig) = Signature::<MlDsa87>::try_from(sig) else { return false };
    vk.verify_with_context(msg, ctx, &sig)
}

/// The ML-DSA-87 seed that goes with a room signing key (the admin's or a
/// moderator's Ed25519 seed). Behind a hash, so recovering the Ed25519
/// secret from its public key doesn't give this one.
pub fn room_dsa_seed(ed_seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key("sentinel/v1/room-signer-mldsa87", ed_seed))
}

pub fn room_dsa_public(ed_seed: &[u8; 32]) -> Vec<u8> {
    dsa87_public(&room_dsa_seed(ed_seed))
}

/// Short fingerprint of an ML-DSA public key (kept where the whole key
/// would be too big, like the moderator list).
pub fn dsa_fingerprint(public: &[u8]) -> [u8; 32] {
    blake3::derive_key("sentinel/v1/mldsa-fingerprint", public)
}

/// The post-quantum half of a signature on a room object, carried in the
/// object itself as its `pq` field. Ed25519 signs the whole body (this
/// field included); ML-DSA-87 signs the body **without** this field.
///
/// Apps from before this ignore the field, so they still read everything.
/// The part ML-DSA signs is found by taking the `pq` entry out of the CBOR
/// map as it arrived, never by re-encoding the struct: fields this app
/// version doesn't know stay covered, so newer apps can add fields.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PqSig {
    #[serde(with = "bytes")]
    pub key: Vec<u8>,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

const PQ_FIELD: &str = "pq";

/// A CBOR map without its `pq` entry, written back out.
fn without_pq(body: &[u8]) -> Option<Vec<u8>> {
    let mut v: ciborium::value::Value = ciborium::from_reader(body).ok()?;
    let ciborium::value::Value::Map(m) = &mut v else { return None };
    m.retain(|(k, _)| k.as_text() != Some(PQ_FIELD));
    let mut out = Vec::new();
    ciborium::into_writer(&v, &mut out).ok()?;
    Some(out)
}

impl PqSig {
    /// Sign `unsigned`: the object encoded with its `pq` field empty.
    pub fn make(ed_seed: &[u8; 32], ctx: &[u8], unsigned: &[u8]) -> Option<Self> {
        let msg = without_pq(unsigned)?;
        let seed = room_dsa_seed(ed_seed);
        Some(PqSig { key: dsa87_public(&seed), sig: dsa87_sign(&seed, &msg, ctx)? })
    }

    /// Check against the exact body bytes it arrived in.
    pub fn check(&self, ctx: &[u8], body: &[u8]) -> bool {
        self.key.len() == DSA87_PUBLIC && self.sig.len() == DSA87_SIG && without_pq(body).is_some_and(|m| dsa87_verify(&self.key, &m, ctx, &self.sig))
    }
}

/// CBOR byte strings (not arrays of numbers) for keys and signatures.
mod bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        match ciborium::value::Value::deserialize(d)? {
            ciborium::value::Value::Bytes(b) => Ok(b),
            _ => Err(serde::de::Error::custom("expected bytes")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_seal_needs_both_keys() {
        let x = crate::random_bytes::<32>();
        let x_pub = *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x)).as_bytes();
        let seed = kem_seed();
        let pk = kem_public(&seed);
        assert_eq!(pk.len(), KEM_PUBLIC);
        let b = seal("test", b"r1", &x_pub, Some(&pk), b"room secret").unwrap();
        assert_eq!(&**open("test", b"r1", &x, Some(&seed), &b).unwrap(), b"room secret");
        // Without the ML-KEM key, or with another one: no.
        assert!(open("test", b"r1", &x, None, &b).is_none());
        assert!(open("test", b"r1", &x, Some(&kem_seed()), &b).is_none());
        assert!(open("test", b"r2", &x, Some(&seed), &b).is_none(), "bound to r1");
        // Wrong context or X25519 key: no.
        assert!(open("other", b"r1", &x, Some(&seed), &b).is_none());
        assert!(open("test", b"r1", &crate::random_bytes::<32>(), Some(&seed), &b).is_none());
        // ML-KEM-1024, from the same seed: opens with the same secret.
        let pk1024 = kem1024_public(&seed);
        assert_eq!(pk1024.len(), KEM1024_PUBLIC);
        let b = seal("test", b"r1", &x_pub, Some(&pk1024), b"room secret").unwrap();
        assert_eq!(u16::from_le_bytes([b[32], b[33]]) as usize, KEM1024_CT);
        assert_eq!(&**open("test", b"r1", &x, Some(&seed), &b).unwrap(), b"room secret");
        assert!(open("test", b"r1", &x, Some(&kem_seed()), &b).is_none());
        assert_eq!(best_kem(Some(&pk1024), Some(&pk)), Some(pk1024.as_slice()));
        assert_eq!(best_kem(None, Some(&pk)), Some(pk.as_slice()));
        assert_eq!(best_kem(Some(&pk), None), None, "a 768 key in the 1024 slot doesn't count");
        // Classical-only still works for people without an ML-KEM key yet.
        let c = seal("test", b"", &x_pub, None, b"hi").unwrap();
        assert_eq!(&**open("test", b"", &x, None, &c).unwrap(), b"hi");
        // Derived seeds: stable per (secret, period), different across them.
        let a = kem_seed_from("t", &[1; 32], 5);
        assert_eq!(*a, *kem_seed_from("t", &[1; 32], 5));
        assert_ne!(*a, *kem_seed_from("t", &[1; 32], 6));
    }

    #[test]
    fn hybrid_signatures_need_both() {
        let s = HybridSigner::from_secret(&[3u8; 32]);
        let p = s.public();
        assert_eq!(p.dsa.len(), DSA_PUBLIC);
        let (ed, dsa) = s.sign(b"release 1.2", b"update");
        assert_eq!(dsa.len(), DSA_SIG);
        assert!(p.verify(b"release 1.2", b"update", &ed, &dsa));
        assert!(!p.verify(b"release 1.3", b"update", &ed, &dsa));
        assert!(!p.verify(b"release 1.2", b"other", &ed, &dsa));
        let other = HybridSigner::from_secret(&[4u8; 32]);
        let (ed2, dsa2) = other.sign(b"release 1.2", b"update");
        assert!(!p.verify(b"release 1.2", b"update", &ed, &dsa2), "a swapped ML-DSA signature fails");
        assert!(!p.verify(b"release 1.2", b"update", &ed2, &dsa), "a swapped Ed25519 signature fails");
    }
}
