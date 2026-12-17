//! The person key: 32 bytes that stand for the person, the root every kist's alias is derived from ([`crate::alias`]).
//!
//! - **Derived**, since 2026-12-14, from the identity seed ([`derived`]): the same on every device that attests, so it is never minted, kept, sealed or lost.
//! - **Never minted.** The key of 2026-11-12 was 32 random bytes kept as a fact of the person's space, sealed under the fleet key; a rotation left the owner's sealed under a key no device kept (2026-12-13). Its mint and its settle are gone from this crate (owner, 2026-12-14; photon docs/identity-anchor.md "Migration": retired, never read, never minted).
//! - **What is left of the fact** is its shape, for the one dated conversion that carries a version 0 space's fact byte for byte ([`crate::space::v0`], thru [`fields_of`]). The seal and the open below exist for that conversion's tests alone.

#[cfg(all(test, feature = "fanout"))]
use crate::space::{Entry, Space};
#[cfg(all(test, feature = "fanout"))]
use alloc::vec::Vec;
#[cfg(feature = "fanout")]
use vsf::types::EtType;
#[cfg(feature = "fanout")]
use vsf::VsfType;

/// The person key's kind in the space of the fleet whose key is `fleet_key` (the registry's "person key").
#[cfg(all(test, feature = "fanout"))]
fn kind(fleet_key: &[u8; 32]) -> [u8; 32] {
    crate::space::kinds::PERSON_KEY.id(&crate::space::kind_key(fleet_key))
}

/// The context the person key is derived from the identity seed under (owner, 2026-12-14: "Yes on the deriving person key form identity"; photon docs/identity-anchor.md).
pub const DERIVE_CONTEXT: &str = "fgtw 2026-12-14 person key from the identity seed v0";

/// The person key of the identity whose seed this is: one derivation, the same on every device that attests, so it is never minted, kept, sealed or lost.
/// It replaces the minted key of 2026-11-12, which a fleet key rotation left sealed under a key no device kept (the owner's fleet, 2026-12-13).
/// NOT A SECRET from whoever knows the handle, since the identity seed is the handle's: an alias made from it is a name, so nothing is sealed under an alias-derived key and what an alias signs is trusted only with a fleet member's signature beside it.
pub fn derived(identity_seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(DERIVE_CONTEXT, identity_seed)
}

/// The context of a person key's id (the fact's id, one way from the key).
pub const ID_CONTEXT: &str = "ferros 2026-11-12 person key id v0";
/// The context of the key the person key is sealed under, from the fleet key.
#[cfg(all(test, feature = "fanout"))]
const SEAL_CONTEXT: &str = "ferros 2026-11-12 person key XChaCha20-Poly1305 v0";

/// A person key's id: one way from the key, what its fact is kept by, so two minted keys are two facts and neither writes over the other.
pub fn id(key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(ID_CONTEXT, key)
}

/// What the space holds of the person key, as this device can see it with the fleet key it holds.
#[cfg(all(test, feature = "fanout"))]
#[derive(Debug, PartialEq)]
pub enum Found {
    /// No person key fact in the space.
    None,
    /// The person key, opened under this fleet key, with its id and when it was minted.
    Key { key: [u8; 32], id: [u8; 32], minted: i64 },
    /// The fleet's person key (the first minted) is sealed under a fleet key this device does not hold, or does not open: never mint over it; wait for a device that holds the key to seal it under the current one.
    Elsewhere { id: [u8; 32], minted: i64 },
}

/// The fields of a person key's fact: its id, when it was minted, the fleet key's fingerprint it is sealed under, and the wrap. None for a fact that is not one.
#[cfg(all(test, feature = "fanout"))]
fn fields(e: &Entry) -> Option<([u8; 32], i64, [u8; 32], &[u8])> {
    fields_of(&e.id, &e.value)
}

/// [`fields`] from a fact's id and value alone, for a reader that holds them outside an [`Entry`] (the version 0 conversion, `space::v0`).
#[cfg(feature = "fanout")]
pub(crate) fn fields_of<'a>(fact_id: &[VsfType], value: &'a [VsfType]) -> Option<([u8; 32], i64, [u8; 32], &'a [u8])> {
    let id = match fact_id {
        [VsfType::hb(b)] => <[u8; 32]>::try_from(b.as_slice()).ok()?,
        _ => return None,
    };
    let (mut minted, mut kfp, mut wrap) = (None, None, None);
    for v in value {
        match v {
            VsfType::e(EtType::e6(t)) => minted = Some(*t),
            VsfType::hb(b) => kfp = <[u8; 32]>::try_from(b.as_slice()).ok(),
            VsfType::v(w, b) if *w == vsf::crypto_algorithms::WRAP_XCHACHA20POLY1305 => wrap = Some(b.as_slice()),
            _ => {}
        }
    }
    Some((id, minted?, kfp?, wrap?))
}

/// The associated data a person key is sealed with: the identity's handle proof, the fleet key's fingerprint and the key's id, so a wrap opens only for its own identity, under its own fleet key, as its own fact.
#[cfg(all(test, feature = "fanout"))]
fn aad(handle_proof: &[u8; 32], kfp: &[u8; 32], id: &[u8; 32]) -> Vec<u8> {
    let mut a = Vec::with_capacity(96);
    a.extend_from_slice(handle_proof);
    a.extend_from_slice(kfp);
    a.extend_from_slice(id);
    a
}

/// The person key as the space holds it, opened with `fleet_key`: the first minted of its facts (the earliest stamp, then the smaller id), never a later one while that one does not open here.
#[cfg(all(test, feature = "fanout"))]
pub fn find(space: &Space, handle_proof: &[u8; 32], fleet_key: &[u8; 32]) -> Found {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
    // Read rekeyed under this fleet key: a fact written under the key before a rotation is still the person key's, and minting over it would change every alias.
    let space = space.rekeyed(&crate::space::kind_key(fleet_key));
    let Some((id, minted, kfp, wrap)) = space.live(&kind(fleet_key)).filter_map(fields).min_by(|a, b| (a.1, a.0).cmp(&(b.1, b.0))) else {
        return Found::None;
    };
    let elsewhere = Found::Elsewhere { id, minted };
    if crate::fanout::fleet_key_fingerprint(fleet_key) != kfp {
        return elsewhere;
    }
    // WHY: the wrap comes from another device or fgtw.org; shorter than a nonce and a tag it is not one, and the split below would panic.
    if wrap.len() < 24 + 16 {
        return elsewhere;
    }
    let (nonce, ct) = wrap.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().unwrap();
    let mut sk = blake3::derive_key(SEAL_CONTEXT, fleet_key);
    let opened = XChaCha20Poly1305::new((&sk).into()).decrypt((&nonce).into(), Payload { msg: ct, aad: &aad(handle_proof, &kfp, &id) });
    sk.fill(0);
    let Ok(mut plain) = opened else { return elsewhere };
    // WHY: an authenticated wrap of another length was sealed by something that is not this module; a key is 32 bytes.
    if plain.len() != 32 {
        plain.fill(0);
        return elsewhere;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&plain);
    plain.fill(0);
    if self::id(&key) != id {
        key.fill(0);
        return elsewhere;
    }
    Found::Key { key, id, minted }
}

/// The person key's fact written into the space, sealed under `fleet_key` (a fresh nonce from [`crate::random32`]): at its mint, or again under a new fleet key with the same `minted` stamp. `by` is this device's key, `now` the Eagle time; the write is stamped past the fact's last. True when the space changed.
#[cfg(all(test, feature = "fanout"))]
pub fn put(space: &mut Space, key: &[u8; 32], minted: i64, handle_proof: &[u8; 32], fleet_key: &[u8; 32], by: &[u8; 32], now: i64) -> Result<bool, alloc::string::String> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
    let id = id(key);
    let kfp = crate::fanout::fleet_key_fingerprint(fleet_key);
    let r = crate::random32();
    let nonce: [u8; 24] = r[..24].try_into().unwrap();
    let mut sk = blake3::derive_key(SEAL_CONTEXT, fleet_key);
    let ct = XChaCha20Poly1305::new((&sk).into()).encrypt((&nonce).into(), Payload { msg: key, aad: &aad(handle_proof, &kfp, &id) });
    sk.fill(0);
    let ct = ct.map_err(|_| alloc::string::String::from("person key: seal failed"))?;
    let mut wrap = nonce.to_vec();
    wrap.extend_from_slice(&ct);
    let fact_id = alloc::vec![VsfType::hb(id.to_vec())];
    let kk = crate::space::kind_key(fleet_key);
    // The space under this fleet key's kinds first, so a re-seal after a rotation writes over the fact sealed under the key before (one fact per person key) rather than beside it.
    space.rekey(&kk);
    let updated = space.get(&crate::space::kinds::PERSON_KEY.id(&kk), &fact_id).map_or(now, |e| now.max(e.updated + 1));
    let value = alloc::vec![VsfType::e(EtType::e6(minted)), VsfType::hb(kfp.to_vec()), VsfType::v(vsf::crypto_algorithms::WRAP_XCHACHA20POLY1305, wrap)];
    Ok(space.put(crate::space::kinds::PERSON_KEY.entry(&kk, fact_id, value, updated, *by, false)))
}


#[cfg(test)]
mod tests {
    use super::*;

    const HP: [u8; 32] = [0x11; 32];
    const FK: [u8; 32] = [0x22; 32];
    const FK1: [u8; 32] = [0x33; 32];
    const ME: [u8; 32] = [0x44; 32];
    const SIB: [u8; 32] = [0x55; 32];

    #[cfg(feature = "fanout")]
    #[test]
    fn put_find_round_trip_thru_the_document() {
        let key = [7; 32];
        let mut s = Space::new();
        assert_eq!(find(&s, &HP, &FK), Found::None);
        assert!(put(&mut s, &key, 100, &HP, &FK, &ME, 100).unwrap());
        // As kept in the vault and handed between devices: the document, never the key in the clear.
        let doc = s.to_doc(101).unwrap();
        assert!(!doc.windows(32).any(|w| w == key));
        let back = Space::from_doc(&doc).unwrap();
        assert_eq!(find(&back, &HP, &FK), Found::Key { key, id: id(&key), minted: 100 });
        // Another identity's handle proof does not open it.
        assert_eq!(find(&back, &[0x12; 32], &FK), Found::Elsewhere { id: id(&key), minted: 100 });
    }

    /// A person fact a device cannot open (sealed under the key before a rotation) rides along untouched: merged into a device's own space, written to the document, the whole sealed under the new key for fgtw.org and opened again, it is still there, still under the old key, and a device holding that key opens it (docs/IDENTITY-SPACE.md "A rotation that left the person key behind", 2026-11-17).
    #[cfg(feature = "fanout")]
    #[test]
    fn a_fact_this_device_cannot_open_rides_along() {
        let key = [7; 32];
        let mut theirs = Space::new();
        put(&mut theirs, &key, 100, &HP, &FK, &SIB, 100).unwrap();
        // This device holds only the new key: its own space merges the fact in without opening it.
        let mut mine = Space::new();
        mine.merge(theirs);
        assert_eq!(find(&mine, &HP, &FK1), Found::Elsewhere { id: id(&key), minted: 100 });
        // Its push: the document sealed under the new key, as fgtw.org keeps it, and opened again there.
        let sealed = crate::space::seal(&mine.to_doc(101).unwrap(), &HP, &FK1).unwrap();
        let back = Space::from_doc(&crate::space::open(&sealed, &HP, &FK1).unwrap()).unwrap();
        assert_eq!(back, mine);
        assert_eq!(find(&back, &HP, &FK1), Found::Elsewhere { id: id(&key), minted: 100 });
        // A device that still holds the old key opens it from that copy, and can seal it again under the new one.
        assert_eq!(find(&back, &HP, &FK), Found::Key { key, id: id(&key), minted: 100 });
    }

    #[cfg(feature = "fanout")]
    #[test]
    fn of_two_facts_the_first_minted_is_the_one_found() {
        let first = [1; 32];
        let later = [3; 32];
        let mut a = Space::new();
        put(&mut a, &first, 100, &HP, &FK, &ME, 100).unwrap();
        let mut b = Space::new();
        put(&mut b, &later, 120, &HP, &FK, &SIB, 120).unwrap();
        let (mut ab, mut ba) = (a.clone(), b.clone());
        ab.merge(b);
        ba.merge(a);
        assert_eq!(ab, ba);
        assert_eq!(find(&ab, &HP, &FK), Found::Key { key: first, id: id(&first), minted: 100 });
        // Re-sealed later under a new key, the first stays first: its mint stamp, not its write stamp, decides.
        put(&mut ab, &first, 100, &HP, &FK1, &ME, 500).unwrap();
        put(&mut ab, &later, 120, &HP, &FK1, &SIB, 400).unwrap();
        assert_eq!(find(&ab, &HP, &FK1), Found::Key { key: first, id: id(&first), minted: 100 });
        // While the first is sealed under a key this device does not hold, the later one is never taken instead.
        let mut c = Space::new();
        put(&mut c, &first, 100, &HP, &FK, &ME, 100).unwrap();
        put(&mut c, &later, 120, &HP, &FK1, &SIB, 120).unwrap();
        assert_eq!(find(&c, &HP, &FK1), Found::Elsewhere { id: id(&first), minted: 100 });
    }

    #[cfg(feature = "fanout")]
    #[test]
    fn a_swapped_wrap_does_not_open() {
        let a = [1; 32];
        let b = [3; 32];
        let mut sa = Space::new();
        put(&mut sa, &a, 100, &HP, &FK, &ME, 100).unwrap();
        let mut sb = Space::new();
        put(&mut sb, &b, 100, &HP, &FK, &ME, 100).unwrap();
        // b's wrap under a's id: the id is bound in, so it does not open.
        let mut e = sa.entries()[0].clone();
        e.value = sb.entries()[0].value.clone();
        e.updated += 1;
        let mut s = Space::new();
        s.put(e);
        assert_eq!(find(&s, &HP, &FK), Found::Elsewhere { id: id(&a), minted: 100 });
    }
}

#[cfg(test)]
mod derived_tests {
    /// The derivation is pinned: ferros's kernel and Photon must compute the same bytes from the same seed, and a changed context changes every person's alias.
    #[test]
    fn the_derived_person_key_is_pinned() {
        let key = super::derived(&[0x11; 32]);
        assert_eq!(key, blake3::derive_key("fgtw 2026-12-14 person key from the identity seed v0", &[0x11; 32]));
        assert_ne!(key, super::derived(&[0x12; 32]));
        assert_ne!(key, [0x11; 32]);
    }
}
