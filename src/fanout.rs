//! Per-member fan-out — sealed per-device delivery of the current fleet key (photon docs/fleet-key.md).
//!
//! v2 (the ira fan-out): ONE fleet key, sealed separately to every unlocked member's permanent device ira — the pubkey already in the genesis-verified membership chain.
//! The wrap KEK is hybrid: per-wrap X25519 ECDH to the member ira (opening requires that machine's ira SECRET — a thief holding the identity seed still opens nothing but its own locked-out device's wrap) ‖ the identity seed (a quantum harvester who breaks the curve still needs the seed).
//! An identity-seed-only KEK is FORBIDDEN: a stolen attested device holds the seed, and a lock would be paper.
//! Wraps bind the key FINGERPRINT, not the publish revision, so grow publishes (add a wrap, same key) never invalidate existing wraps.
//! The key is minted only at genesis and on shrink (lock, self-departure); a locked/departed device is simply not a wrap target under the new key — and there is NO seal-under-the-prior-key chain (that would be a skeleton key).
//! THE PAST runs the other way (photon docs/identity-anchor.md §4, 2026-12-15): every fleet key a rotation replaced rides the fan-out sealed under the CURRENT key ([`PastKey`]), so a device holding the current key opens whatever an older one sealed, and a locked-out device, which never gets the new key, reads nothing forward.
//! A device recovers the current key by trial-decrypting its own wrap with its ira keypair + the identity seed — no live sibling, no ceremony, no side channel; the ira re-derives from the machine oracle, so a wiped device recovers by construction.
//!
//! This is the crypto core; the always-online transport that posts/fetches these blobs (and drives grow/shrink publishes) is the client's job.

use crate::keys::Keypair;
use ed25519_dalek::VerifyingKey;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// A fresh random fleet key — minted at genesis and on shrink only; devices RECEIVE the current one from the fan-out.
pub fn new_fleet_key() -> [u8; 32] {
    crate::random32()
}

/// The key's public identity: identifies the fleet key without revealing it. Same fingerprint across publishes = same key (a grow); a new fingerprint = a mint happened (a shrink) and the state slots are re-sealed under it.
pub fn fleet_key_fingerprint(fleet_key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("photon.fleetkey.fp.v1", fleet_key)
}

// Version rides as a literal binary numeral, never an ASCII digit baked into the string (repo convention 2026-08-01).
const FANOUT_DOMAIN_TEXT: &[u8] = b"PHOTON_FLEET_FANOUT_v";
const FANOUT_MAGIC: &[u8; 3] = b"PFO";
pub const FANOUT_VERSION: u8 = 3;

/// One sealed copy of the fleet key for one (unlabelled) member. `epk` is a per-wrap ephemeral X25519 public; `commit` binds the ciphertext to the exact derived key (KEY-COMMITTING — so a malicious member can't craft one `ct` that opens to different keys for two devices, the invisible-salamander split); `ct` is XChaCha20-Poly1305(fleet_key) under the hybrid-derived key. No recipient label — a device recomputes `commit` to find its own — so the slot carries only a count, never recipient pubkeys.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FanoutWrap {
    pub epk: [u8; 32],
    pub commit: [u8; 32],
    pub ct: Vec<u8>,
}

/// Ed25519 device pubkey → its X25519 (Montgomery) counterpart, so we can seal to a key already in the membership chain. The matching secret side is `SigningKey::to_scalar_bytes` (§`fanout_open`); `to_montgomery` and the clamped scalar agree on the same point.
fn ed_to_x25519_public(ed_pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    Some(VerifyingKey::from_bytes(ed_pubkey).ok()?.to_montgomery().to_bytes())
}

/// Derive the per-wrap AEAD key AND its key-commitment from the ECDH shared secret + the identity seed (the hybrid: ira-secret possession, seed harvest-hardening).
/// Binds the FLEET (`handle_proof`) and the KEY (`kfp`), so a wrap is valid only for (this fleet, this key, this recipient) — no cross-fleet or cross-key splicing. The ROTATOR is deliberately NOT bound: a grow appends wraps minted by a different publisher than the original minter, so a rotator bind would strand every pre-grow wrap — and it bought nothing, because splicing a valid wrap of the SAME key is a no-op and any other key fails its fingerprint. The revision is not bound either (grows must not invalidate wraps). `epk` MUST stay in this hash: it is what makes each wrap's key unique, which is what makes the fixed AEAD nonce safe — never derive the key from `shared` alone. The 64-byte XOF splits into `(aead_key, commit)`; `commit` binds `ct` to this exact key (defeats the partitioning-oracle / invisible-salamander attack that Poly1305 alone allows) and doubles as the recipient selector.
#[allow(clippy::too_many_arguments)]
fn fanout_keys(
    handle_proof: &[u8; 32],
    kfp: &[u8; 32],
    recipient_ed: &[u8; 32],
    shared: &[u8; 32],
    epk: &[u8; 32],
    recipient_xpk: &[u8; 32],
    identity_seed: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut h = blake3::Hasher::new();
    h.update(FANOUT_DOMAIN_TEXT);
    h.update(&[FANOUT_VERSION]);
    h.update(handle_proof);
    h.update(kfp);
    // Bind the canonical Ed25519 device pubkey too: to_montgomery drops the sign bit, so two distinct Ed25519 keys can share a Montgomery u — this disambiguates them.
    h.update(recipient_ed);
    h.update(epk);
    h.update(recipient_xpk);
    h.update(shared);
    h.update(identity_seed);
    let mut out = [0u8; 64];
    h.finalize_xof().fill(&mut out);
    let mut ak = [0u8; 32];
    let mut cm = [0u8; 32];
    ak.copy_from_slice(&out[..32]);
    cm.copy_from_slice(&out[32..]);
    (ak, cm)
}

/// Seal `fleet_key` separately to each member ira for `(handle_proof, kfp)`. `members` carries bare ed25519 device pubkeys straight off the membership chain — the caller passes every UNLOCKED member (its own device included); a locked or departed ira is simply omitted and cannot recover the key.
pub fn fanout_seal(
    handle_proof: &[u8; 32],
    fleet_key: &[u8; 32],
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
) -> Result<Vec<FanoutWrap>, String> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    use x25519_dalek::{PublicKey as XPublic, StaticSecret};
    let kfp = fleet_key_fingerprint(fleet_key);
    let mut wraps = Vec::with_capacity(members.len());
    for member_ed in members {
        let recipient_xpk =
            ed_to_x25519_public(member_ed).ok_or_else(|| "fanout: bad member pubkey".to_string())?;
        // Fresh ephemeral per wrap → the key is unique per wrap → a zero nonce is safe (no reuse).
        let esk = StaticSecret::from(crate::random32());
        let epk = XPublic::from(&esk).to_bytes();
        let ss = esk.diffie_hellman(&XPublic::from(recipient_xpk));
        // Reject a low-order member pubkey (a zero/small-order shared secret would be attacker-predictable).
        if !ss.was_contributory() {
            return Err("fanout: member pubkey is low-order".into());
        }
        let shared = ss.to_bytes();
        let (ak, commit) = fanout_keys(
            handle_proof,
            &kfp,
            member_ed,
            &shared,
            &epk,
            &recipient_xpk,
            identity_seed,
        );
        // XChaCha20-Poly1305 with a fixed 24-byte zero nonce — safe because `ak` is unique per wrap (fresh ephemeral epk per member), so no nonce is ever reused across distinct plaintexts.
        let ct = XChaCha20Poly1305::new((&ak).into())
            .encrypt((&[0u8; 24]).into(), fleet_key.as_slice())
            .map_err(|_| "fanout: seal failed".to_string())?;
        wraps.push(FanoutWrap { epk, commit, ct });
    }
    Ok(wraps)
}

/// Recover the fleet key for `(handle_proof, kfp)` by finding this device's wrap (via the key-commitment) and decrypting with the ira keypair + the identity seed. `None` if this device has no wrap (locked, departed, or a blob for a different key). The recovered key is verified against `kfp` — a blob whose wraps and fingerprint disagree is refused.
pub fn fanout_open(
    handle_proof: &[u8; 32],
    kfp: &[u8; 32],
    wraps: &[FanoutWrap],
    device_key: &Keypair,
    identity_seed: &[u8; 32],
) -> Option<[u8; 32]> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    use x25519_dalek::{PublicKey as XPublic, StaticSecret};
    let my_xsk = StaticSecret::from(device_key.secret.to_scalar_bytes());
    let my_xpk = device_key.public.to_montgomery().to_bytes();
    let my_ed = device_key.public.to_bytes();
    for w in wraps {
        let ss = my_xsk.diffie_hellman(&XPublic::from(w.epk));
        // Reject a low-order/attacker-chosen epk (a zero shared secret would let a malicious member install a chosen key).
        if !ss.was_contributory() {
            continue;
        }
        let shared = ss.to_bytes();
        let (ak, commit) = fanout_keys(
            handle_proof,
            kfp,
            &my_ed,
            &shared,
            &w.epk,
            &my_xpk,
            identity_seed,
        );
        // Key-commitment gate: accept only a wrap bound to THIS exact derived key (defeats a crafted ct that opens under two keys), which doubles as the recipient selector.
        if commit != w.commit {
            continue;
        }
        if let Ok(pt) = XChaCha20Poly1305::new((&ak).into()).decrypt((&[0u8; 24]).into(), w.ct.as_slice()) {
            if let Ok(k) = <[u8; 32]>::try_from(pt.as_slice()) {
                // The blob's fingerprint must name the key its wraps actually carry.
                if fleet_key_fingerprint(&k) == *kfp {
                    return Some(k);
                }
            }
        }
    }
    None
}

/// One fleet key a rotation replaced, sealed under the current one: its fingerprint in the clear (it names the key, as the header's names the current one) and the key itself as XChaCha20-Poly1305 ciphertext.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PastKey {
    pub kfp: [u8; 32],
    pub ct: Vec<u8>,
}

const PAST_MAGIC: &[u8; 3] = b"PST";
/// A sealed past key on the wire: 32 bytes of key and the 16-byte tag.
const PAST_CT_LEN: usize = 48;
/// The most past keys one fan-out carries; the parser refuses more before it allocates.
/// A key is minted at genesis and on a lock or a departure, so a person's fleet reaches this only by a thousand removals.
pub const PAST_MOST: usize = 1 << 10;

/// The AEAD key one past entry is sealed under: the current fleet key, bound to the fleet and to the past key's fingerprint.
/// One key seals one plaintext only (the key that fingerprint names), so the fixed nonce is never used twice for different bytes, and a re-seal at a grow gives the same ciphertext.
fn past_aead_key(handle_proof: &[u8; 32], current: &[u8; 32], prior_kfp: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw 2026-12-15 fleet key past v0");
    h.update(current);
    h.update(handle_proof);
    h.update(prior_kfp);
    *h.finalize().as_bytes()
}

/// Seal `priors` (fleet keys a rotation replaced, oldest first) under `current` for the fan-out that publishes `current`.
pub fn past_seal(handle_proof: &[u8; 32], current: &[u8; 32], priors: &[[u8; 32]]) -> Result<Vec<PastKey>, String> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    let mut out = Vec::with_capacity(priors.len());
    for prior in priors {
        let kfp = fleet_key_fingerprint(prior);
        let ak = past_aead_key(handle_proof, current, &kfp);
        let ct = XChaCha20Poly1305::new((&ak).into()).encrypt((&[0u8; 24]).into(), prior.as_slice()).map_err(|_| "fanout: past seal failed".to_string())?;
        out.push(PastKey { kfp, ct });
    }
    Ok(out)
}

/// The past keys of a fan-out, opened with the fleet key it publishes, oldest first.
/// An entry that does not open, or opens to a key its fingerprint does not name, is left out: the holder of the current key wrote it, so such an entry is damage, and the others still stand.
pub fn past_open(handle_proof: &[u8; 32], current: &[u8; 32], past: &[PastKey]) -> Vec<[u8; 32]> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    let mut out = Vec::with_capacity(past.len());
    for p in past {
        let ak = past_aead_key(handle_proof, current, &p.kfp);
        let Ok(pt) = XChaCha20Poly1305::new((&ak).into()).decrypt((&[0u8; 24]).into(), p.ct.as_slice()) else { continue };
        let Ok(k) = <[u8; 32]>::try_from(pt.as_slice()) else { continue };
        if fleet_key_fingerprint(&k) == p.kfp {
            out.push(k);
        }
    }
    out
}

/// The past the next fan-out carries for `key`: what the fan-out before it carried, and every older key the publisher itself holds (`known`, oldest first; at a mint it ends in the key being replaced), sealed under `key`.
/// The fan-out before opens under `key` at a grow (the key did not move) and under the replaced key at a mint, which is among `known`; one that opens under neither gives nothing, and `known` alone is carried.
/// Past [`PAST_MOST`] the oldest are left behind.
pub fn past_carry(handle_proof: &[u8; 32], before: Option<&Fanout>, known: &[[u8; 32]], key: &[u8; 32]) -> Result<Vec<PastKey>, String> {
    let mut priors: Vec<[u8; 32]> = Vec::new();
    if let Some(f) = before {
        if let Some(opener) = core::iter::once(key).chain(known.iter()).find(|k| fleet_key_fingerprint(k) == f.kfp) {
            priors = past_open(handle_proof, opener, &f.past);
        }
    }
    for k in known {
        if !priors.contains(k) {
            priors.push(*k);
        }
    }
    priors.retain(|k| k != key);
    // WHY: the parser refuses a fan-out past PAST_MOST, so a publisher holding more keeps the newest; the slice starts in bounds because the length is past PAST_MOST here.
    if priors.len() > PAST_MOST {
        priors.drain(..priors.len() - PAST_MOST);
    }
    past_seal(handle_proof, key, &priors)
}

/// The past keys a fan-out blob carries, opened with the fleet key it publishes (oldest first); none from a blob that does not parse or publishes another key.
pub fn past_of_blob(handle_proof: &[u8; 32], blob: &[u8], key: &[u8; 32]) -> Vec<[u8; 32]> {
    match fanout_from_bytes_full(blob) {
        Ok(f) if f.kfp == fleet_key_fingerprint(key) => past_open(handle_proof, key, &f.past),
        _ => Vec::new(),
    }
}

/// [`fanout_to_bytes_past`] with no past: the fan-out as every build before 2026-12-15 wrote it.
pub fn fanout_to_bytes(revision: u64, kfp: &[u8; 32], rotator_ed: &[u8; 32], epoch_pub: &crate::pq::KeyBundle, wraps: &[FanoutWrap]) -> Vec<u8> {
    fanout_to_bytes_past(revision, kfp, rotator_ed, epoch_pub, wraps, &[])
}

/// Serialize a fan-out (revision + kfp + rotator + epoch public bundle + wraps) for the always-online slot. Opaque per-wrap ciphertext, so a plain length-framed layout; the envelope on the wire stays VSF. `revision` sits at the same offset as every prior version's epoch, so the worker's version-agnostic monotonic guard reads it unchanged. The rotator's device pubkey is public (it is in the membership chain).
/// The past follows the wraps as a trailer (`PST`, a count, then a fingerprint and a sealed key each) and is left off when empty: a build from before it reads the wraps and stops, so the version does not move and no flag day is needed.
pub fn fanout_to_bytes_past(revision: u64, kfp: &[u8; 32], rotator_ed: &[u8; 32], epoch_pub: &crate::pq::KeyBundle, wraps: &[FanoutWrap], past: &[PastKey]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(FANOUT_MAGIC);
    out.push(FANOUT_VERSION);
    out.extend_from_slice(&revision.to_be_bytes());
    out.extend_from_slice(kfp);
    out.extend_from_slice(rotator_ed);
    // v3: the epoch public bundle — what a verifier holding nothing but this header checks a current-membership proof against. Framed by length so a fourth scheme never moves the wrap count.
    let ep = epoch_pub.to_bytes();
    out.extend_from_slice(&(ep.len() as u16).to_be_bytes());
    out.extend_from_slice(&ep);
    out.extend_from_slice(&(wraps.len() as u32).to_be_bytes());
    for w in wraps {
        out.extend_from_slice(&w.epk);
        out.extend_from_slice(&w.commit);
        out.extend_from_slice(&(w.ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&w.ct);
    }
    if !past.is_empty() {
        out.extend_from_slice(PAST_MAGIC);
        out.extend_from_slice(&(past.len() as u32).to_be_bytes());
        for p in past {
            out.extend_from_slice(&p.kfp);
            out.extend_from_slice(&p.ct);
        }
    }
    out
}

// The version-agnostic revision reader lives at the crate root (`crate::fanout_blob_epoch`) because the WORKER needs it without compiling any fan-out crypto; re-exported so fan-out call sites read naturally.
pub use crate::fanout_blob_epoch;

/// A parsed fan-out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fanout {
    pub revision: u64,
    pub kfp: [u8; 32],
    pub rotator_ed: [u8; 32],
    /// The epoch public bundle from the header — see [`crate::pq::epoch_bundle`]. A member re-derives it from the key it recovers and refuses a header that disagrees.
    pub epoch_pub: crate::pq::KeyBundle,
    pub wraps: Vec<FanoutWrap>,
    /// The fleet keys a rotation replaced, each sealed under the current one, oldest first; empty from a build that carried none.
    pub past: Vec<PastKey>,
}

/// Whether `fanout`, published under the fleet key `key`, still names the epoch bundle of before the move to the Spirix lattice scheme ([`crate::pq::LATTICE_MOVE`]): its holder then writes it again under the same key (a grow), and the new header names the Spirix bundle, so epoch proofs leave Falcon without a rotation (owner, 2026-12-22).
/// False for a fan-out under any other key: a device behind a rotation rewrites nothing.
/// Told by the header's mask alone, so asking costs no keygen.
pub fn epoch_header_behind(fanout: &Fanout, key: &[u8; 32]) -> bool {
    crate::pq::LATTICE_MOVE && epoch_header_behind_on(fanout, key)
}

/// [`epoch_header_behind`] with the switch thrown, whatever it reads.
pub fn epoch_header_behind_on(fanout: &Fanout, key: &[u8; 32]) -> bool {
    fanout.kfp == fleet_key_fingerprint(key) && fanout.epoch_pub.mask() & (1 << crate::fleet::scheme::FALCON512) != 0
}

/// [`fanout_from_bytes_full`] as the `(revision, kfp, rotator, wraps)` view every pre-v3 caller reads.
pub fn fanout_from_bytes(bytes: &[u8]) -> Result<(u64, [u8; 32], [u8; 32], Vec<FanoutWrap>), String> {
    fanout_from_bytes_full(bytes).map(|f| (f.revision, f.kfp, f.rotator_ed, f.wraps))
}

/// Parse a fan-out blob. Bounds-checked — a truncated or corrupt blob fails rather than panicking. A pre-v3 blob fails the version gate and reads as an error the caller treats as absent — the first v3 publish steps OVER it (hard flag-day, no read-both), using [`fanout_blob_epoch`] to keep the revision monotonic across the boundary.
pub fn fanout_from_bytes_full(bytes: &[u8]) -> Result<Fanout, String> {
    let mut p = 0usize;
    let take = |p: &mut usize, n: usize| -> Result<&[u8], String> {
        // WHY/PROOF: `n` is a u32 length off the wire, and on the wasm32 worker `*p + n` overflowed usize, which panicked in debug and in release wrapped past the check into a slice panic (security audit FGTW-08).
        // `*p <= bytes.len()` always holds (it only advances past a check that passed), so the subtraction cannot underflow.
        if n > bytes.len() - *p {
            return Err("fanout: truncated".into());
        }
        let s = &bytes[*p..*p + n];
        *p += n;
        Ok(s)
    };
    if take(&mut p, 3)? != FANOUT_MAGIC {
        return Err("fanout: bad magic".into());
    }
    if take(&mut p, 1)? != [FANOUT_VERSION] {
        return Err("fanout: version mismatch".into());
    }
    let revision = u64::from_be_bytes(take(&mut p, 8)?.try_into().unwrap());
    let kfp: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let rotator_ed: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
    let ep_len = u16::from_be_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
    let epoch_pub = crate::pq::KeyBundle::from_bytes(take(&mut p, ep_len)?).map_err(|e| format!("fanout: epoch bundle: {e}"))?;
    let count = u32::from_be_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
    // A fleet is a person's devices — a four-figure count is adversarial. Reject before allocating/looping.
    if count > 1024 {
        return Err("fanout: implausible wrap count".into());
    }
    let mut wraps = Vec::with_capacity(count);
    for _ in 0..count {
        let epk: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let commit: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let ct_len = u32::from_be_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        let ct = take(&mut p, ct_len)?.to_vec();
        wraps.push(FanoutWrap { epk, commit, ct });
    }
    // The past trailer, when one follows; bytes that are not one are left unread, as every build before it left everything after the wraps.
    let mut past = Vec::new();
    // WHY/PROOF: `p <= bytes.len()` (see `take`), so the subtraction cannot underflow; the check keeps the peek inside the blob.
    if bytes.len() - p >= 3 && &bytes[p..p + 3] == PAST_MAGIC {
        take(&mut p, 3)?;
        let n = u32::from_be_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        if n > PAST_MOST {
            return Err("fanout: implausible past count".into());
        }
        past.reserve(n);
        for _ in 0..n {
            let kfp: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let ct = take(&mut p, PAST_CT_LEN)?.to_vec();
            past.push(PastKey { kfp, ct });
        }
    }
    Ok(Fanout { revision, kfp, rotator_ed, epoch_pub, wraps, past })
}

/// The shrink trigger (docs/fleet-key.md): a fan-out wrapping MORE iras than the desired set (fold minus locked) means a departed/locked member's wrap lingers — any surviving member mints, and the mint carries the fstate re-seal atomically.
pub fn fanout_needs_rotation(wrap_count: usize, member_count: usize) -> bool {
    member_count > 0 && wrap_count > member_count
}

/// The grow trigger: fewer wraps than desired iras means a member is waiting for its wrap (fresh bind, unlock) — any keyholder publishes revision+1 with the SAME key and the missing wrap(s) added. Never a mint.
pub fn fanout_needs_grow(wrap_count: usize, member_count: usize) -> bool {
    wrap_count < member_count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> Keypair {
        Keypair::from_seed(&[seed; 32])
    }
    fn pk(k: &Keypair) -> [u8; 32] {
        k.public.to_bytes()
    }

    /// A wrap whose ciphertext length is u32::MAX reads as truncated, never as an overflow (security audit FGTW-08).
    #[test]
    fn a_huge_wire_length_is_truncation_not_overflow() {
        let ep = crate::pq::KeyBundle::ed25519_only(&pk(&key(1))).to_bytes();
        let mut b = Vec::new();
        b.extend_from_slice(FANOUT_MAGIC);
        b.push(FANOUT_VERSION);
        b.extend_from_slice(&7u64.to_be_bytes());
        b.extend_from_slice(&[0x11; 32]);
        b.extend_from_slice(&[0x22; 32]);
        b.extend_from_slice(&(ep.len() as u16).to_be_bytes());
        b.extend_from_slice(&ep);
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&[0x33; 64]);
        b.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(fanout_from_bytes_full(&b).err().as_deref(), Some("fanout: truncated"));
    }

    #[test]
    fn publish_predicates_split_shrink_from_grow() {
        // Shrink: a departed/locked member's wrap lingers → mint.
        assert!(fanout_needs_rotation(3, 2));
        assert!(fanout_needs_rotation(2, 1));
        // Steady state: counts match → nothing to do.
        assert!(!fanout_needs_rotation(3, 3));
        assert!(!fanout_needs_grow(3, 3));
        // Grow: a bound/unlocked member awaits its wrap → add under the SAME key, never mint.
        assert!(!fanout_needs_rotation(2, 3));
        assert!(fanout_needs_grow(2, 3));
        // No fold / empty fleet: never mint toward zero members (worker refuses zero-member folds anyway).
        assert!(!fanout_needs_rotation(1, 0));
        assert!(!fanout_needs_rotation(0, 0));
        // No fan-out yet (genesis): establish, don't heal.
        assert!(!fanout_needs_rotation(0, 1));
        assert!(fanout_needs_grow(0, 1));
        // Equal-counts residue, stated: simultaneous depart+bind is invisible to a count check until the next shrink or grow heals it.
        assert!(!fanout_needs_rotation(2, 2));
    }

    #[test]
    fn the_past_rides_a_grow_and_a_mint_and_opens_only_forward() {
        let hp = [0x11u8; 32];
        let (k0, k1, k2) = (new_fleet_key(), new_fleet_key(), new_fleet_key());
        let blob = |key: &[u8; 32], past: &[PastKey]| fanout_to_bytes_past(1, &fleet_key_fingerprint(key), &[7u8; 32], &crate::pq::epoch_bundle(key).public(), &[], past);
        // A fan-out with no past is byte for byte what the older writer made, and a parser reads none from it.
        assert_eq!(blob(&k0, &[]), fanout_to_bytes(1, &fleet_key_fingerprint(&k0), &[7u8; 32], &crate::pq::epoch_bundle(&k0).public(), &[]));
        let f0 = fanout_from_bytes_full(&blob(&k0, &[])).unwrap();
        assert!(f0.past.is_empty());
        // The mint that replaces k0 carries it; the mint that replaces k1 carries both, from the fan-out before and the one key the publisher holds.
        let p1 = past_carry(&hp, Some(&f0), &[k0], &k1).unwrap();
        let f1 = fanout_from_bytes_full(&blob(&k1, &p1)).unwrap();
        assert_eq!(past_open(&hp, &k1, &f1.past), vec![k0]);
        let p2 = past_carry(&hp, Some(&f1), &[k1], &k2).unwrap();
        let f2 = fanout_from_bytes_full(&blob(&k2, &p2)).unwrap();
        assert_eq!(past_open(&hp, &k2, &f2.past), vec![k0, k1]);
        assert_eq!(past_of_blob(&hp, &blob(&k2, &p2), &k2), vec![k0, k1]);
        // A grow by a device that holds nothing older carries the same past, the same bytes.
        assert_eq!(past_carry(&hp, Some(&f2), &[], &k2).unwrap(), p2);
        // A mint by a writer that names no replaced key cannot open the fan-out before, and carries nothing.
        assert!(past_carry(&hp, Some(&f2), &[], &new_fleet_key()).unwrap().is_empty());
        // One way only: the keys before open nothing of the newer fan-out, another fleet's proof opens nothing, and a flipped byte drops that entry alone.
        assert!(past_open(&hp, &k1, &f2.past).is_empty());
        assert!(past_open(&hp, &k0, &f2.past).is_empty());
        assert!(past_open(&[0x22u8; 32], &k2, &f2.past).is_empty());
        let mut bent = f2.past.clone();
        bent[0].ct[0] ^= 1;
        assert_eq!(past_open(&hp, &k2, &bent), vec![k1]);
        // A truncated trailer and an implausible count are refused; bytes after the wraps that are no trailer are left unread.
        let whole = blob(&k2, &p2);
        assert!(fanout_from_bytes_full(&whole[..whole.len() - 1]).is_err());
        let mut many = blob(&k2, &[]);
        many.extend_from_slice(b"PST");
        many.extend_from_slice(&((PAST_MOST as u32) + 1).to_be_bytes());
        assert!(fanout_from_bytes_full(&many).is_err());
        let mut odd = blob(&k2, &[]);
        odd.extend_from_slice(b"xyzw");
        assert!(fanout_from_bytes_full(&odd).unwrap().past.is_empty());
    }

    #[test]
    fn fanout_seals_to_member_iras_and_excludes_everyone_else() {
        let a = key(1); // the rotator
        let b = key(2);
        let c = key(3);
        let outsider = key(9);
        let hp = [0x11u8; 32];
        let seed = [0x42u8; 32];
        let fleet_key = new_fleet_key();
        let kfp = fleet_key_fingerprint(&fleet_key);
        let members = vec![pk(&a), pk(&b), pk(&c)];
        let wraps = fanout_seal(&hp, &fleet_key, &members, &seed).unwrap();
        assert_eq!(wraps.len(), 3);
        // Every member ira recovers the exact key with its device keypair + the identity seed — no ceremony artifact involved.
        for kp in [&a, &b, &c] {
            let got = fanout_open(&hp, &kfp, &wraps, kp, &seed);
            assert_eq!(got.expect("member opens"), fleet_key);
        }
        // The identity seed alone is NOT enough: a locked device's ira gets no wrap, and the seed it still holds opens nothing (the lock is not paper).
        assert!(fanout_open(&hp, &kfp, &wraps, &outsider, &seed).is_none());
        // The ira alone is NOT enough either: the right device with the wrong seed cannot open (the harvest-hardening half).
        assert!(fanout_open(&hp, &kfp, &wraps, &b, &[0u8; 32]).is_none());
        // Bound to (fleet, key): no cross-fleet or cross-key splicing. (The rotator is deliberately unbound — see fanout_keys.)
        assert!(fanout_open(&[0x22u8; 32], &kfp, &wraps, &b, &seed).is_none());
        assert!(fanout_open(&hp, &[0xEEu8; 32], &wraps, &b, &seed).is_none());
        // Serialize round-trips (revision + kfp + rotator + wraps) and the recovered blob still opens.
        let ep = crate::pq::epoch_bundle(&fleet_key).public();
        // A header naming the Falcon epoch bundle is behind the move, under its own key alone; one naming the Spirix bundle is not.
        let header = |moved: bool| fanout_from_bytes_full(&fanout_to_bytes(1, &fleet_key_fingerprint(&fleet_key), &[7u8; 32], &crate::pq::epoch_bundle_on(&fleet_key, moved).public(), &[])).unwrap();
        assert!(epoch_header_behind_on(&header(false), &fleet_key));
        assert!(!epoch_header_behind_on(&header(true), &fleet_key));
        assert!(!epoch_header_behind_on(&header(false), &[0x77u8; 32]), "a fan-out under another key is not this device's to rewrite");
        assert_eq!(epoch_header_behind(&header(false), &fleet_key), crate::pq::LATTICE_MOVE);
        let bytes = fanout_to_bytes(7, &kfp, &pk(&a), &ep, &wraps);
        let (rev, got_kfp, got_rotator, back) = fanout_from_bytes(&bytes).unwrap();
        // The header carries the epoch public bundle, and the base-feature reader sees it without the fan-out crypto.
        assert_eq!(fanout_from_bytes_full(&bytes).unwrap().epoch_pub, ep);
        assert_eq!(crate::fanout_blob_epoch_pub(&bytes), Some(ep.clone()));
        // …and the key fingerprint it wraps, for the worker's space check.
        assert_eq!(crate::fanout_blob_kfp(&bytes), Some(kfp));
        assert_eq!(crate::fanout_blob_kfp(&bytes[..40]), None);
        assert_eq!(rev, 7);
        assert_eq!(got_kfp, kfp);
        assert_eq!(got_rotator, pk(&a));
        assert_eq!(back, wraps);
        assert_eq!(fanout_open(&hp, &kfp, &back, &b, &seed).unwrap(), fleet_key);
        assert!(fanout_from_bytes(&bytes[..bytes.len() - 5]).is_err());
        // A pre-v2 blob fails the version gate — the hard flag-day.
        let mut legacy = bytes.clone();
        legacy[3] = 1;
        assert!(fanout_from_bytes(&legacy).is_err());
        // …but its REVISION still reads, which is what lets a v2 publisher step OVER it instead of proposing revision 1 and being refused as stale forever.
        assert_eq!(fanout_blob_epoch(&legacy), Some(7));
        assert_eq!(fanout_blob_epoch(&bytes), Some(7));
        assert_eq!(fanout_blob_epoch(b"nope"), None);
        // A GROW keeps every existing wrap valid: revision moves, the key does not, and old wraps still open (the kfp bind, not a revision bind).
        let d = key(4);
        let mut grown = wraps.clone();
        grown.extend(fanout_seal(&hp, &fleet_key, &[pk(&d)], &seed).unwrap());
        // The GROWER (d's sponsor could be any keyholder — here b) publishes; the blob rotator changes, and every wrap still opens because the rotator is unbound.
        let grown_bytes = fanout_to_bytes(8, &kfp, &pk(&b), &ep, &grown);
        let (_, gk, _gr, gw) = fanout_from_bytes(&grown_bytes).unwrap();
        assert_eq!(fanout_open(&hp, &gk, &gw, &b, &seed).unwrap(), fleet_key, "pre-grow wrap survives the grow");
        assert_eq!(fanout_open(&hp, &gk, &gw, &d, &seed).unwrap(), fleet_key, "the added ira opens its new wrap");
        // A lying fingerprint is refused even where the wrap opens: the recovered key must MATCH the blob's kfp.
        let fake_kfp = [0xABu8; 32];
        let lying = fanout_seal_with_kfp_for_test(&hp, &fleet_key, &fake_kfp, &[pk(&b)], &seed);
        assert!(fanout_open(&hp, &fake_kfp, &lying, &b, &seed).is_none());
        // A tampered wrap fails its AEAD tag (no silent wrong key).
        let mut tampered = wraps.clone();
        *tampered[0].ct.last_mut().unwrap() ^= 1;
        assert!(fanout_open(&hp, &kfp, &tampered[..1], &a, &seed).is_none());
        // A low-order (all-zero) epk is rejected by the contributory-DH check, not opened.
        let mut loword = wraps.clone();
        loword[0].epk = [0u8; 32];
        assert!(fanout_open(&hp, &kfp, &loword[..1], &a, &seed).is_none());
        // Wrap-count sanity: an implausible count is rejected before allocation (count sits after magic+ver+revision+kfp+rotator+epoch bundle).
        let mut huge = fanout_to_bytes(7, &kfp, &pk(&a), &ep, &wraps);
        let count_at = 76 + 2 + ep.to_bytes().len();
        huge[count_at..count_at + 4].copy_from_slice(&2000u32.to_be_bytes());
        assert!(fanout_from_bytes(&huge).is_err());
    }

    /// Seal under a caller-chosen (wrong) fingerprint — exists only to prove `fanout_open` refuses a blob whose fingerprint lies about its key.
    fn fanout_seal_with_kfp_for_test(
        handle_proof: &[u8; 32],
        fleet_key: &[u8; 32],
        kfp: &[u8; 32],
        members: &[[u8; 32]],
        identity_seed: &[u8; 32],
    ) -> Vec<FanoutWrap> {
        use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
        use x25519_dalek::{PublicKey as XPublic, StaticSecret};
        let mut wraps = Vec::new();
        for member_ed in members {
            let recipient_xpk = ed_to_x25519_public(member_ed).unwrap();
            let esk = StaticSecret::from(rand::random::<[u8; 32]>());
            let epk = XPublic::from(&esk).to_bytes();
            let shared = esk.diffie_hellman(&XPublic::from(recipient_xpk)).to_bytes();
            let (ak, commit) = fanout_keys(handle_proof, kfp, member_ed, &shared, &epk, &recipient_xpk, identity_seed);
            let ct = XChaCha20Poly1305::new((&ak).into()).encrypt((&[0u8; 24]).into(), fleet_key.as_slice()).unwrap();
            wraps.push(FanoutWrap { epk, commit, ct });
        }
        wraps
    }
}
