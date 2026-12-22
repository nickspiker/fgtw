//! The chains and fan-outs a device HOLDS (photon docs/peers-are-fgtw.md: peers first, the seed last; Nick 2026-10-26: "not sure why we have to rely on this fgtw.org unless everyone on our list does not respond").
//!
//! Every membership chain a device has seen that FOLDS (its own fleet's and every contact's) is kept by the handle proof its genesis claims, and so is the newest fan-out it sealed or was handed. The seed (fgtw.org) is asked first by every call here, but a copy in hand answers when it does not, and a copy a PEER hands over (`fleet_resp`) is adopted by the same rule a seed copy is. Nothing here trusts bytes: a caller adopts only what folds and claims the slot it asked for.
//!
//! Where the held set lives is the embedding's: Photon keeps it in a process-wide mutex and its vault, a ferros service in its own state. Both implement [`ChainHold`] / [`FanoutHold`] over the plain [`HeldChains`] / [`HeldFanouts`] sets, so the rule that picks between two copies is written once.
//!
//! Moved from photon src/network/fgtw/fleet.rs (2026-11-08), behaviour unchanged.

use crate::client::{self, FgtwTransport};
use crate::fleet::MembershipBlob;
use crate::keys::Keypair;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// A key's first four bytes in hex: the fingerprint the logs use, never a whole key.
pub fn fp(k: &[u8; 32]) -> String {
    let mut s = String::with_capacity(8);
    for b in &k[..4] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Should `new` replace `old` as the held copy of one fleet's chain? Both must have folded already.
/// An extension wins over its prefix; between forks (two members appended at once with no seed to serialise them) the longer valid chain wins, then the newer tip, then the lower head hash: deterministic, so every holder converges on the same head without a server.
/// A chain with a DIFFERENT genesis is never preferred: it is a different identity claiming the same slot, not a newer copy of this one, so neither a wiped-and-reclaimed seed slot nor a peer's forgery can displace the chain a device already holds (2026-11-10).
pub fn prefer(new: &MembershipBlob, old: &MembershipBlob) -> bool {
    if new.genesis_hash() != old.genesis_hash() {
        return false;
    }
    if new.extends(old) {
        return new.ops.len() > old.ops.len();
    }
    if old.extends(new) {
        return false;
    }
    let (nt, ot) = (new.ops.last().map(|o| o.eagle_time).unwrap_or(0), old.ops.last().map(|o| o.eagle_time).unwrap_or(0));
    (new.ops.len(), nt, core::cmp::Reverse(new.head())) > (old.ops.len(), ot, core::cmp::Reverse(old.head()))
}

/// The chains a device holds, by where each lives: the handle proof its genesis claims, or, for the newer chain of a mint claim, that chain's own address ([`crate::mint::address`]). A linear list: a device holds its own fleet's chain and its contacts', a few dozen at most, and every lookup is one pass.
/// So a handle may have two chains here, as it may at the seed: the one every friend pinned, at the handle proof, and a claimed one beside it that never displaces it.
#[derive(Default, Clone)]
pub struct HeldChains(Vec<([u8; 32], MembershipBlob)>);

impl HeldChains {
    pub const fn new() -> Self {
        HeldChains(Vec::new())
    }

    /// The chain `handle_proof` MEANS here: the claimed chain when the embedding says this handle is on one ([`client::set_generation_source`]), else the chain at the handle proof.
    pub fn get(&self, handle_proof: &[u8; 32]) -> Option<&MembershipBlob> {
        let key = client::generation(handle_proof).map_or(*handle_proof, |g| crate::mint::address(handle_proof, &g));
        self.0.iter().find(|(k, _)| *k == key).map(|(_, b)| b)
    }

    /// The claimed chain held for a handle and a genesis, whatever the handle means here: what a friend weighs before accepting, and what the claimant's own device serves.
    pub fn get_claimed(&self, handle_proof: &[u8; 32], genesis: &[u8; 32]) -> Option<&MembershipBlob> {
        let key = crate::mint::address(handle_proof, genesis);
        self.0.iter().find(|(k, _)| *k == key).map(|(_, b)| b)
    }

    /// The chain at the handle proof itself, whatever the handle means here: the older chain a claim is weighed against.
    pub fn get_at_handle(&self, handle_proof: &[u8; 32]) -> Option<&MembershipBlob> {
        self.0.iter().find(|(k, _)| k == handle_proof).map(|(_, b)| b)
    }

    /// Keep `blob` as a CLAIMED chain, at its own address beside whatever the handle proof holds. Returns whether the held copy changed. The caller has folded it and weighed its claim ([`crate::mint::weigh`]).
    /// Within one address the genesis is fixed, so only an extension or a preferred fork of the same chain replaces what is held.
    pub fn hold_claimed(&mut self, blob: &MembershipBlob) -> bool {
        let (Some(hp), Some(g)) = (blob.genesis_handle_proof(), blob.genesis_hash()) else { return false };
        self.hold_at(crate::mint::address(&hp, &g), blob)
    }

    /// Keep `blob` as the held copy of its fleet's chain if it is preferred over what is held (or nothing is). Returns whether the held copy changed. The caller has folded it.
    /// A chain whose genesis is the one this handle means here goes to its claimed address; any other goes to the handle proof, where the one way past the genesis pin is a held chain that no longer folds under current rules (a dead-format chain from before a flag day) yielding to a chain that does.
    pub fn hold(&mut self, blob: &MembershipBlob) -> bool {
        let Some(hp) = blob.genesis_handle_proof() else { return false };
        match (client::generation(&hp), blob.genesis_hash()) {
            (Some(meant), Some(g)) if meant == g => self.hold_at(crate::mint::address(&hp, &g), blob),
            _ => self.hold_at(hp, blob),
        }
    }

    fn hold_at(&mut self, hp: [u8; 32], blob: &MembershipBlob) -> bool {
        match self.0.iter_mut().find(|(h, _)| *h == hp) {
            Some((_, old)) => {
                if prefer(blob, old) || (blob.genesis_hash() != old.genesis_hash() && old.fold().is_err()) {
                    *old = blob.clone();
                    true
                } else {
                    false
                }
            }
            None => {
                self.0.push((hp, blob.clone()));
                true
            }
        }
    }
}

/// The embedding's held chains: read one, offer one. `&self` so a process-wide mutex (Photon) and a single-threaded cell (a ferros service) both implement it.
pub trait ChainHold {
    fn held(&self, handle_proof: &[u8; 32]) -> Option<MembershipBlob>;
    /// Offer `blob` (folded already) as the held copy of its fleet's chain; whether the held copy changed.
    fn hold(&self, blob: &MembershipBlob) -> bool;
    /// The claimed chain held for a handle and a genesis ([`HeldChains::get_claimed`]). An embedding with its own store that keeps no claimed chains holds none.
    fn held_claimed(&self, _handle_proof: &[u8; 32], _genesis: &[u8; 32]) -> Option<MembershipBlob> {
        None
    }
    /// The chain at the handle proof itself ([`HeldChains::get_at_handle`]); by default the one the handle means.
    fn held_at_handle(&self, handle_proof: &[u8; 32]) -> Option<MembershipBlob> {
        self.held(handle_proof)
    }
    /// Offer `blob` (folded, its claim weighed) as a claimed chain beside the handle's own ([`HeldChains::hold_claimed`]); whether the held copy changed.
    fn hold_claimed(&self, _blob: &MembershipBlob) -> bool {
        false
    }
}

impl ChainHold for core::cell::RefCell<HeldChains> {
    fn held(&self, handle_proof: &[u8; 32]) -> Option<MembershipBlob> {
        self.borrow().get(handle_proof).cloned()
    }
    fn hold(&self, blob: &MembershipBlob) -> bool {
        self.borrow_mut().hold(blob)
    }
    fn held_claimed(&self, handle_proof: &[u8; 32], genesis: &[u8; 32]) -> Option<MembershipBlob> {
        self.borrow().get_claimed(handle_proof, genesis).cloned()
    }
    fn held_at_handle(&self, handle_proof: &[u8; 32]) -> Option<MembershipBlob> {
        self.borrow().get_at_handle(handle_proof).cloned()
    }
    fn hold_claimed(&self, blob: &MembershipBlob) -> bool {
        self.borrow_mut().hold_claimed(blob)
    }
}

#[cfg(feature = "std")]
impl ChainHold for std::sync::Mutex<HeldChains> {
    fn held(&self, handle_proof: &[u8; 32]) -> Option<MembershipBlob> {
        self.lock().ok()?.get(handle_proof).cloned()
    }
    fn hold(&self, blob: &MembershipBlob) -> bool {
        self.lock().map(|mut h| h.hold(blob)).unwrap_or(false)
    }
    fn held_claimed(&self, handle_proof: &[u8; 32], genesis: &[u8; 32]) -> Option<MembershipBlob> {
        self.lock().ok()?.get_claimed(handle_proof, genesis).cloned()
    }
    fn held_at_handle(&self, handle_proof: &[u8; 32]) -> Option<MembershipBlob> {
        self.lock().ok()?.get_at_handle(handle_proof).cloned()
    }
    fn hold_claimed(&self, blob: &MembershipBlob) -> bool {
        self.lock().map(|mut h| h.hold_claimed(blob)).unwrap_or(false)
    }
}

/// A chain handed over by a PEER (a `fleet_resp` frame, or the embedding's own vault copy at attest): parse, fold, require it to claim the slot `handle_proof`, hold it if preferred. Returns the fold facts (the chain, members, tip eagle time, genesis hash) or why it was refused. Who sent it does not matter: the chain is self-verifying (every op signed by a member, consent eggs inside).
pub fn adopt_chain_bytes(h: &impl ChainHold, handle_proof: &[u8; 32], bytes: &[u8]) -> Result<(MembershipBlob, Vec<[u8; 32]>, i64, [u8; 32]), String> {
    let blob = MembershipBlob::from_vsf_bytes(bytes)?;
    if blob.genesis_handle_proof() != Some(*handle_proof) {
        return Err("chain claims a different handle".into());
    }
    let (members, tip) = blob.fold_with_ts().map_err(|e| format!("chain does not fold: {e:?}"))?;
    h.hold(&blob);
    let genesis = blob.genesis_hash().unwrap_or([0u8; 32]);
    Ok((blob, members, tip, genesis))
}

/// The identity's fleet chain: the seed's copy when it answers, else the copy held; `None` only when neither exists. A seed copy that folds is held; where the two differ, [`prefer`] picks (a local extension the seed never received outranks the seed's prefix). Parsed but not trusted until `fold()`: a caller that trusts the result folds it.
pub fn fetch<T: FgtwTransport>(t: &T, h: &impl ChainHold, handle_proof: &[u8; 32]) -> Result<Option<MembershipBlob>, String> {
    let held = h.held(handle_proof);
    match client::fetch(t, handle_proof) {
        Ok(Some(seed)) => {
            if seed.fold().is_ok() {
                h.hold(&seed);
            }
            Ok(Some(match held {
                Some(hc) if hc.fold().is_ok() && !prefer(&seed, &hc) => hc,
                _ => seed,
            }))
        }
        // The seed holds nothing: a verdict only when nothing is held either; a seed that lost a record is not an identity's death while a device still carries the chain.
        Ok(None) => Ok(held),
        Err(e) => match held {
            Some(hc) => {
                crate::log(&format!("FLEET: seed unreachable ({}) — serving the held chain for {}", e, fp(handle_proof)));
                Ok(Some(hc))
            }
            None => Err(e),
        },
    }
}

/// Publish a new (or extended) chain to the seed (`stale` reason → `"fleet: stale"` for the retry loop). The blob is held first, whatever the seed says: the chain is the fleet's, the seed mirrors it.
pub fn publish<T: FgtwTransport>(t: &T, h: &impl ChainHold, blob: &MembershipBlob) -> Result<(), String> {
    h.hold(blob);
    client::publish(t, blob)
}

/// [`client::ensure_member_plated`] with the chain this device holds consulted first (2026-11-10): while a chain is held for the slot, the seed's answer never makes this a first claim.
/// Before this, a seed that had lost the record (a wipe, a nuke) answered "no chain", and the next existing device to check in minted a NEW one-device genesis over its own fleet: the identity forked on fgtw.org while every device and contact still pinned the old one.
/// Listed by the held chain: a member, whatever the seed says; an empty seed slot gets the held chain published back, and a seed holding a different genesis is reported and left alone (the pin refuses it everywhere it is held).
/// Held but not listed: only a newer copy of the SAME fleet on the seed (a device bound a moment ago) admits it.
/// Nothing held, or a held chain that no longer folds under current rules: the seed decides, genesis included, exactly as before.
pub fn ensure_member_held<T: FgtwTransport>(
    t: &T,
    h: &impl ChainHold,
    device_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    identity_seed: &[u8; 32],
    plate: Option<[u8; 32]>,
    plate_kind: u8,
) -> Result<(), String> {
    let me = device_key.keypair().public.to_bytes();
    if let Some(held) = h.held(handle_proof).filter(|c| c.genesis_handle_proof() == Some(*handle_proof)) {
        match held.fold() {
            Ok(members) if members.contains(&me) => {
                match client::fetch(t, handle_proof) {
                    Ok(None) => {
                        crate::log(&format!("FLEET: the seed holds no chain for {} — publishing this device's held chain back ({} op(s)), never a new genesis", fp(handle_proof), held.ops.len()));
                        if let Err(e) = client::publish(t, &held) {
                            crate::log(&format!("FLEET: republishing the held chain for {} failed: {}", fp(handle_proof), e));
                        }
                    }
                    Ok(Some(seed)) if seed.genesis_hash() != held.genesis_hash() => {
                        crate::log(&format!("FLEET: SECURITY the seed holds a DIFFERENT genesis for {} than the chain this device holds — not adopting it, not minting", fp(handle_proof)));
                    }
                    Ok(Some(seed)) => {
                        if seed.fold().is_ok() {
                            h.hold(&seed);
                        }
                    }
                    Err(_) => {}
                }
                return Ok(());
            }
            Ok(_) => {
                return match client::fetch(t, handle_proof)? {
                    Some(seed) if seed.genesis_hash() == held.genesis_hash() && seed.fold().is_ok_and(|m| m.contains(&me)) => {
                        h.hold(&seed);
                        Ok(())
                    }
                    _ => Err("this device is not in the fleet — enroll it from an existing device first".into()),
                };
            }
            Err(_) => {}
        }
    }
    client::ensure_member_plated(t, device_key, handle_proof, identity_seed, plate, plate_kind)
}

/// Whether `me` folds as a current member of the chain held for `handle_proof`.
pub fn held_member(h: &impl ChainHold, handle_proof: &[u8; 32], me: &[u8; 32]) -> bool {
    h.held(handle_proof).and_then(|c| c.fold().ok()).is_some_and(|m| m.contains(me))
}

/// The fan-out blobs a device holds, by handle: (handle proof, revision, blob bytes), the newest grow or mint it sealed or was handed. A revision floor for the next grow when the seed is unreachable, and the copy a sibling's `fanout_resp` is compared against.
#[derive(Default, Clone)]
pub struct HeldFanouts(Vec<([u8; 32], u64, Vec<u8>)>);

impl HeldFanouts {
    pub const fn new() -> Self {
        HeldFanouts(Vec::new())
    }

    /// Keep a fan-out blob as the held copy for `handle_proof` if its revision is at least the held one's.
    pub fn hold(&mut self, handle_proof: &[u8; 32], revision: u64, blob: &[u8]) {
        match self.0.iter_mut().find(|(h, _, _)| h == handle_proof) {
            Some(e) => {
                if revision >= e.1 {
                    e.1 = revision;
                    e.2 = blob.to_vec();
                }
            }
            None => self.0.push((*handle_proof, revision, blob.to_vec())),
        }
    }

    /// The held fan-out's revision for `handle_proof` (0 = none held).
    pub fn revision(&self, handle_proof: &[u8; 32]) -> u64 {
        self.0.iter().find(|(hp, _, _)| hp == handle_proof).map(|e| e.1).unwrap_or(0)
    }

    /// The held fan-out blob for `handle_proof`, if any.
    pub fn blob(&self, handle_proof: &[u8; 32]) -> Option<&[u8]> {
        self.0.iter().find(|(hp, _, _)| hp == handle_proof).map(|e| e.2.as_slice())
    }
}

/// The embedding's held fan-outs.
pub trait FanoutHold {
    fn held_revision(&self, handle_proof: &[u8; 32]) -> u64;
    fn hold_fanout(&self, handle_proof: &[u8; 32], revision: u64, blob: &[u8]);
    /// The held blob itself: a publish reads the past it carries.
    fn held_blob(&self, handle_proof: &[u8; 32]) -> Option<Vec<u8>>;
}

impl FanoutHold for core::cell::RefCell<HeldFanouts> {
    fn held_revision(&self, handle_proof: &[u8; 32]) -> u64 {
        self.borrow().revision(handle_proof)
    }
    fn hold_fanout(&self, handle_proof: &[u8; 32], revision: u64, blob: &[u8]) {
        self.borrow_mut().hold(handle_proof, revision, blob)
    }
    fn held_blob(&self, handle_proof: &[u8; 32]) -> Option<Vec<u8>> {
        self.borrow().blob(handle_proof).map(|b| b.to_vec())
    }
}

#[cfg(feature = "std")]
impl FanoutHold for std::sync::Mutex<HeldFanouts> {
    fn held_revision(&self, handle_proof: &[u8; 32]) -> u64 {
        self.lock().map(|h| h.revision(handle_proof)).unwrap_or(0)
    }
    fn hold_fanout(&self, handle_proof: &[u8; 32], revision: u64, blob: &[u8]) {
        if let Ok(mut h) = self.lock() {
            h.hold(handle_proof, revision, blob)
        }
    }
    fn held_blob(&self, handle_proof: &[u8; 32]) -> Option<Vec<u8>> {
        self.lock().ok().and_then(|h| h.blob(handle_proof).map(|b| b.to_vec()))
    }
}

/// The fan-out a publish follows, for the past it carries: the seed's when it answered and is no older than the held one, else the held one.
fn fanout_before(fh: &impl FanoutHold, handle_proof: &[u8; 32], seed: Option<crate::fanout::Fanout>) -> Option<crate::fanout::Fanout> {
    let held = fh.held_blob(handle_proof).and_then(|b| crate::fanout::fanout_from_bytes_full(&b).ok());
    match (seed, held) {
        (Some(s), Some(h)) => Some(if h.revision > s.revision { h } else { s }),
        (s, h) => s.or(h),
    }
}

/// GROW the fan-out HELD-FIRST: seal the current key to `members` at the next revision (the seed's revision + 1 when it answers, else the held one + 1), hold the blob, mirror it to the seed as a best effort, and return (revision, blob) for the caller to hand to the newcomer and the siblings as a `fanout_resp`. Never a mint. A seed that holds a DIFFERENT key fingerprint is a rotation this device missed: the grow is refused, since sealing a stale key to the newcomer would hand it a dead key.
pub fn fanout_grow_held<T: FgtwTransport>(
    t: &T,
    fh: &impl FanoutHold,
    handle_proof: &[u8; 32],
    signer: &impl crate::pq::FleetSigner,
    held_key: &[u8; 32],
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
) -> Result<(u64, Vec<u8>), String> {
    fanout_grow_held_known(t, fh, handle_proof, signer, held_key, members, identity_seed, &[])
}

/// [`fanout_grow_held`] adding to the past: the fan-out being grown keeps the past it carries, and `known` (older fleet keys the grower holds, oldest first) joins it.
#[allow(clippy::too_many_arguments)]
pub fn fanout_grow_held_known<T: FgtwTransport>(
    t: &T,
    fh: &impl FanoutHold,
    handle_proof: &[u8; 32],
    signer: &impl crate::pq::FleetSigner,
    held_key: &[u8; 32],
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
    known: &[[u8; 32]],
) -> Result<(u64, Vec<u8>), String> {
    let kfp = crate::fanout::fleet_key_fingerprint(held_key);
    let mut seed_fanout = None;
    let seed = match client::fetch_fanout_full(t, handle_proof) {
        Ok(Some(f)) => {
            if f.kfp != kfp {
                return Err("fanout: held key is not the published key — grow refused (a rotation this device missed)".into());
            }
            let revision = f.revision;
            seed_fanout = Some(f);
            Some(revision)
        }
        Ok(None) => None,
        Err(e) => {
            crate::log(&format!("FANOUT: seed unreachable for the grow ({}) — growing from the held revision", e));
            None
        }
    };
    // WHY the max: the next revision must pass both the seed's monotonic guard and every holder's, so it steps past the higher of the two.
    let revision = seed.unwrap_or(0).max(fh.held_revision(handle_proof)) + 1;
    let wraps = crate::fanout::fanout_seal(handle_proof, held_key, members, identity_seed)?;
    let past = crate::fanout::past_carry(handle_proof, fanout_before(fh, handle_proof, seed_fanout).as_ref(), known, held_key)?;
    let me = signer.keypair().public.to_bytes();
    let epoch_pub = crate::pq::epoch_bundle(held_key).public();
    let blob = crate::fanout::fanout_to_bytes_past(revision, &kfp, &me, &epoch_pub, &wraps, &past);
    fh.hold_fanout(handle_proof, revision, &blob);
    match client::post_fanout_past(t, handle_proof, signer, revision, held_key, &wraps, &past) {
        Ok(()) => crate::log(&format!("FANOUT: grew to revision {} ({} ira(s) wrapped) — held and mirrored to the seed", revision, members.len())),
        Err(e) => crate::log(&format!("FANOUT: grew to revision {} ({} ira(s) wrapped) — held; the seed mirror failed ({}), the fan-out reaches the fleet over the mesh", revision, members.len(), e)),
    }
    Ok((revision, blob))
}

/// MINT the fleet key HELD-FIRST (genesis and the shrink): a fresh key sealed to `members` at the next revision (the seed's + 1 when it answers, else the held one + 1), held, mirrored to the seed as a best effort, and returned with its blob for the mesh (owner 2026-11-29: the key must move with the seed down).
/// A seed that refuses the revision as STALE holds a newer fan-out someone else minted: nothing is held, and the caller adopts that one (recover). Any other refusal, or no seed, is a mirror that is down: the mint stands, held, and reaches the fleet over the mesh.
pub fn fanout_mint_held<T: FgtwTransport>(
    t: &T,
    fh: &impl FanoutHold,
    handle_proof: &[u8; 32],
    signer: &impl crate::pq::FleetSigner,
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
) -> Result<(u64, [u8; 32], Vec<u8>), String> {
    fanout_mint_held_known(t, fh, handle_proof, signer, members, identity_seed, &[])
}

/// [`fanout_mint_held`] carrying the past: `known` is every fleet key the minter holds, oldest first and ending in the one this mint replaces, so the new fan-out carries them sealed under the new key ([`crate::fanout::past_carry`]). With none named the past is dropped.
pub fn fanout_mint_held_known<T: FgtwTransport>(
    t: &T,
    fh: &impl FanoutHold,
    handle_proof: &[u8; 32],
    signer: &impl crate::pq::FleetSigner,
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
    known: &[[u8; 32]],
) -> Result<(u64, [u8; 32], Vec<u8>), String> {
    let mut seed_fanout = None;
    // The seed's revision from the RAW blob, so a pre-v2 body still counts (client::mint_fleet_key's rule).
    let seed = match client::fetch_fanout_blob(t, handle_proof) {
        Ok(Some(b)) => {
            seed_fanout = crate::fanout::fanout_from_bytes_full(&b).ok();
            crate::fanout::fanout_blob_epoch(&b).unwrap_or(0)
        }
        Ok(None) => 0,
        Err(e) => {
            crate::log(&format!("FANOUT: seed unreachable for the mint ({}) — minting from the held revision", e));
            0
        }
    };
    // WHY the max: the next revision must pass both the seed's monotonic guard and every holder's, so it steps past the higher of the two.
    let revision = seed.max(fh.held_revision(handle_proof)) + 1;
    let key = crate::fanout::new_fleet_key();
    let wraps = crate::fanout::fanout_seal(handle_proof, &key, members, identity_seed)?;
    let past = crate::fanout::past_carry(handle_proof, fanout_before(fh, handle_proof, seed_fanout).as_ref(), known, &key)?;
    let kfp = crate::fanout::fleet_key_fingerprint(&key);
    let me = signer.keypair().public.to_bytes();
    let epoch_pub = crate::pq::epoch_bundle(&key).public();
    let blob = crate::fanout::fanout_to_bytes_past(revision, &kfp, &me, &epoch_pub, &wraps, &past);
    match client::post_fanout_past(t, handle_proof, signer, revision, &key, &wraps, &past) {
        Ok(()) => crate::log(&format!("FANOUT: minted revision {} ({} ira(s) wrapped) — held and mirrored to the seed", revision, members.len())),
        Err(e) if e.contains("stale") => return Err(format!("fanout: mint lost the race, the seed holds a newer revision ({e})")),
        Err(e) => crate::log(&format!("FANOUT: minted revision {} ({} ira(s) wrapped) — held; the seed mirror failed ({}), the fan-out reaches the fleet over the mesh", revision, members.len(), e)),
    }
    fh.hold_fanout(handle_proof, revision, &blob);
    Ok((revision, key, blob))
}

/// A held-first chain write's publish: taken by the seed, or held alone when the seed is down or refuses for a reason that is not a race; either way the chain stands here and reaches the fleet over the mesh. A STALE refusal (another member extended first) is returned for the caller's retry.
fn publish_held_first<T: FgtwTransport>(t: &T, h: &impl ChainHold, blob: &MembershipBlob, what: &str) -> Result<(), String> {
    match publish(t, h, blob) {
        Ok(()) => Ok(()),
        Err(e) if e.contains("stale") => Err(e),
        Err(e) => {
            crate::log(&format!("FLEET: fgtw.org did not take the {} ({}); held here and carried by the mesh", what, e));
            Ok(())
        }
    }
}

/// [`client::declare_device_plated`] HELD-FIRST (owner 2026-11-29: chain writes must land with the seed down): the chain this device holds (the seed's when it answers and is newer), the Declare appended, held, the seed a mirror.
pub fn declare_device_held<T: FgtwTransport>(t: &T, h: &impl ChainHold, signer: &impl crate::pq::FleetSigner, handle_proof: &[u8; 32], plate: Option<[u8; 32]>, plate_kind: u8) -> Result<(), String> {
    let me = signer.keypair().public.to_bytes();
    let want = signer.bundle().map(|b| b.mask()).unwrap_or(crate::fleet::scheme::MASK_BASE);
    for _attempt in 0..4 {
        let mut blob = fetch(t, h, handle_proof)?.ok_or("no fleet chain to declare into")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(&me) {
            return Err("this device is not a current member, so it cannot declare".into());
        }
        let plate_known = (plate.is_none() || blob.declared_plate(&me) == plate) && (plate_kind == crate::fleet::plate::UNSTATED || blob.declared_plate_kind(&me) == plate_kind);
        if crate::fleet::scheme::settled(blob.declared_mask(&me), want) && plate_known {
            return Ok(());
        }
        blob.declare_plated(signer, client::stamp_after(&blob), plate, plate_kind);
        if publish_held_first(t, h, &blob, "declare").is_ok() {
            return Ok(());
        }
    }
    Err("fleet: declare kept racing a concurrent chain extension".into())
}

/// [`client::lock_device_chain`] and its reverse HELD-FIRST.
pub fn lock_device_chain_held<T: FgtwTransport>(t: &T, h: &impl ChainHold, signer: &impl crate::pq::FleetSigner, handle_proof: &[u8; 32], device: &[u8; 32], lock: bool) -> Result<(), String> {
    let me = signer.keypair().public.to_bytes();
    for _attempt in 0..4 {
        let mut blob = fetch(t, h, handle_proof)?.ok_or("no fleet chain to lock into")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(&me) {
            return Err("this device is not a current member, so it cannot lock or unlock".into());
        }
        let locked = blob.locked_out().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if locked.contains(&me) {
            return Err("this device is locked out and holds no authority over the chain".into());
        }
        if locked.contains(device) == lock {
            return Ok(());
        }
        let at = client::stamp_after(&blob);
        if lock {
            blob.lock(signer, *device, at);
        } else {
            blob.unlock(signer, *device, at);
        }
        if publish_held_first(t, h, &blob, if lock { "lock" } else { "unlock" }).is_ok() {
            return Ok(());
        }
    }
    Err("fleet: lock kept racing a concurrent chain extension".into())
}

/// [`client::depart_device_consented`] HELD-FIRST: the approver's countersigned Remove on the chain this device holds.
pub fn depart_device_consented_held<T: FgtwTransport>(t: &T, h: &impl ChainHold, approver_key: &impl crate::pq::FleetSigner, handle_proof: &[u8; 32], leaving: &[u8; 32], consent_t: i64, consent_sig: &[u8]) -> Result<(), String> {
    let consent = crate::pq::eggs_from_bytes(consent_sig).map_err(|e| format!("departure consent: {e}"))?;
    for _attempt in 0..4 {
        let mut blob = fetch(t, h, handle_proof)?.ok_or("no fleet to remove from")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(leaving) {
            return Ok(());
        }
        let at = client::stamp_after(&blob);
        blob.remove_consented(approver_key, *leaving, at, consent_t, consent.clone());
        if publish_held_first(t, h, &blob, "consented remove").is_ok() {
            return Ok(());
        }
    }
    Err("fleet consented remove: lost too many extension races".into())
}

/// [`client::push_checkpoint`] HELD-FIRST: `Ok(None)` this device won k; `Ok(Some(winner))` a competing checkpoint rides the chain; `Err("fleet: stale")` a membership op raced, re-arm on the next edge.
pub fn push_checkpoint_held<T: FgtwTransport>(t: &T, h: &impl ChainHold, handle_proof: &[u8; 32], device_key: &impl crate::pq::FleetSigner, k: u64, commit: [u8; 32], fanout_epoch: u64) -> Result<Option<(u64, [u8; 32], u64)>, String> {
    let me = device_key.keypair().public.to_bytes();
    let mut blob = fetch(t, h, handle_proof)?.ok_or("no fleet chain to checkpoint")?;
    let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
    if !members.contains(&me) {
        return Err("this device is not a current member".into());
    }
    let latest = blob.latest_checkpoint();
    if latest.map(|(lk, _, _)| lk).unwrap_or(0) + 1 != k {
        return Ok(latest);
    }
    blob.checkpoint(device_key, client::stamp_after(&blob), k, commit, fanout_epoch);
    match publish_held_first(t, h, &blob, "checkpoint") {
        Ok(()) => Ok(None),
        Err(_) => {
            let now = fetch(t, h, handle_proof)?.ok_or("fleet chain vanished during checkpoint race")?;
            now.fold().map_err(|e| format!("raced fleet invalid: {e:?}"))?;
            match now.latest_checkpoint() {
                Some((wk, wc, wf)) if wk >= k => Ok(Some((wk, wc, wf))),
                _ => Err("fleet: stale".into()),
            }
        }
    }
}

/// Open a fan-out blob handed over (a `fanout_resp`) with this device's ira keypair and the identity seed: `Ok(Some((revision, key)))` when it holds a wrap for us and its header's epoch bundle is the one the key derives (a header we cannot reproduce is refused), `Ok(None)` when no wrap is ours, `Err` when the blob does not parse. A blob that opens is held.
pub fn fanout_open_blob(fh: &impl FanoutHold, handle_proof: &[u8; 32], blob: &[u8], device_key: &Keypair, identity_seed: &[u8; 32]) -> Result<Option<(u64, [u8; 32])>, String> {
    let f = crate::fanout::fanout_from_bytes_full(blob)?;
    let Some(k) = crate::fanout::fanout_open(handle_proof, &f.kfp, &f.wraps, device_key, identity_seed) else { return Ok(None) };
    if crate::pq::epoch_bundle_named(&k, &f.epoch_pub).is_none() {
        return Err("fanout: header epoch bundle does not match the fleet key — tampered header".into());
    }
    fh.hold_fanout(handle_proof, f.revision, blob);
    Ok(Some((f.revision, k)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HP: [u8; 32] = [0x11; 32];
    const SEED: [u8; 32] = [0x22; 32];

    /// The lattice move thru the declare call: a signer on its Spirix bundle declares it once, and the same device asking again from its Falcon bundle (a build with the move's switch off) is told the chain is settled, never made to declare Falcon back.
    #[cfg(feature = "sign")]
    #[test]
    fn a_declare_moves_a_device_to_spirix_once_and_never_back() {
        struct DownSeed;
        impl FgtwTransport for DownSeed {
            fn post(&self, _body: Vec<u8>) -> Result<client::FgtwResponse, String> {
                let not_found = vsf::VsfBuilder::new()
                    .creation_time_oscillations(1)
                    .add_section("error", alloc::vec![("reason".into(), vsf::VsfType::a(vsf::types::Ascii::lit("not_found")))])
                    .build()?;
                Ok(client::FgtwResponse { status: 200, body: not_found })
            }
        }
        use crate::fleet::scheme;
        use crate::pq::FleetSigner;
        let falcon = crate::pq::SigningBundle::derive(b"held-test-machine");
        let spirix = falcon.on_spirix().unwrap();
        let me = falcon.keypair().public.to_bytes();
        let mut chain = MembershipBlob::genesis(&falcon, HP, &SEED, 100);
        chain.declare(&falcon, 150);
        let held = core::cell::RefCell::new(HeldChains::new());
        assert!(ChainHold::hold(&held, &chain));
        assert_eq!(ChainHold::held(&held, &HP).unwrap().declared_mask(&me), scheme::MASK_ALL);

        // Still on Falcon and asking with the Falcon bundle: nothing to declare.
        declare_device_held(&DownSeed, &held, &falcon, &HP, None, crate::fleet::plate::UNSTATED).unwrap();
        assert_eq!(ChainHold::held(&held, &HP).unwrap().ops.len(), chain.ops.len());

        // The move: one Declare, held, and the chain folds with the device under its Spirix key.
        declare_device_held(&DownSeed, &held, &spirix, &HP, None, crate::fleet::plate::UNSTATED).unwrap();
        let moved = ChainHold::held(&held, &HP).unwrap();
        assert_eq!(moved.ops.len(), chain.ops.len() + 1);
        assert_eq!(moved.fold().map(|m| m.len()), Ok(1));
        assert_eq!(moved.declared_mask(&me), scheme::MASK_SPIRIX);

        // Asked again from either bundle, the chain is settled: no op, and above all no Falcon Declare.
        declare_device_held(&DownSeed, &held, &spirix, &HP, None, crate::fleet::plate::UNSTATED).unwrap();
        declare_device_held(&DownSeed, &held, &falcon, &HP, None, crate::fleet::plate::UNSTATED).unwrap();
        assert_eq!(ChainHold::held(&held, &HP).unwrap(), moved);
    }

    /// A second genesis for the same slot, newer and so the old tie-break's winner, never replaces the chain held: the held genesis is the pin.
    #[test]
    fn a_different_genesis_never_displaces_the_held_chain() {
        let ours = MembershipBlob::genesis(&Keypair::from_seed(&[1; 32]), HP, &SEED, 100);
        let theirs = MembershipBlob::genesis(&Keypair::from_seed(&[2; 32]), HP, &SEED, 200);
        assert!(ours.fold().is_ok() && theirs.fold().is_ok());
        let mut held = HeldChains::new();
        assert!(held.hold(&ours));
        assert!(!prefer(&theirs, &ours));
        assert!(!held.hold(&theirs));
        assert_eq!(held.get(&HP).and_then(|b| b.genesis_hash()), ours.genesis_hash());
    }

    /// A claimed chain is held beside the handle's own and displaces nothing; once the embedding says the handle means it, the handle's lookups and offers go to it, and the older chain is still there to weigh against.
    #[test]
    fn a_claimed_chain_is_held_beside_the_one_at_the_handle() {
        let hp = client::tests::CLAIMED_HELD;
        let older = MembershipBlob::genesis(&Keypair::from_seed(&[1; 32]), hp, &SEED, 100);
        let claimed = client::tests::claimed_held_chain();
        let mut held = HeldChains::new();
        assert!(held.hold(&older));
        // Before the embedding means it: an ordinary offer of the other genesis is refused, and only the explicit claimed hold keeps it.
        let other = MembershipBlob::genesis(&Keypair::from_seed(&[3; 32]), hp, &SEED, 300);
        assert!(!held.hold(&other));
        assert!(held.hold_claimed(&other));
        assert_eq!(held.get_claimed(&hp, &other.genesis_hash().unwrap()), Some(&other));
        assert_eq!(held.get_at_handle(&hp), Some(&older));
        // The embedding's source says this handle means `claimed`: offers of it land at its address and the handle's lookup returns it.
        client::set_generation_source(client::tests::generation_source);
        assert!(held.hold(&claimed));
        assert_eq!(held.get(&hp), Some(&claimed));
        assert_eq!(held.get_at_handle(&hp), Some(&older));
        // The older chain still grows at the handle proof.
        let mut grown = older.clone();
        grown.checkpoint(&Keypair::from_seed(&[1; 32]), 150, 1, [0x11; 32], 1);
        assert!(held.hold(&grown));
        assert_eq!(held.get_at_handle(&hp), Some(&grown));
        assert_eq!(held.get(&hp), Some(&claimed));
    }

    /// A seed that lost the chain gets the held chain back from a member, never a new one-device genesis (the fork a wiped seed caused, 2026-11-10).
    #[test]
    fn an_empty_seed_gets_the_held_chain_back_never_a_new_genesis() {
        struct LostSeed(core::cell::RefCell<Vec<Vec<u8>>>);
        impl FgtwTransport for LostSeed {
            fn post(&self, body: Vec<u8>) -> Result<client::FgtwResponse, String> {
                if MembershipBlob::from_vsf_bytes(&body).is_ok_and(|b| !b.ops.is_empty()) {
                    self.0.borrow_mut().push(body);
                }
                let not_found = vsf::VsfBuilder::new()
                    .creation_time_oscillations(1)
                    .add_section("error", alloc::vec![("reason".into(), vsf::VsfType::a(vsf::types::Ascii::lit("not_found")))])
                    .build()?;
                Ok(client::FgtwResponse { status: 200, body: not_found })
            }
        }
        let me = Keypair::from_seed(&[1; 32]);
        let ours = MembershipBlob::genesis(&me, HP, &SEED, 100);
        let held = core::cell::RefCell::new(HeldChains::new());
        assert!(ChainHold::hold(&held, &ours));
        let seed = LostSeed(core::cell::RefCell::new(Vec::new()));
        ensure_member_held(&seed, &held, &me, &HP, &SEED, None, 0).unwrap();
        let posted = seed.0.borrow();
        assert_eq!(posted.len(), 1, "exactly one publish: the held chain going back");
        let back = MembershipBlob::from_vsf_bytes(&posted[0]).unwrap();
        assert_eq!(back.genesis_hash(), ours.genesis_hash(), "the published chain is the held one, not a new genesis");
    }

    /// A device the held chain does not list is not a member because the seed is empty: no genesis is minted over a held chain.
    #[test]
    fn not_listed_by_the_held_chain_and_an_empty_seed_is_refused() {
        struct EmptySeed;
        impl FgtwTransport for EmptySeed {
            fn post(&self, body: Vec<u8>) -> Result<client::FgtwResponse, String> {
                assert!(!MembershipBlob::from_vsf_bytes(&body).is_ok_and(|b| !b.ops.is_empty()), "nothing may be published");
                let not_found = vsf::VsfBuilder::new()
                    .creation_time_oscillations(1)
                    .add_section("error", alloc::vec![("reason".into(), vsf::VsfType::a(vsf::types::Ascii::lit("not_found")))])
                    .build()?;
                Ok(client::FgtwResponse { status: 200, body: not_found })
            }
        }
        let owner = Keypair::from_seed(&[1; 32]);
        let stranger = Keypair::from_seed(&[3; 32]);
        let held = core::cell::RefCell::new(HeldChains::new());
        assert!(ChainHold::hold(&held, &MembershipBlob::genesis(&owner, HP, &SEED, 100)));
        assert!(ensure_member_held(&EmptySeed, &held, &stranger, &HP, &SEED, None, 0).is_err());
    }
}
