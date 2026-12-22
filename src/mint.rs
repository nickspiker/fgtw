//! THE MINT CLAIM (photon docs/identity-anchor.md, rules 5 and 6): a new chain's founding device says its chain replaces an older one for the same handle, with no signature from any device of the older chain.
//! That is the case a [`crate::fleet::SuccessorRecord`] cannot cover: a sole device lost, stolen, or returned under a new key.
//!
//! The claim is a document BESIDE the two chains, never an op inside either, so neither chain's hashes move and a build that has never heard of a claim folds both as before.
//! Three things live here, all pure logic (no socket, no clock, no store):
//! - **The claim** ([`claim`], [`Claim`], [`weigh`]): built by the new founder, and weighed against the two chains by anyone who holds them.
//! - **The evidence** ([`Evidence`]): what a friend's device shows beside the prompt, and what fgtw.org keeps the claim beside the old chain on.
//! - **The objection** ([`objection`], [`objects`]): a device still in the old chain says the claim is not the person's, which is also how a device found again withdraws it.
//!
//! Nothing here picks a winner (the owner, 2026-12-18: fgtw.org "keeps both", and each friend decides on their own device).
//! [`weigh`] refuses on facts alone: a document that is not what it says, a chain that does not fold, a founder with no anchor, an anchor the old chain locked.
//! Custodians are a stub: the claim carries the blinded knocks ([`Claim::knocks`]) under its signature, and nothing fills or reads them yet.

use crate::fleet::{Anchor, Egg, MembershipBlob};
use crate::pq::{self, FleetSigner, KeyBundle};
use alloc::vec::Vec;
use vsf::file_format::{VsfField, VsfSection};
use vsf::VsfType;

/// The claim document's section name.
pub const CLAIM: &str = "mint_claim";
/// The objection document's section name.
pub const OBJECTION: &str = "mint_objection";
/// The withdrawal document's section name.
pub const WITHDRAWAL: &str = "mint_withdrawal";

/// WHERE A CLAIMED CHAIN LIVES (the owner, 2026-12-22): its own address, from the handle and its own genesis, used wherever the handle proof would name a place to keep something.
/// fgtw.org keeps both chains and never picks, so the older chain holds every place the handle proof names and the newer one needs places of its own: its chain, fan-out, fleet state, space, inbox, bells and phonebook rows.
/// A chain nobody claimed against lives at its handle proof as it always has; this is for the newer chain of a kept claim alone.
pub fn address(handle_proof: &[u8; 32], genesis: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw mint claimed chain address v0");
    h.update(handle_proof);
    h.update(genesis);
    *h.finalize().as_bytes()
}

/// Why a claim or an objection is not one. Facts only: none of these is a judgement of who the person is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not a well-formed document of the expected kind.
    BadDocument,
    /// The older chain handed in does not fold.
    OldChain,
    /// The newer chain handed in does not fold.
    NewChain,
    /// The two chains, or the claim and a chain, are not for the same handle.
    OtherIdentity,
    /// The claim names other chains than the two handed in, or one chain as both.
    OtherChains,
    /// The signer is not the newer chain's founding device, or that chain has since locked it or let it go.
    NotFounder,
    /// The founding device stated nothing a reinstall cannot renew: a mint needs an anchor (rule 0).
    NoAnchor,
    /// The founding device's anchor is one the older chain locked: the hardware the person declared lost or stolen.
    LockedAnchor,
    /// The anchor named as lost is the founder's own, or none a current device of the older chain holds.
    Lost,
    /// An objection from a device the older chain does not hold, or holds locked.
    NotMember,
    BadSignature,
}

/// A mint claim as read off the wire: what its founder signed, proved against nothing yet ([`weigh`] does that).
#[derive(Clone, Debug, PartialEq)]
pub struct Claim {
    /// The handle both chains are for.
    pub handle_proof: [u8; 32],
    /// The older chain's genesis hash: what every friend has pinned.
    pub old: [u8; 32],
    /// The older chain's head as the founder last saw it. A chain that has moved past it had a live device after the claim was made.
    pub tip: [u8; 32],
    /// The newer chain's genesis hash.
    pub new: [u8; 32],
    /// The newer chain's founding device, the signer.
    pub founder: [u8; 32],
    /// The anchor the person says is gone, [`Anchor::None`] when the same hardware returns under a new key.
    pub lost: Anchor,
    /// When it was signed (eagle oscillations). A statement, never a deadline: nothing about a claim runs on a timer.
    pub time: i64,
    /// The blinded custodian knocks, fixed in the one claim so a second guess at the list is a second claim. Empty until custodians are built.
    pub knocks: Vec<[u8; 32]>,
    pub eggs: Vec<Egg>,
    /// The newer chain as its founder held it when it claimed, carried so the claim can be weighed by anyone who holds the older chain and nothing else.
    /// Not under the signature and it need not be: the signed genesis hash fixes its first op, and every later op is signed by a member the ones before it admitted.
    pub chain: MembershipBlob,
}

/// What the two chains say about a claim that [`weigh`] did not refuse: the evidence a friend is shown, none of it a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    /// The claim's identity ([`Claim::id`]): what an objection names, and what fgtw.org files it under.
    pub id: [u8; 32],
    /// The founder's anchor, whose kind is its price ([`crate::fleet::plate::level`]).
    pub anchor: Anchor,
    /// The founder's anchor is one a device of the older chain stated: the same box under a new key.
    pub same_hardware: bool,
    /// The older chain has moved past the head the claim names: a device of it was alive after the claim.
    pub moved: bool,
    /// How many custodians the claim knocks at.
    pub knocks: usize,
}

fn digest(handle_proof: &[u8; 32], old: &[u8; 32], tip: &[u8; 32], new: &[u8; 32], founder: &[u8; 32], lost: &Anchor, time: i64, knocks: &[[u8; 32]]) -> [u8; 32] {
    let (lost_bytes, lost_kind) = lost.parts();
    let mut h = blake3::Hasher::new_derive_key("fgtw mint claim v0");
    h.update(handle_proof);
    h.update(old);
    h.update(tip);
    h.update(new);
    h.update(founder);
    h.update(&[lost_kind]);
    h.update(&lost_bytes.unwrap_or([0u8; 32]));
    h.update(&time.to_le_bytes());
    h.update(&(knocks.len() as u64).to_le_bytes());
    for k in knocks {
        h.update(k);
    }
    *h.finalize().as_bytes()
}

fn withdrawal_digest(claim: &[u8; 32], time: i64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw mint withdrawal v0");
    h.update(claim);
    h.update(&time.to_le_bytes());
    *h.finalize().as_bytes()
}

fn objection_digest(claim: &[u8; 32], device: &[u8; 32], time: i64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw mint objection v0");
    h.update(claim);
    h.update(device);
    h.update(&time.to_le_bytes());
    *h.finalize().as_bytes()
}

fn doc(section: VsfSection, time: i64) -> Result<Vec<u8>, Refusal> {
    // The default build, as a chain's: it carries the hashes `read_verified` checks, which a provenance-only document does not.
    vsf::VsfBuilder::new().creation_time_oscillations(time).add_section_direct(section).build().map_err(|_| Refusal::BadDocument)
}

fn section(bytes: &[u8], name: &str) -> Result<VsfSection, Refusal> {
    let (header, end) = vsf::verification::read_verified(bytes, None).map_err(|_| Refusal::BadDocument)?;
    let s = header.primary_section(bytes, end).map_err(|_| Refusal::BadDocument)?;
    if s.name == name {
        Ok(s)
    } else {
        Err(Refusal::BadDocument)
    }
}

fn value<'a>(s: &'a VsfSection, name: &str) -> Result<&'a VsfType, Refusal> {
    s.get_field(name).and_then(|f| f.values.first()).ok_or(Refusal::BadDocument)
}

/// A 32-byte value, whichever of the 32-byte types the document gave it.
fn bytes32(v: &VsfType) -> Result<[u8; 32], Refusal> {
    match v {
        // WHY/PROOF: the length is the wire's word; `try_into` refuses any other, where indexing 32 bytes would panic on a short one.
        VsfType::hP(b) | VsfType::hb(b) | VsfType::ke(b) => b.as_slice().try_into().map_err(|_| Refusal::BadDocument),
        _ => Err(Refusal::BadDocument),
    }
}

fn field32(s: &VsfSection, name: &str) -> Result<[u8; 32], Refusal> {
    bytes32(value(s, name)?)
}

fn field_time(s: &VsfSection, name: &str) -> Result<i64, Refusal> {
    match value(s, name)? {
        VsfType::e(et) => crate::fleet::try_et_to_osc(et).ok_or(Refusal::BadDocument),
        _ => Err(Refusal::BadDocument),
    }
}

fn field_eggs(s: &VsfSection, name: &str) -> Result<Vec<Egg>, Refusal> {
    match value(s, name)? {
        VsfType::ge(b) => pq::eggs_from_bytes(b).map_err(|_| Refusal::BadDocument),
        _ => Err(Refusal::BadDocument),
    }
}

/// A current, unlocked member's recorded bundle and the chain's floor, or `None` when it is not one.
fn signer_bundle(chain: &MembershipBlob, device: &[u8; 32]) -> Option<(KeyBundle, crate::fleet::scheme::Mask)> {
    let (members, floor) = chain.fold_full().ok()?;
    let locked = chain.all_locked().ok()?;
    if !members.contains(device) || locked.contains(device) {
        return None;
    }
    Some((chain.declared_bundle(device).unwrap_or_else(|| KeyBundle::ed25519_only(device)), floor))
}

/// THE FOUNDER CLAIMS: the newer chain's founding device signs, with every egg that chain declares for it, that `new` replaces `old` for their handle.
/// `lost` is the anchor the person says is gone, [`Anchor::None`] when this is the same hardware back under a new key.
/// What it builds is checked by [`weigh`] before it is returned, so a founder never sends a claim the first reader refuses.
pub fn claim(signer: &impl FleetSigner, old: &MembershipBlob, new: &MembershipBlob, lost: Anchor, knocks: Vec<[u8; 32]>, time: i64) -> Result<Vec<u8>, Refusal> {
    let handle_proof = old.handle_proof().ok_or(Refusal::OldChain)?;
    let (old_hash, new_hash) = (old.genesis_hash().ok_or(Refusal::OldChain)?, new.genesis_hash().ok_or(Refusal::NewChain)?);
    let founder = signer.keypair().public.to_bytes();
    let c = Claim { handle_proof, old: old_hash, tip: old.head(), new: new_hash, founder, lost, time, knocks, eggs: Vec::new(), chain: new.clone() };
    let c = Claim { eggs: signer.eggs(&c.id(), new.declared_mask(&founder)), ..c };
    weigh(&c, old, new)?;
    c.to_vsf_bytes()
}

impl Claim {
    /// The claim's identity: the hash its founder signed, over every field but the signatures.
    pub fn id(&self) -> [u8; 32] {
        digest(&self.handle_proof, &self.old, &self.tip, &self.new, &self.founder, &self.lost, self.time, &self.knocks)
    }

    /// The claim as the complete VSF document it travels and is kept as.
    pub fn to_vsf_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut s = VsfSection::new(CLAIM);
        s.add_field("hp", VsfType::hP(self.handle_proof.to_vec()));
        s.add_field("old", VsfType::hb(self.old.to_vec()));
        s.add_field("tip", VsfType::hb(self.tip.to_vec()));
        s.add_field("new", VsfType::hb(self.new.to_vec()));
        s.add_field("dk", VsfType::ke(self.founder.to_vec()));
        // The lost anchor travels as a chain op carries one: its kind a `u`, a plate an `hb`, a ferros key a `ke`.
        if let (Some(bytes), kind) = self.lost.parts() {
            s.add_field("lostk", VsfType::u(kind as usize, false));
            s.add_field("lost", if kind == crate::fleet::plate::FERROS { VsfType::ke(bytes.to_vec()) } else { VsfType::hb(bytes.to_vec()) });
        }
        s.add_field("t", VsfType::e(vsf::types::EtType::e6(self.time)));
        if !self.knocks.is_empty() {
            s.fields.push(VsfField::with_values("knock", self.knocks.iter().map(|k| VsfType::hb(k.to_vec())).collect()));
        }
        s.add_field("eggs", VsfType::ge(pq::eggs_to_bytes(&self.eggs)));
        for op in &self.chain.ops {
            s.add_field_multi("op", crate::fleet::op_field_values(op));
        }
        doc(s, self.time)
    }

    /// Read a claim. Proves only that it is a well-formed claim document; [`weigh`] proves the rest.
    pub fn from_vsf_bytes(bytes: &[u8]) -> Result<Claim, Refusal> {
        // WHY/PROOF: a claim is a stranger's bytes and carries a whole chain, so it is held to a chain's caps (security audit FGTW-04); without them one document could make its reader parse without end.
        if bytes.len() > crate::fleet::CHAIN_BYTES_MAX {
            return Err(Refusal::BadDocument);
        }
        let s = section(bytes, CLAIM)?;
        let mut chain = MembershipBlob::default();
        for field in s.get_fields("op") {
            if chain.ops.len() == crate::fleet::CHAIN_OPS_MAX {
                return Err(Refusal::BadDocument);
            }
            chain.ops.push(crate::fleet::parse_op(&field.values).map_err(|_| Refusal::BadDocument)?);
        }
        let lost = match (s.get_field("lostk").and_then(|f| f.values.first()), s.get_field("lost").and_then(|f| f.values.first())) {
            (None, None) => Anchor::None,
            (Some(k), Some(b)) => {
                use vsf::schema::FromVsfType;
                // WHY/PROOF: the kind is the wire's word at any unsigned width; a value past u8 is no kind at all, and `as u8` would fold it onto a real one (security audit FGTW-08).
                let kind = u8::from_vsf_type(k).map_err(|_| Refusal::BadDocument)?;
                // A ferros key is a `ke` and a plate an `hb`, as in a chain op: the marker and the kind must say the same thing.
                let honest = match b {
                    VsfType::ke(_) => kind == crate::fleet::plate::FERROS,
                    VsfType::hb(_) => kind != crate::fleet::plate::FERROS,
                    _ => false,
                };
                match Anchor::of(Some(bytes32(b)?), kind) {
                    a if honest && a.is_some() => a,
                    _ => return Err(Refusal::BadDocument),
                }
            }
            _ => return Err(Refusal::BadDocument),
        };
        let knocks = match s.get_field("knock") {
            Some(f) => f.values.iter().map(bytes32).collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        Ok(Claim {
            handle_proof: field32(&s, "hp")?,
            old: field32(&s, "old")?,
            tip: field32(&s, "tip")?,
            new: field32(&s, "new")?,
            founder: field32(&s, "dk")?,
            lost,
            time: field_time(&s, "t")?,
            knocks,
            eggs: field_eggs(&s, "eggs")?,
            chain,
        })
    }
}

/// WEIGH A CLAIM against the two chains it names: refuse what is false on its face, and say what the chains show about the rest.
/// The same function runs on a friend's device before the prompt, on fgtw.org before the claim is kept, and on the founder before it is sent.
pub fn weigh(c: &Claim, old: &MembershipBlob, new: &MembershipBlob) -> Result<Evidence, Refusal> {
    let old_members = old.fold().map_err(|_| Refusal::OldChain)?;
    new.fold().map_err(|_| Refusal::NewChain)?;
    let (old_hash, new_hash) = (old.genesis_hash().ok_or(Refusal::OldChain)?, new.genesis_hash().ok_or(Refusal::NewChain)?);
    if old.handle_proof() != Some(c.handle_proof) || new.handle_proof() != Some(c.handle_proof) {
        return Err(Refusal::OtherIdentity);
    }
    if c.old != old_hash || c.new != new_hash || old_hash == new_hash {
        return Err(Refusal::OtherChains);
    }
    // The founder is the device the newer chain's first op names, and that chain still holds it unlocked.
    if new.ops.first().map(|op| op.device_pubkey) != Some(c.founder) {
        return Err(Refusal::NotFounder);
    }
    let (bundle, floor) = signer_bundle(new, &c.founder).ok_or(Refusal::NotFounder)?;
    if !pq::verify_eggs(&c.eggs, &bundle, &c.id(), floor) {
        return Err(Refusal::BadSignature);
    }
    let anchor = new.anchor_of(&c.founder);
    let name = anchor.name().ok_or(Refusal::NoAnchor)?;
    if old.locked_plates().map_err(|_| Refusal::OldChain)?.contains(&name) {
        return Err(Refusal::LockedAnchor);
    }
    if let Some(lost) = c.lost.name() {
        if lost == name || !old_members.iter().any(|d| old.anchor_of(d) == c.lost) {
            return Err(Refusal::Lost);
        }
    }
    let same_hardware = old.plates().map_err(|_| Refusal::OldChain)?.iter().any(|(_, p)| *p == name);
    Ok(Evidence { id: c.id(), anchor, same_hardware, moved: old.head() != c.tip, knocks: c.knocks.len() })
}

/// What a withdrawal or an objection says of itself before anything is proved: the handle it is filed under, and the claim it names.
/// For the keeper to find the claim by; [`withdraws`] and [`objects`] prove the rest.
pub fn filed(bytes: &[u8], kind: &str) -> Result<([u8; 32], [u8; 32]), Refusal> {
    let s = section(bytes, kind)?;
    Ok((field32(&s, "hp")?, field32(&s, "claim")?))
}

/// THE FOUNDER WITHDRAWS its claim: its signature, with every egg the newer chain declares for it, over the claim's identity.
/// The one way a claim leaves fgtw.org short of its handle being purged; none leaves for its age.
pub fn withdrawal(signer: &impl FleetSigner, new: &MembershipBlob, claim: &[u8; 32], time: i64) -> Result<Vec<u8>, Refusal> {
    let founder = signer.keypair().public.to_bytes();
    let eggs = signer.eggs(&withdrawal_digest(claim, time), new.declared_mask(&founder));
    let mut s = VsfSection::new(WITHDRAWAL);
    // Where the keeper finds the claim; the signature is over the claim's identity, which already fixes both.
    s.add_field("hp", VsfType::hP(new.handle_proof().ok_or(Refusal::NewChain)?.to_vec()));
    s.add_field("new", VsfType::hb(new.genesis_hash().ok_or(Refusal::NewChain)?.to_vec()));
    s.add_field("claim", VsfType::hb(claim.to_vec()));
    s.add_field("t", VsfType::e(vsf::types::EtType::e6(time)));
    s.add_field("eggs", VsfType::ge(pq::eggs_to_bytes(&eggs)));
    doc(s, time)
}

/// Read a withdrawal and prove it against the claim it names and the newer chain as it now stands: when the founder said so.
/// The founder is the claim's, proved by the bundle the newer chain holds for it even after that chain has locked it or let it go: a claim's maker may always take it back.
pub fn withdraws(bytes: &[u8], c: &Claim, new: &MembershipBlob) -> Result<i64, Refusal> {
    let s = section(bytes, WITHDRAWAL)?;
    let (named, time, eggs) = (field32(&s, "claim")?, field_time(&s, "t")?, field_eggs(&s, "eggs")?);
    if named != c.id() || new.genesis_hash() != Some(c.new) {
        return Err(Refusal::OtherChains);
    }
    let (_, floor) = new.fold_full().map_err(|_| Refusal::NewChain)?;
    let bundle = new.declared_bundle(&c.founder).unwrap_or_else(|| KeyBundle::ed25519_only(&c.founder));
    if !pq::verify_eggs(&eggs, &bundle, &withdrawal_digest(&named, time), floor) {
        return Err(Refusal::BadSignature);
    }
    Ok(time)
}

/// A DEVICE STILL IN THE OLDER CHAIN OBJECTS to a claim: its signature, with every egg that chain declares for it, over the claim's identity.
/// The embedding has the person prove the handle on that device first (rule 6, "challenge on claim"); this is what the proof lets the device say.
/// It is also how a device found before the last signature withdraws the claim made in its absence.
pub fn objection(signer: &impl FleetSigner, old: &MembershipBlob, claim: &[u8; 32], time: i64) -> Result<Vec<u8>, Refusal> {
    let device = signer.keypair().public.to_bytes();
    signer_bundle(old, &device).ok_or(Refusal::NotMember)?;
    let eggs = signer.eggs(&objection_digest(claim, &device, time), old.declared_mask(&device));
    let mut s = VsfSection::new(OBJECTION);
    // Where the keeper finds the claim; the signature is over the claim's identity, which already fixes it.
    s.add_field("hp", VsfType::hP(old.handle_proof().ok_or(Refusal::OldChain)?.to_vec()));
    s.add_field("claim", VsfType::hb(claim.to_vec()));
    s.add_field("dk", VsfType::ke(device.to_vec()));
    s.add_field("t", VsfType::e(vsf::types::EtType::e6(time)));
    s.add_field("eggs", VsfType::ge(pq::eggs_to_bytes(&eggs)));
    doc(s, time)
}

/// Read an objection and prove it against the older chain: the device that objects, and when it said so.
/// `claim` is the identity of the claim the reader holds ([`Evidence::id`]); an objection to another claim is refused.
pub fn objects(bytes: &[u8], old: &MembershipBlob, claim: &[u8; 32]) -> Result<([u8; 32], i64), Refusal> {
    let s = section(bytes, OBJECTION)?;
    let (named, device, time, eggs) = (field32(&s, "claim")?, field32(&s, "dk")?, field_time(&s, "t")?, field_eggs(&s, "eggs")?);
    if named != *claim {
        return Err(Refusal::OtherChains);
    }
    let (bundle, floor) = signer_bundle(old, &device).ok_or(Refusal::NotMember)?;
    if !pq::verify_eggs(&eggs, &bundle, &objection_digest(claim, &device, time), floor) {
        return Err(Refusal::BadSignature);
    }
    Ok((device, time))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::plate;
    use crate::keys::Keypair;

    const HP: [u8; 32] = [7; 32];
    const SEED: [u8; 32] = [9; 32];

    fn key(seed: u8) -> Keypair {
        Keypair::from_seed(&[seed; 32])
    }

    fn pk(k: &Keypair) -> [u8; 32] {
        k.public.to_bytes()
    }

    fn chain(k: &Keypair, plate_bytes: Option<[u8; 32]>, kind: u8, t: i64) -> MembershipBlob {
        MembershipBlob::genesis_v2_plated(k, HP, &SEED, t, plate_bytes, kind)
    }

    fn tpm(n: u8) -> Anchor {
        Anchor::Plate { plate: [n; 32], source: plate::TPM_EK }
    }

    /// The sole device in the ocean: an old chain on one plate, a new chain on another.
    fn ocean() -> (Keypair, MembershipBlob, Keypair, MembershipBlob) {
        let (a, b) = (key(1), key(2));
        let (old, new) = (chain(&a, Some([0xA; 32]), plate::TPM_EK, 100), chain(&b, Some([0xB; 32]), plate::TPM_EK, 200));
        (a, old, b, new)
    }

    #[test]
    fn a_claim_round_trips_and_weighs_as_another_box_replacing_a_lost_one() {
        let (_, old, b, new) = ocean();
        let bytes = claim(&b, &old, &new, tpm(0xA), Vec::new(), 300).unwrap();
        let c = Claim::from_vsf_bytes(&bytes).unwrap();
        // The founding chain rides inside, so the older chain is all a reader needs beside it.
        assert_eq!(c.chain, new);
        assert_eq!(weigh(&c, &old, &c.chain).map(|e| e.id), Ok(c.id()));
        assert_eq!((c.founder, c.lost, c.time), (pk(&b), tpm(0xA), 300));
        let e = weigh(&c, &old, &new).unwrap();
        assert_eq!((e.id, e.anchor, e.same_hardware, e.moved, e.knocks), (c.id(), tpm(0xB), false, false, 0));
    }

    #[test]
    fn the_same_box_under_a_new_key_says_so_and_names_nothing_lost() {
        let (a, b) = (key(1), key(2));
        let (old, new) = (chain(&a, Some([0xA; 32]), plate::TPM_EK, 100), chain(&b, Some([0xA; 32]), plate::TPM_EK, 200));
        let c = Claim::from_vsf_bytes(&claim(&b, &old, &new, Anchor::None, Vec::new(), 300).unwrap()).unwrap();
        assert!(weigh(&c, &old, &new).unwrap().same_hardware);
        // Its own anchor is not one it can call lost.
        assert_eq!(claim(&b, &old, &new, tpm(0xA), Vec::new(), 300), Err(Refusal::Lost));
    }

    #[test]
    fn the_knocks_ride_under_the_signature() {
        let (_, old, b, new) = ocean();
        let mut c = Claim::from_vsf_bytes(&claim(&b, &old, &new, tpm(0xA), alloc::vec![[3; 32], [4; 32]], 300).unwrap()).unwrap();
        assert_eq!(weigh(&c, &old, &new).unwrap().knocks, 2);
        c.knocks[1] = [5; 32];
        assert_eq!(weigh(&c, &old, &new), Err(Refusal::BadSignature));
    }

    #[test]
    fn a_founder_with_no_anchor_mints_nothing() {
        let (a, b) = (key(1), key(2));
        let (old, new) = (chain(&a, Some([0xA; 32]), plate::TPM_EK, 100), chain(&b, None, plate::UNSTATED, 200));
        assert_eq!(claim(&b, &old, &new, tpm(0xA), Vec::new(), 300), Err(Refusal::NoAnchor));
    }

    #[test]
    fn a_locked_plate_cannot_found_the_replacement() {
        let (a, thief, sibling) = (key(1), key(2), key(3));
        // The older chain holds two devices, and the sibling locks the one on plate A.
        let mut old = chain(&sibling, Some([0xC; 32]), plate::TPM_EK, 100);
        let consent_msg = crate::fleet::bindreq_signing_bytes_plated(&HP, &pk(&a), 110, Some(&[0xA; 32]), plate::TPM_EK);
        old.add_with(&sibling, pk(&a), 120, 110, a.eggs(&consent_msg, crate::fleet::scheme::MASK_BASE), None, Some([0xA; 32]), plate::TPM_EK);
        old.lock(&sibling, pk(&a), 130);
        let new = chain(&thief, Some([0xA; 32]), plate::TPM_EK, 200);
        assert_eq!(claim(&thief, &old, &new, Anchor::None, Vec::new(), 300), Err(Refusal::LockedAnchor));
    }

    #[test]
    fn a_claim_is_refused_on_facts() {
        let (a, old, b, new) = ocean();
        let c = Claim::from_vsf_bytes(&claim(&b, &old, &new, tpm(0xA), Vec::new(), 300).unwrap()).unwrap();
        // Another handle's chain.
        let other = MembershipBlob::genesis_v2_plated(&b, [8; 32], &SEED, 200, Some([0xB; 32]), plate::TPM_EK);
        assert_eq!(weigh(&c, &old, &other), Err(Refusal::OtherIdentity));
        // Other chains than the ones it names, and one chain as both.
        assert_eq!(weigh(&c, &old, &chain(&b, Some([0xB; 32]), plate::TPM_EK, 201)), Err(Refusal::OtherChains));
        assert_eq!(weigh(&Claim { new: c.old, ..c.clone() }, &old, &old), Err(Refusal::OtherChains));
        // A signer that is not the founder, and a founder whose word was changed after it signed.
        assert_eq!(weigh(&Claim { founder: pk(&a), ..c.clone() }, &old, &new), Err(Refusal::NotFounder));
        assert_eq!(weigh(&Claim { time: 301, ..c.clone() }, &old, &new), Err(Refusal::BadSignature));
        assert_eq!(weigh(&Claim { lost: Anchor::None, ..c.clone() }, &old, &new), Err(Refusal::BadSignature));
        // A lost anchor the older chain never held.
        assert_eq!(claim(&b, &old, &new, tpm(0xD), Vec::new(), 300), Err(Refusal::Lost));
        // Not a claim at all.
        assert_eq!(Claim::from_vsf_bytes(&[0u8; 8]), Err(Refusal::BadDocument));
    }

    #[test]
    fn a_device_still_in_the_older_chain_objects_and_a_stranger_cannot() {
        let (a, old, b, new) = ocean();
        let id = Claim::from_vsf_bytes(&claim(&b, &old, &new, tpm(0xA), Vec::new(), 300).unwrap()).unwrap().id();
        let said = objection(&a, &old, &id, 400).unwrap();
        assert_eq!(objects(&said, &old, &id), Ok((pk(&a), 400)));
        // To another claim it says nothing.
        assert_eq!(objects(&said, &old, &[1; 32]), Err(Refusal::OtherChains));
        // The founder of the newer chain is no member of the older one.
        assert_eq!(objection(&b, &old, &id, 400), Err(Refusal::NotMember));
    }

    #[test]
    fn a_claimed_chain_has_an_address_of_its_own() {
        let (_, old, _, new) = ocean();
        let (o, n) = (old.genesis_hash().unwrap(), new.genesis_hash().unwrap());
        assert_ne!(address(&HP, &n), HP);
        assert_ne!(address(&HP, &n), address(&HP, &o));
        assert_ne!(address(&HP, &n), address(&[8; 32], &n));
    }

    #[test]
    fn only_the_founder_withdraws_its_claim() {
        let (a, old, b, new) = ocean();
        let c = Claim::from_vsf_bytes(&claim(&b, &old, &new, tpm(0xA), Vec::new(), 300).unwrap()).unwrap();
        assert_eq!(withdraws(&withdrawal(&b, &new, &c.id(), 500).unwrap(), &c, &new), Ok(500));
        assert_eq!(filed(&withdrawal(&b, &new, &c.id(), 500).unwrap(), WITHDRAWAL), Ok((HP, c.id())));
        assert_eq!(filed(&objection(&a, &old, &c.id(), 500).unwrap(), OBJECTION), Ok((HP, c.id())));
        assert_eq!(withdraws(&withdrawal(&a, &new, &c.id(), 500).unwrap(), &c, &new), Err(Refusal::BadSignature));
        assert_eq!(withdraws(&withdrawal(&b, &new, &[1; 32], 500).unwrap(), &c, &new), Err(Refusal::OtherChains));
    }

    #[test]
    fn a_chain_that_moved_after_the_claim_shows_as_moved() {
        let (a, mut old, b, new) = ocean();
        let c = Claim::from_vsf_bytes(&claim(&b, &old, &new, tpm(0xA), Vec::new(), 300).unwrap()).unwrap();
        let (sibling, consent_t) = (key(3), 310);
        let consent_msg = crate::fleet::bindreq_signing_bytes(&HP, &pk(&sibling), consent_t);
        old.add(&a, pk(&sibling), 320, consent_t, sibling.eggs(&consent_msg, crate::fleet::scheme::MASK_BASE));
        assert!(weigh(&c, &old, &new).unwrap().moved);
    }
}
