//! The person's CARD and the document their contacts carry (owner, 2026-12-22: "two blobs that follow me around"; "The small one gets held by my contacts as well, the big one is with my fleet").
//!
//! - **The small blob** is one signed VSF document per person, the CARRIED document: every contact of the person's keeps the newest and hands it back to the person's own devices, so it follows them with every device of theirs gone quiet and fgtw.org down.
//! - **Its fleet part** is the identity space sealed under the fleet key ([`crate::space`]), byte for byte what the person's devices pass among themselves. A contact carries it and reads none of it.
//! - **Its card part** is the person's contact card, one sealed value per field, each under that field's own key. The field keys are facts of the space, so only the fleet holds them all.
//! - **A grant** is one slot per contact: the keys of the fields the person shared with them, sealed under a key only the two friendships' devices derive (the friendship's era key, the owner's choice of 2026-12-22), at an address only they can compute. A carrier sees how many fields and slots there are, never whose a slot is or what a field is.
//! - **Un-sharing** a field gives it a new key and seals the value again; the slots of everyone still sharing it take the new key. What a contact already read cannot be taken back.
//! - **Signed** by one of the person's devices, so a contact holds the document to the devices it knows the person's fleet by; the newest stamp wins and a tie goes to the larger content digest.
//!   Never by the identity key: that key is made from the handle, which every contact of the person's knows.
//! - **A first document** is one built by a device that had built none before and had heard of none: it may be poorer than one the person's contacts already carry (a device set up again while every other was quiet).
//!   It says so, and it never replaces a document already held: the holder hands its own back, the device merges the fleet part into its space, and its next document is no longer a first one.
//! - **Every seal's nonce is derived** from its key and what it seals, so two devices of the person's that hold the same facts build the same sealed bytes, and the content digest does not move while nothing changed.
//!
//! The card's fields in the space are the registry's "card field", "card field key", "card share" and "card share default" ([`crate::space::kinds`]). The name and the avatar pin stay the registry's "self" ([`crate::profile`]); the avatar's image rides the card part under the label [`AVATAR`].

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use vsf::{VsfBuilder, VsfHeader, VsfSection, VsfType};

use crate::space::kinds::{self, KindKey};
use crate::space::{Sealed, Space};

/// The card label the avatar's image rides under: a field like any other in the carried document, with no fact of its own in the space (the image is the fleet vault's).
pub const AVATAR: &str = "avatar";
/// The card label the person's name rides under in the carried document.
pub const NAME: &str = "name";

/// The largest carried document a holder takes: the worker's slot cap, and room for a 256 square avatar with a full card many times over.
pub const MOST: usize = 1 << 20;

type Key = [u8; 32];

fn label_id(label: &str) -> Option<Vec<VsfType>> {
    // WHY: a label reaches here from a settings key or another device's fact, and `a` holds ASCII alone.
    vsf::Ascii::new(label.to_string()).ok().map(|a| vec![VsfType::a(a)])
}

fn text_of(value: &[VsfType]) -> Option<String> {
    value.iter().find_map(|v| match v {
        VsfType::x(s) => Some(s.clone()),
        _ => None,
    })
}

/// Every field of the person's card as the space holds it: label, text, the stamp it was set at. A cleared field is left out.
pub fn fields(space: &Space, key: &KindKey) -> Vec<(String, String, i64)> {
    let kind = kinds::CARD_FIELD.id(key);
    space
        .entries()
        .iter()
        .filter(|e| e.kind == kind && !e.gone)
        .filter_map(|e| {
            let label = match e.id.first() {
                Some(VsfType::a(a)) => a.as_str().to_string(),
                _ => return None,
            };
            Some((label, text_of(&e.value)?, e.updated))
        })
        .collect()
}

/// The person set a card field on `by`, one of their devices: text as a VSF `x`, empty text as a tombstone so the clearing crosses the fleet. Stamped `at` or past the fact's last write. True when the space changed.
/// A label that is not ASCII is refused: the caller names a field the person typed in another script by a slug and keeps the words as the field's own value.
pub fn set_field(space: &mut Space, key: &KindKey, by: &Key, label: &str, text: &str, at: i64) -> bool {
    let Some(id) = label_id(label) else { return false };
    let held = space.get(&kinds::CARD_FIELD.id(key), &id);
    match held {
        Some(e) if !e.gone && text_of(&e.value).as_deref() == Some(text) => return false,
        Some(e) if e.gone && text.is_empty() => return false,
        None if text.is_empty() => return false,
        _ => {}
    }
    // WHY the max: a device whose clock runs behind the last writer's would stamp its later choice older and lose the merge.
    let updated = held.map_or(at, |e| at.max(e.updated + 1));
    let value = if text.is_empty() { Vec::new() } else { vec![VsfType::x(text.to_string())] };
    space.put(kinds::CARD_FIELD.entry(key, id, value, updated, *by, text.is_empty()))
}

/// Whether the space holds any fact for the card field `label`, a cleared one included: what a move from an older store asks before it writes, so a field the person cleared since is never brought back.
pub fn knows_field(space: &Space, key: &KindKey, label: &str) -> bool {
    label_id(label).is_some_and(|id| space.get(&kinds::CARD_FIELD.id(key), &id).is_some())
}

/// Whether the space holds any choice of a default for the card field `label`.
pub fn knows_share_default(space: &Space, key: &KindKey, label: &str) -> bool {
    label_id(label).is_some_and(|id| space.get(&kinds::CARD_SHARE_DEFAULT.id(key), &id).is_some())
}

/// The key the field `label` is sealed under in the carried document; None until one was minted.
pub fn field_key(space: &Space, key: &KindKey, label: &str) -> Option<Key> {
    let e = space.get(&kinds::CARD_FIELD_KEY.id(key), &label_id(label)?).filter(|e| !e.gone)?;
    e.value.iter().find_map(|v| match v {
        // WHY: the fact was written by another device, perhaps a later build; a key of another length seals nothing here.
        VsfType::kc(k) => <Key>::try_from(k.as_slice()).ok(),
        _ => None,
    })
}

/// The field's key, minted now when the space holds none. Two devices minting at once write two keys and the merge keeps one; each seals again under it at its next build.
pub fn ensure_field_key(space: &mut Space, key: &KindKey, by: &Key, label: &str, now: i64) -> Option<Key> {
    match field_key(space, key, label) {
        Some(k) => Some(k),
        None => rotate_field_key(space, key, by, label, now),
    }
}

/// A new key for the field `label`, written past the last one: the un-share, after which the carried document seals the field under a key the dropped contact was never handed.
pub fn rotate_field_key(space: &mut Space, key: &KindKey, by: &Key, label: &str, now: i64) -> Option<Key> {
    let id = label_id(label)?;
    let updated = space.get(&kinds::CARD_FIELD_KEY.id(key), &id).map_or(now, |e| now.max(e.updated + 1));
    let fresh = crate::random32();
    space.put(kinds::CARD_FIELD_KEY.entry(key, id, vec![VsfType::kc(fresh.to_vec())], updated, *by, false));
    Some(fresh)
}

fn share_id(contact: &Key, label: &str) -> Option<Vec<VsfType>> {
    let mut id = vec![VsfType::hP(contact.to_vec())];
    id.extend(label_id(label)?);
    Some(id)
}

fn flag_of(value: &[VsfType]) -> Option<bool> {
    value.iter().find_map(|v| v.as_u64()).map(|v| v == 1)
}

/// Whether the person shares the field `label` with the contact whose handle proof is `contact`; None while they never chose for that pair.
pub fn shared(space: &Space, key: &KindKey, contact: &Key, label: &str) -> Option<bool> {
    let e = space.get(&kinds::CARD_SHARE.id(key), &share_id(contact, label)?).filter(|e| !e.gone)?;
    flag_of(&e.value)
}

/// The person shared or un-shared a field with one contact. True when the space changed. The caller rotates the field's key on an un-share ([`rotate_field_key`]).
pub fn set_shared(space: &mut Space, key: &KindKey, by: &Key, contact: &Key, label: &str, on: bool, now: i64) -> bool {
    let Some(id) = share_id(contact, label) else { return false };
    let held = space.get(&kinds::CARD_SHARE.id(key), &id);
    if held.filter(|e| !e.gone).and_then(|e| flag_of(&e.value)) == Some(on) {
        return false;
    }
    let updated = held.map_or(now, |e| now.max(e.updated + 1));
    space.put(kinds::CARD_SHARE.entry(key, id, vec![VsfType::u0(on)], updated, *by, false))
}

/// Whether a NEW contact is handed the field `label` when they are first met; None while the person never chose (the name and the avatar are always shared, every other field is not until chosen).
pub fn share_default(space: &Space, key: &KindKey, label: &str) -> Option<bool> {
    let e = space.get(&kinds::CARD_SHARE_DEFAULT.id(key), &label_id(label)?).filter(|e| !e.gone)?;
    flag_of(&e.value)
}

/// The person chose whether new contacts are handed a field. Stamped `at` or past the fact's last write. True when the space changed.
pub fn set_share_default(space: &mut Space, key: &KindKey, by: &Key, label: &str, on: bool, at: i64) -> bool {
    let Some(id) = label_id(label) else { return false };
    let held = space.get(&kinds::CARD_SHARE_DEFAULT.id(key), &id);
    if held.filter(|e| !e.gone).and_then(|e| flag_of(&e.value)) == Some(on) {
        return false;
    }
    let updated = held.map_or(at, |e| at.max(e.updated + 1));
    space.put(kinds::CARD_SHARE_DEFAULT.entry(key, id, vec![VsfType::u0(on)], updated, *by, false))
}

/// Every field the person chose a default for: label, and whether a new contact is handed it.
pub fn share_defaults(space: &Space, key: &KindKey) -> Vec<(String, bool)> {
    let kind = kinds::CARD_SHARE_DEFAULT.id(key);
    space
        .entries()
        .iter()
        .filter(|e| e.kind == kind && !e.gone)
        .filter_map(|e| match e.id.first() {
            Some(VsfType::a(a)) => Some((a.as_str().to_string(), flag_of(&e.value)?)),
            _ => None,
        })
        .collect()
}

/// Every choice the person made for one contact and one field: the contact's handle proof, the label, shared or not.
pub fn shares(space: &Space, key: &KindKey) -> Vec<(Key, String, bool)> {
    let kind = kinds::CARD_SHARE.id(key);
    space
        .entries()
        .iter()
        .filter(|e| e.kind == kind && !e.gone)
        .filter_map(|e| match (e.id.first(), e.id.get(1)) {
            // WHY: the fact was written by another device, perhaps a later build; a contact id of another length names nobody here.
            (Some(VsfType::hP(c)), Some(VsfType::a(a))) => Some((<Key>::try_from(c.as_slice()).ok()?, a.as_str().to_string(), flag_of(&e.value)?)),
            _ => None,
        })
        .collect()
}

/// The person met `contact`: every field they marked for new contacts is shared with this one, where they made no choice for the pair yet. True when the space changed.
/// Run once when a contact is first met; a contact met before the default was set is handed nothing by it.
pub fn meet(space: &mut Space, key: &KindKey, by: &Key, contact: &Key, now: i64) -> bool {
    let mut changed = false;
    for (label, on) in share_defaults(space, key) {
        if on && shared(space, key, contact, &label).is_none() {
            changed |= set_shared(space, key, by, contact, &label, true, now);
        }
    }
    changed
}

/// Whether `contact` is handed the field `label`: the name and the avatar always, any other field only by the person's choice for that pair.
pub fn hands(space: &Space, key: &KindKey, contact: &Key, label: &str) -> bool {
    label == NAME || label == AVATAR || shared(space, key, contact, label) == Some(true)
}

// ── The carried document ──

/// The key a grant slot is sealed under, from the secret the person and one contact share (the friendship's era key): derived for this one use, so that secret itself never keys an AEAD here.
pub fn grant_key(shared_secret: &Key) -> Key {
    blake3::derive_key("fgtw card grant key 2026-12-22", shared_secret)
}

fn field_at(field_key: &Key, hp: &Key) -> Key {
    *blake3::keyed_hash(&blake3::derive_key("fgtw card field address 2026-12-22", field_key), hp).as_bytes()
}

fn grant_at(grant_key: &Key, hp: &Key) -> Key {
    *blake3::keyed_hash(&blake3::derive_key("fgtw card grant address 2026-12-22", grant_key), hp).as_bytes()
}

/// Seal `plain` under `key` for the person `hp` at the address `at`, the nonce derived from the key and what is sealed.
/// The same key and the same plaintext give the same bytes, which shows a holder only that nothing changed; no two different plaintexts ever share a nonce under one key short of a hash collision.
fn seal(key: &Key, hp: &Key, at: &Key, plain: &[u8]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
    let aead = blake3::derive_key("fgtw card seal XChaCha20-Poly1305 2026-12-22", key);
    let mut aad = hp.to_vec();
    aad.extend_from_slice(at);
    let mut h = blake3::Hasher::new_keyed(&blake3::derive_key("fgtw card seal nonce 2026-12-22", key));
    h.update(&aad);
    h.update(plain);
    let nonce: [u8; 24] = h.finalize().as_bytes()[..24].try_into().unwrap();
    let ct = XChaCha20Poly1305::new((&aead).into()).encrypt((&nonce).into(), Payload { msg: plain, aad: &aad }).map_err(|_| "card: seal failed".to_string())?;
    let mut wrap = nonce.to_vec();
    wrap.extend_from_slice(&ct);
    Ok(wrap)
}

fn open(key: &Key, hp: &Key, at: &Key, wrap: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
    // WHY: the wrap comes from a document another party carried; shorter than a nonce and a tag it is not a wrap, and the split below would panic.
    if wrap.len() < 24 + 16 {
        return None;
    }
    let (nonce, ct) = wrap.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().unwrap();
    let aead = blake3::derive_key("fgtw card seal XChaCha20-Poly1305 2026-12-22", key);
    let mut aad = hp.to_vec();
    aad.extend_from_slice(at);
    XChaCha20Poly1305::new((&aead).into()).decrypt((&nonce).into(), Payload { msg: ct, aad: &aad }).ok()
}

/// One field of the card as it is sealed into the carried document: its label, its typed values (text as `x`; the avatar's image as the bytes the fleet vault keeps), and the key it seals under.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub label: String,
    pub value: Vec<VsfType>,
    pub key: Key,
}

/// What one contact is handed: the grant key the two share ([`grant_key`]) and the labels shared with them.
#[derive(Clone, Debug, PartialEq)]
pub struct Grant {
    pub key: Key,
    pub labels: Vec<String>,
}

fn field_plain(label: &str, value: &[VsfType], stamp: i64) -> Result<Vec<u8>, String> {
    let mut s = VsfSection::new("field");
    s.add_field("label", VsfType::a(vsf::Ascii::new(label.to_string()).map_err(|_| "card: a label that is not ASCII".to_string())?));
    s.add_field_multi("value", value.to_vec());
    VsfBuilder::new().creation_time_oscillations(stamp).provenance_only().add_section_direct(s).build()
}

fn grant_plain(keys: &[(String, Key)], stamp: i64) -> Result<Vec<u8>, String> {
    let mut b = VsfBuilder::new().creation_time_oscillations(stamp).provenance_only();
    for (label, key) in keys {
        let mut s = VsfSection::new("key");
        s.add_field("label", VsfType::a(vsf::Ascii::new(label.clone()).map_err(|_| "card: a label that is not ASCII".to_string())?));
        s.add_field("key", VsfType::kc(key.to_vec()));
        b = b.add_section_direct(s);
    }
    b.build()
}

fn sections_of(doc: &[u8]) -> Option<Vec<VsfSection>> {
    let (header, end) = VsfHeader::decode(doc).ok()?;
    header.sections(doc, end).ok()
}

/// The carried document's digest over what it holds, the signature left out: the person, the fleet part and every sealed field and slot in address order.
/// A lattice signature is randomized, so two devices signing the same content give different files; this is what a holder compares to know whether it has the newest.
fn content_digest(hp: &Key, first: bool, fleet: Option<&Sealed>, fields: &[(Key, Vec<u8>)], grants: &[(Key, Vec<u8>)]) -> Key {
    let mut h = blake3::Hasher::new_derive_key("fgtw carried content 2026-12-22");
    h.update(hp);
    h.update(&[first as u8]);
    let part = |h: &mut blake3::Hasher, at: &[u8], ct: &[u8]| {
        h.update(at);
        h.update(&(ct.len() as u64).to_le_bytes());
        h.update(ct);
    };
    match fleet {
        Some(f) => part(&mut h, &f.kfp, &f.wrap),
        None => part(&mut h, &[0u8; 32], &[]),
    }
    for (label, rows) in [(b"f", fields), (b"g", grants)] {
        h.update(label);
        h.update(&(rows.len() as u64).to_le_bytes());
        for (at, ct) in rows {
            part(&mut h, at, ct);
        }
    }
    *h.finalize().as_bytes()
}

/// Build the carried document of the person `hp`, signed by `signer` (one of their devices) and stamped `stamp`.
/// `fleet` is the sealed space ([`crate::space::seal_fixed`], so the same space gives the same bytes); `fields` is the card with each field's key; each grant names the labels one contact is handed.
/// A grant naming a label the card does not hold hands nothing for it. Fields and slots are written in address order, so the order tells a holder nothing.
/// `first` marks a document built by a device that had built none and heard of none (the module's "A first document").
pub fn build(signer: &(impl crate::pq::FleetSigner + ?Sized), hp: &Key, stamp: i64, first: bool, fleet: Option<&Sealed>, fields: &[Field], grants: &[Grant]) -> Result<Vec<u8>, String> {
    let mut sealed_fields = Vec::with_capacity(fields.len());
    for f in fields {
        let at = field_at(&f.key, hp);
        // The inner document's stamp is fixed: a field's sealed bytes depend on its label and value alone.
        sealed_fields.push((at, seal(&f.key, hp, &at, &field_plain(&f.label, &f.value, 0)?)?));
    }
    sealed_fields.sort();
    let mut sealed_grants = Vec::with_capacity(grants.len());
    for g in grants {
        let mut keys: Vec<(String, Key)> = g.labels.iter().filter_map(|l| fields.iter().find(|f| f.label == *l).map(|f| (l.clone(), f.key))).collect();
        keys.sort();
        let at = grant_at(&g.key, hp);
        sealed_grants.push((at, seal(&g.key, hp, &at, &grant_plain(&keys, 0)?)?));
    }
    sealed_grants.sort();
    let digest = content_digest(hp, first, fleet, &sealed_fields, &sealed_grants);
    let mut head = VsfSection::new("carried");
    head.add_field("hp", VsfType::hP(hp.to_vec()));
    head.add_field("content", VsfType::hb(digest.to_vec()));
    if first {
        head.add_flag("first");
    }
    let mut b = VsfBuilder::new()
        .creation_time_oscillations(stamp)
        .signed_only_eggs(VsfType::ke(signer.keypair().public.to_bytes().to_vec()), &crate::pq::reserve_eggs(crate::pq::envelope_mask(signer)))
        .add_section_direct(head);
    if let Some(f) = fleet {
        let mut s = VsfSection::new("fleet");
        crate::space::sealed_fields(&mut s, f);
        b = b.add_section_direct(s);
    }
    for (name, rows) in [("field", &sealed_fields), ("grant", &sealed_grants)] {
        for (at, ct) in rows.iter() {
            let mut s = VsfSection::new(name);
            s.add_field("at", VsfType::hb(at.to_vec()));
            s.add_field("ct", VsfType::v(vsf::crypto_algorithms::WRAP_XCHACHA20POLY1305, ct.clone()));
            b = b.add_section_direct(s);
        }
    }
    let unsigned = b.build().map_err(|e| alloc::format!("carried build: {e}"))?;
    let doc = crate::pq::sign_envelope(unsigned, signer).map_err(|e| alloc::format!("carried sign: {e}"))?;
    if doc.len() > MOST {
        return Err("carried: the document is past what a holder takes".to_string());
    }
    Ok(doc)
}

/// A carried document as read: whose it is, who signed it, when, and its sealed parts. Read by anyone; opened only by who holds a key.
#[derive(Clone, Debug, PartialEq)]
pub struct Carried {
    /// The person's handle proof.
    pub hp: Key,
    /// The Ed25519 key that signed it, verified: the caller holds it to the devices it knows the person's fleet by.
    pub signer: Key,
    /// Its signed creation stamp: the newer document wins.
    pub stamp: i64,
    /// The digest over what it holds ([`content_digest`]), checked against its sections.
    pub content: Key,
    /// A first document: it never replaces one already held (the module's "A first document").
    pub first: bool,
    /// The identity space sealed under the fleet key, for the person's own devices.
    pub fleet: Option<Sealed>,
    fields: Vec<(Key, Vec<u8>)>,
    grants: Vec<(Key, Vec<u8>)>,
}

fn rows_of(sections: &[VsfSection], name: &str) -> Option<Vec<(Key, Vec<u8>)>> {
    sections
        .iter()
        .filter(|s| s.name == name)
        .map(|s| {
            let at = s.bytes32("at")?;
            match s.get_field("ct").and_then(|f| f.values.first())? {
                VsfType::v(w, b) if *w == vsf::crypto_algorithms::WRAP_XCHACHA20POLY1305 => Some((at, b.clone())),
                _ => None,
            }
        })
        .collect()
}

/// Read a carried document from anyone: its size is within what a holder takes, its Ed25519 egg verifies under the key its header names, and its content digest is the digest of its sections.
/// The caller still decides whose key that is ([`Carried::signer`]); a document signed by a stranger reads fine and is nobody's.
pub fn read(doc: &[u8]) -> Result<Carried, String> {
    // WHY: the document comes off the wire from a contact or a relay; past the cap it is refused before anything is parsed.
    if doc.len() > MOST {
        return Err("carried: past what a holder takes".to_string());
    }
    let (signer, eggs, file_hash) = vsf::verification::header_eggs(doc)?;
    let ed = eggs.iter().find(|e| e.scheme == crate::fleet::scheme::ED25519).ok_or("carried: no Ed25519 egg")?;
    if !crate::pq::verify_egg(crate::fleet::scheme::ED25519, &signer, &file_hash, &ed.sig) {
        return Err("carried: the signature does not verify".to_string());
    }
    let (header, end) = VsfHeader::decode(doc).map_err(|e| alloc::format!("carried: {e}"))?;
    let stamp = match &header.creation_time {
        Some(VsfType::e(et)) => crate::fleet::try_et_to_osc(et).ok_or("carried: a stamp that does not read")?,
        _ => return Err("carried: no stamp".to_string()),
    };

    let sections = header.sections(doc, end).map_err(|e| alloc::format!("carried sections: {e}"))?;
    let head = sections.iter().find(|s| s.name == "carried").ok_or("carried: no head section")?;
    let hp = head.bytes32("hp").ok_or("carried: no person")?;
    let content = head.bytes32("content").ok_or("carried: no content digest")?;
    let fleet = sections.iter().find(|s| s.name == "fleet").and_then(crate::space::sealed_from);
    let fields = rows_of(&sections, "field").ok_or("carried: a field that does not read")?;
    let grants = rows_of(&sections, "grant").ok_or("carried: a slot that does not read")?;
    let first = head.flag("first");
    if content_digest(&hp, first, fleet.as_ref(), &fields, &grants) != content {
        return Err("carried: the content digest is not its sections'".to_string());
    }
    Ok(Carried { hp, signer, stamp, content, first, fleet, fields, grants })
}

impl Carried {
    /// Whether this document replaces `other` for the same person: the later stamp, and at an equal stamp the larger content digest, so every holder keeps the same one.
    pub fn newer_than(&self, other: &Carried) -> bool {
        self.content != other.content && (self.stamp, self.content) > (other.stamp, other.content)
    }

    /// The field keys the holder of `grant_key` was handed: label and key. Empty when no slot is theirs.
    pub fn granted(&self, grant_key: &Key) -> Vec<(String, Key)> {
        let at = grant_at(grant_key, &self.hp);
        let Some((_, ct)) = self.grants.iter().find(|(a, _)| *a == at) else { return Vec::new() };
        let Some(sections) = open(grant_key, &self.hp, &at, ct).and_then(|plain| sections_of(&plain)) else { return Vec::new() };
        sections
            .iter()
            .filter(|s| s.name == "key")
            .filter_map(|s| {
                let label = match s.get_field("label").and_then(|f| f.values.first()) {
                    Some(VsfType::a(a)) => a.as_str().to_string(),
                    _ => return None,
                };
                let key = match s.get_field("key").and_then(|f| f.values.first()) {
                    // WHY: the slot was sealed by the person's device, perhaps a later build; a key of another length opens nothing here.
                    Some(VsfType::kc(k)) => <Key>::try_from(k.as_slice()).ok()?,
                    _ => return None,
                };
                Some((label, key))
            })
            .collect()
    }

    /// The field sealed under `field_key`: its label and values. None when the document holds no field under that key (the person rotated it, or cleared the field).
    pub fn field(&self, field_key: &Key) -> Option<(String, Vec<VsfType>)> {
        let at = field_at(field_key, &self.hp);
        let (_, ct) = self.fields.iter().find(|(a, _)| *a == at)?;
        let sections = sections_of(&open(field_key, &self.hp, &at, ct)?)?;
        let s = sections.iter().find(|s| s.name == "field")?;
        let label = match s.get_field("label").and_then(|f| f.values.first()) {
            Some(VsfType::a(a)) => a.as_str().to_string(),
            _ => return None,
        };
        Some((label, s.get_field("value").map(|f| f.values.clone()).unwrap_or_default()))
    }

    /// Everything the holder of `grant_key` may read: each field they were handed a key for that the document still holds under that key, and only where the sealed label is the one the slot named.
    pub fn fields_for(&self, grant_key: &Key) -> Vec<(String, Vec<VsfType>)> {
        self.granted(grant_key).into_iter().filter_map(|(label, key)| self.field(&key).filter(|(l, _)| *l == label)).collect()
    }

    /// How many sealed fields and slots the document carries: what any holder can count.
    pub fn counts(&self) -> (usize, usize) {
        (self.fields.len(), self.grants.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::kind_key;

    const HP: Key = [0x11; 32];
    const DESK: Key = [1; 32];

    fn kk() -> KindKey {
        kind_key(&[0x46; 32])
    }

    fn signer() -> crate::pq::SigningBundle {
        crate::profile::ProfileRecord::identity_bundle(&[7u8; 32])
    }

    fn card() -> Vec<Field> {
        vec![
            Field { label: NAME.to_string(), value: vec![VsfType::x("Zinnia".to_string())], key: [0xA1; 32] },
            Field { label: "email".to_string(), value: vec![VsfType::x("z@example.org".to_string())], key: [0xA2; 32] },
            Field { label: "_custom.ab12".to_string(), value: vec![VsfType::x("42 Example Way".to_string())], key: [0xA3; 32] },
        ]
    }

    #[test]
    fn a_contact_reads_what_it_was_handed_and_nothing_else() {
        let (near, far, stranger) = (grant_key(&[0xB1; 32]), grant_key(&[0xB2; 32]), grant_key(&[0xB3; 32]));
        let grants = vec![Grant { key: near, labels: vec![NAME.to_string(), "email".to_string(), "never set".to_string()] }, Grant { key: far, labels: vec![NAME.to_string()] }];
        let doc = build(&signer(), &HP, 500, false, None, &card(), &grants).unwrap();
        let got = read(&doc).unwrap();
        assert_eq!((got.hp, got.stamp, got.counts()), (HP, 500, (3, 2)));
        assert_eq!(got.signer, crate::pq::FleetSigner::keypair(&signer()).public.to_bytes());
        let mut near_reads = got.fields_for(&near);
        near_reads.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(near_reads, vec![("email".to_string(), vec![VsfType::x("z@example.org".to_string())]), (NAME.to_string(), vec![VsfType::x("Zinnia".to_string())])]);
        assert_eq!(got.fields_for(&far), vec![(NAME.to_string(), vec![VsfType::x("Zinnia".to_string())])]);
        assert!(got.fields_for(&stranger).is_empty(), "no slot, nothing read");
        assert!(got.field(&[0xA3; 32]).is_some(), "the fleet, holding every field key, reads the field no contact was handed");
    }

    #[test]
    fn the_same_content_gives_the_same_digest_and_an_unshare_moves_it() {
        let near = grant_key(&[0xB1; 32]);
        let grants = vec![Grant { key: near, labels: vec![NAME.to_string(), "email".to_string()] }];
        let (a, b) = (read(&build(&signer(), &HP, 500, false, None, &card(), &grants).unwrap()).unwrap(), read(&build(&signer(), &HP, 900, false, None, &card(), &grants).unwrap()).unwrap());
        assert_eq!(a.content, b.content, "built twice, at two stamps, by signatures that differ: one content");
        assert!(!b.newer_than(&a), "the same content replaces nothing");
        // The email un-shared: its key rotated, the slot no longer names it.
        let mut rotated = card();
        rotated[1].key = [0xC2; 32];
        let after = read(&build(&signer(), &HP, 900, false, None, &rotated, &[Grant { key: near, labels: vec![NAME.to_string()] }]).unwrap()).unwrap();
        assert!(after.newer_than(&a) && !a.newer_than(&after));
        assert_eq!(after.fields_for(&near).len(), 1);
        assert!(after.field(&[0xA2; 32]).is_none(), "the key the contact once held opens nothing in the new document");
    }

    #[test]
    fn a_changed_or_restitched_document_is_refused() {
        let doc = build(&signer(), &HP, 500, false, None, &card(), &[]).unwrap();
        let first = read(&build(&signer(), &HP, 500, true, None, &card(), &[]).unwrap()).unwrap();
        assert!(first.first && !read(&doc).unwrap().first && first.content != read(&doc).unwrap().content, "a first document says so, and is other content than the same card built after");
        let mut flipped = doc.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(read(&flipped).is_err());
        assert!(read(&vec![0u8; MOST + 1]).is_err(), "past the cap, refused unread");
    }

    #[test]
    fn the_card_facts_cross_the_fleet_and_the_sharing_follows_the_persons_choices() {
        let k = kk();
        let contact = [0x77; 32];
        let mut s = Space::new();
        assert!(set_field(&mut s, &k, &DESK, "email", "z@example.org", 100));
        assert!(!set_field(&mut s, &k, &DESK, "email", "z@example.org", 101), "the same text changes nothing");
        assert!(!set_field(&mut s, &k, &DESK, "é", "x", 102), "a label that is not ASCII is refused");
        assert_eq!(fields(&s, &k), vec![("email".to_string(), "z@example.org".to_string(), 100)]);
        let key = ensure_field_key(&mut s, &k, &DESK, "email", 100).unwrap();
        assert_eq!(ensure_field_key(&mut s, &k, &DESK, "email", 200), Some(key), "a held key is kept");
        assert!(hands(&s, &k, &contact, NAME) && hands(&s, &k, &contact, AVATAR) && !hands(&s, &k, &contact, "email"));
        assert!(set_share_default(&mut s, &k, &DESK, "email", true, 110));
        assert!(!hands(&s, &k, &contact, "email"), "a contact met before the default was set is handed nothing by it");
        assert!(meet(&mut s, &k, &DESK, &contact, 115) && !meet(&mut s, &k, &DESK, &contact, 116));
        assert!(hands(&s, &k, &contact, "email"), "a contact newly met is handed what the person marked for new contacts");
        assert_eq!((share_defaults(&s, &k), shares(&s, &k)), (vec![("email".to_string(), true)], vec![(contact, "email".to_string(), true)]));
        assert!(set_shared(&mut s, &k, &DESK, &contact, "email", false, 120));
        assert!(!hands(&s, &k, &contact, "email") && !meet(&mut s, &k, &DESK, &contact, 121), "a choice made for the pair is never overwritten by the default");
        assert_ne!(rotate_field_key(&mut s, &k, &DESK, "email", 120), Some(key));
        let other = Space::from_doc(&s.to_doc(0).unwrap()).unwrap();
        assert_eq!(field_key(&other, &k, "email"), field_key(&s, &k, "email"));
        assert!(set_field(&mut s, &k, &DESK, "email", "", 130));
        assert!(fields(&s, &k).is_empty(), "a cleared field is left out");
    }
}
