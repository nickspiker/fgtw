//! Fleet shared state — the contact roster + linked-settings codec.
//!
//! The roster is the "who are my friends" half of a fleet's private state; settings are the "how do my devices behave" half.
//! Both ride the fleet key: encrypted with it, pushed to a membership-gated slot, pulled + CRDT-merged by every device.
//! A new device that joins pulls the roster and re-CLUTCHes each friend on its own device key (conversation HISTORY + per-device ratchets are a later phase).
//!
//! Settings model (photon docs/global-vault.md "Settings: per-device maps + link-to-global"): every setting is per-device with a link bit; a LINKED setting follows the fleet-wide global value (and adjusting it from any linked device writes the global), an UNLINKED one is set locally on that device.
//! Born linked — the default is always "go with the fleet".
//! Each device is the single writer of its own map, so the only true CRDT surface is the global layer; device maps merge by newest-copy-wins.
//!
//! This module is the data model + codec + merge; the seal-and-push / pull-and-open transport (which needs the fleet key and the network) is the client's job.
//! The sealed plaintext is a COMPLETE VSF document (header, provenance hash, schema'd sections) — not a hand-rolled layout; see photon AGENT.md "VSF Transport Rule".

use vsf::schema::{SectionBuilder, SectionSchema, TypeConstraint};
use vsf::types::EtType;
use vsf::VsfType;

/// One syncable friend. The minimal identity a device needs to reconstruct a contact and re-CLUTCH: the PIN-SET (docs/identity-profile.md — party id, proof, avatar key; NEVER the handle string, which derives the identity seed) plus CRDT bookkeeping (`updated` for last-writer-wins, `tombstone` for removals that must stick across a merge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    pub handle_proof: [u8; 32],
    /// The contact's PARTY ID: their pinned identity PUBKEY — verification-only, no signing power. (The pre-pin-set roster carried the friend's identity SEED here; the v1 version bump orphans those blobs.)
    pub handle_hash: [u8; 32],
    /// Last-known friend device pubkey (a hint; the joining device re-discovers current devices by handle_proof). Zero if unknown.
    pub public_identity: [u8; 32],
    /// The pinned avatar-wall material, derived once at first-met and synced so every fleet device fetches + decrypts this friend's avatar without ever holding the handle: AES key (32) ‖ FGTW lookup hash (32). Zero = not pinned.
    pub avatar_pin: [u8; 64],
    pub added: i64,
    /// Logical clock for this entry — the newest write across the fleet wins the merge.
    pub updated: i64,
    /// A removed contact stays as a tombstone so a stale device re-adding it can't resurrect it.
    pub tombstone: bool,
    /// The ONE fleet device running this friendship's CLUTCH (fleet-sync.md §4.2: exactly one device completes the ceremony) — the adding device claims at add time; siblings park their own rounds while the owner is present; presence-loss enables takeover (another LWW write). Zero = unclaimed (legacy entry / pre-claim).
    pub ceremony_owner: [u8; 32],
    /// The owner's ceremony completed (chain woven). Display truth for parked siblings — "secured on <device>" — NEVER a licence to unlock their own compose (that stays chain-gated until chain state travels, braid.md §14).
    pub woven: bool,
    /// How far this friend is trusted (0 Stranger .. 3 Inner). Rides the entry's LWW clock: a trust decision made on one device is a decision for the identity, not for the hardware it was typed on. Before v3 this was the ONLY field the (device-bound, unreadable-by-siblings) cloud contacts blob carried and the roster did not, so trust silently failed to sync at all.
    pub trust_level: u8,
    /// The friend's own chosen display name, adopted from their pong. Synced like the avatar pin so a fresh sibling shows real names instantly instead of pseudonyms until each friend happens to come online. Zero trust — the pinned key carries the trust; empty renders the keyed pseudonym.
    pub published_name: String,
    /// They have added us too (the consent gate, 2026-08-25): whichever fleet device hears the friend's knock records it here, so the device running the ceremony learns it on the next merge even when the knock never reached it (2026-10-29: Josh knocked one desktop, the MacBook owned the ceremony, and the handshake waited forever).
    /// Absent on the wire reads as true — entries written before this field are grandfathered friendships, as a stored contact without the field is.
    pub consent: bool,
}

// Version history (the bump is the flag-day: an old blob fails the read, the roster re-syncs from live contacts and the settings re-push — both are resyncable caches, so a bump costs one re-push).
// v0 carried handle strings (and seeds in handle_hash); v2 added ceremony_owner + woven; v3 trust_level; v4 published_name; v5 dropped the never-used petname slot.
// v6 retired the hand-rolled "PRST5"/"PSET0"/"PFST1" byte layouts: the plaintext is now a real VSF document and the version rides the spec's `z` type — no more ASCII digit welded into a magic tag (which also changed the tag's LENGTH at revision ten).
// v7 types the settings VALUES: an entry's value is any VsfType, natively typed in the document (zoom is an f5, a lock is a ke, a timestamp is an e — vsfinfo reads the file, and so will whoever opens it in ten years), retiring the v(b'r') raw-blob wrapper. v6 docs still read (their values arrive AS v'r' and the typed getters carry legacy fallbacks); writers emit v7, so every push migrates.
const FSTATE_VERSION: usize = 7;
/// The oldest settings/roster version this reader still accepts — v6's only difference is raw-wrapped values, which decode into the same typed field.
const FSTATE_VERSION_COMPAT: usize = 6;

const ROSTER_SECTION: &str = "fleet_roster";
const GLOBALS_SECTION: &str = "fleet_globals";
const DEVICES_SECTION: &str = "fleet_devices";

fn roster_schema() -> SectionSchema {
    SectionSchema::new(ROSTER_SECTION)
        .field("version", TypeConstraint::Any)
        .field("entry", TypeConstraint::Any) // Mixed types per row — values are matched by marker, not position
}

fn globals_schema() -> SectionSchema {
    SectionSchema::new(GLOBALS_SECTION)
        .field("version", TypeConstraint::Any)
        .field("setting", TypeConstraint::Any)
}

fn devices_schema() -> SectionSchema {
    SectionSchema::new(DEVICES_SECTION)
        .field("version", TypeConstraint::Any)
        .field("row", TypeConstraint::Any)
}

/// True when the section's `z` version is ours or within the compat window (v6: raw-wrapped values, same structure otherwise). Anything else reads as "not this format" — the flag-day rule, applied per section.
fn version_matches(section: &SectionBuilder) -> bool {
    section
        .get_fields("version")
        .first()
        .and_then(|f| f.values.first())
        .map(|v| matches!(v, VsfType::z(n) if *n == FSTATE_VERSION || *n == FSTATE_VERSION_COMPAT))
        .unwrap_or(false)
}

/// Wrap section bodies into one complete VSF document (magic, creation time, provenance hash) — the only form that reaches the seal.
fn document(sections: Vec<(&'static str, Vec<u8>)>) -> Vec<u8> {
    let mut b = vsf::VsfBuilder::new()
        .creation_time_oscillations(vsf::eagle_time_oscillations())
        .provenance_only();
    for (name, bytes) in sections {
        b = b.add_unboxed(name, bytes);
    }
    b.build().expect("fstate document build")
}

/// Parse one named section out of a document. `Ok(None)` = the section is absent (a roster-only push); a present-but-corrupt section or an unverifiable document is `Err`.
fn parse_section(schema: SectionSchema, doc: &[u8]) -> Result<Option<SectionBuilder>, String> {
    match SectionBuilder::parse_document(schema, doc, None) {
        Ok(sec) => Ok(Some(sec)),
        Err(e) => {
            let msg = format!("{e:?}");
            if msg.contains("not found in document TOC") {
                Ok(None)
            } else {
                Err(msg)
            }
        }
    }
}

/// A row datum's label — the TIFF-tag model: every value is preceded by its `d` name, so decode is a label lookup, never a position or an arrival-order count.
fn label(name: &str) -> VsfType {
    VsfType::d(vsf::Ascii::name(name))
}

/// Walk a row's values as (label, datum) pairs. A trailing label with no datum is dropped; unlabeled values are ignored (forward compatibility: a future writer can add labeled data an old reader skips by name).
/// A row holds about a dozen labels, so the pairs stay a plain list searched linearly by [`lookup`].
fn labeled_values(values: &[VsfType]) -> Vec<(&str, &VsfType)> {
    let mut pairs = Vec::new();
    let mut it = values.iter();
    while let Some(v) = it.next() {
        if let VsfType::d(name) = v {
            if let Some(datum) = it.next() {
                pairs.push((name.as_str(), datum));
            }
        }
    }
    pairs
}

/// The datum under `name`; a label repeated in one row reads as its LAST occurrence.
fn lookup<'a>(m: &[(&str, &'a VsfType)], name: &str) -> Option<&'a VsfType> {
    m.iter().rev().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

fn get_k32(m: &[(&str, &VsfType)], name: &str) -> Option<[u8; 32]> {
    match lookup(m, name)? {
        VsfType::hP(b) | VsfType::ke(b) if b.len() == 32 => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn get_k64(m: &[(&str, &VsfType)], name: &str) -> Option<[u8; 64]> {
    match lookup(m, name)? {
        VsfType::ge(b) if b.len() == 64 => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn get_e6(m: &[(&str, &VsfType)], name: &str) -> Option<i64> {
    match lookup(m, name)? {
        VsfType::e(EtType::e6(o)) => Some(*o),
        _ => None,
    }
}

fn get_u3(m: &[(&str, &VsfType)], name: &str) -> Option<u8> {
    // Width-agnostic on purpose: the writer emits u3 today, but the reader must not care which width (the key names the semantics — an exact-variant match dies the day the encoder's choice changes).
    lookup(m, name)?.as_u64().and_then(|n| u8::try_from(n).ok())
}

fn get_text(m: &[(&str, &VsfType)], name: &str) -> Option<String> {
    match lookup(m, name)? {
        VsfType::x(s) => Some(s.clone()),
        _ => None,
    }
}

fn get_key(m: &[(&str, &VsfType)], name: &str) -> Option<String> {
    match lookup(m, name)? {
        VsfType::d(s) => Some(s.to_string()),
        _ => None,
    }
}

fn get_value(m: &[(&str, &VsfType)], name: &str) -> Option<VsfType> {
    lookup(m, name).cloned()
}

fn roster_section_bytes(entries: &[RosterEntry]) -> Vec<u8> {
    let mut b = roster_schema()
        .build()
        .set("version", VsfType::z(FSTATE_VERSION))
        .expect("roster version");
    for e in entries {
        b = b
            .append_multi(
                "entry",
                vec![
                    label("proof"),
                    VsfType::hP(e.handle_proof.to_vec()),
                    label("party"),
                    VsfType::ke(e.handle_hash.to_vec()),
                    label("device"),
                    VsfType::ke(e.public_identity.to_vec()),
                    label("owner"),
                    VsfType::ke(e.ceremony_owner.to_vec()),
                    label("pin"),
                    VsfType::ge(e.avatar_pin.to_vec()),
                    label("added"),
                    VsfType::e(EtType::e6(e.added)),
                    label("updated"),
                    VsfType::e(EtType::e6(e.updated)),
                    label("tombstone"),
                    VsfType::u3(e.tombstone as u8),
                    label("woven"),
                    VsfType::u3(e.woven as u8),
                    label("trust"),
                    VsfType::u3(e.trust_level),
                    label("name"),
                    VsfType::x(e.published_name.clone()),
                    label("consent"),
                    VsfType::u3(e.consent as u8),
                ],
            )
            .expect("roster row");
    }
    b.encode().expect("roster section encode")
}

fn decode_roster_section(sec: &SectionBuilder) -> Vec<RosterEntry> {
    let mut out = Vec::new();
    for row in sec.get_fields("entry") {
        let m = labeled_values(&row.values);
        // A row is only an entry if every part is present under its label — a malformed row drops rather than poisoning the parse.
        let (
            Some(handle_proof),
            Some(handle_hash),
            Some(public_identity),
            Some(ceremony_owner),
            Some(avatar_pin),
            Some(added),
            Some(updated),
            Some(tombstone),
            Some(woven),
            Some(trust_level),
            Some(published_name),
        ) = (
            get_k32(&m, "proof"),
            get_k32(&m, "party"),
            get_k32(&m, "device"),
            get_k32(&m, "owner"),
            get_k64(&m, "pin"),
            get_e6(&m, "added"),
            get_e6(&m, "updated"),
            get_u3(&m, "tombstone"),
            get_u3(&m, "woven"),
            get_u3(&m, "trust"),
            get_text(&m, "name"),
        )
        else {
            continue;
        };
        out.push(RosterEntry {
            handle_proof,
            handle_hash,
            public_identity,
            ceremony_owner,
            avatar_pin,
            added,
            updated,
            tombstone: tombstone != 0,
            woven: woven != 0,
            trust_level,
            published_name,
            // Absent = an entry written before the field: a grandfathered friendship, mutual.
            consent: get_u3(&m, "consent").is_none_or(|v| v != 0),
        });
    }
    out
}

/// Serialize the roster alone — the plaintext a roster-only push seals under the fleet key.
pub fn roster_to_bytes(entries: &[RosterEntry]) -> Vec<u8> {
    document(vec![(ROSTER_SECTION, roster_section_bytes(entries))])
}

/// Parse a roster document back. Verified read + version gate — a truncated, tampered, or old-format blob fails rather than parsing on faith.
pub fn roster_from_bytes(bytes: &[u8]) -> Result<Vec<RosterEntry>, String> {
    let sec = SectionBuilder::parse_document(roster_schema(), bytes, None)
        .map_err(|e| format!("roster: {e:?}"))?;
    if !version_matches(&sec) {
        return Err("roster: version mismatch".into());
    }
    Ok(decode_roster_section(&sec))
}

/// One fleet-GLOBAL setting: the value every linked device follows. `value` is a flattened VSF value (opaque to this codec — the app types it at the edges), so any spec type can ride without the codec knowing.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingEntry {
    pub key: String,
    /// The value, natively typed (v7): an f5 zoom, a ke lock, an e timestamp, an x name. A v6 doc's value arrives as the legacy v(b'r', bytes) wrapper and re-encodes typed on the next write.
    pub value: VsfType,
    /// Logical clock — the newest write across the fleet wins the merge.
    pub updated: i64,
    /// A deleted key stays as a tombstone so a stale device can't resurrect it.
    pub tombstone: bool,
}

/// One entry in a DEVICE's own settings map. `linked = true` (the birth default) means the device follows the global value for this key and local `value` is only the fallback; `linked = false` means this device set it locally and the global stops applying.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceSetting {
    pub key: String,
    /// Typed like [`SettingEntry::value`].
    pub value: VsfType,
    pub updated: i64,
    pub linked: bool,
    /// A removed key stays as a tombstone so an older copy of the map cannot bring it back: the map merges entry by entry.
    pub tombstone: bool,
}

/// A device's settings map. Written by every app on that device (Photon, RustDesk), each holding its own copy, so the merge is entry by entry ([`merge_device_settings`]); until 2026-12-30 it was the whole map with the newest `updated`, which let one app's write roll back the other's entries. Membership (the fleet fold) is the authority on which devices exist; a removed device's map is dropped by the app at reconcile, not tombstoned here.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceSettings {
    pub device_pubkey: [u8; 32],
    /// Stamp of the newest write in this map.
    pub updated: i64,
    pub entries: Vec<DeviceSetting>,
}

/// The full fleet-shared state: the roster plus the settings layers.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FleetState {
    pub roster: Vec<RosterEntry>,
    pub global_settings: Vec<SettingEntry>,
    pub device_settings: Vec<DeviceSettings>,
}

fn globals_section_bytes(global: &[SettingEntry]) -> Vec<u8> {
    let mut b = globals_schema()
        .build()
        .set("version", VsfType::z(FSTATE_VERSION))
        .expect("globals version");
    for e in global {
        b = b
            .append_multi(
                "setting",
                vec![
                    // The setting key is itself an internal label, so its VALUE is `d` too — labeled like everything else, so decode never leans on adjacency beyond one label-datum pair.
                    label("key"),
                    VsfType::d(vsf::Ascii::checked("setting key", e.key.clone())),
                    label("value"),
                    e.value.clone(),
                    label("updated"),
                    VsfType::e(EtType::e6(e.updated)),
                    label("tombstone"),
                    VsfType::u3(e.tombstone as u8),
                ],
            )
            .expect("globals row");
    }
    b.encode().expect("globals section encode")
}

fn decode_globals_section(sec: &SectionBuilder) -> Vec<SettingEntry> {
    let mut out = Vec::new();
    for row in sec.get_fields("setting") {
        let m = labeled_values(&row.values);
        let (Some(key), Some(value), Some(updated)) =
            (get_key(&m, "key"), get_value(&m, "value"), get_e6(&m, "updated"))
        else {
            continue;
        };
        let tombstone = get_u3(&m, "tombstone").unwrap_or(0) != 0;
        out.push(SettingEntry { key, value, updated, tombstone });
    }
    out
}

fn devices_section_bytes(devices: &[DeviceSettings]) -> Vec<u8> {
    let mut b = devices_schema()
        .build()
        .set("version", VsfType::z(FSTATE_VERSION))
        .expect("devices version");
    for d in devices {
        // Denormalized: one row per (device, entry), every value labeled. An EMPTY map still needs its clock for newest-copy-wins, so it emits one entry-less row.
        if d.entries.is_empty() {
            b = b
                .append_multi(
                    "row",
                    vec![
                        label("device"),
                        VsfType::ke(d.device_pubkey.to_vec()),
                        label("map_updated"),
                        VsfType::e(EtType::e6(d.updated)),
                    ],
                )
                .expect("device bare row");
        }
        for e in &d.entries {
            b = b
                .append_multi(
                    "row",
                    vec![
                        label("device"),
                        VsfType::ke(d.device_pubkey.to_vec()),
                        label("map_updated"),
                        VsfType::e(EtType::e6(d.updated)),
                        label("key"),
                        VsfType::d(vsf::Ascii::checked("setting key", e.key.clone())),
                        label("value"),
                        e.value.clone(),
                        label("entry_updated"),
                        VsfType::e(EtType::e6(e.updated)),
                        label("linked"),
                        VsfType::u3(e.linked as u8),
                        label("tombstone"),
                        VsfType::u3(e.tombstone as u8),
                    ],
                )
                .expect("device entry row");
        }
    }
    b.encode().expect("devices section encode")
}

fn decode_devices_section(sec: &SectionBuilder) -> Vec<DeviceSettings> {
    let mut out: Vec<DeviceSettings> = Vec::new();
    for row in sec.get_fields("row") {
        let m = labeled_values(&row.values);
        let (Some(pk), Some(map_updated)) = (get_k32(&m, "device"), get_e6(&m, "map_updated")) else {
            continue;
        };
        let slot = match out.iter_mut().find(|d| d.device_pubkey == pk) {
            Some(d) => d,
            None => {
                out.push(DeviceSettings { device_pubkey: pk, updated: map_updated, entries: Vec::new() });
                out.last_mut().unwrap()
            }
        };
        slot.updated = slot.updated.max(map_updated);
        if let (Some(key), Some(value), Some(entry_updated)) =
            (get_key(&m, "key"), get_value(&m, "value"), get_e6(&m, "entry_updated"))
        {
            let linked = get_u3(&m, "linked").unwrap_or(0) != 0;
            // Absent in a map written before 2026-12-30, where nothing was ever removed: a live entry.
            let tombstone = get_u3(&m, "tombstone").unwrap_or(0) != 0;
            slot.entries.push(DeviceSetting { key, value, updated: entry_updated, linked, tombstone });
        }
    }
    out
}

/// Serialize the settings layers (global + per-device maps) to sealed-payload bytes — a document with the two settings sections.
pub fn settings_to_bytes(global: &[SettingEntry], devices: &[DeviceSettings]) -> Vec<u8> {
    document(vec![
        (GLOBALS_SECTION, globals_section_bytes(global)),
        (DEVICES_SECTION, devices_section_bytes(devices)),
    ])
}

/// Parse the settings layers back. Verified read + version gate per section.
pub fn settings_from_bytes(bytes: &[u8]) -> Result<(Vec<SettingEntry>, Vec<DeviceSettings>), String> {
    let g = parse_section(globals_schema(), bytes)?.ok_or("settings: globals section missing")?;
    let d = parse_section(devices_schema(), bytes)?.ok_or("settings: devices section missing")?;
    if !version_matches(&g) || !version_matches(&d) {
        return Err("settings: version mismatch".into());
    }
    Ok((decode_globals_section(&g), decode_devices_section(&d)))
}

/// Serialize the FULL fleet state (roster + settings) — the one document that rides the fstate slot.
pub fn fstate_to_bytes(state: &FleetState) -> Vec<u8> {
    document(vec![
        (ROSTER_SECTION, roster_section_bytes(&state.roster)),
        (GLOBALS_SECTION, globals_section_bytes(&state.global_settings)),
        (DEVICES_SECTION, devices_section_bytes(&state.device_settings)),
    ])
}

/// Parse a fleet-state document. A roster-only document reads as roster + empty settings — no version fork.
pub fn fstate_from_bytes(bytes: &[u8]) -> Result<FleetState, String> {
    // A KNOWN legacy layout (the pre-v6 hand-rolled tags) is the documented flag-day: it reads as ABSENT — roster re-seeds from live contacts, settings re-push. It must NOT read as an error: push is pull-merge-push and a pull error rightly aborts the push (the PRST2→PRST3 lesson), so error-ing on the old blob would deadlock the slot on its old bytes forever — no v6 device could ever complete the push that re-seeds it.
    // WHY/PROOF: the slot bytes are fetched from FGTW and may be shorter than a tag — the slice would panic.
    if bytes.len() >= 4 {
        let tag = &bytes[..4];
        if tag == b"PRST" || tag == b"PFST" || tag == b"PSET" {
            return Ok(FleetState::default());
        }
    }
    // Anything else non-document is corruption or an unknown future format — a real error, which the push path treats as untouchable.
    vsf::verification::read_verified(bytes, None).map_err(|e| format!("fstate: {e:?}"))?;
    // A roster the reader can't parse is EMPTY, not fatal. The layers share one document but are independent, and a roster version bump is a documented flag-day whose cost is meant to be "one re-push of the roster" — NOT the settings going with it. Propagating the error here made the whole fstate unreadable, and because `push_roster` is pull-merge-push, the failed pull left an empty merge base and the next push DESTROYED the fleet's settings on FGTW (observed on the v2→v3 bump: "state pulled — 8 roster entries, 0 global settings, 0 device maps").
    let roster = match parse_section(roster_schema(), bytes) {
        Ok(Some(sec)) if version_matches(&sec) => decode_roster_section(&sec),
        _ => Vec::new(),
    };
    // Settings stay strict the other way: an ABSENT section is a roster-only push, but a CORRUPT or wrong-version one must fail the pull — defaulting it to empty would hand pull-merge-push an empty base and destroy the fleet's settings on the next push.
    let global_settings = match parse_section(globals_schema(), bytes)? {
        Some(sec) if version_matches(&sec) => decode_globals_section(&sec),
        Some(_) => return Err("fstate: settings version mismatch".into()),
        None => Vec::new(),
    };
    let device_settings = match parse_section(devices_schema(), bytes)? {
        Some(sec) if version_matches(&sec) => decode_devices_section(&sec),
        Some(_) => return Err("fstate: settings version mismatch".into()),
        None => Vec::new(),
    };
    Ok(FleetState { roster, global_settings, device_settings })
}

/// Canonical total order over a roster entry's CONTENT (everything but the key and the clock), for the equal-stamp tie-break below — same role as the value-bytes compare in `merge_global_settings`. Without it, two devices writing different content at the same instant each kept their own winner forever (whichever arrived second in the merge's input order), so the fleet held two truths.
fn roster_entry_canon(e: &RosterEntry) -> impl Ord + '_ {
    (
        &e.handle_hash,
        &e.public_identity,
        &e.avatar_pin,
        e.added,
        &e.ceremony_owner,
        e.woven,
        e.trust_level,
        &e.published_name,
        e.consent,
    )
}

/// Union of `a` then `b`, one survivor per key: a later copy replaces the held one only when `newer(later, held)`.
/// The stable sort keeps each key's copies in arrival order, so folding a run gives exactly what a one-pass insert-if-newer would, and the output comes out sorted by key.
fn merge_by_key<T>(a: Vec<T>, b: Vec<T>, cmp: impl Fn(&T, &T) -> std::cmp::Ordering, newer: impl Fn(&T, &T) -> bool) -> Vec<T> {
    let mut out = a;
    out.extend(b);
    out.sort_by(&cmp);
    out.dedup_by(|later, held| {
        if cmp(later, held) != std::cmp::Ordering::Equal {
            return false;
        }
        if newer(later, held) {
            std::mem::swap(later, held);
        }
        true
    });
    out
}

/// CRDT merge: union by handle_proof, per-entry last-writer-wins on `updated`. Deterministic and order-independent (commutative/idempotent). A tombstone wins an `updated` tie so a concurrent remove beats a concurrent re-add — deletes are conservative.
pub fn merge_rosters(a: Vec<RosterEntry>, b: Vec<RosterEntry>) -> Vec<RosterEntry> {
    merge_by_key(
        a,
        b,
        |x, y| x.handle_proof.cmp(&y.handle_proof),
        |e, cur| {
            e.updated > cur.updated
                || (e.updated == cur.updated
                    && (e.tombstone && !cur.tombstone
                        || (e.tombstone == cur.tombstone && roster_entry_canon(e) > roster_entry_canon(cur))))
        },
    )
}

/// CRDT merge for the GLOBAL settings layer: union by key, last-writer-wins on `updated`. On an exact-tie: a tombstone wins (deletes are conservative, mirroring the roster), then greater value bytes — a strictly deterministic total order, so the merge is commutative even for a same-instant write of different values.
pub fn merge_global_settings(a: Vec<SettingEntry>, b: Vec<SettingEntry>) -> Vec<SettingEntry> {
    merge_by_key(
        a,
        b,
        |x, y| x.key.cmp(&y.key),
        |e, cur| {
            e.updated > cur.updated
                || (e.updated == cur.updated
                    && (e.tombstone && !cur.tombstone
                        || (e.tombstone == cur.tombstone && e.value.flatten() > cur.value.flatten())))
        },
    )
}

/// Should entry `e` replace `cur` (the same key of the same device's map)? The later write; on an exact tie a tombstone (a removal is conservative, as in the global layer), then the greater value bytes, then the unlinked one: a total order, so the merge is the same in either direction.
fn device_entry_newer(e: &DeviceSetting, cur: &DeviceSetting) -> bool {
    // The typed value orders by its FLATTENED wire bytes, pure and identical on every device, which is all a tie-break needs.
    e.updated > cur.updated || (e.updated == cur.updated && (e.tombstone, e.value.flatten(), !e.linked) > (cur.tombstone, cur.value.flatten(), !cur.linked))
}

/// Merge the per-device maps: union by device pubkey, and within one device's map union by key, last writer wins per ENTRY on the entry's own `updated`. A device absent from one side is kept, since an offline device's map must survive.
/// Entry by entry because a device's map has more than one writer: every app on the device (Photon, RustDesk) holds its own copy and writes its own keys. Whole-map newest-copy-wins (until 2026-12-30) let the app that wrote last carry its stale copy of the other's keys over the other's newer ones: Photon stamped the map on every window move and RustDesk's published addresses went back a month.
/// A removed key is a tombstone entry, or the copy that still holds it would bring it back. The map's `updated` is the later of the two.
pub fn merge_device_settings(a: Vec<DeviceSettings>, b: Vec<DeviceSettings>) -> Vec<DeviceSettings> {
    let mut out = a;
    out.extend(b);
    out.sort_by(|x, y| x.device_pubkey.cmp(&y.device_pubkey));
    let mut merged: Vec<DeviceSettings> = Vec::with_capacity(out.len());
    for d in out {
        match merged.last_mut() {
            Some(held) if held.device_pubkey == d.device_pubkey => {
                if d.updated > held.updated {
                    held.updated = d.updated;
                }
                held.entries = merge_by_key(core::mem::take(&mut held.entries), d.entries, |x, y| x.key.cmp(&y.key), device_entry_newer);
            }
            // A map met once still goes thru the entry merge, so a copy that holds one key twice comes out with one and every map leaves in key order.
            _ => merged.push(DeviceSettings { device_pubkey: d.device_pubkey, updated: d.updated, entries: merge_by_key(d.entries, Vec::new(), |x, y| x.key.cmp(&y.key), device_entry_newer) }),
        }
    }
    merged
}

/// Merge two full fleet states — the one call a puller makes: roster LWW + global-settings LWW + device newest-copy-wins.
pub fn merge_fstate(a: FleetState, b: FleetState) -> FleetState {
    FleetState {
        roster: merge_rosters(a.roster, b.roster),
        global_settings: merge_global_settings(a.global_settings, b.global_settings),
        device_settings: merge_device_settings(a.device_settings, b.device_settings),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roster_entry(hp: u8, updated: i64, tombstone: bool) -> RosterEntry {
        RosterEntry {
            handle_proof: [hp; 32],
            handle_hash: [hp ^ 0xff; 32],
            public_identity: [hp + 1; 32],
            published_name: format!("Chosen{hp}"),
            avatar_pin: [hp ^ 0x55; 64],
            added: 100,
            updated,
            tombstone,
            ceremony_owner: [hp + 2; 32],
            woven: hp % 2 == 0,
            trust_level: hp % 4,
            consent: hp % 3 != 0,
        }
    }

    /// "They have added us" survives the wire both ways: a WeAsked entry stays unconsented, so the ceremony owner never arms on a stale default.
    #[test]
    fn consent_rides_the_roster() {
        let mut asked = roster_entry(3, 200, false);
        asked.consent = false;
        let mut mutual = roster_entry(4, 200, false);
        mutual.consent = true;
        let back = roster_from_bytes(&roster_to_bytes(&[asked, mutual])).unwrap();
        assert!(!back.iter().find(|e| e.handle_proof == [3; 32]).unwrap().consent);
        assert!(back.iter().find(|e| e.handle_proof == [4; 32]).unwrap().consent);
    }

    /// The pre-v6 blobs still sitting in live slots must read as ABSENT, not as an error — an error aborts pull-merge-push and no v6 device could ever re-seed the slot.
    #[test]
    fn legacy_tagged_blobs_read_as_absent_fstate() {
        for legacy in [&b"PRST5\x00\x00\x00\x01junk"[..], b"PFST1junk", b"PSET0junk"] {
            let state = fstate_from_bytes(legacy).expect("legacy tags are the flag-day, not corruption");
            assert!(state.roster.is_empty() && state.global_settings.is_empty());
        }
        assert!(fstate_from_bytes(b"XYZWjunk").is_err(), "unknown bytes stay an error");
    }

    #[test]
    fn roster_serialize_round_trips() {
        let entries = vec![roster_entry(1, 200, false), roster_entry(2, 300, true)];
        let bytes = roster_to_bytes(&entries);
        assert_eq!(roster_from_bytes(&bytes).unwrap(), entries);
        // A truncated blob fails the verified read rather than panicking or parsing on faith.
        assert!(roster_from_bytes(&bytes[..bytes.len() - 3]).is_err());
        assert!(roster_from_bytes(b"nope").is_err());
    }

    /// The version rides the document as a `z` field and gates the parse: a wrong version reads as absent, which upstream means "re-sync from live contacts" — the flag-day, without a length-changing ASCII tag.
    #[test]
    fn a_v6_document_with_raw_wrapped_values_still_reads() {
        // The typed-values migration (v7) must not orphan deployed settings: a v6 doc's v(b'r') values decode into the typed field AS the legacy wrapper — photon's getters carry per-key fallbacks — and the next write re-encodes them typed.
        let sec = globals_schema()
            .build()
            .set("version", VsfType::z(FSTATE_VERSION_COMPAT))
            .unwrap()
            .append_multi(
                "setting",
                vec![
                    label("key"),
                    VsfType::d(vsf::Ascii::lit("display.zoom")),
                    label("value"),
                    VsfType::v(b'r', 0.75f32.to_le_bytes().to_vec()),
                    label("updated"),
                    VsfType::e(EtType::e6(100)),
                    label("tombstone"),
                    VsfType::u3(0),
                ],
            )
            .unwrap()
            .encode()
            .unwrap();
        let dev = devices_schema()
            .build()
            .set("version", VsfType::z(FSTATE_VERSION_COMPAT))
            .unwrap()
            .encode()
            .unwrap();
        let doc = document(vec![(GLOBALS_SECTION, sec), (DEVICES_SECTION, dev)]);
        let (g, _) = settings_from_bytes(&doc).expect("a v6 settings doc must still read");
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].value, VsfType::v(b'r', 0.75f32.to_le_bytes().to_vec()));
    }

    #[test]
    fn version_mismatch_reads_as_absent_roster() {
        // v6 sits in the deliberate compat window (typed-values migration), so the mismatch probe sits BELOW it.
        let sec = roster_schema()
            .build()
            .set("version", VsfType::z(FSTATE_VERSION_COMPAT - 1))
            .unwrap()
            .encode()
            .unwrap();
        let doc = document(vec![(ROSTER_SECTION, sec)]);
        assert!(roster_from_bytes(&doc).is_err(), "an old-version roster must not parse");
        let state = fstate_from_bytes(&doc).expect("the document itself is valid");
        assert!(state.roster.is_empty(), "wrong-version roster reads as absent, not as an error");
    }

    /// trust_level rides the entry's LWW clock: a trust decision belongs to the identity, not to the device it was typed on. Before v3 the roster carried no trust at all, so promoting a friend on one device left every sibling on the old level forever.
    #[test]
    fn trust_level_follows_last_writer_wins() {
        let mut old = roster_entry(7, 100, false);
        old.trust_level = 1; // Known
        let mut newer = roster_entry(7, 200, false);
        newer.trust_level = 3; // Inner — promoted on another device, later

        for merged in [
            merge_rosters(vec![old.clone()], vec![newer.clone()]),
            merge_rosters(vec![newer.clone()], vec![old.clone()]),
        ] {
            assert_eq!(merged.len(), 1);
            assert_eq!(
                merged[0].trust_level, 3,
                "the newer trust decision must win regardless of merge order"
            );
        }

        // And a STALE write must not undo it — an older entry loses even though its trust differs.
        let mut stale = roster_entry(7, 50, false);
        stale.trust_level = 0;
        let merged = merge_rosters(vec![newer.clone()], vec![stale]);
        assert_eq!(merged[0].trust_level, 3, "an older entry must never downgrade trust");
    }

    /// EQUAL-STAMP writes of different content must converge to ONE winner regardless of merge order — the canonical-content tie-break (merge_global_settings' value-bytes rule, roster edition). Without it each side kept whichever entry arrived second in ITS OWN input order, so two devices could hold different winners forever.
    #[test]
    fn equal_stamp_roster_merge_is_commutative() {
        let mut x = roster_entry(7, 500, false);
        x.published_name = "WrittenOnDeviceA".into();
        let mut y = roster_entry(7, 500, false);
        y.published_name = "WrittenOnDeviceB".into();

        let ab = merge_rosters(vec![x.clone()], vec![y.clone()]);
        let ba = merge_rosters(vec![y.clone()], vec![x.clone()]);
        assert_eq!(ab.len(), 1);
        assert_eq!(ab, ba, "the equal-stamp winner must not depend on argument order");

        // The tombstone-first rule still outranks content: an equal-stamp tombstone beats any live entry from either side.
        let dead = roster_entry(7, 500, true);
        for merged in [
            merge_rosters(vec![x.clone()], vec![dead.clone()]),
            merge_rosters(vec![dead.clone()], vec![x.clone()]),
        ] {
            assert!(merged[0].tombstone, "an equal-stamp tombstone wins from either side");
        }
    }

    /// A roster the reader can't parse must not take the SETTINGS with it. The layers share one document but are independent, and a roster version bump is a documented flag-day whose cost is one roster re-push. Propagating the error made the whole fstate unreadable, and because push is pull-merge-push, the failed pull rebased on empty and the next push DESTROYED the fleet's settings on FGTW — observed live on the v2→v3 bump ("8 roster entries, 0 global settings, 0 device maps").
    #[test]
    fn an_unparseable_roster_does_not_destroy_settings() {
        // Hand-build a document whose roster section is garbage bytes but whose settings sections are valid.
        let blob = document(vec![
            (ROSTER_SECTION, b"not a section".to_vec()),
            (
                GLOBALS_SECTION,
                globals_section_bytes(&[SettingEntry {
                    key: "display.theme".into(),
                    value: VsfType::u3(7),
                    updated: 42,
                    tombstone: false,
                }]),
            ),
            (DEVICES_SECTION, devices_section_bytes(&[])),
        ]);

        let state = fstate_from_bytes(&blob).expect("an unreadable roster must not fail the whole fstate");
        assert!(state.roster.is_empty(), "the unreadable roster reads as absent — it re-syncs from live contacts");
        assert_eq!(state.global_settings.len(), 1, "the settings layer must survive intact");
        assert_eq!(state.global_settings[0].key, "display.theme");
    }

    #[test]
    fn roster_merge_is_commutative_lww_with_sticky_tombstones() {
        let old = roster_entry(1, 100, false);
        let newer = roster_entry(1, 200, false);
        // Last-writer-wins on `updated`, regardless of merge order.
        let ab = merge_rosters(vec![old.clone()], vec![newer.clone()]);
        let ba = merge_rosters(vec![newer.clone()], vec![old.clone()]);
        assert_eq!(ab, ba);
        assert_eq!(ab[0].updated, 200);
        // A tombstone wins an `updated` tie (delete beats concurrent re-add).
        let alive = roster_entry(1, 200, false);
        let dead = roster_entry(1, 200, true);
        assert!(merge_rosters(vec![alive.clone()], vec![dead.clone()])[0].tombstone);
        assert!(merge_rosters(vec![dead], vec![alive])[0].tombstone);
        // Distinct contacts union together, sorted by handle_proof.
        let two = merge_rosters(vec![roster_entry(2, 1, false)], vec![roster_entry(1, 1, false)]);
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].handle_proof, [1; 32]);
    }

    fn setting(key: &str, value: &[u8], updated: i64, tombstone: bool) -> SettingEntry {
        SettingEntry { key: key.to_string(), value: VsfType::hR(value.to_vec()), updated, tombstone }
    }

    fn device_map(pk: u8, updated: i64, entries: Vec<DeviceSetting>) -> DeviceSettings {
        DeviceSettings { device_pubkey: [pk; 32], updated, entries }
    }

    fn dev_setting(key: &str, value: &[u8], updated: i64, linked: bool) -> DeviceSetting {
        DeviceSetting { key: key.to_string(), value: VsfType::hR(value.to_vec()), updated, linked, tombstone: false }
    }

    #[test]
    fn settings_serialize_round_trips() {
        let global = vec![setting("updates.auto", &[1], 500, false), setting("theme", b"amber", 400, true)];
        let devices = vec![
            device_map(7, 600, vec![dev_setting("display.cal", &[9, 9], 600, false), dev_setting("updates.auto", &[1], 500, true)]),
            device_map(8, 300, vec![]),
        ];
        let bytes = settings_to_bytes(&global, &devices);
        let (g, d) = settings_from_bytes(&bytes).unwrap();
        assert_eq!(g, global);
        assert_eq!(d, devices);
        // Truncated / garbage fails rather than panicking.
        assert!(settings_from_bytes(&bytes[..bytes.len() - 2]).is_err());
        assert!(settings_from_bytes(b"nope").is_err());
    }

    #[test]
    fn fstate_round_trips_and_reads_roster_only_documents() {
        let state = FleetState {
            roster: vec![roster_entry(1, 200, false)],
            global_settings: vec![setting("updates.auto", &[1], 500, false)],
            device_settings: vec![device_map(7, 600, vec![dev_setting("k", &[2], 600, true)])],
        };
        let bytes = fstate_to_bytes(&state);
        assert_eq!(fstate_from_bytes(&bytes).unwrap(), state);
        // A roster-only document parses as roster + empty settings — no version fork.
        let old = roster_to_bytes(&state.roster);
        let parsed = fstate_from_bytes(&old).unwrap();
        assert_eq!(parsed.roster, state.roster);
        assert!(parsed.global_settings.is_empty());
        assert!(parsed.device_settings.is_empty());
        assert!(fstate_from_bytes(b"junk").is_err());
    }

    #[test]
    fn global_settings_merge_is_commutative_lww_with_deterministic_ties() {
        let old = setting("theme", b"green", 100, false);
        let newer = setting("theme", b"amber", 200, false);
        let ab = merge_global_settings(vec![old.clone()], vec![newer.clone()]);
        let ba = merge_global_settings(vec![newer.clone()], vec![old.clone()]);
        assert_eq!(ab, ba);
        assert_eq!(ab[0].value, VsfType::hR(b"amber".to_vec()));
        // Tombstone wins an exact tie (delete beats concurrent write).
        let alive = setting("k", &[1], 200, false);
        let dead = setting("k", &[1], 200, true);
        assert!(merge_global_settings(vec![alive.clone()], vec![dead.clone()])[0].tombstone);
        assert!(merge_global_settings(vec![dead], vec![alive])[0].tombstone);
        // Same-instant different-value writes resolve identically in either order (greater value bytes).
        let x = setting("k", &[5], 300, false);
        let y = setting("k", &[9], 300, false);
        let xy = merge_global_settings(vec![x.clone()], vec![y.clone()]);
        let yx = merge_global_settings(vec![y], vec![x]);
        assert_eq!(xy, yx);
        assert_eq!(xy[0].value, VsfType::hR(vec![9]));
    }

    #[test]
    fn device_settings_merge_is_per_entry_and_keeps_absent_devices() {
        let stale = device_map(7, 100, vec![dev_setting("k", &[1], 100, true)]);
        let fresh = device_map(7, 200, vec![dev_setting("k", &[2], 200, false)]);
        let other = device_map(8, 50, vec![]);
        let ab = merge_device_settings(vec![stale.clone(), other.clone()], vec![fresh.clone()]);
        let ba = merge_device_settings(vec![fresh], vec![stale, other]);
        assert_eq!(ab, ba);
        // The later write of the key wins whole (link bit and value together).
        let seven = ab.iter().find(|d| d.device_pubkey == [7; 32]).unwrap();
        assert_eq!((seven.updated, seven.entries.len()), (200, 1));
        assert_eq!(seven.entries[0].value, VsfType::hR(vec![2]));
        assert!(!seven.entries[0].linked);
        // Device 8, absent from one side, survives the merge (offline device's map persists).
        assert!(ab.iter().any(|d| d.device_pubkey == [8; 32]));
    }

    /// TWO WRITERS ON ONE DEVICE (2026-12-30, the Mac): Photon stamps the map on every window move from a copy that holds RustDesk's addresses as they were a month ago. Its copy has the newer map stamp, and RustDesk's newer entries still win.
    #[test]
    fn one_apps_write_never_rolls_back_the_other_apps_entries() {
        let photon = device_map(7, 900, vec![dev_setting("display.window.pos", &[9], 900, false), dev_setting("rustdesk.tcp", &[1], 100, false)]);
        let rustdesk = device_map(7, 800, vec![dev_setting("display.window.pos", &[3], 300, false), dev_setting("rustdesk.tcp", &[2], 800, false), dev_setting("rustdesk.id", &[5], 800, false)]);
        let ab = merge_device_settings(vec![photon.clone()], vec![rustdesk.clone()]);
        let ba = merge_device_settings(vec![rustdesk.clone()], vec![photon.clone()]);
        assert_eq!(ab, ba, "the same in either direction");
        let value = |k: &str| ab[0].entries.iter().find(|e| e.key == k).map(|e| e.value.clone());
        assert_eq!(ab[0].updated, 900);
        assert_eq!(value("display.window.pos"), Some(VsfType::hR(vec![9])), "Photon's newer key");
        assert_eq!(value("rustdesk.tcp"), Some(VsfType::hR(vec![2])), "RustDesk's newer key, under the older map stamp");
        assert_eq!(value("rustdesk.id"), Some(VsfType::hR(vec![5])), "a key only one copy holds is kept");
        // Idempotent and associative: folding a copy in again, or in another grouping, changes nothing.
        assert_eq!(merge_device_settings(ab.clone(), vec![photon.clone()]), ab);
        let third = device_map(7, 850, vec![dev_setting("rustdesk.udp", &[7], 850, false)]);
        let left = merge_device_settings(merge_device_settings(vec![photon.clone()], vec![rustdesk.clone()]), vec![third.clone()]);
        let right = merge_device_settings(vec![photon], merge_device_settings(vec![rustdesk], vec![third]));
        assert_eq!(left, right);
    }

    /// A removed key is a tombstone: the copy that still holds it live does not bring it back, a later write of the key does, and the tombstone crosses the wire.
    #[test]
    fn a_removed_device_key_stays_removed_against_an_older_copy() {
        let mut gone = dev_setting("rustdesk.lan", &[0], 500, false);
        gone.tombstone = true;
        let holds = device_map(7, 600, vec![dev_setting("rustdesk.lan", &[4], 200, false), dev_setting("k", &[1], 600, true)]);
        let removed = device_map(7, 500, vec![gone.clone()]);
        let m = merge_device_settings(vec![holds.clone()], vec![removed.clone()]);
        assert_eq!(m, merge_device_settings(vec![removed.clone()], vec![holds]));
        assert!(m[0].entries.iter().find(|e| e.key == "rustdesk.lan").unwrap().tombstone);
        // An exact tie goes to the removal.
        let tie = device_map(7, 500, vec![dev_setting("rustdesk.lan", &[4], 500, false)]);
        assert!(merge_device_settings(vec![tie], vec![removed.clone()])[0].entries[0].tombstone);
        // A later write of the key is the key back.
        let back = device_map(7, 700, vec![dev_setting("rustdesk.lan", &[8], 700, false)]);
        assert!(!merge_device_settings(vec![removed.clone()], vec![back])[0].entries[0].tombstone);
        // The wire keeps it.
        let (_, devices) = settings_from_bytes(&settings_to_bytes(&[], &[removed])).expect("round trip");
        assert!(devices[0].entries[0].tombstone);
        let (_, live) = settings_from_bytes(&settings_to_bytes(&[], &[device_map(7, 1, vec![dev_setting("k", &[1], 1, true)])])).expect("round trip");
        assert!(!live[0].entries[0].tombstone);
    }

}
