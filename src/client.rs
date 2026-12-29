//! The FGTW client oracle — fetch-then-sign over an injected transport.
//!
//! The device is a blind, stateless signing oracle: it fetches a blob from FGTW, finds its own pubkey, signs, and posts.
//! ALL the protocol logic lives here (request framing, the `error`-frame reason rules, freshness + signature checks) — the app supplies only the raw HTTP and the roster AEAD, via [`FgtwTransport`] and [`FleetSealer`].
//! So photon rides its warm-TLS connection pool and its own error-message UX, the calendar can use a different HTTP client, and this crate stays reqwest-free.

use crate::fanout::{fanout_open, fanout_seal, new_fleet_key, FanoutWrap};
use crate::fleet::{
    try_et_to_osc, Adoption, BindRequest, MembershipBlob, SuccessorRecord, BINDREQ_FRESH_OSC,
};
#[cfg(feature = "std")]
use crate::fstate::{fstate_from_bytes, fstate_to_bytes, FleetState};
use crate::keys::Keypair;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use vsf::VsfType;

/// One HTTP response from FGTW: the status code and the body bytes.
/// The transport returns this for ANY status it managed to receive; it returns `Err` only when it couldn't reach FGTW at all. The worker now answers every failure with a VSF `error` frame at HTTP 200, so the client branches on the frame's `reason` label; `status` is kept only as an infra-error fallback (a CloudFlare 5xx that never reached the worker).
pub struct FgtwResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The app's reach to FGTW: POST these request bytes, return the response.
/// The implementor owns the endpoint URL, timeouts, headers, connection pooling, and network-error phrasing; this crate owns everything above the wire.
pub trait FgtwTransport {
    fn post(&self, body: Vec<u8>) -> Result<FgtwResponse, String>;
}

/// The app's AEAD for fleet-shared state: seal/open a blob under the 32-byte fleet key.
/// Injected (rather than a crate dep) so the roster ciphertext stays byte-identical to whatever the app already uses (photon: `kete`), with no second AEAD implementation to keep in sync.
pub trait FleetSealer {
    fn seal(&self, plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String>;
    fn open(&self, sealed: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String>;
}

// ── helpers ──

/// WHICH CHAIN A HANDLE MEANS HERE (photon docs/identity-anchor.md, "fgtw.org keeping claims"): the genesis the embedding holds for a handle whose chain is a kept claim's newer one.
/// A handle the embedding answers `None` for means its own chain, which is every handle nobody claimed against; with no source registered every handle does.
/// A registered function and no table here, as the log sink is (`crate::set_log`): the embedding already holds each pin (its own chain's genesis, each contact's), this crate builds without `std`, and a second copy of the pins would be one more thing to keep in step.
static GENERATION: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Register where this crate asks which chain a handle means: the genesis of the claimed chain for our own identity when this device is on a claim's newer chain, and for a contact once the person here accepted their claim; `None` for every other handle.
/// Every request for such a handle then names the genesis, and the seed answers from the claimed chain's own place. It is called on whatever thread makes a request, so it must be safe there and must not call back into this crate's client.
pub fn set_generation_source(source: fn(&[u8; 32]) -> Option<[u8; 32]>) {
    GENERATION.store(source as usize, core::sync::atomic::Ordering::Release);
}

/// The genesis the registered source gives for a handle, if any.
pub fn generation(handle_proof: &[u8; 32]) -> Option<[u8; 32]> {
    let p = GENERATION.load(core::sync::atomic::Ordering::Acquire);
    if p == 0 {
        return None;
    }
    // SAFETY: GENERATION is only ever stored from a `fn(&[u8; 32]) -> Option<[u8; 32]>` in set_generation_source, and is nonzero here, so the usize is that function pointer.
    let source: fn(&[u8; 32]) -> Option<[u8; 32]> = unsafe { core::mem::transmute::<usize, fn(&[u8; 32]) -> Option<[u8; 32]>>(p) };
    source(handle_proof)
}

/// A request for a handle whose chain here is a claimed one names that chain's genesis (`gen`), so the seed answers from its place. Any other request is returned as it came.
fn naming_generation(mut section: vsf::VsfSection) -> vsf::VsfSection {
    let named = match section.get_field("hp").and_then(|f| f.values.first()) {
        // WHY/PROOF: the field is this crate's own, always 32 bytes; `try_from` keeps a future caller's mistake from being a panic on the slice.
        Some(VsfType::hP(b)) => <[u8; 32]>::try_from(b.as_slice()).ok().and_then(|hp| generation(&hp)),
        _ => None,
    };
    if let Some(g) = named {
        if section.get_field("gen").is_none() {
            section.add_field("gen", VsfType::hb(g.to_vec()));
        }
    }
    section
}

fn unsigned_req(section: vsf::VsfSection) -> Result<Vec<u8>, String> {
    let section = naming_generation(section);
    // Default build carries hp + hb, so even unsigned requests are verifiable documents.
    vsf::VsfBuilder::new()
        .creation_time_oscillations(crate::now_oscillations())
        .add_section_direct(section)
        .build()
        .map_err(|e| format!("fgtw request build: {e}"))
}

fn parse_section(bytes: &[u8]) -> Result<(String, vsf::VsfSection), String> {
    // Verified read (hp + hb | signature) before the section is touched — every worker response carries an anchor, so an unverifiable body is noise or tampering, never data.
    let (header, header_end) = vsf::verification::read_verified(bytes, None)
        .map_err(|e| format!("fgtw response verification: {e}"))?;
    // primary_section resolves the anonymous near-form name from the header TOC AND reads header-only sections (acks, empty registries) as zero-field sections — that knowledge lives in the vsf crate now, not here.
    let section = header
        .primary_section(bytes, header_end)
        .map_err(|e| format!("fgtw section: {e}"))?;
    Ok((section.name.clone(), section))
}

/// If `body` is an FGTW `error` frame, return its `(reason, detail)`.
/// The worker answers every failure with one of these at HTTP 200 — VSF is the wire — so callers branch on the stable `reason` label (`not_found`, `stale`, `bad_signature`, …), never an HTTP status.
/// Both frame shapes parse here: plain (hp + hb) and FGTW-header-signed (ke/ge, canonical scheme).
pub fn error_frame(body: &[u8]) -> Option<(String, String)> {
    let (name, section) = parse_section(body).ok()?;
    if name != "error" {
        return None;
    }
    let text = |n: &str| {
        section
            .get_field(n)
            .and_then(|f| f.values.first())
            .and_then(|v| match v {
                VsfType::a(s) => Some(s.to_string()),
                VsfType::x(s) => Some(s.clone()),
                _ => None,
            })
    };
    Some((text("reason")?, text("detail").unwrap_or_default()))
}

/// True if `body` is an FGTW `error` frame carrying exactly `reason`.
pub fn is_error(body: &[u8], reason: &str) -> bool {
    error_frame(body).map_or(false, |(r, _)| r == reason)
}

// ── Fleet chain oracle ──

/// Fetch the identity's stored fleet chain, or `None` if none exists yet (`not_found`). Parsed but NOT trusted until [`MembershipBlob::fold`].
pub fn fetch<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<MembershipBlob>, String> {
    let mut section = vsf::VsfSection::new("fleet_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fleet_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(Some(MembershipBlob::from_vsf_bytes(&resp.body)?))
}

// ── Mint claims (src/mint.rs) ──

/// One claim kept under a handle, as the seed lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimRow {
    /// The newer chain's genesis hash: what [`mint_claim_get`] fetches it by.
    pub new: [u8; 32],
    /// The claim's identity ([`crate::mint::Claim::id`]).
    pub id: [u8; 32],
    /// How many devices of the older chain object.
    pub objections: usize,
}

/// Post a mint document that is its own request (a claim, an objection, a withdrawal) and take the seed's `mint_ack`. A refusal comes back as the seed's reason and detail.
fn mint_post<T: FgtwTransport>(t: &T, doc: Vec<u8>, op: &str) -> Result<(), String> {
    let resp = t.post(doc)?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw {op} {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    match parse_section(&resp.body) {
        Ok((name, _)) if name == "mint_ack" => Ok(()),
        Ok((name, _)) => Err(format!("fgtw {op}: answered {name}, not mint_ack")),
        Err(e) => Err(format!("fgtw {op}: unreadable answer ({e})")),
    }
}

/// File a claim ([`crate::mint::claim`]'s bytes) with the seed, which keeps it beside the older chain and stores the newer chain at its own place.
pub fn mint_claim_put<T: FgtwTransport>(t: &T, claim: &[u8]) -> Result<(), String> {
    mint_post(t, claim.to_vec(), "mint_claim")
}

/// File an older device's objection ([`crate::mint::objection`]'s bytes) beside the claim it names.
pub fn mint_objection_put<T: FgtwTransport>(t: &T, objection: &[u8]) -> Result<(), String> {
    mint_post(t, objection.to_vec(), "mint_objection")
}

/// Take a claim back ([`crate::mint::withdrawal`]'s bytes): the founder's own act.
pub fn mint_withdraw<T: FgtwTransport>(t: &T, withdrawal: &[u8]) -> Result<(), String> {
    mint_post(t, withdrawal.to_vec(), "mint_withdrawal")
}

/// One unsigned mint read: the answer's bytes, `None` for `not_found`.
fn mint_read<T: FgtwTransport>(t: &T, section: vsf::VsfSection, op: &str) -> Result<Option<Vec<u8>>, String> {
    // Built here, never thru `unsigned_req`: a claim is filed under the handle itself, whichever chain this process means by it.
    let req = vsf::VsfBuilder::new().creation_time_oscillations(crate::now_oscillations()).add_section_direct(section).build().map_err(|e| format!("fgtw request build: {e}"))?;
    let resp = t.post(req)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw {op} {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(Some(resp.body))
}

fn take32(v: Option<&VsfType>) -> Option<[u8; 32]> {
    match v {
        // WHY/PROOF: the length is the seed's word; `try_from` refuses any other, where copying 32 bytes would panic on a short one.
        Some(VsfType::hb(b)) | Some(VsfType::ke(b)) | Some(VsfType::hP(b)) => <[u8; 32]>::try_from(b.as_slice()).ok(),
        _ => None,
    }
}

/// The claims the seed keeps under a handle. Empty for a handle nobody claimed against. Each is proved by fetching it and weighing it ([`mint_claim_get`], [`crate::mint::weigh`]); this list proves nothing.
pub fn mint_claims<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Vec<ClaimRow>, String> {
    let mut section = vsf::VsfSection::new("mint_claims_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let Some(body) = mint_read(t, section, "mint_claims_get")? else { return Ok(Vec::new()) };
    let (_, listed) = parse_section(&body)?;
    let mut out = Vec::new();
    for field in listed.get_fields("claim") {
        // A row the seed sent short or mistyped is skipped, never a failure of the rows beside it.
        let (Some(new), Some(id), Some(objections)) = (take32(field.values.first()), take32(field.values.get(1)), field.values.get(2).and_then(|v| v.as_usize())) else { continue };
        out.push(ClaimRow { new, id, objections });
    }
    Ok(out)
}

/// One kept claim by its handle and newer genesis, read but not weighed; `None` when the seed keeps none.
pub fn mint_claim_get<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], new: &[u8; 32]) -> Result<Option<crate::mint::Claim>, String> {
    let mut section = vsf::VsfSection::new("mint_claim_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("new", VsfType::hb(new.to_vec()));
    match mint_read(t, section, "mint_claim_get")? {
        Some(body) => crate::mint::Claim::from_vsf_bytes(&body).map(Some).map_err(|e| format!("fgtw mint_claim_get: not a claim ({e:?})")),
        None => Ok(None),
    }
}

/// The devices of the older chain that object to a claim, each proved by fetching its objection ([`mint_objection_get`], [`crate::mint::objects`]).
pub fn mint_objectors<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], claim: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
    let mut section = vsf::VsfSection::new("mint_objections_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("claim", VsfType::hb(claim.to_vec()));
    let Some(body) = mint_read(t, section, "mint_objections_get")? else { return Ok(Vec::new()) };
    let (_, listed) = parse_section(&body)?;
    Ok(listed.get_fields("dk").into_iter().filter_map(|f| take32(f.values.first())).collect())
}

/// One device's objection to a claim as the document it signed, for [`crate::mint::objects`]; `None` when the seed keeps none.
pub fn mint_objection_get<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], claim: &[u8; 32], device: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
    let mut section = vsf::VsfSection::new("mint_objection_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("claim", VsfType::hb(claim.to_vec()));
    section.add_field("dk", VsfType::ke(device.to_vec()));
    mint_read(t, section, "mint_objection_get")
}

/// Whether the seed's registry holds `device_key` for an identity other than `handle_proof` (`device_owner_get`): asked before a device offers to mint or join, so a device another fleet still claims says so at once instead of failing at the genesis (2026-11-09). The answer never says whose.
pub fn device_owned_elsewhere<T: FgtwTransport>(t: &T, device_key: &[u8; 32], handle_proof: &[u8; 32]) -> Result<bool, String> {
    let mut section = vsf::VsfSection::new("device_owner_get");
    section.add_field("dk", VsfType::ke(device_key.to_vec()));
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw device_owner_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    let (name, section) = parse_section(&resp.body)?;
    if name != "device_owner" {
        return Err(format!("fgtw device_owner_get: answered {name}"));
    }
    match section.get_field("owned").and_then(|f| f.values.first()) {
        // Any unsigned width: vsf writes a `u` in the smallest that holds it (`owned` 0 or 1 arrives as `u3`).
        Some(v) => v.as_usize().map(|n| n != 0).ok_or_else(|| "fgtw device_owner_get: owned is not unsigned".into()),
        None => Err("fgtw device_owner_get: no owned field".into()),
    }
}

// ── The alias's device list (ferros docs/PHOTON.md M3) ──

/// Fetch a person's alias device list slot, or `None` while they have none: the binding and the list, read but NOT trusted until [`crate::alias_devices::check`] against the chain the asker pinned.
pub fn fetch_alias_devices<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<(Vec<u8>, crate::alias_devices::DeviceList)>, String> {
    let mut section = vsf::VsfSection::new("alias_devices_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw alias_devices_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    crate::alias_devices::from_slot_doc(&resp.body).map(Some)
}

/// [`fetch_alias_devices`] with the sign-outs the slot carries (verified; [`crate::alias_devices::signouts_from_slot_doc`]).
pub fn fetch_alias_slot<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<(Vec<u8>, crate::alias_devices::DeviceList, Vec<crate::alias_devices::SignOut>)>, String> {
    let mut section = vsf::VsfSection::new("alias_devices_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw alias_devices_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    let (binding, list) = crate::alias_devices::from_slot_doc(&resp.body)?;
    let signouts = crate::alias_devices::signouts_from_slot_doc(&resp.body)?;
    Ok(Some((binding, list, signouts)))
}

/// Publish a person's alias device list beside the binding that names its alias. The worker keeps it only when it checks against the stored chain and is newer than the list held; an older one comes back as `alias_devices: stale`, which the caller answers by fetching, merging and signing again.
pub fn publish_alias_devices<T: FgtwTransport>(t: &T, binding: &[u8], list: &crate::alias_devices::DeviceList, now: i64) -> Result<(), String> {
    publish_alias_slot(t, binding, list, &[], now)
}

/// [`publish_alias_devices`] with the sign-outs that back the devices the list leaves out; the worker keeps the document whole.
pub fn publish_alias_slot<T: FgtwTransport>(t: &T, binding: &[u8], list: &crate::alias_devices::DeviceList, signouts: &[crate::alias_devices::SignOut], now: i64) -> Result<(), String> {
    let resp = t.post(crate::alias_devices::slot_doc_with(binding, list, signouts, now)?)?;
    if is_error(&resp.body, "stale") {
        return Err("alias_devices: stale".to_string());
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw alias_devices {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// Publish a new (or extended) chain. The worker accepts it only as a forward extension of what it holds; a stale post gets the `stale` reason frame, surfaced as `"fleet: stale"` so the retry loop can match on it.
pub fn publish<T: FgtwTransport>(t: &T, blob: &MembershipBlob) -> Result<(), String> {
    let resp = t.post(blob.to_vsf_bytes()?)?;
    if is_error(&resp.body, "stale") {
        return Err("fleet: stale".to_string());
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fleet_put {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    // Taken only on the worker's `fleet_ack`: an answer that is neither an ack nor a readable error is no acceptance (2026-11-09: a device_owned refusal the client could not read passed here as a published genesis).
    match parse_section(&resp.body) {
        Ok((name, _)) if name == "fleet_ack" => Ok(()),
        Ok((name, _)) => Err(format!("fgtw fleet_put: answered {name}, not fleet_ack")),
        Err(e) => Err(format!("fgtw fleet_put: unreadable answer ({e})")),
    }
}

/// Fetch the succession record for a handle (docs/identity-succession.md), or `None` if none is published. Read-only; a contact then runs `SuccessorRecord::verify_for_pin` against its own pin — the worker does NOT verify continuity, only slot storage.
pub fn fetch_successor<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<SuccessorRecord>, String> {
    let mut section = vsf::VsfSection::new("succession_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw succession_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(Some(SuccessorRecord::from_vsf_bytes(&resp.body)?))
}

/// Publish a succession record. MEMBER-GATED: `device_key` must fold as a member of the CURRENT chain at `record.handle_proof` — the worker checks the write signature against that chain. The record's continuity eggs are what a contact later verifies; this write signature only authorises the write (stops a stranger squatting the slot). Idempotent: a member may overwrite.
pub fn publish_successor<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    record: &SuccessorRecord,
) -> Result<(), String> {
    let resp = signed_req(t, device_key, record.to_section(), "succession_put")?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw succession_put {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// Ensure this device is a CURRENT member before an authorised write.
/// No fleet yet → claim it with a first-come, identity-co-signed genesis. Already a member → nothing to do. A fleet exists without this device → it must be enrolled from an existing device first.
pub fn ensure_member<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    identity_seed: &[u8; 32],
) -> Result<(), String> {
    ensure_member_plated(t, device_key, handle_proof, identity_seed, None, crate::fleet::plate::UNSTATED)
}

/// [`ensure_member`] with the founding device's plate and what it names, carried by the genesis when this call founds the fleet.
pub fn ensure_member_plated<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    identity_seed: &[u8; 32],
    plate: Option<[u8; 32]>,
    plate_kind: u8,
) -> Result<(), String> {
    let me = device_key.keypair().public.to_bytes();
    // A fold ERROR is indeterminate (corrupt/stale-format chain), NOT "not a member" — the two used to collapse into the same enroll-from-another-device message, hiding the real fault.
    let member_of = |blob: &MembershipBlob| -> Result<bool, String> {
        blob.fold()
            .map(|m| m.contains(&me))
            .map_err(|e| format!("stored fleet chain does not fold: {e:?}"))
    };
    // FLAG-DAY (v0→v1, 2026-07-13): a stored chain that no longer parses or folds under current rules is dead-format state — fall thru to the genesis attempt below; the worker applies the same supersession rule and adjudicates. Scoped to THIS genesis path only (contact-chain consumers still surface the error). Remove once no v0 chain can plausibly remain.
    let stored = match fetch(t, handle_proof) {
        Ok(s) => s,
        Err(e) if e.contains("fleet op:") || e.contains("fleet section:") || e.contains("fleet chain verification") => None,
        Err(e) => return Err(e),
    };
    if let Some(blob) = stored {
        match member_of(&blob) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                return Err("this device is not in the fleet — enroll it from an existing device first".into())
            }
            Err(_) => {} // fold-dead v0 chain — flag-day supersession, genesis below
        }
    }
    // New fleets found under v2 (no inert identity_sig; docs/identity-succession.md). Existing v1 chains still fold via the retained v1 path.
    let blob =
        MembershipBlob::genesis_v2_plated(device_key, *handle_proof, identity_seed, crate::now_oscillations(), plate, plate_kind);
    // A rejected publish is NOT fatal by itself (a racing sibling may have won the slot), but it must not vanish either — the refetch below adjudicates, and the publish error rides along if that also comes up empty.
    let publish_err = publish(t, &blob).err();
    crate::log(&match &publish_err {
        None => "FLEET: genesis published, the seed took it".to_string(),
        Some(e) => format!("FLEET: genesis publish answered: {e}"),
    });
    // Trust the network, not ourselves: re-fetch the canonical chain and accept ONLY if it names this device. The fleet slot has no compare-and-set, so two devices racing a fresh handle's genesis both "publish" but the slot settles on ONE — the loser re-reads here, finds it isn't a member, and fails cleanly instead of announcing as a phantom founder.
    match fetch(t, handle_proof)? {
        Some(b) => {
            if member_of(&b)? {
                Ok(())
            } else {
                Err("this device is not in the fleet — enroll it from an existing device first".into())
            }
        }
        None => Err(match publish_err {
            // The one-owner gate: say what actually blocked the claim, not plumbing (the bare wrap read as noise on a live device, 2026-07-17).
            Some(e) if e.contains("device_owned") => "this device is still enrolled in another identity's fleet \u{2014} wipe it (Settings \u{2192} Security), or remove it from that fleet, before claiming a new name".into(),
            Some(e) => format!("failed to establish fleet membership: {e}"),
            None => "failed to establish fleet membership for this device".into(),
        }),
    }
}

/// The stamp for the op this device is about to append to `blob`: now, or the tip's stamp if that is later. An honest op never precedes the tip, so the tip only ever advances along an honest chain and a sibling's clock running behind cannot make a reader's freshness tripwire miss it.
pub(crate) fn stamp_after(blob: &MembershipBlob) -> i64 {
    let head = blob.ops.last().map(|op| op.eagle_time).unwrap_or(0);
    // WHY/PROOF: `max` is the rule, not a guard — a device whose clock trails the tip (skew between members, or a member that stamped ahead) would otherwise append a stamp below the tip, and the tripwire readers compare tips, so the op must carry the later of the two to be seen as new.
    crate::now_oscillations().max(head)
}

/// Append a Checkpoint op and publish it. The worker's forward-extension gate is the single-winner rule: a stale push means a sibling advanced the chain first, so refetch and adjudicate.
/// `Ok(None)` = our op landed (we are the minter for `k`). `Ok(Some((k, commit, fanout_epoch)))` = a competing checkpoint at-or-past our k already rides the chain — the caller discards its candidate and adopts the winner's. `Err` = transport trouble, or a racing MEMBERSHIP op made the head stale — the caller re-arms on its next edge with a fresh fetch.
pub fn push_checkpoint<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    k: u64,
    commit: [u8; 32],
    fanout_epoch: u64,
) -> Result<Option<(u64, [u8; 32], u64)>, String> {
    let me = device_key.keypair().public.to_bytes();
    let mut blob = fetch(t, handle_proof)?.ok_or("no fleet chain to checkpoint")?;
    let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
    if !members.contains(&me) {
        return Err("this device is not a current member".into());
    }
    let latest = blob.latest_checkpoint();
    if latest.map(|(lk, _, _)| lk).unwrap_or(0) + 1 != k {
        // Someone already checkpointed at-or-past our k (or we skipped one) — the chain, not us, is the truth.
        return Ok(latest);
    }
    blob.checkpoint(device_key, stamp_after(&blob), k, commit, fanout_epoch);
    match publish(t, &blob) {
        Ok(()) => Ok(None),
        Err(e) if e == "fleet: stale" => {
            let now = fetch(t, handle_proof)?.ok_or("fleet chain vanished during checkpoint race")?;
            now.fold().map_err(|e| format!("raced fleet invalid: {e:?}"))?;
            match now.latest_checkpoint() {
                // A sibling's checkpoint won the slot — adopt theirs.
                Some((wk, wc, wf)) if wk >= k => Ok(Some((wk, wc, wf))),
                // A membership op raced us; our k may still be next — the caller re-derives against the new head and retries on its edge.
                _ => Err("fleet: stale".into()),
            }
        }
        Err(e) => Err(e),
    }
}

/// Publish this device's key bundle to its fleet chain — the op that lifts the fleet's scheme floor once every member has done it. Fetch-then-sign like every chain write: refetch and retry on a stale head, up to a few times, since siblings extend the chain concurrently.
///
/// Signs with the bundle's full scheme set (a Declare proves possession of every key it names). A bare `Keypair` signer declares the Ed25519-only bundle, which is legal and a no-op for the floor. Idempotent when the chain already holds an equal-or-greater bundle for this device.
pub fn declare_device<T: FgtwTransport>(
    t: &T,
    signer: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
) -> Result<(), String> {
    declare_device_plated(t, signer, handle_proof, None, crate::fleet::plate::UNSTATED)
}

/// [`declare_device`] with the device's plate and what it names (`fleet::FleetOp::plate`); the unplated form is what a consumer with no plate calls.
pub fn declare_device_plated<T: FgtwTransport>(
    t: &T,
    signer: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    plate: Option<[u8; 32]>,
    plate_kind: u8,
) -> Result<(), String> {
    let me = signer.keypair().public.to_bytes();
    let want = signer.bundle().map(|b| b.mask()).unwrap_or(crate::fleet::scheme::MASK_BASE);
    for _attempt in 0..4 {
        let mut blob = fetch(t, handle_proof)?.ok_or("no fleet chain to declare into")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(&me) {
            return Err("this device is not a current member, so it cannot declare".into());
        }
        // Idempotent: the chain already holds at least this capability, and this plate when the device has one.
        let plate_known = (plate.is_none() || blob.declared_plate(&me) == plate)
            && (plate_kind == crate::fleet::plate::UNSTATED || blob.declared_plate_kind(&me) == plate_kind);
        if crate::fleet::scheme::settled(blob.declared_mask(&me), want) && plate_known {
            return Ok(());
        }
        blob.declare_plated(signer, stamp_after(&blob), plate, plate_kind);
        match publish(t, &blob) {
            Ok(()) => return Ok(()),
            Err(e) if e.contains("stale") => continue,
            Err(e) => return Err(e),
        }
    }
    Err("fleet: declare kept racing a concurrent chain extension".into())
}

/// Lock `device` out of the fleet ON THE CHAIN — the companion of [`device_lock`] (the worker's own refusal, which survives a wipe). The chain op is what lifts the floor: a locked device stops holding the fleet at its capability, and signs nothing that folds. `signer` must be a current, unlocked member other than `device`. Idempotent: already locked = Ok.
pub fn lock_device_chain<T: FgtwTransport>(t: &T, signer: &impl crate::pq::FleetSigner, handle_proof: &[u8; 32], device: &[u8; 32]) -> Result<(), String> {
    lock_op_chain(t, signer, handle_proof, device, true)
}

/// Reverse [`lock_device_chain`]. Idempotent: not locked = Ok.
pub fn unlock_device_chain<T: FgtwTransport>(t: &T, signer: &impl crate::pq::FleetSigner, handle_proof: &[u8; 32], device: &[u8; 32]) -> Result<(), String> {
    lock_op_chain(t, signer, handle_proof, device, false)
}

fn lock_op_chain<T: FgtwTransport>(t: &T, signer: &impl crate::pq::FleetSigner, handle_proof: &[u8; 32], device: &[u8; 32], lock: bool) -> Result<(), String> {
    let me = signer.keypair().public.to_bytes();
    for _attempt in 0..4 {
        let mut blob = fetch(t, handle_proof)?.ok_or("no fleet chain to lock into")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(&me) {
            return Err("this device is not a current member, so it cannot lock or unlock".into());
        }
        let locked = blob.locked_out().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if locked.contains(&me) {
            return Err("this device is locked out and holds no authority over the chain".into());
        }
        if locked.contains(device) == lock {
            return Ok(()); // already in the wanted state
        }
        let at = stamp_after(&blob);
        if lock {
            blob.lock(signer, *device, at);
        } else {
            blob.unlock(signer, *device, at);
        }
        match publish(t, &blob) {
            Ok(()) => return Ok(()),
            Err(e) if e.contains("stale") => continue,
            Err(e) => return Err(e),
        }
    }
    Err("fleet: lock kept racing a concurrent chain extension".into())
}

/// [`recover_fleet_key`], keeping the fan-out revision alongside the key — the epoch spine folds the fleet key AND needs to name the publish it came from, so recovery callers that feed derivation want the pair.
pub fn recover_fleet_key_with_epoch<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &Keypair,
    identity_seed: &[u8; 32],
) -> Result<Option<(u64, [u8; 32])>, String> {
    match fetch_fanout_full(t, handle_proof) {
        Ok(Some(f)) => Ok(open_checked(&f, handle_proof, device_key, identity_seed)?.map(|k| (f.revision, k))),
        Ok(None) => Ok(None),
        Err(e) if e.starts_with("fanout:") => Ok(None),
        Err(e) => Err(e),
    }
}

/// The current device-pubkey member set (empty if no fleet yet).
pub fn current_members<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Vec<[u8; 32]>, String> {
    match fetch(t, handle_proof)? {
        Some(b) => b.fold().map_err(|e| format!("stored fleet invalid: {e:?}")),
        None => Ok(Vec::new()),
    }
}

/// The current device-pubkey member set for OUR OWN fleet, refusing any chain whose genesis `handle_proof` is not the slot we queried. `fold()` proves the chain is internally consistent; this pins it to the slot we asked for — without it, a relay that served the real chain once can swap in a structurally-valid chain from a DIFFERENT slot later (the probe-time-only TOCTOU). `handle_proof` is public (it IS the slot key), so this is a slot-consistency check, NOT an ownership proof — identity is handle-derived and cannot be proven owned; see docs/fleet-identity-remediation.md. Every own-fleet fetch that feeds a trust decision (join loop, bind polling, fanout recovery) belongs here; `current_members` stays for CONTACT chains, where the peer-side genesis-hash pin lives in the caller.
pub fn current_members_verified<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
) -> Result<Vec<[u8; 32]>, String> {
    match fetch(t, handle_proof)? {
        Some(b) => {
            let members = b.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
            if b.genesis_handle_proof() != Some(*handle_proof) {
                return Err("fleet chain is not for this handle_proof slot — refusing it".into());
            }
            Ok(members)
        }
        None => Ok(Vec::new()),
    }
}

/// The current member set plus the chain-tip eagle time. The tip is REPORTED, never a gate: a consumer that adopted only folds whose tip was `>=` its last could be wedged by one member's far-future stamp (security audit FGTW-03), so adoption goes by chain extension — [`current_fleet_adopting`] — and the tip rides along for display and the freshness tripwire. No fleet yet ⇒ `(empty, 0)`.
pub fn current_members_with_ts<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
) -> Result<(Vec<[u8; 32]>, i64), String> {
    match fetch(t, handle_proof)? {
        Some(b) => b.fold_with_ts().map_err(|e| format!("stored fleet invalid: {e:?}")),
        None => Ok((Vec::new(), 0)),
    }
}

/// The full fold read for a contact refresh: member set + chain-tip eagle time + the GENERATION id (the genesis hash — the pin that renders a re-claimant of a freed name as a stranger; photon docs/lifecycle.md) + whether a chain existed at all. Absent chain ⇒ `(empty, 0, zero, false)` — the CALLER distinguishes "ended" from "never existed" by whether it ever adopted a fold.
pub fn current_members_full<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
) -> Result<(Vec<[u8; 32]>, i64, [u8; 32], bool), String> {
    match fetch(t, handle_proof)? {
        Some(b) => {
            let (m, ts) = b.fold_with_ts().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
            Ok((m, ts, b.genesis_hash().unwrap_or([0u8; 32]), true))
        }
        None => Ok((Vec::new(), 0, [0u8; 32], false)),
    }
}

/// One folded read of a fleet chain, with the verdict a consumer gates adoption on.
pub struct FleetRead {
    /// How `chain` relates to the one the caller last adopted: structure, never tip time.
    pub verdict: Adoption,
    /// The fetched chain, folded; what the caller keeps as "adopted" when the verdict lands it, so its next read can be judged against it.
    pub chain: MembershipBlob,
    pub members: Vec<[u8; 32]>,
    /// The tip op's stamp, for display and the freshness tripwire only.
    pub tip: i64,
    /// The generation id (the genesis hash).
    pub genesis: [u8; 32],
}

/// The fold read a consumer ADOPTS BY CHAIN EXTENSION: fetch, fold, and judge the chain against `adopted`, the one last adopted for this slot (`None` before any). The caller lands the read when [`FleetRead::verdict`] [`lands`](Adoption::lands) (first, extended, unchanged) and keeps `chain` as the new adopted copy; a `Stale` read is a lagging seed and is dropped; `Fork` and `DifferentGenesis` go to the caller's own fork and succession rules. Tip time never decides any of it (security audit FGTW-03: one member stamping the far future made every later honest fold read as stale, its own Remove included). `Ok(None)` = no chain exists for the slot.
pub fn current_fleet_adopting<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    adopted: Option<&MembershipBlob>,
) -> Result<Option<FleetRead>, String> {
    let Some(chain) = fetch(t, handle_proof)? else { return Ok(None) };
    let (members, tip) = chain.fold_with_ts().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
    if chain.genesis_handle_proof() != Some(*handle_proof) {
        return Err("fleet chain is not for this handle_proof slot — refusing it".into());
    }
    let verdict = chain.adoption(adopted);
    let genesis = chain.genesis_hash().unwrap_or([0u8; 32]);
    Ok(Some(FleetRead { verdict, chain, members, tip, genesis }))
}

/// Existing-device side of device-ADD: bind the device a verified binding request names, signed by this (member) device and carrying the request's device signature as the consent egg. `req` must have been screened by the matcher (full word match + `BindRequest::verify`) — the fold re-verifies the consent regardless, so a garbage request can't enter the chain even if a caller skips the screen.
pub fn bind_device<T: FgtwTransport>(
    t: &T,
    member_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    req: &BindRequest,
) -> Result<(), String> {
    let me = member_key.keypair().public.to_bytes();
    for _attempt in 0..4 {
        let mut blob = fetch(t, handle_proof)?
            .ok_or("no fleet to add to — attest this identity first")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(&me) {
            return Err("this device isn't a fleet member, so it can't add another".into());
        }
        if members.contains(&req.device_pubkey) {
            return Ok(()); // already in — idempotent
        }
        // The joiner's bundle (the only join a promoted fleet accepts) and its plate ride its own signed request onto the Add.
        blob.add_with(member_key, req.device_pubkey, stamp_after(&blob), req.t, req.device_sig.clone(), req.bundle.clone(), req.plate, req.plate_kind);
        match publish(t, &blob) {
            Ok(()) => return Ok(()),
            Err(e) if e.contains("stale") => continue, // someone else extended; re-fetch + retry
            Err(e) => return Err(e),
        }
    }
    Err("fleet add: lost too many extension races".into())
}

/// This device's own departure — the ONLY chain remove that exists (self-signed; expelling another device is not a verb). Idempotent: already gone folds as success. Not yet wired to any UI; the self-retire flow arrives with the device-trust bundle.
pub fn depart_device<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
) -> Result<(), String> {
    let me = device_key.keypair().public.to_bytes();
    for _attempt in 0..4 {
        let mut blob = fetch(t, handle_proof)?.ok_or("no fleet to depart from")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(&me) {
            return Ok(()); // already out — idempotent
        }
        blob.depart(device_key, stamp_after(&blob));
        match publish(t, &blob) {
            Ok(()) => return Ok(()),
            Err(e) if e.contains("stale") => continue,
            Err(e) => return Err(e),
        }
    }
    Err("fleet depart: lost too many extension races".into())
}

/// APPROVER side of the bilateral removal (the mirror of the sponsor's Add): a SURVIVING member countersigns the leaving device's departure request and publishes the consented Remove. `consent_t`/`consent_sig` come off the leaver's depart_req frame (its signature over [`crate::fleet::departreq_signing_bytes`]). Idempotent: leaver already out = Ok. Bare self-departure is refused at the worker from the consent cutover on — this is the ONLY removal path a new chain can take.
pub fn depart_device_consented<T: FgtwTransport>(
    t: &T,
    approver_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    leaving: &[u8; 32],
    consent_t: i64,
    // The leaver's consent as it arrived on the wire: an egg-list blob (`pq::eggs_to_bytes`), signed with every scheme the leaver declared.
    consent_sig: &[u8],
) -> Result<(), String> {
    let consent = crate::pq::eggs_from_bytes(consent_sig).map_err(|e| format!("departure consent: {e}"))?;
    for _attempt in 0..4 {
        let mut blob = fetch(t, handle_proof)?.ok_or("no fleet to remove from")?;
        let members = blob.fold().map_err(|e| format!("stored fleet invalid: {e:?}"))?;
        if !members.contains(leaving) {
            return Ok(()); // already out — idempotent
        }
        let at = stamp_after(&blob);
        blob.remove_consented(approver_key, *leaving, at, consent_t, consent.clone());
        match publish(t, &blob) {
            Ok(()) => return Ok(()),
            Err(e) if e.contains("stale") => continue,
            Err(e) => return Err(e),
        }
    }
    Err("fleet consented remove: lost too many extension races".into())
}

// ── Binding-request registry (docs/pairing-v2.md): keyed per (hp, device), dual-signed at write, member-gated at read, author-withdrawn or stamp-lapsed — the worker NEVER consumes an entry. ──

/// Build + POST a device-signed envelope (ke/ge header, canonical scheme) around `section` — the shape the worker's signature-gated ops verify.
fn signed_req<T: FgtwTransport>(t: &T, device_key: &impl crate::pq::FleetSigner, section: vsf::VsfSection, what: &str) -> Result<FgtwResponse, String> {
    let unsigned = vsf::VsfBuilder::new()
        .creation_time_oscillations(crate::now_oscillations())
        .signed_only_eggs(VsfType::ke(device_key.keypair().public.to_bytes().to_vec()), &crate::pq::reserve_eggs(crate::pq::envelope_mask(device_key)))
        // A member's request needs no genesis, since the seed finds its chain by the signer; a joiner is in no chain yet, and this is how its bind request reaches the claimed chain it was shown.
        .add_section_direct(naming_generation(section))
        .build()
        .map_err(|e| format!("{what} build: {e}"))?;
    let signed = crate::pq::sign_envelope(unsigned, device_key).map_err(|e| format!("{what} sign: {e}"))?;
    t.post(signed)
}

/// NEW device: post (or refresh) its binding request — "I, `device_key`, consent to join fleet `handle_proof`" — signed by the device key AND co-signed by `Ed25519(identity_seed)` (the registry write gate; the worker checks it against the chain's genesis identity pubkey). Re-post at ~3.5 min while the words screen is up; the stamp lapses at 5.
/// Returns the `eagle_time` (oscillations) this call stamped and published — the SAME value the sponsor reads back in [`bindreq_list`], so the caller can derive the proximity beacon ([`beacon_id`]) from the exact published offer state.
pub fn bindreq_put<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    identity_seed: &[u8; 32],
    handle_proof: &[u8; 32],
    nfc_secret: &[u8; 32],
) -> Result<i64, String> {
    bindreq_put_plated(t, device_key, identity_seed, handle_proof, nfc_secret, None, crate::fleet::plate::UNSTATED)
}

/// [`bindreq_put`] with the joiner's plate and what it names, covered by both signatures.
pub fn bindreq_put_plated<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    identity_seed: &[u8; 32],
    handle_proof: &[u8; 32],
    nfc_secret: &[u8; 32],
    plate: Option<[u8; 32]>,
    plate_kind: u8,
) -> Result<i64, String> {
    use ed25519_dalek::Signer;
    let now = crate::now_oscillations();
    let me = device_key.keypair().public.to_bytes();
    // NFC commitment computed HERE because it binds the stamp this call mints (all-zero secret = no NFC offered → zero hash).
    let nfc_hash = if *nfc_secret == [0u8; 32] {
        [0u8; 32]
    } else {
        crate::pair::nfc_secret_hash(nfc_secret, &me, now)
    };
    let msg = crate::fleet::bindreq_signing_bytes_plated(handle_proof, &me, now, plate.as_ref(), plate_kind);
    let identity_key = ed25519_dalek::SigningKey::from_bytes(identity_seed);
    let mut section = vsf::VsfSection::new("bindreq_put");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("dk", VsfType::ke(me.to_vec()));
    section.add_field("t", VsfType::e(vsf::types::EtType::e6(now)));
    // The consent, one egg per scheme the joiner holds: posting a request IS proving every key it declares. The bundle rides beside it so the sponsor can add the device declared and the worker can verify the PQ eggs at the door.
    let bundle = device_key.bundle();
    let mask = bundle.as_ref().map(|b| b.mask()).unwrap_or(crate::fleet::scheme::MASK_BASE);
    section.add_field("ds", VsfType::ge(crate::pq::eggs_to_bytes(&device_key.eggs(&msg, mask))));
    section.add_field("is", VsfType::ge(identity_key.sign(&msg).to_bytes().to_vec()));
    if let Some(b) = &bundle {
        section.add_field("kb", VsfType::ge(b.to_bytes()));
    }
    // The joiner's plate and its kind, covered by both signatures above (see fleet::FleetOp::plate).
    if let Some(p) = &plate {
        section.add_field("pl", if plate_kind == crate::fleet::plate::FERROS { VsfType::ke(p.to_vec()) } else { VsfType::hb(p.to_vec()) });
    }
    if plate_kind != crate::fleet::plate::UNSTATED {
        section.add_field("pk", VsfType::u(plate_kind as usize, false));
    }
    // NFC commitment (all-zero = none) — outside the signing bytes by design (see BindRequest::nfc_hash).
    section.add_field("nh", VsfType::hb(nfc_hash.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "device_owned") {
        // The one-owner gate at the request door (2026-07-17): the joiner learns the truth NOW instead of a sponsor-side bind bouncing forever.
        return Err("this device is still enrolled in another identity's fleet \u{2014} wipe it (Settings \u{2192} Security), or remove it from that fleet, before joining a different one".to_string());
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw bindreq_put {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(now)
}

/// NEW device: withdraw its own request — the author's exit act (on green, or on ceremony cancel). Signed envelope: the worker deletes exactly the signer's own entry, nobody else's. Best-effort; an unreachable worker just means the stamp lapses instead.
pub fn bindreq_withdraw<T: FgtwTransport>(
    t: &T,
    device_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
) -> Result<(), String> {
    let mut section = vsf::VsfSection::new("bindreq_withdraw");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = signed_req(t, device_key, section, "bindreq_withdraw")?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw bindreq_withdraw {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// OWNER frees a retired device's hardware brand — the second signature of the two-signature retire (the first was the device's own departure). `member_key` must be a CURRENT fleet member; the worker refuses a release of a device still in the fold (membership only ever ends by the device's own hand) and a brand held by a different identity. Idempotent: already-free acks.
pub fn device_release<T: FgtwTransport>(
    t: &T,
    member_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    released_pubkey: &[u8; 32],
) -> Result<(), String> {
    let mut section = vsf::VsfSection::new("device_release");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("rd", VsfType::ke(released_pubkey.to_vec()));
    let resp = signed_req(t, member_key, section, "device_release")?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw device_release {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// Lock a device out of its fleet at the worker (treat-as-stolen): the worker writes a `device_lock/` entry and refuses that device at announce forever, surviving any wipe.
/// `member_key` signs as a current fleet member — the worker folds the chain and rejects a non-member, so this can't lock a device outside the caller's own fleet.
pub fn device_lock<T: FgtwTransport>(
    t: &T,
    member_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    locked_pubkey: &[u8; 32],
) -> Result<(), String> {
    let mut section = vsf::VsfSection::new("device_lock");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("ld", VsfType::ke(locked_pubkey.to_vec()));
    let resp = signed_req(t, member_key, section, "device_lock")?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw device_lock {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// Unlock a device the fleet previously locked (the owner's deliberate reversal): the worker deletes the `device_lock/` entry so the device announces normally again.
/// Same member-gated auth as `device_lock`; idempotent.
pub fn device_unlock<T: FgtwTransport>(
    t: &T,
    member_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    locked_pubkey: &[u8; 32],
) -> Result<(), String> {
    let mut section = vsf::VsfSection::new("device_unlock");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("ld", VsfType::ke(locked_pubkey.to_vec()));
    let resp = signed_req(t, member_key, section, "device_unlock")?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw device_unlock {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// EXISTING device: the pending binding requests for OUR fleet — the matcher's candidate set. Member-gated at the worker (signed envelope, signer must fold as a current member); every returned request is re-verified HERE too (freshness + both signatures against `Ed25519(identity_seed)`), so a compromised relay can inject nothing.
pub fn bindreq_list<T: FgtwTransport>(
    t: &T,
    member_key: &impl crate::pq::FleetSigner,
    handle_proof: &[u8; 32],
    identity_seed: &[u8; 32],
) -> Result<Vec<BindRequest>, String> {
    let identity_pubkey = ed25519_dalek::SigningKey::from_bytes(identity_seed).verifying_key().to_bytes();
    let mut section = vsf::VsfSection::new("bindreq_list");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = signed_req(t, member_key, section, "bindreq_list")?;
    if is_error(&resp.body, "not_found") {
        return Ok(Vec::new());
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw bindreq_list {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    let (_, stored) = parse_section(&resp.body)?;
    let now = crate::now_oscillations();
    let mut out = Vec::new();
    for field in stored.get_fields("req") {
        // Positional: [ke device_pubkey, e6 t, ge device_sig, ge identity_sig] — mirror of the worker's build.
        let v = &field.values;
        // WHY/PROOF: bind-request rows come from the FGTW response and may be short — indexing would panic; each malformed row is skipped instead.
        let (Some(VsfType::ke(dk)), Some(VsfType::e(et)), Some(VsfType::ge(ds)), Some(VsfType::ge(is))) =
            (v.first(), v.get(1), v.get(2), v.get(3))
        else {
            continue; // malformed entry — skip, never fail the healthy ones
        };
        if dk.len() != 32 {
            continue;
        }
        let mut device_pubkey = [0u8; 32];
        device_pubkey.copy_from_slice(dk);
        // Optional 5th value: the NFC commitment (older/absent rows read as zero = no NFC).
        let nfc_hash: [u8; 32] = match v.get(4) {
            Some(VsfType::hb(h)) if h.len() == 32 => h.as_slice().try_into().unwrap(),
            _ => [0u8; 32],
        };
        // The consent is an egg-list blob; a request whose consent does not parse is malformed and skipped, never treated as consented.
        let Ok(device_sig) = crate::pq::eggs_from_bytes(ds) else { continue };
        // The optional tail, by TYPE: a `ge` is the joiner's key bundle (a bundle that does not parse is a malformed request, skipped), an `hb` its plate. Neither is positional, so either may be absent.
        let mut bundle = None;
        let mut plate: Option<[u8; 32]> = None;
        let mut plate_kind = crate::fleet::plate::UNSTATED;
        let mut malformed = false;
        // Whether the anchor came as a key (a ferros device's) or a hash (a plate): checked against the kind after the tail is read.
        let mut anchor_is_key = false;
        for extra in v.iter().skip(5) {
            match extra {
                VsfType::ge(b) => match crate::pq::KeyBundle::from_bytes(b) {
                    Ok(k) => bundle = Some(k),
                    Err(_) => malformed = true,
                },
                VsfType::hb(p) if p.len() == 32 => plate = Some(p.as_slice().try_into().unwrap()),
                VsfType::ke(p) if p.len() == 32 => {
                    plate = Some(p.as_slice().try_into().unwrap());
                    anchor_is_key = true;
                }
                // WHY/PROOF: a wire usize; `as u8` truncated it (security audit FGTW-08), so out of range is a malformed request.
                VsfType::u(k, false) => match u8::try_from(*k) {
                    Ok(k) => plate_kind = k,
                    Err(_) => malformed = true,
                },
                _ => {}
            }
        }
        if plate.is_some() && anchor_is_key != (plate_kind == crate::fleet::plate::FERROS) {
            malformed = true;
        }
        if malformed {
            continue;
        }
        // An e7 stamp beyond the i64 range is malformed, never truncated into a time (security audit FGTW-08).
        let Some(t) = try_et_to_osc(et) else { continue };
        let req = BindRequest { device_pubkey, t, device_sig, identity_sig: is.clone(), nfc_hash, bundle, plate, plate_kind };
        if now.abs_diff(req.t) > BINDREQ_FRESH_OSC as u64 {
            continue; // lapsed — expiry is the only deletion pending records get
        }
        if !req.verify(handle_proof, &identity_pubkey) {
            continue; // relay noise or forgery — invisible
        }
        out.push(req);
    }
    Ok(out)
}

// ── Fan-out transport + rotation ──

/// [`post_fanout_past`] with no past.
pub fn post_fanout<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], device_key: &impl crate::pq::FleetSigner, revision: u64, fleet_key: &[u8; 32], wraps: &[FanoutWrap]) -> Result<(), String> {
    post_fanout_past(t, handle_proof, device_key, revision, fleet_key, wraps, &[])
}

/// Publish a fan-out to the always-online slot. Device-signed envelope (ke/ge) so FGTW checks the writer against the folded fleet chain; the revision inside the blob drives the worker's monotonic guard.
/// `past` is the fleet keys before this one, sealed under it ([`crate::fanout::past_carry`]).
#[allow(clippy::too_many_arguments)]
pub fn post_fanout_past<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    revision: u64,
    fleet_key: &[u8; 32],
    wraps: &[FanoutWrap],
    past: &[crate::fanout::PastKey],
) -> Result<(), String> {
    // The publisher holds the key (a mint just made it, a grow proved it against the stored fingerprint), so both header fields derive here: the fingerprint, and the epoch public bundle a stateless verifier will check membership proofs against.
    let kfp = crate::fanout::fleet_key_fingerprint(fleet_key);
    let epoch_pub = crate::pq::epoch_bundle(fleet_key).public();
    let mut section = vsf::VsfSection::new("fanout_put");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("bl", VsfType::ge(crate::fanout::fanout_to_bytes_past(revision, &kfp, &device_key.keypair().public.to_bytes(), &epoch_pub, wraps, past)));
    let unsigned = vsf::VsfBuilder::new()
        .creation_time_oscillations(crate::now_oscillations())
        .signed_only_eggs(VsfType::ke(device_key.keypair().public.to_bytes().to_vec()), &crate::pq::reserve_eggs(crate::pq::envelope_mask(device_key)))
        .add_section_direct(section)
        .build()
        .map_err(|e| format!("fanout_put build: {e}"))?;
    let signed = crate::pq::sign_envelope(unsigned, device_key).map_err(|e| format!("fanout_put sign: {e}"))?;
    let resp = t.post(signed)?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fanout_put {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// The raw fan-out blob as stored, unparsed — the publish path needs the REVISION even from a blob whose body it cannot read (a pre-v2 layout), or it proposes revision 1 and the worker refuses it as stale forever.
pub fn fetch_fanout_blob<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
) -> Result<Option<Vec<u8>>, String> {
    let mut section = vsf::VsfSection::new("fanout_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fanout_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    let (_, stored) = parse_section(&resp.body)?;
    match stored.get_field("bl").and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => Ok(Some(b.clone())),
        _ => Ok(None),
    }
}

/// The served fan-out document, verbatim: the worker stores the signed `fanout_put` body it verified and echoes it back, so the envelope signature is still on it. `None` if none published yet.
fn fetch_fanout_doc<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
    let mut section = vsf::VsfSection::new("fanout_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fanout_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(Some(resp.body))
}

/// The fan-out blob inside a served document.
fn fanout_blob_of(doc: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let (_, stored) = parse_section(doc)?;
    Ok(match stored.get_field("bl").and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => Some(b.clone()),
        _ => None,
    })
}

/// Fetch the current fan-out in full (revision, kfp, rotator, epoch public bundle, wraps), or None if none published yet. A pre-v3 blob fails the version gate inside `fanout_from_bytes_full` and surfaces as an error the publish path treats as absent (hard flag-day).
pub fn fetch_fanout_full<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<crate::fanout::Fanout>, String> {
    match fetch_fanout_doc(t, handle_proof)? {
        Some(doc) => match fanout_blob_of(&doc)? {
            Some(b) => Ok(Some(crate::fanout::fanout_from_bytes_full(&b)?)),
            None => Ok(None),
        },
        None => Ok(None),
    }
}

/// [`fetch_fanout_full`] as the `(revision, kfp, rotator, wraps)` view.
pub fn fetch_fanout<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
) -> Result<Option<(u64, [u8; 32], [u8; 32], Vec<FanoutWrap>)>, String> {
    Ok(fetch_fanout_full(t, handle_proof)?.map(|f| (f.revision, f.kfp, f.rotator_ed, f.wraps)))
}

/// Fetch the fan-out AND verify its provenance from public data alone — what a verifier that is NOT a member of the wrap set (a stateless host checking a guest's epoch proof) has to rely on.
///
/// The served document is the signed `fanout_put` the worker verified and stored; we re-check that signature, require the envelope's signer to be the blob's `rotator_ed`, and require that rotator to be in `members` (the caller's fold of the chain). Without this the epoch public bundle in the header would have no anchor: anyone who could plant a document in the slot could name their own verifying keys. Returns the parsed fan-out alongside the verified document bytes, which a caller may cache to repeat this check offline.
pub fn fetch_fanout_verified<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], members: &[[u8; 32]]) -> Result<Option<(crate::fanout::Fanout, Vec<u8>)>, String> {
    let Some(doc) = fetch_fanout_doc(t, handle_proof)? else { return Ok(None) };
    let f = verify_fanout_doc(&doc, members)?;
    Ok(Some((f, doc)))
}

/// The provenance check behind [`fetch_fanout_verified`], on document bytes already in hand (a cached copy included).
pub fn verify_fanout_doc(doc: &[u8], members: &[[u8; 32]]) -> Result<crate::fanout::Fanout, String> {
    match vsf::verification::verify_file_signature(doc) {
        Ok(true) => {}
        Ok(false) => return Err("fanout: envelope signature invalid".into()),
        Err(e) => return Err(format!("fanout: envelope unverifiable: {e}")),
    }
    let (header, _) = vsf::file_format::VsfHeader::decode(doc).map_err(|e| format!("fanout: header: {e}"))?;
    let signer: [u8; 32] = match header.signer_pubkey {
        Some(VsfType::ke(b)) if b.len() == 32 => b.as_slice().try_into().unwrap(),
        _ => return Err("fanout: envelope has no signer".into()),
    };
    let blob = fanout_blob_of(doc)?.ok_or("fanout: document carries no blob")?;
    let f = crate::fanout::fanout_from_bytes_full(&blob)?;
    if signer != f.rotator_ed {
        return Err("fanout: envelope signer is not the blob's rotator".into());
    }
    if !members.contains(&f.rotator_ed) {
        return Err("fanout: rotator is not a current fleet member".into());
    }
    Ok(f)
}

/// Open a fan-out for this device and REFUSE a header whose epoch public bundle is not the one the recovered key derives — a member never trusts a header it cannot reproduce.
fn open_checked(f: &crate::fanout::Fanout, handle_proof: &[u8; 32], device_key: &Keypair, identity_seed: &[u8; 32]) -> Result<Option<[u8; 32]>, String> {
    let Some(k) = fanout_open(handle_proof, &f.kfp, &f.wraps, device_key, identity_seed) else { return Ok(None) };
    if crate::pq::epoch_bundle_named(&k, &f.epoch_pub).is_none() {
        return Err("fanout: header epoch bundle does not match the fleet key — tampered header".into());
    }
    Ok(Some(k))
}

/// MINT the fleet key — genesis and SHRINK only (docs/fleet-key.md): fresh key, sealed to every ira in `members`, published at `stored_revision + 1`. A locked/departed device just isn't in `members`. The CALLER owns the atomic shrink duty (preserve-pull the fstate slot under the old key BEFORE calling this, re-seal it under the returned key immediately after).
pub fn mint_fleet_key<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
) -> Result<(u64, [u8; 32]), String> {
    mint_fleet_key_known(t, handle_proof, device_key, members, identity_seed, &[])
}

/// [`mint_fleet_key`] carrying the past: `known` is every fleet key the minter holds, oldest first and ending in the one this mint replaces, so the new fan-out carries them sealed under the new key ([`crate::fanout::past_carry`]). With none named the past is dropped.
pub fn mint_fleet_key_known<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
    known: &[[u8; 32]],
) -> Result<(u64, [u8; 32]), String> {
    // Read the stored revision from the RAW blob: a pre-v2 body is unparseable, but its revision sits at the same offset, and stepping past it is the only way a v2 publish survives the worker's monotonic guard (proposing revision 1 over a live register is refused as stale forever — the flag-day deadlock observed 2026-08-01).
    let before = fetch_fanout_blob(t, handle_proof).unwrap_or(None);
    let current = before.as_deref().and_then(crate::fanout::fanout_blob_epoch).unwrap_or(0);
    let revision = current + 1;
    let key = new_fleet_key();
    let wraps = fanout_seal(handle_proof, &key, members, identity_seed)?;
    let before = before.as_deref().and_then(|b| crate::fanout::fanout_from_bytes_full(b).ok());
    let past = crate::fanout::past_carry(handle_proof, before.as_ref(), known, &key)?;
    post_fanout_past(t, handle_proof, device_key, revision, &key, &wraps, &past)?;
    Ok((revision, key))
}

/// GROW the fan-out: republish wraps for the full `members` set under the SAME key, at revision+1. Never a mint — the fingerprint does not move, so no reader has adoption or re-seal work. Wraps are unlabelled (no recipient pubkeys in the slot), so a grower cannot know which member lacks one; a fresh full re-wrap is always correct and costs one ECDH per member. The publisher must hold the current key (`held_key` is verified against the stored blob's fingerprint — growing a fan-out you can't read is refused, that's a mint's job). Returns the new revision. A `stale` race loser refetches and re-applies.
/// `device_key` signs the publish: pass the device's full signer — a bare Ed25519 keypair is refused `below_floor` by any fleet whose members all declared Falcon (Emma 2026-10-17: every green-confirm grow bounced).
pub fn grow_fleet_wraps<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    held_key: &[u8; 32],
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
) -> Result<u64, String> {
    grow_fleet_wraps_known(t, handle_proof, device_key, held_key, members, identity_seed, &[])
}

/// [`grow_fleet_wraps`] adding to the past: the fan-out being grown keeps the past it carries, and `known` (older fleet keys the grower holds, oldest first) joins it.
pub fn grow_fleet_wraps_known<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    held_key: &[u8; 32],
    members: &[[u8; 32]],
    identity_seed: &[u8; 32],
    known: &[[u8; 32]],
) -> Result<u64, String> {
    let before = match fetch_fanout_full(t, handle_proof)? {
        Some(f) => f,
        None => return Err("fanout: nothing to grow (no fan-out published)".into()),
    };
    if crate::fanout::fleet_key_fingerprint(held_key) != before.kfp {
        return Err("fanout: held key is not the published key — grow refused (mint owns key changes)".into());
    }
    let wraps = fanout_seal(handle_proof, held_key, members, identity_seed)?;
    let past = crate::fanout::past_carry(handle_proof, Some(&before), known, held_key)?;
    post_fanout_past(t, handle_proof, device_key, before.revision + 1, held_key, &wraps, &past)?;
    Ok(before.revision + 1)
}

/// Recover the current fleet key from the always-online fan-out with this device's ira keypair + the identity seed alone (no live sibling, no ceremony). None if this device has no wrap (locked, departed, freshly-bound awaiting its sponsor's grow) or no fan-out exists yet.
pub fn recover_fleet_key<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &Keypair,
    identity_seed: &[u8; 32],
) -> Result<Option<[u8; 32]>, String> {
    // An unreadable (pre-v2) blob means "no key for us yet", NOT a transport failure: reporting it as an error made the establish fallback re-propagate it, so the device logged `fleet key sync failed` and stayed dark instead of establishing.
    match fetch_fanout_full(t, handle_proof) {
        Ok(Some(f)) => open_checked(&f, handle_proof, device_key, identity_seed),
        Ok(None) => Ok(None),
        Err(e) if e.starts_with("fanout:") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Recover the current fleet key, or ESTABLISH revision 1 if NO fan-out exists yet (the genesis founder). Handles the establish race: if another device published first, recover theirs instead.
/// STATE-CARRYING APPS: an establish over an UNREADABLE (pre-v2) blob mints a key that opens none of the fleet's existing sealed state — if your app keeps state in the fstate slot, wrap this with the carry discipline (preserve under a cached key → mint → re-seal, and refuse the mint entirely when sealed state exists that nothing you hold can preserve). Photon's `recover_or_establish_carrying` is the reference.
/// A fan-out that EXISTS but holds no wrap for us is NOT an establish case — that's a freshly-bound device whose wrap arrives with the sponsor's green-confirm GROW, and self-publishing in here would hand it the key before the human confirmed (voiding the two-phase gate: any member may publish, so the gate is only real if the joiner never publishes itself in). Wait: return None and let the next sync recover the grown fan-out.
/// `device_key` is the full signer: opening a wrap needs only its Ed25519 half, but an establish PUBLISHES a fan-out, and that envelope is held to the fleet's floor like any other (it signed with a bare key until 2026-11-08).
pub fn recover_or_establish_fleet_key<T: FgtwTransport>(
    t: &T,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    identity_seed: &[u8; 32],
) -> Result<Option<[u8; 32]>, String> {
    match fetch_fanout_full(t, handle_proof) {
        Ok(Some(f)) => open_checked(&f, handle_proof, device_key.keypair(), identity_seed),
        // A transport failure is NOT an absent fan-out: minting over it replaced a live fleet key, and every device's sealed state went unreadable under the new one (field 2026-12-21: a RustDesk on flaky networks had taken the fan-out to revision 2798, and siblings read fleet state as aead::Error). Only a fan-out that is truly absent, or present but unreadable (pre-v3, a hard flag-day; the `fanout:` errors, as recover_fleet_key reads them), falls through to establish.
        Err(e) if !e.starts_with("fanout:") => Err(e),
        Ok(None) | Err(_) => {
            let members = current_members(t, handle_proof)?;
            if members.is_empty() {
                return Ok(None);
            }
            match mint_fleet_key(t, handle_proof, device_key, &members, identity_seed) {
                Ok((_, k)) => Ok(Some(k)),
                Err(_) => recover_fleet_key(t, handle_proof, device_key.keypair(), identity_seed),
            }
        }
    }
}

// ── The person's identity space at the seed (crate::space) ──

/// Keep the sealed identity space at fgtw.org (`space_put`): the copy a total loss recovers from; day to day the space lives on the fleet (`protocol::space_push`). Member-gated as `fstate_put` is: the envelope is device-signed and the worker takes it only from a current member of the fleet `handle_proof`; the stamp must be newer than the stored one. A worker that has no space slot yet answers `unknown_op`, returned as an error the caller can name.
pub fn push_space<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], device_key: &impl crate::pq::FleetSigner, sealed: &crate::space::Sealed) -> Result<(), String> {
    push_space_prev(t, handle_proof, device_key, sealed, None)
}

/// [`push_space`] naming the stored document it replaces (`prev`, the BLAKE3 of the body [`pull_space_seen`] returned): the worker's compare-and-set then takes it only if the slot still holds that body, else answers `stale` and the caller reads, merges and writes again (2026-11-17, docs/IDENTITY-SPACE.md G2: a device pushed its copy over one it could not open). None for a slot read empty, which the worker's compare-and-set cannot name.
pub fn push_space_prev<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32], device_key: &impl crate::pq::FleetSigner, sealed: &crate::space::Sealed, prev: Option<&[u8; 32]>) -> Result<(), String> {
    let mut section = vsf::VsfSection::new("space_put");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    crate::space::sealed_fields(&mut section, sealed);
    if let Some(p) = prev {
        section.add_field("prev", VsfType::hb(p.to_vec()));
    }
    section.add_field("t", VsfType::e(vsf::types::EtType::e6(crate::now_oscillations())));
    let resp = signed_req(t, device_key, section, "space_put")?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw space_put {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(())
}

/// The sealed identity space fgtw.org keeps for `handle_proof` (`space_get`), or None when it keeps none. Public, as `fstate_get` is: only the fleet's devices can open it. The stored document is the `space_put` the worker verified; its seal is read back from it.
pub fn pull_space<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<crate::space::Sealed>, String> {
    Ok(pull_space_seen(t, handle_proof)?.map(|(s, _)| s))
}

/// [`pull_space`] with the BLAKE3 of the stored document as served (the worker answers it verbatim), the `prev` a later [`push_space_prev`] names.
pub fn pull_space_seen<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<Option<(crate::space::Sealed, [u8; 32])>, String> {
    let mut section = vsf::VsfSection::new("space_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw space_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    let (_, stored) = parse_section(&resp.body)?;
    let seen = *blake3::hash(&resp.body).as_bytes();
    Ok(crate::space::sealed_from(&stored).map(|s| (s, seen)))
}

// ── Fleet state transport ──

/// Publish the fleet-shared state (roster + settings layers): seal it under the fleet key and PUT it to the membership-gated slot. The envelope is device-signed (ke/gm header, every scheme the writer holds at the envelope tier) so FGTW checks the writer against the folded fleet chain — any fleet device may write.
#[cfg(feature = "std")]
pub fn push_fstate<T: FgtwTransport, S: FleetSealer>(
    t: &T,
    s: &S,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    fleet_key: &[u8; 32],
    state: &FleetState,
) -> Result<(), String> {
    push_fstate_cas(t, s, handle_proof, device_key, fleet_key, state, None).map(|_| ())
}

/// [`push_fstate`] as a compare-and-set (2026-11-10, fgtw.org read only when needed): with `prev` (the BLAKE3 of the slot body this device last saw, from its own write or a [`pull_fstate_seen`]) the slot is replaced only if it still holds that body, else the worker answers `stale` and the caller reads, merges and writes again.
/// Returns the BLAKE3 of the body now stored: the next write's `prev`.
#[cfg(feature = "std")]
pub fn push_fstate_cas<T: FgtwTransport, S: FleetSealer>(
    t: &T,
    s: &S,
    handle_proof: &[u8; 32],
    device_key: &impl crate::pq::FleetSigner,
    fleet_key: &[u8; 32],
    state: &FleetState,
    prev: Option<[u8; 32]>,
) -> Result<[u8; 32], String> {
    let sealed = s.seal(&fstate_to_bytes(state), fleet_key)?;
    let mut section = vsf::VsfSection::new("fstate_put");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("bl", VsfType::ge(sealed));
    section.add_field("t", VsfType::e(vsf::types::EtType::e6(crate::now_oscillations())));
    if let Some(p) = prev {
        section.add_field("prev", VsfType::hb(p.to_vec()));
    }
    let unsigned = vsf::VsfBuilder::new()
        .creation_time_oscillations(crate::now_oscillations())
        .signed_only_eggs(VsfType::ke(device_key.keypair().public.to_bytes().to_vec()), &crate::pq::reserve_eggs(crate::pq::envelope_mask(device_key)))
        .add_section_direct(section)
        .build()
        .map_err(|e| format!("fstate_put build: {e}"))?;
    let signed = crate::pq::sign_envelope(unsigned, device_key).map_err(|e| format!("fstate_put sign: {e}"))?;
    let stored = *blake3::hash(&signed).as_bytes();
    let resp = t.post(signed)?;
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fstate_put {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    Ok(stored)
}

/// Fetch + open the fleet-shared state (None if none published yet; an old roster-only blob reads as settings-empty). The GET is unauthenticated — the payload is ciphertext only fleet members can open — so the pull just needs the fleet key.
#[cfg(feature = "std")]
pub fn pull_fstate<T: FgtwTransport, S: FleetSealer>(
    t: &T,
    s: &S,
    handle_proof: &[u8; 32],
    fleet_key: &[u8; 32],
) -> Result<Option<FleetState>, String> {
    pull_fstate_seen(t, s, handle_proof, fleet_key).map(|o| o.map(|(state, _)| state))
}

/// [`pull_fstate`] with the BLAKE3 of the slot body it read: the `prev` for a [`push_fstate_cas`] that may replace exactly what was read.
#[cfg(feature = "std")]
pub fn pull_fstate_seen<T: FgtwTransport, S: FleetSealer>(
    t: &T,
    s: &S,
    handle_proof: &[u8; 32],
    fleet_key: &[u8; 32],
) -> Result<Option<(FleetState, [u8; 32])>, String> {
    let mut section = vsf::VsfSection::new("fstate_get");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    let resp = t.post(unsigned_req(section)?)?;
    if is_error(&resp.body, "not_found") {
        return Ok(None);
    }
    if let Some((reason, detail)) = error_frame(&resp.body) {
        return Err(format!("fgtw fstate_get {reason}: {detail}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("FGTW transport {}", resp.status));
    }
    let (_, stored) = parse_section(&resp.body)?;
    let sealed = match stored.get_field("bl").and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => b.clone(),
        _ => return Ok(None),
    };
    let plaintext = s.open(&sealed, fleet_key)?;
    Ok(Some((fstate_from_bytes(&plaintext)?, *blake3::hash(&resp.body).as_bytes())))
}

// ── The phonebook at the seed (pb_put, pb_devices, pb_get) ──
// The request documents, the answers' verification and the calls over a transport, for every app: moved here from Photon's phonebook client (2026-12-16) so ferros's identity service asks the same way.

/// Why a phonebook call gave nothing.
#[derive(Debug)]
pub enum PbError {
    Network(String),
    NotFound,
    Rejected(String),
    /// The seed returned a record whose own signature does not verify. Treated as absence, never as data: a seed that serves a forged row must not be able to redirect anyone.
    Unverified(String),
}

impl core::fmt::Display for PbError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PbError::Network(s) => write!(f, "network: {}", s),
            PbError::NotFound => write!(f, "no record"),
            PbError::Rejected(s) => write!(f, "rejected: {}", s),
            PbError::Unverified(why) => write!(f, "record failed verification: {}", why),
        }
    }
}

/// Every address one device published, freshest first, as its verified set said.
pub struct DeviceSet {
    pub device: [u8; 32],
    /// The set's own timestamp (Eagle oscillations): every address in it was current then.
    pub published: i64,
    pub addrs: Vec<crate::phonebook::SetAddr>,
}

/// Where one key's service answers, in the order its set was written, as its verified record said.
pub struct ServiceSet {
    /// The set's own timestamp (Eagle oscillations), the slot's guard: a record no later than the one a reader keeps changes nothing.
    pub published: i64,
    pub addrs: Vec<crate::phonebook::ServiceAddr>,
}

/// The `pb_put` request for one signed record and its egg blob, with the address set it points at when it is a set record.
/// The worker verifies the record's eggs and the slot's epoch again before storing; a `stale` answer means a newer one already stands.
pub fn pb_put_doc(rec: &crate::phonebook::Record, eggs: &[u8], set: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut section = vsf::VsfSection::new("pb_put");
    section.add_field("rec", VsfType::v(b'r', rec.0.to_vec()));
    section.add_field("eggs", VsfType::v(b'r', eggs.to_vec()));
    if let Some(set) = set {
        section.add_field("set", VsfType::v(b'r', set.to_vec()));
    }
    unsigned_req(section)
}

/// The `pb_devices` request: an identity's count record, its pointer run and every pointed device's address records, in one answer.
pub fn pb_devices_doc(handle_proof: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut section = vsf::VsfSection::new("pb_devices");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    unsigned_req(section)
}

/// The `pb_get` request for one device's address record.
pub fn pb_get_doc(device_pubkey: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut section = vsf::VsfSection::new("pb_get");
    section.add_field("key", VsfType::v(b'r', crate::phonebook::key_address(device_pubkey).to_vec()));
    unsigned_req(section)
}

/// The `pb_get` request for a service's address set: the service key, its label ([`crate::phonebook::service_label`]) and which one of the label, where the label covers many.
pub fn pb_service_doc(service: &[u8; 32], label: &[u8; 32], of: Option<u64>) -> Result<Vec<u8>, String> {
    let mut section = vsf::VsfSection::new("pb_get");
    section.add_field("key", VsfType::v(b'r', crate::phonebook::key_service(service, label, of).to_vec()));
    unsigned_req(section)
}

/// A phonebook answer as the seed gave it: its bytes, or the refusal its `error` frame or its status names.
pub fn pb_answer(status: u16, body: Vec<u8>) -> Result<Vec<u8>, PbError> {
    if let Some((reason, detail)) = error_frame(&body) {
        return Err(match reason.as_str() {
            "not_found" => PbError::NotFound,
            _ => PbError::Rejected(format!("{reason}: {detail}")),
        });
    }
    if !(200..300).contains(&status) {
        return Err(PbError::Network(format!("transport {status}")));
    }
    Ok(body)
}

fn pb_fp(k: &[u8; 32]) -> String {
    let mut s = String::with_capacity(8);
    for b in &k[..4] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// A signature that "does not verify" is either a blob that no longer PARSES as the `n` egg lists the record expects, or a parse whose signature fails: name which, with the schemes it carries.
fn egg_blob_shape(blob: &[u8], n: usize) -> String {
    match crate::phonebook::eggs_blob_lists(blob, n) {
        None => {
            // WHY the min: the blob is the seed's, of any length, and only its first bytes are shown.
            let head = &blob[..blob.len().min(12)];
            let mut hex = String::with_capacity(head.len() * 2);
            for b in head {
                hex.push_str(&format!("{b:02x}"));
            }
            format!("egg blob does not parse as {} list(s) ({} bytes, starts {})", n, blob.len(), hex)
        }
        Some(lists) => format!("egg blob parses ({} list(s), schemes {:?}) but the signature fails", lists.len(), lists.iter().map(|l| l.iter().map(|e| e.scheme).collect::<Vec<_>>()).collect::<Vec<_>>()),
    }
}

/// WHICH check a registry failed (field 2026-10-21: 268 bare "record failed verification" on one desktop, the error naming no cause). Walks RegistryView::verify's checks in the same order and names the first failure.
fn unverified_reason(view: &crate::phonebook::RegistryView, handle_proof: &[u8; 32]) -> String {
    let rec = |r: &crate::phonebook::Record| format!("index {} epoch {} device {}", r.index(), r.epoch(), pb_fp(&r.device_pubkey()));
    if let Some(c) = &view.count {
        let Some(blob) = view.blob(c) else { return format!("count record's egg blob missing (count {}, {} blob(s) held)", c.count(), view.blobs.len()) };
        if !c.verify_count(blob) {
            return format!("count record's signature does not verify (count {}, epoch {}, witness {}): {}", c.count(), c.epoch(), pb_fp(&c.witness()), egg_blob_shape(blob, 2));
        }
        if !c.verify_departure(blob) {
            return format!("count record's departure consent does not verify (epoch {})", c.epoch());
        }
        if c.handle_proof() != *handle_proof {
            return format!("count record names identity {}", pb_fp(&c.handle_proof()));
        }
        if c.count() as usize != view.pointers.len() {
            return format!("count says {} but {} pointer(s) came back", c.count(), view.pointers.len());
        }
    } else if !view.pointers.is_empty() {
        return format!("{} pointer(s) but no count record", view.pointers.len());
    }
    for (i, p) in view.pointers.iter().enumerate() {
        let Some(blob) = view.blob(p) else { return format!("pointer's egg blob missing ({})", rec(p)) };
        if !p.verify_placement(blob) {
            return format!("pointer's placement signature does not verify ({}, placer {}): {}", rec(p), pb_fp(&p.placer()), egg_blob_shape(blob, 1));
        }
        if p.handle_proof() != *handle_proof {
            return format!("pointer names identity {} ({})", pb_fp(&p.handle_proof()), rec(p));
        }
        if p.index() as usize != i {
            return format!("pointer run is not dense: slot {} holds {}", i, rec(p));
        }
    }
    "no single check failed (verify and this walk disagree)".to_string()
}

/// A `pb_devices` answer, read and verified: the registry view (the count and placements verify, or the whole answer is refused), the address records and the address sets that verify under a pointed device of this identity.
/// The document is verified whole before any field is read; a record that fails its own check is left out, never returned.
pub fn pb_devices_read(bytes: &[u8], handle_proof: &[u8; 32]) -> Result<(crate::phonebook::RegistryView, Vec<crate::phonebook::Record>, Vec<DeviceSet>), PbError> {
    use crate::phonebook::{Record, RecordKind, STRIDE};
    let schema = vsf::schema::SectionSchema::new("pb_devices")
        .field("rec", vsf::schema::TypeConstraint::Any)
        .field("eggs", vsf::schema::TypeConstraint::Any)
        .field("set", vsf::schema::TypeConstraint::Any);
    let section = vsf::schema::SectionBuilder::parse_document(schema, bytes, None).map_err(|_| PbError::NotFound)?;
    let mut view = crate::phonebook::RegistryView::default();
    let mut addresses = Vec::new();
    let mut set_records = Vec::new();
    for field in section.get_fields("eggs") {
        if let Some(VsfType::v(_, b)) = field.values.first() {
            view.add_blob(b.clone());
        }
    }
    // Address sets, filed by content address like the eggs: each set record names its own by pointer.
    let sets: Vec<([u8; 32], Vec<u8>)> = section
        .get_fields("set")
        .into_iter()
        .filter_map(|f| match f.values.first() {
            Some(VsfType::v(_, b)) => Some((crate::phonebook::address_set_ptr(b), b.clone())),
            _ => None,
        })
        .collect();
    for field in section.get_fields("rec") {
        let Some(VsfType::v(_, b)) = field.values.first() else { continue };
        if b.len() != STRIDE {
            continue;
        }
        let mut a = [0u8; STRIDE];
        a.copy_from_slice(b);
        let rec = Record(a);
        match rec.kind() {
            RecordKind::IdentityCount => view.count = Some(rec),
            RecordKind::DevicePointer => view.pointers.push(rec),
            RecordKind::DeviceAddress => addresses.push(rec),
            RecordKind::DeviceAddressSet => set_records.push(rec),
            // A service's set is asked for by its own key and is no part of an identity's registry; a kind this build does not know is a newer writer's.
            RecordKind::ServiceAddressSet | RecordKind::Unknown | RecordKind::Empty => {}
        }
    }
    // The pointer run arrives in read order but storage owes us nothing: sort by index, then let verify() judge density and signatures.
    view.pointers.sort_by_key(|p| p.index());
    if !view.verify(handle_proof) {
        return Err(PbError::Unverified(unverified_reason(&view, handle_proof)));
    }
    let pointed: Vec<[u8; 32]> = view.devices();
    addresses.retain(|a| view.blob(a).is_some_and(|eggs| a.verify_address(eggs)) && a.handle_proof() == *handle_proof && pointed.contains(&a.device_pubkey()));
    // A set counts only as its signature, identity and pointer say: signed by a pointed device under this identity, over exactly the set it points at.
    let device_sets = set_records
        .iter()
        .filter(|s| s.handle_proof() == *handle_proof && pointed.contains(&s.device_pubkey()))
        .filter_map(|s| {
            let set = &sets.iter().find(|(p, _)| *p == s.set_ptr())?.1;
            if !view.blob(s).is_some_and(|eggs| s.verify_address_set(eggs, set)) {
                return None;
            }
            Some(DeviceSet { device: s.device_pubkey(), published: s.epoch(), addrs: crate::phonebook::address_set_entries(set)? })
        })
        .collect();
    Ok((view, addresses, device_sets))
}

/// The raw 256-byte record and its egg blob out of a `pb_rec` answer. Verified read: header and provenance before any field is trusted; the record's own eggs are checked by the caller on top. An answer without a blob yields an empty one, which verifies nothing.
pub fn pb_rec_read(bytes: &[u8]) -> Option<(crate::phonebook::Record, Vec<u8>)> {
    use crate::phonebook::{Record, STRIDE};
    let schema = vsf::schema::SectionSchema::new("pb_rec").field("rec", vsf::schema::TypeConstraint::Any).field("eggs", vsf::schema::TypeConstraint::Any);
    let section = vsf::schema::SectionBuilder::parse_document(schema, bytes, None).ok()?;
    let rec = match section.get_fields("rec").first().and_then(|f| f.values.first()) {
        Some(VsfType::v(_, b)) if b.len() == STRIDE => {
            let mut a = [0u8; STRIDE];
            a.copy_from_slice(b);
            Record(a)
        }
        _ => return None,
    };
    let eggs = match section.get_fields("eggs").first().and_then(|f| f.values.first()) {
        Some(VsfType::v(_, b)) => b.clone(),
        _ => Vec::new(),
    };
    Some((rec, eggs))
}

/// A `pb_get` answer, read and verified: the address record `device_pubkey` signed.
/// The caller may rely on "the holder of this key claims this address", and on nothing about which fleet it belongs to: the handle proof is inside the signature, so the device said it, and the membership chain is what proves it.
pub fn pb_get_read(bytes: &[u8], device_pubkey: &[u8; 32]) -> Result<crate::phonebook::Record, PbError> {
    let (rec, eggs) = pb_rec_read(bytes).ok_or(PbError::NotFound)?;
    // Verify before returning: a record that fails is absence, not data.
    if !rec.verify_address(&eggs) {
        return Err(PbError::Unverified(format!("address record's signature does not verify (device {}, epoch {}): {}", pb_fp(&rec.device_pubkey()), rec.epoch(), egg_blob_shape(&eggs, 1))));
    }
    // The record must be the one asked for: without this a seed could answer any query with any valid record and redirect the asker to a device it never asked about.
    if rec.key() != Some(crate::phonebook::key_address(device_pubkey)) {
        return Err(PbError::Unverified("the seed answered with a different record than the one asked for".to_string()));
    }
    Ok(rec)
}

/// The three parts of a service's `pb_rec` answer as they came, nothing verified: the record, its egg blob and its set. `None` when the document does not read or holds no record.
/// For a caller that keeps the parts ([`crate::service`]); everyone else reads thru [`pb_service_read`].
pub fn pb_service_parts(bytes: &[u8]) -> Option<(crate::phonebook::Record, Vec<u8>, Vec<u8>)> {
    use crate::phonebook::{Record, STRIDE};
    let schema = vsf::schema::SectionSchema::new("pb_rec").field("rec", vsf::schema::TypeConstraint::Any).field("eggs", vsf::schema::TypeConstraint::Any).field("set", vsf::schema::TypeConstraint::Any);
    let section = vsf::schema::SectionBuilder::parse_document(schema, bytes, None).ok()?;
    let blob = |name: &str| match section.get_fields(name).first().and_then(|f| f.values.first()) {
        Some(VsfType::v(_, b)) => b.clone(),
        _ => Vec::new(),
    };
    let raw = blob("rec");
    if raw.len() != STRIDE {
        return None;
    }
    let mut a = [0u8; STRIDE];
    a.copy_from_slice(&raw);
    Some((Record(a), blob("eggs"), blob("set")))
}

/// A `pb_get` answer for a service, read and verified: the set the service key signed for this label.
/// `policy` is the caller's hold on the key: a reader that ships the key's bundle answers it with the bundle and [`crate::phonebook::SERVICE_EGGS`], so all three eggs are checked; anchor-only checks the Ed25519 egg alone.
/// The same check serves a record a peer handed over: nothing here trusts who answered.
pub fn pb_service_read(bytes: &[u8], service: &[u8; 32], label: &[u8; 32], of: Option<u64>, policy: &crate::phonebook::EggPolicy<'_>) -> Result<ServiceSet, PbError> {
    let (rec, eggs, set) = pb_service_parts(bytes).ok_or(PbError::NotFound)?;
    // Verify before returning: a record that fails is absence, not data.
    if !rec.verify_service_set_with(&eggs, &set, policy) {
        return Err(PbError::Unverified(format!("service record does not verify (key {}, epoch {}): {}", pb_fp(&rec.service_key()), rec.epoch(), egg_blob_shape(&eggs, 1))));
    }
    // The record must be the one asked for: a valid record of another key, label or number must not answer for this one.
    if rec.key() != Some(crate::phonebook::key_service(service, label, of)) {
        return Err(PbError::Unverified("the answer is a different record than the one asked for".to_string()));
    }
    let addrs = crate::phonebook::service_set_entries(&set).ok_or_else(|| PbError::Unverified("service set does not read".to_string()))?;
    Ok(ServiceSet { published: rec.epoch(), addrs })
}

fn pb_call<T: FgtwTransport>(t: &T, doc: Result<Vec<u8>, String>) -> Result<Vec<u8>, PbError> {
    let resp = t.post(doc.map_err(|e| PbError::Network(format!("build: {e}")))?).map_err(|e| PbError::Network(format!("post: {e}")))?;
    pb_answer(resp.status, resp.body)
}

/// Publish one signed record ([`pb_put_doc`]) over `t`.
pub fn pb_put<T: FgtwTransport>(t: &T, rec: &crate::phonebook::Record, eggs: &[u8], set: Option<&[u8]>) -> Result<(), PbError> {
    pb_call(t, pb_put_doc(rec, eggs, set)).map(|_| ())
}

/// An identity's verified registry and addresses ([`pb_devices_read`]) over `t`.
pub fn pb_devices<T: FgtwTransport>(t: &T, handle_proof: &[u8; 32]) -> Result<(crate::phonebook::RegistryView, Vec<crate::phonebook::Record>, Vec<DeviceSet>), PbError> {
    pb_devices_read(&pb_call(t, pb_devices_doc(handle_proof))?, handle_proof)
}

/// A service's record, eggs and set as the seed holds them ([`pb_service_parts`]) over `t`, nothing verified.
pub fn pb_service_fetch<T: FgtwTransport>(t: &T, service: &[u8; 32], label: &[u8; 32], of: Option<u64>) -> Result<(crate::phonebook::Record, Vec<u8>, Vec<u8>), PbError> {
    pb_service_parts(&pb_call(t, pb_service_doc(service, label, of))?).ok_or(PbError::NotFound)
}

/// One service's verified address set ([`pb_service_read`]) over `t`.
pub fn pb_service<T: FgtwTransport>(t: &T, service: &[u8; 32], label: &[u8; 32], of: Option<u64>, policy: &crate::phonebook::EggPolicy<'_>) -> Result<ServiceSet, PbError> {
    pb_service_read(&pb_call(t, pb_service_doc(service, label, of))?, service, label, of, policy)
}

/// One device's verified address record ([`pb_get_read`]) over `t`.
pub fn pb_get<T: FgtwTransport>(t: &T, device_pubkey: &[u8; 32]) -> Result<crate::phonebook::Record, PbError> {
    pb_get_read(&pb_call(t, pb_get_doc(device_pubkey))?, device_pubkey)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A service's answer reads back as the set its key signed, in the written order; an answer for another label, an edited set, or a record short of the reader's three eggs is absence.
    #[test]
    fn a_service_answer_is_read_only_for_what_was_asked() {
        use crate::phonebook::{service_label, EggPolicy, Record, ServiceAddr, ServiceAt, ServiceWay, SERVICE_EGGS};
        use crate::pq::FleetSigner;
        let svc = crate::pq::SigningBundle::derive(b"a service key for the client");
        let full = svc.public();
        let key = full.ed25519();
        let label = service_label("satellite images");
        let entries = vec![
            ServiceAddr { at: ServiceAt::Name { host: "images.example.org".into(), port: 443 }, way: ServiceWay::Https as u64, path: None },
            ServiceAddr { at: ServiceAt::Number(core::net::SocketAddr::new(core::net::IpAddr::V4(core::net::Ipv4Addr::new(203, 0, 113, 5)), 80)), way: ServiceWay::Http as u64, path: None },
        ];
        let (rec, eggs, set) = Record::sign_service_address_set(&key, &label, None, &entries, 31, |m| svc.eggs(m, SERVICE_EGGS));
        let answer = |rec: &Record, eggs: &[u8], set: &[u8]| {
            vsf::VsfBuilder::new()
                .creation_time_oscillations(40)
                .provenance_only()
                .add_section("pb_rec", vec![("rec".to_string(), VsfType::v(b'r', rec.0.to_vec())), ("eggs".to_string(), VsfType::v(b'r', eggs.to_vec())), ("set".to_string(), VsfType::v(b'r', set.to_vec()))])
                .build()
                .unwrap()
        };
        let for_signer = |who: &[u8; 32]| (who == &key).then(|| (full.clone(), SERVICE_EGGS));
        let three = EggPolicy { for_signer: &for_signer };
        let got = pb_service_read(&answer(&rec, &eggs, &set), &key, &label, None, &three).expect("the signed set reads");
        assert_eq!((got.published, got.addrs), (31, entries.clone()));
        assert!(matches!(pb_service_read(&answer(&rec, &eggs, &set), &key, &service_label("the gateway"), None, &three), Err(PbError::Unverified(_))), "another label was asked for");
        assert!(matches!(pb_service_read(&answer(&rec, &eggs, &set), &key, &label, Some(0), &three), Err(PbError::Unverified(_))), "another number was asked for");
        let other = crate::phonebook::service_set_blob(&entries[..1], 31);
        assert!(matches!(pb_service_read(&answer(&rec, &eggs, &other), &key, &label, None, &three), Err(PbError::Unverified(_))), "a substituted set");
        let (short, short_eggs, short_set) = Record::sign_service_address_set(&key, &label, None, &entries, 32, |m| svc.keypair().eggs(m, SERVICE_EGGS));
        assert!(matches!(pb_service_read(&answer(&short, &short_eggs, &short_set), &key, &label, None, &three), Err(PbError::Unverified(_))), "one egg where the reader holds the key to three");
        assert!(pb_service_read(&answer(&short, &short_eggs, &short_set), &key, &label, None, &EggPolicy::anchor_only()).is_ok(), "which an anchor-only reader would have taken");
    }

    /// A handle the held-chain test uses for a claimed chain, and the chain itself: fixed, so the one generation source below can name its genesis.
    pub(crate) const CLAIMED_HELD: [u8; 32] = [0xc4; 32];
    pub(crate) fn claimed_held_chain() -> MembershipBlob {
        MembershipBlob::genesis(&Keypair::from_seed(&[9u8; 32]), CLAIMED_HELD, &[0x22; 32], 200)
    }

    /// The one generation source every test registers: the registration is the process's, so tests running side by side must all register the same function.
    pub(crate) fn generation_source(hp: &[u8; 32]) -> Option<[u8; 32]> {
        if *hp == [0xc1; 32] {
            Some([0xc3; 32])
        } else if *hp == CLAIMED_HELD {
            claimed_held_chain().genesis_hash()
        } else {
            None
        }
    }

    /// An honest op never precedes the tip: a chain whose tip sits ahead of this clock is stamped at the tip, and one behind it is stamped now.
    #[test]
    fn stamp_after_never_precedes_the_tip() {
        let a = Keypair::from_seed(&[1u8; 32]);
        let far = crate::fleet::OP_TIME_MAX_OSC - 1;
        let ahead = MembershipBlob::genesis(&a, [0xab; 32], &[0xcd; 32], far);
        assert_eq!(stamp_after(&ahead), far);
        let behind = MembershipBlob::genesis(&a, [0xab; 32], &[0xcd; 32], 100);
        let now = crate::now_oscillations();
        assert!(stamp_after(&behind) >= now, "a tip in the past stamps now");
        assert!(stamp_after(&MembershipBlob::default()) >= now, "no tip stamps now");
    }

    /// The adopting read lands a first fold and an extension, and refuses a lagging prefix and a fork, whatever the tips say.
    #[test]
    fn adopting_read_is_gated_by_extension_not_tip() {
        struct Serve(std::cell::RefCell<Vec<u8>>);
        impl FgtwTransport for Serve {
            fn post(&self, _body: Vec<u8>) -> Result<FgtwResponse, String> {
                Ok(FgtwResponse { status: 200, body: self.0.borrow().clone() })
            }
        }
        use crate::pq::FleetSigner;
        let a = Keypair::from_seed(&[1u8; 32]);
        let b = Keypair::from_seed(&[2u8; 32]);
        let hp = [0xab; 32];
        let base = MembershipBlob::genesis(&a, hp, &[0xcd; 32], 100);
        // A far-future tip, then an honest op with a smaller stamp.
        let mut poisoned = base.clone();
        poisoned.checkpoint(&a, crate::fleet::OP_TIME_MAX_OSC - 1, 1, [0x11; 32], 1);
        let mut healed = poisoned.clone();
        let t = 190;
        let consent = b.eggs(&crate::fleet::bindreq_signing_bytes(&hp, &b.public.to_bytes(), t), crate::fleet::scheme::MASK_BASE);
        healed.add(&a, b.public.to_bytes(), 200, t, consent);
        let serve = Serve(std::cell::RefCell::new(poisoned.to_vsf_bytes().unwrap()));

        let first = current_fleet_adopting(&serve, &hp, None).unwrap().unwrap();
        assert_eq!(first.verdict, Adoption::First);
        assert_eq!(first.tip, crate::fleet::OP_TIME_MAX_OSC - 1);

        *serve.0.borrow_mut() = healed.to_vsf_bytes().unwrap();
        let next = current_fleet_adopting(&serve, &hp, Some(&first.chain)).unwrap().unwrap();
        assert_eq!(next.verdict, Adoption::Extended);
        assert!(next.verdict.lands());
        assert!(next.tip < first.tip, "the tip went backwards and the read still lands");
        assert_eq!(next.members, vec![a.public.to_bytes(), b.public.to_bytes()]);

        *serve.0.borrow_mut() = poisoned.to_vsf_bytes().unwrap();
        let lag = current_fleet_adopting(&serve, &hp, Some(&next.chain)).unwrap().unwrap();
        assert_eq!(lag.verdict, Adoption::Stale);
        assert!(!lag.verdict.lands());

        let mut fork = base.clone();
        fork.checkpoint(&a, 300, 1, [0x22; 32], 1);
        *serve.0.borrow_mut() = fork.to_vsf_bytes().unwrap();
        let forked = current_fleet_adopting(&serve, &hp, Some(&next.chain)).unwrap().unwrap();
        assert_eq!(forked.verdict, Adoption::Fork);
        assert!(!forked.verdict.lands());
    }

    /// A handle set to a claimed chain's genesis names it in every request for that handle, signed or not, and in no request for another handle; a claim's own listing never does, since claims are filed under the handle itself.
    #[test]
    fn a_handle_on_a_claimed_chain_names_its_genesis() {
        struct Capture(std::cell::RefCell<Vec<Vec<u8>>>);
        impl FgtwTransport for Capture {
            fn post(&self, body: Vec<u8>) -> Result<FgtwResponse, String> {
                self.0.borrow_mut().push(body);
                Ok(FgtwResponse { status: 500, body: Vec::new() })
            }
        }
        let gen_of = |body: &[u8]| parse_section(body).ok().and_then(|(_, s)| take32(s.get_field("gen").and_then(|f| f.values.first())));
        // Handles no other test uses: the source is the process's, one function for every test that needs it, so tests running side by side register the same thing.
        let (claimed, plain, genesis) = ([0xc1; 32], [0xc2; 32], [0xc3; 32]);
        let t = Capture(std::cell::RefCell::new(Vec::new()));
        let device = Keypair::from_seed(&[4u8; 32]);
        set_generation_source(generation_source);
        let _ = fetch(&t, &claimed);
        let _ = fetch(&t, &plain);
        let _ = bindreq_withdraw(&t, &device, &claimed);
        let _ = mint_claims(&t, &claimed);
        let sent = t.0.borrow();
        assert_eq!(sent.iter().map(|b| gen_of(b)).collect::<Vec<_>>(), vec![Some(genesis), None, Some(genesis), None]);
    }

    /// Field 2026-12-21: a transport failure fetching the fan-out was read as "no fan-out", and the device minted a new fleet key over a live one — 2798 revisions, siblings' sealed state unreadable. A failed fetch must come back as the error it is, with nothing posted.
    #[test]
    fn a_failed_fanout_fetch_never_mints() {
        struct Down(std::cell::Cell<usize>);
        impl FgtwTransport for Down {
            fn post(&self, _body: Vec<u8>) -> Result<FgtwResponse, String> {
                self.0.set(self.0.get() + 1);
                Err("reach FGTW: error sending request".into())
            }
        }
        let t = Down(std::cell::Cell::new(0));
        let device = crate::keys::derive_device_keypair(&[3u8; 16]);
        let r = recover_or_establish_fleet_key(&t, &[5u8; 32], &device, &[6u8; 32]);
        assert!(r.is_err(), "a network failure is reported, not turned into a key");
        assert_eq!(t.0.get(), 1, "only the fetch was attempted: no member read, no mint posted");
    }

    /// Emma, 2026-10-17: the green confirm's grow was signed Ed25519-only and the worker refused it below the floor of a fleet whose members all declared Falcon. A fan-out publish by a full-bundle device must carry the envelope tier the worker demands.
    #[test]
    fn a_fanout_publish_by_a_full_bundle_device_clears_the_envelope_floor() {
        struct Capture(std::cell::RefCell<Vec<u8>>);
        impl FgtwTransport for Capture {
            fn post(&self, body: Vec<u8>) -> Result<FgtwResponse, String> {
                *self.0.borrow_mut() = body;
                Ok(FgtwResponse { status: 500, body: Vec::new() })
            }
        }
        let t = Capture(std::cell::RefCell::new(Vec::new()));
        let device = crate::pq::SigningBundle::derive(b"a member with every scheme");
        let me = device.public().ed25519();
        let _ = mint_fleet_key(&t, &[5u8; 32], &device, &[me], &[6u8; 32]);
        let body = t.0.borrow().clone();
        let required = crate::pq::ENVELOPE_TIER;
        assert!(crate::pq::verify_envelope(&body, &device.public(), required).is_ok(), "the publish must carry every envelope-tier egg the worker requires");
    }

    /// Emma, 2026-10-17: a device holding every scheme posted a ~10 KB request into a 4096-byte cap and could never join. Build the real body a full-bundle joiner sends and hold it under the worker's cap.
    #[test]
    fn a_full_bundle_bindreq_fits_the_worker_cap() {
        struct Capture(std::cell::RefCell<Vec<u8>>);
        impl FgtwTransport for Capture {
            fn post(&self, body: Vec<u8>) -> Result<FgtwResponse, String> {
                *self.0.borrow_mut() = body;
                Ok(FgtwResponse { status: 500, body: Vec::new() })
            }
        }
        let t = Capture(std::cell::RefCell::new(Vec::new()));
        let device = crate::pq::SigningBundle::derive(b"a joiner with every scheme");
        assert_eq!(device.public().mask(), crate::fleet::scheme::MASK_ALL);
        let _ = bindreq_put(&t, &device, &[7u8; 32], &[9u8; 32], &[0u8; 32]);
        let n = t.0.borrow().len();
        assert!(n > 4096, "a full bundle outgrew the old cap ({n} bytes) — the case this guards");
        assert!(n <= crate::fleet::BINDREQ_MAX_BYTES, "a full-bundle bindreq is {n} bytes, over the worker cap");
    }

    /// Near-form sections are anonymous on the wire (name only in the header TOC) — error_frame must still recognize them. This was broken from the v9 near-form change until 2026-07-06: section.name came back empty, every error frame went unrecognized, and callers parsed error frames as data (the "chain unverifiable: Empty" class).
    #[test]
    fn error_frame_recognizes_anonymous_near_form() {
        let body = vsf::VsfBuilder::new()
            .add_section(
                "error",
                vec![
                    ("reason".to_string(), VsfType::a(vsf::Ascii::lit("not_found"))),
                    ("detail".to_string(), VsfType::a(vsf::Ascii::lit("no fleet"))),
                ],
            )
            .build()
            .unwrap();
        let (reason, detail) = error_frame(&body).expect("frame must be recognized");
        assert_eq!(reason, "not_found");
        assert_eq!(detail, "no fleet");
        assert!(is_error(&body, "not_found"));
        assert!(!is_error(&body, "stale"));
        // Non-error frames must NOT read as errors.
        let data = vsf::VsfBuilder::new()
            .add_section("fleet", vec![("x".to_string(), VsfType::u(1, false))])
            .build()
            .unwrap();
        assert!(error_frame(&data).is_none());
    }
}
