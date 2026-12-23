//! The fleet's frames between devices — the generic half of photon's `protocol.rs` (MIGRATION.md step 5, the fleet and pairing slice, 2026-10-31): the LAN beacon, the binding request and its `bind_req` envelope, the departure request, and the membership chain and fan-out handed device to device (`fleet_req`, `fleet_resp`, `fanout_resp`).
//! One codec for every client — photon, ferros, any app on the fleet — so the bytes a joiner sends and a sponsor reads are the same code on both ends, not copies pinned against each other.
//! The messaging frames (chat, CLUTCH, PT, waves) stay in photon: that split rides the messaging rework.
//!
//! Every builder takes the signer and the time: a host passes its clock, a bare-metal client its own (no OS clock here).
//! Envelopes are device-signed VSF documents: the header reserves one egg per scheme at the envelope tier (`pq::envelope_mask`), `pq::sign_envelope` fills them over the file hash, and the reader verifies the anchor egg (`vsf::verification::read_verified`) before reading a field.
//! The wire format is the one photon shipped; moving it here changed no byte.

use crate::fleet::{scheme, BindRequest};
use crate::pq::{eggs_from_bytes, eggs_to_bytes, FleetSigner, KeyBundle};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use vsf::file_format::{VsfHeader, VsfSection};
use vsf::{VsfBuilder, VsfType};

/// The frame port and the beacon port the apps listen on.
pub const PORT: u16 = 4383;
pub const BEACON_PORT: u16 = 4384;
/// The LAN beacon groups: IPv4 multicast 239.104.199.144 and IPv6 ff02::68c7:9014.
pub const BEACON_V4: [u8; 4] = [239, 104, 199, 144];
pub const BEACON_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0xc7, 0x90, 0x14];

// ── The LAN beacon ──

/// The LAN discovery beacon (`pt_disc`): the handle proof as the header's provenance (no registry lookup needed to know whose fleet is beaconing), the frame port, and the device key (so a receiver can tell which fleet device it is, and drop its own looped-back beacon). Unsigned, provenance only: a one-shot broadcast.
pub fn beacon(handle_proof: [u8; 32], port: u16, device_pubkey: [u8; 32], time: i64) -> Vec<u8> {
    VsfBuilder::new()
        .creation_time_oscillations(time)
        .provenance_hash(handle_proof)
        .provenance_only()
        .add_section("pt_disc", vec![("port".to_string(), VsfType::u(port as usize, false)), ("ke".to_string(), VsfType::ke(device_pubkey.to_vec()))])
        .build()
        .unwrap_or_default()
}

/// A beacon's (handle proof, frame port, device key); None for anything that is not one. The device key is None on beacons from builds that predate it.
/// The section is resolved through the header's table of contents (`primary_section`), never a bare section parse: the name lives in the TOC, and a body parse reads an empty name — the 2026-08-11 trap that rejected every beacon fleet-wide.
/// The port is read width-agnostic: a writer may auto-size, and a port under 256 legitimately encodes narrow.
pub fn parse_beacon(bytes: &[u8]) -> Option<([u8; 32], u16, Option<[u8; 32]>)> {
    let (header, end) = VsfHeader::decode(bytes).ok()?;
    let hp: [u8; 32] = match &header.provenance_hash {
        VsfType::hp(b) if b.len() == 32 => b.as_slice().try_into().ok()?,
        _ => return None,
    };
    let section = header.primary_section(bytes, end).ok()?;
    if section.name != "pt_disc" {
        return None;
    }
    let port = section.get_field("port").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok())?;
    let ke = section.get_field("ke").and_then(|f| f.values.first()).and_then(|v| match v {
        VsfType::ke(b) if b.len() == 32 => b.as_slice().try_into().ok(),
        _ => None,
    });
    Some((hp, port, ke))
}

// ── Envelopes ──

/// The device-signed envelope pair, kept in `pq` so a build without `fanout` shares it; named here too, where every client has always found it.
pub use crate::pq::{open_frame, signed_frame};

/// `open_frame` for one expected section name.
fn open_named(bytes: &[u8], name: &str) -> Result<(VsfSection, [u8; 32]), String> {
    let (section, signer) = open_frame(bytes).map_err(|e| alloc::format!("{name}: {e}"))?;
    if section.name != name {
        return Err(alloc::format!("Expected '{name}' section, got '{}'", section.name));
    }
    Ok((section, signer))
}

/// A 32-byte handle proof field: `hP`, the fgtw sections' type for it (`hp` and `hb` accepted too).
pub fn field_handle_proof(section: &VsfSection, name: &str) -> Option<[u8; 32]> {
    section.get_field(name).and_then(|f| f.values.first()).and_then(|v| match v {
        VsfType::hP(b) | VsfType::hp(b) | VsfType::hb(b) if b.len() == 32 => b.as_slice().try_into().ok(),
        _ => None,
    })
}

/// A byte-string field (`ge`), as the envelopes carry chains, blobs and egg lists.
pub fn field_ge(section: &VsfSection, name: &str) -> Option<Vec<u8>> {
    section.get_field(name).and_then(|f| f.values.first()).and_then(|v| match v {
        VsfType::ge(b) => Some(b.clone()),
        _ => None,
    })
}

// ── Joining: the binding request ──

/// This device's binding request for fleet `handle_proof`, stamped `t`: "I consent to join", signed by the device with one egg per scheme it holds (its bundle rides along), co-signed by `Ed25519(identity_seed)` (the registry's handle-knowledge gate). `nfc_secret` is the tap's secret S when the device serves one: the request then commits to it (`pair::nfc_secret_hash` over this device and `t`); all zero = no tap offered.
/// Built once and sent two ways with the same stamp — to the seed's registry and as a `bind_req` frame to sponsors heard on the LAN — so `t` is the Add's `consent_t` and the BLE beacon's stamp alike.
pub fn bind_request(signer: &(impl FleetSigner + ?Sized), identity_seed: &[u8; 32], handle_proof: &[u8; 32], t: i64, nfc_secret: &[u8; 32]) -> BindRequest {
    bind_request_plated(signer, identity_seed, handle_proof, t, nfc_secret, None, crate::fleet::plate::UNSTATED)
}

/// [`bind_request`] with the joiner's plate (see `fleet::FleetOp::plate`): both signatures then cover the plate (`fleet::bindreq_signing_bytes_plated`), so the sponsor puts it on the Add as the joiner's own word.
pub fn bind_request_plated(signer: &(impl FleetSigner + ?Sized), identity_seed: &[u8; 32], handle_proof: &[u8; 32], t: i64, nfc_secret: &[u8; 32], plate: Option<[u8; 32]>, plate_kind: u8) -> BindRequest {
    use ed25519_dalek::Signer;
    let me = signer.keypair().public.to_bytes();
    let nfc_hash = if *nfc_secret == [0u8; 32] { [0u8; 32] } else { crate::pair::nfc_secret_hash(nfc_secret, &me, t) };
    let msg = crate::fleet::bindreq_signing_bytes_plated(handle_proof, &me, t, plate.as_ref(), plate_kind);
    let bundle = signer.bundle();
    let mask = bundle.as_ref().map(|b| b.mask()).unwrap_or(scheme::MASK_BASE);
    let identity_key = ed25519_dalek::SigningKey::from_bytes(identity_seed);
    BindRequest { device_pubkey: me, t, device_sig: signer.eggs(&msg, mask), bundle, identity_sig: identity_key.sign(&msg).to_bytes().to_vec(), plate, plate_kind, nfc_hash }
}

/// The `bind_req` frame: the request's fields (hp, dk, t, ds consent eggs, is identity co-sign, kb bundle, nh NFC commitment) for fleet `hp`, in an envelope signed by the request's own device. A sponsor verifies the request exactly as a registry row (`BindRequest::verify` + freshness).
pub fn bind_req(req: &BindRequest, handle_proof: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("bind_req");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("dk", VsfType::ke(req.device_pubkey.to_vec()));
    section.add_field("t", VsfType::e(vsf::types::EtType::e6(req.t)));
    section.add_field("ds", VsfType::ge(eggs_to_bytes(&req.device_sig)));
    section.add_field("is", VsfType::ge(req.identity_sig.clone()));
    if let Some(b) = &req.bundle {
        section.add_field("kb", VsfType::ge(b.to_bytes()));
    }
    // By its type marker: a ferros anchor is a key, a plate a hash (fleet::Anchor).
    if let Some(p) = &req.plate {
        section.add_field("pl", if req.plate_kind == crate::fleet::plate::FERROS { VsfType::ke(p.to_vec()) } else { VsfType::hb(p.to_vec()) });
    }
    if req.plate_kind != crate::fleet::plate::UNSTATED {
        section.add_field("pk", VsfType::u(req.plate_kind as usize, false));
    }
    section.add_field("nh", VsfType::hb(req.nfc_hash.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `bind_req`: (handle proof, the request, the sending device). The envelope signer must be the request's device; the request's own signatures are the receiver's to check (`BindRequest::verify` needs the identity key). A request without `nh` reads as no tap offered.
pub fn parse_bind_req(bytes: &[u8]) -> Result<([u8; 32], BindRequest, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "bind_req")?;
    let hp = field_handle_proof(&section, "hp").ok_or("bind_req missing hp")?;
    let first = |name: &str| section.get_field(name).and_then(|f| f.values.first());
    let device_pubkey: [u8; 32] = match first("dk") {
        Some(VsfType::ke(b)) if b.len() == 32 => b.as_slice().try_into().map_err(|_| "bind_req dk")?,
        _ => return Err("bind_req missing dk".into()),
    };
    if device_pubkey != sender {
        return Err("bind_req envelope signer is not the request's device".into());
    }
    let t = section.eagle("t").ok_or("bind_req missing t")?;
    let device_sig = match first("ds") {
        Some(VsfType::ge(b)) => eggs_from_bytes(b)?,
        _ => return Err("bind_req missing ds".into()),
    };
    let identity_sig = field_ge(&section, "is").ok_or("bind_req missing is")?;
    let bundle = match first("kb") {
        Some(VsfType::ge(b)) => Some(KeyBundle::from_bytes(b)?),
        _ => None,
    };
    let nfc_hash: [u8; 32] = match first("nh") {
        Some(VsfType::hb(h)) if h.len() == 32 => h.as_slice().try_into().map_err(|_| "bind_req nh")?,
        _ => [0u8; 32],
    };
    let plate_kind = match first("pk") {
        Some(v) => {
            use vsf::schema::FromVsfType;
            u8::from_vsf_type(v).map_err(|_| "bind_req pk")?
        }
        None => crate::fleet::plate::UNSTATED,
    };
    // A plate is a hash, a ferros anchor a key, and each only under its own kind: the marker and the kind must agree.
    let plate: Option<[u8; 32]> = match first("pl") {
        Some(VsfType::hb(p)) if p.len() == 32 && plate_kind != crate::fleet::plate::FERROS => Some(p.as_slice().try_into().map_err(|_| "bind_req pl")?),
        Some(VsfType::ke(p)) if p.len() == 32 && plate_kind == crate::fleet::plate::FERROS => Some(p.as_slice().try_into().map_err(|_| "bind_req pl")?),
        Some(_) => return Err("bind_req: the anchor's type and its kind do not agree".into()),
        None => None,
    };
    Ok((hp, BindRequest { device_pubkey, t, device_sig, bundle, identity_sig, plate, plate_kind, nfc_hash }, sender))
}

// ── Leaving: the departure request ──

/// A departure's intent: the leaving device going to a new owner (the approver countersigns and releases the brand) or to the desk (brand kept, the retired row is inventory). Absent on the wire from pre-intent builds, which the approver treats as desk.
pub const DEPART_NEW_OWNER: u8 = 1;
pub const DEPART_DESK: u8 = 2;

/// The departure request's fields, in wire order (the order the signature covers).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DepartReq {
    /// The consent stamp the leaver's signature covers.
    pub t: i64,
    /// The leaver's signature over `fleet::departreq_signing_bytes(hp, device, t)`.
    pub consent_sig: Vec<u8>,
    /// `DEPART_NEW_OWNER`, `DEPART_DESK`, or 0 for a pre-intent build (none on the wire).
    pub intent: u8,
    /// This request's salt: 32 fresh random bytes the leaving device chooses for each request, inside the envelope its key signs, so the request is named by it (owner, 2026-11-10: "upon deny another request will have to use a new salt"). A denied salt is refused for good; asking again is a new request with a new salt.
    pub salt: [u8; 32],
}

/// The `depart_req` frame: the LEAVING device's request to its fleet's devices (bilateral removal, the mirror of the add ceremony): fields t, cs, it, sl, signed by the leaving device. Each fleet device that receives it asks the person, Approve or Deny (no words since 2026-11-10: the request is a member's signature, checked against the chain). Approve countersigns and publishes the consented Remove; Deny sends a `depart_deny`.
pub fn depart_req(req: &DepartReq, signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("depart_req");
    section.add_field("t", VsfType::e(vsf::types::EtType::e6(req.t)));
    section.add_field("cs", VsfType::ge(req.consent_sig.clone()));
    if req.intent != 0 {
        section.add_field("it", VsfType::u(req.intent as usize, false));
    }
    section.add_field("sl", VsfType::hb(req.salt.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `depart_req`: (the request, the leaving device = the envelope's signer). A missing intent reads 0. A request without a salt (a build from before 2026-11-10, which carried approval words) is refused: there is no reader for that form.
pub fn parse_depart_req(bytes: &[u8]) -> Result<(DepartReq, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "depart_req")?;
    let t = section.eagle("t").ok_or("depart_req missing t")?;
    let consent_sig = field_ge(&section, "cs").ok_or("depart_req missing cs")?;
    let intent = section.get_field("it").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).and_then(|n| u8::try_from(n).ok()).unwrap_or(0);
    let salt = section.get_field("sl").and_then(|f| f.values.first()).and_then(|v| match v {
        VsfType::hb(b) if b.len() == 32 => b.as_slice().try_into().ok(),
        _ => None,
    }).ok_or("depart_req missing its salt (a build from before 2026-11-10)")?;
    Ok((DepartReq { t, consent_sig, intent, salt }, sender))
}

/// The `depart_deny` frame: a fleet device's person said Deny to a departure request (owner, 2026-11-10). Fields hp (the fleet), lv (the leaving device), sl (the request's salt), t (its consent stamp), signed by the device that denied. Every fleet device that hears it clears that request and refuses its salt and its consent stamp from then on; the leaving device hears it, says so, and a new request takes a new salt.
pub fn depart_deny(handle_proof: &[u8; 32], leaver: &[u8; 32], salt: &[u8; 32], consent_t: i64, signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("depart_deny");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("lv", VsfType::ke(leaver.to_vec()));
    section.add_field("sl", VsfType::hb(salt.to_vec()));
    section.add_field("t", VsfType::e(vsf::types::EtType::e6(consent_t)));
    signed_frame(section, signer, time)
}

/// Read a `depart_deny`: (the fleet, the leaving device, the request's salt, its consent stamp, the device that denied). The caller checks the denier is a current member of that fleet.
pub fn parse_depart_deny(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32], i64, [u8; 32]), String> {
    let (section, denier) = open_named(bytes, "depart_deny")?;
    let hp = field_handle_proof(&section, "hp").ok_or("depart_deny missing hp")?;
    let b32 = |name: &str| -> Option<[u8; 32]> {
        section.get_field(name).and_then(|f| f.values.first()).and_then(|v| match v {
            VsfType::ke(b) | VsfType::hb(b) if b.len() == 32 => b.as_slice().try_into().ok(),
            _ => None,
        })
    };
    let leaver = b32("lv").ok_or("depart_deny missing lv")?;
    let salt = b32("sl").ok_or("depart_deny missing sl")?;
    let t = section.eagle("t").ok_or("depart_deny missing t")?;
    Ok((hp, leaver, salt, t, denier))
}

/// The leaver's consent for a departure from fleet `handle_proof` stamped `t`: its eggs over `fleet::departreq_signing_bytes`, one per scheme it holds, as an egg-list blob — the Remove op's `consent_sig`. The fold verifies them against the bundle the chain holds for this device and demands the floor, so a consent is never weaker than the device's declared set.
pub fn depart_consent(signer: &(impl FleetSigner + ?Sized), handle_proof: &[u8; 32], t: i64) -> Vec<u8> {
    let me = signer.keypair().public.to_bytes();
    let msg = crate::fleet::departreq_signing_bytes(handle_proof, &me, t);
    let mask = signer.bundle().map(|b| b.mask()).unwrap_or(scheme::MASK_BASE);
    eggs_to_bytes(&signer.eggs(&msg, mask))
}

// ── The membership chain and the fan-out over the mesh ──

/// The `fleet_req` frame: "send me the membership chain of handle `hp`". The answerer gates on knowing the asking device (the chain is public, but a 10–50 KB answer is amplification bait).
pub fn fleet_req(handle_proof: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("fleet_req");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `fleet_req`: (the handle proof asked for, the asking device).
pub fn parse_fleet_req(bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "fleet_req")?;
    Ok((field_handle_proof(&section, "hp").ok_or("fleet_req missing hp")?, sender))
}

/// A `fanout_req`: "your state does not open under my key; hand me your fan-out for fleet `hp` if it is newer than revision `rev`", from a device to its sibling (2026-11-22, peers before fgtw.org: a sibling that minted holds the fan-out it sealed).
pub fn fanout_req(handle_proof: &[u8; 32], held_revision: u64, signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("fanout_req");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("rev", VsfType::u(held_revision as usize, false));
    signed_frame(section, signer, time)
}

/// Read a `fanout_req`: (the handle proof, the revision the asker holds, the asking device).
pub fn parse_fanout_req(bytes: &[u8]) -> Result<([u8; 32], u64, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "fanout_req")?;
    let hp = field_handle_proof(&section, "hp").ok_or("fanout_req missing hp")?;
    // Any width: an auto-sized u decodes as its smallest concrete width.
    let rev = section.get_field("rev").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or("fanout_req missing rev")?;
    Ok((hp, rev, sender))
}

/// The `bind_select` frame (2026-11-10, owner: "if you tap, it shouldn't become part of the fleet, it should just get notified it was selected"): a sponsor tells the joining device `joiner` that the person picked it for fleet `hp`, by the candidate button or an NFC tap.
/// Nothing is bound by it: the joiner checks the sender folds as a current member of that fleet's chain, lights green ("Selected"), and waits for the new keys, which come only when the person presses Add on the sponsor.
pub fn bind_select(handle_proof: &[u8; 32], joiner: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("bind_select");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("dev", VsfType::ke(joiner.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `bind_select`: (the fleet's handle proof, the selected joiner's device key, the selecting sponsor's device key).
pub fn parse_bind_select(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "bind_select")?;
    let hp = field_handle_proof(&section, "hp").ok_or("bind_select missing hp")?;
    let joiner: [u8; 32] = match section.get_field("dev").and_then(|f| f.values.first()) {
        Some(VsfType::ke(b)) if b.len() == 32 => b.as_slice().try_into().map_err(|_| "bind_select dev")?,
        _ => return Err("bind_select missing dev".into()),
    };
    Ok((hp, joiner, sender))
}

/// The `fleet_resp` frame: the membership chain of handle `hp` (`MembershipBlob::to_vsf_bytes`, a complete VSF document in the `ch` field) — the answer to a `fleet_req`, or a sponsor's push after extending the chain. The chain verifies itself; the carrier earns no trust.
pub fn fleet_resp(handle_proof: &[u8; 32], chain: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("fleet_resp");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("ch", VsfType::ge(chain.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `fleet_resp`: (handle proof, the chain's bytes, the sending device). The chain is not folded here: the receiver folds it against its own roots.
pub fn parse_fleet_resp(bytes: &[u8]) -> Result<([u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "fleet_resp")?;
    Ok((field_handle_proof(&section, "hp").ok_or("fleet_resp missing hp")?, field_ge(&section, "ch").ok_or("fleet_resp missing ch")?, sender))
}

/// The `rotation_push` frame (ferros docs/PHOTON.md "How contacts keep trusting the person"): a Photon's rotation ([`crate::binding::Rotation::to_vsf_bytes`]) for identity `hp`, handed to each contact device. The rotation verifies itself against the chain the contact pinned; the carrier earns no trust.
pub fn rotation_push(handle_proof: &[u8; 32], rotation: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("rotation_push");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("rt", VsfType::ge(rotation.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `rotation_push`: (handle proof, the rotation's bytes, the sending device). The rotation is not checked here: the receiver checks it against the chain it holds for `hp` ([`crate::binding::Rotation::verify`]).
pub fn parse_rotation_push(bytes: &[u8]) -> Result<([u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "rotation_push")?;
    Ok((field_handle_proof(&section, "hp").ok_or("rotation_push missing hp")?, field_ge(&section, "rt").ok_or("rotation_push missing rt")?, sender))
}

/// The `fanout_resp` frame: a fan-out blob (`fanout_to_bytes`) for fleet `hp`, handed by the device that sealed it to the newcomer it was grown for and to the siblings. Each opens it with its own ira; a header the recovered key does not reproduce is refused.
pub fn fanout_resp(handle_proof: &[u8; 32], blob: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("fanout_resp");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("bl", VsfType::ge(blob.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `fanout_resp`: (handle proof, the blob, the sending device).
pub fn parse_fanout_resp(bytes: &[u8]) -> Result<([u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "fanout_resp")?;
    Ok((field_handle_proof(&section, "hp").ok_or("fanout_resp missing hp")?, field_ge(&section, "bl").ok_or("fanout_resp missing bl")?, sender))
}

/// Build an `fstate_push` — a fleet's shared state (roster and settings), sealed under the fleet key, handed device to device among one fleet's own devices: a change goes straight to each sibling, and two siblings that see each other come online swap theirs.
/// The fgtw.org slot keeps a copy only as the backup a total loss recovers from (Nick 2026-11-07: day-to-day the state lives on the fleet).
pub fn fstate_push(handle_proof: &[u8; 32], sealed: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("fstate_push");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("bl", VsfType::ge(sealed.to_vec()));
    signed_frame(section, signer, time)
}

/// Read an `fstate_push`: (handle proof, the sealed state, the sending device).
pub fn parse_fstate_push(bytes: &[u8]) -> Result<([u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "fstate_push")?;
    Ok((field_handle_proof(&section, "hp").ok_or("fstate_push missing hp")?, field_ge(&section, "bl").ok_or("fstate_push missing bl")?, sender))
}

// ── The alias's device list and the identity space among one person's own devices (owner 2026-11-29: fgtw.org's slots are the mirror) ──

/// The `alias_list` frame: the alias's device list as its slot document (the binding, the signed list, the sign-outs backing what it leaves out), handed device to device among one person's devices. The document proves itself: the list under the alias the binding names, the binding under a member of the chain (alias_devices::check_signed), so a device the list names but the reader never met may hand it over.
pub fn alias_list(handle_proof: &[u8; 32], doc: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("alias_list");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("bl", VsfType::ge(doc.to_vec()));
    signed_frame(section, signer, time)
}

/// Read an `alias_list`: (handle proof, the slot document, the sending device).
pub fn parse_alias_list(bytes: &[u8]) -> Result<([u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "alias_list")?;
    Ok((field_handle_proof(&section, "hp").ok_or("alias_list missing hp")?, field_ge(&section, "bl").ok_or("alias_list missing bl")?, sender))
}

// ── A friend's avatar among one person's own devices ──

/// The `avatar_want` frame: "send me your copy of friend `who`'s avatar", to a sibling device of the same person (2026-11-17: avatars lost one restart at a time on every device; any one of the person's devices still holding a friend's picture refills the rest). Only ever among one person's own devices: a friend's picture is never handed to anyone that friend did not share it with.
pub fn avatar_want(handle_proof: &[u8; 32], who: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("avatar_want");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("who", VsfType::hb(who.to_vec()));
    signed_frame(section, signer, time)
}

/// Read an `avatar_want`: (handle proof, the friend's party id, the sending device).
pub fn parse_avatar_want(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "avatar_want")?;
    Ok((field_handle_proof(&section, "hp").ok_or("avatar_want missing hp")?, field_handle_proof(&section, "who").ok_or("avatar_want missing who")?, sender))
}

/// The `avatar_give` frame: the answer to an `avatar_want`, friend `who`'s avatar as the sender holds it, sealed under a key only the two devices hold (the sealing is the app's).
pub fn avatar_give(handle_proof: &[u8; 32], who: &[u8; 32], sealed: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("avatar_give");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("who", VsfType::hb(who.to_vec()));
    section.add_field("bl", VsfType::ge(sealed.to_vec()));
    signed_frame(section, signer, time)
}

/// Read an `avatar_give`: (handle proof, the friend's party id, the sealed avatar, the sending device).
pub fn parse_avatar_give(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "avatar_give")?;
    Ok((
        field_handle_proof(&section, "hp").ok_or("avatar_give missing hp")?,
        field_handle_proof(&section, "who").ok_or("avatar_give missing who")?,
        field_ge(&section, "bl").ok_or("avatar_give missing bl")?,
        sender,
    ))
}

// ── The carried document (crate::card) ──

/// The `card_want` frame: "send me the carried document of the person `who`", from a device of the person `handle_proof`.
/// Answered by a device of `who` to any contact of theirs, and by a contact that carries `who`'s document to a device of `who`'s own; never by one contact to another.
#[cfg(feature = "profile")]
pub fn card_want(handle_proof: &[u8; 32], who: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("card_want");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("who", VsfType::hP(who.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `card_want`: (the asker's handle proof, the person whose document is asked for, the asking device).
#[cfg(feature = "profile")]
pub fn parse_card_want(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "card_want")?;
    Ok((field_handle_proof(&section, "hp").ok_or("card_want missing hp")?, field_handle_proof(&section, "who").ok_or("card_want missing who")?, sender))
}

/// The `card_give` frame: a carried document, whole, from a device of the person `handle_proof`. The document says whose it is and is signed by a device of that person's, so the frame adds only who handed it over.
#[cfg(feature = "profile")]
pub fn card_give(handle_proof: &[u8; 32], doc: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("card_give");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("doc", VsfType::v(b'r', doc.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `card_give`: (the sender's handle proof, the carried document as sent, the sending device). The document is read and checked by the receiver ([`crate::card::read`]).
#[cfg(feature = "profile")]
pub fn parse_card_give(bytes: &[u8]) -> Result<([u8; 32], Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "card_give")?;
    let doc = match section.get_field("doc").and_then(|f| f.values.first()) {
        Some(VsfType::v(b'r', b)) => b.clone(),
        _ => return Err("card_give missing doc".to_string()),
    };
    Ok((field_handle_proof(&section, "hp").ok_or("card_give missing hp")?, doc, sender))
}

// ── The person's identity space over the mesh (crate::space) ──

/// The `space_push` frame: the person's identity space, sealed under the fleet key, handed among one fleet's own devices: a change goes to each sibling, and a `space_want` is answered with one. The receiver checks the sender is a member, opens it, and merges; the merge is a total order, so the order pushes arrive in does not matter.
pub fn space_push(handle_proof: &[u8; 32], sealed: &crate::space::Sealed, signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("space_push");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    crate::space::sealed_fields(&mut section, sealed);
    signed_frame(section, signer, time)
}

/// Read a `space_push`: (handle proof, the sealed space, the sending device).
pub fn parse_space_push(bytes: &[u8]) -> Result<([u8; 32], crate::space::Sealed, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "space_push")?;
    let sealed = crate::space::sealed_from(&section).ok_or("space_push missing kf or ct")?;
    Ok((field_handle_proof(&section, "hp").ok_or("space_push missing hp")?, sealed, sender))
}

/// The `space_want` frame: "send me your copy of the space", with the digest of the asker's own (`Space::digest`), so a sibling holding the same copy need not answer.
pub fn space_want(handle_proof: &[u8; 32], digest: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("space_want");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("dg", VsfType::hb(digest.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `space_want`: (handle proof, the asker's digest, the asking device).
pub fn parse_space_want(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "space_want")?;
    Ok((field_handle_proof(&section, "hp").ok_or("space_want missing hp")?, section.bytes32("dg").ok_or("space_want missing dg")?, sender))
}

/// The `capsule_want` frame (2026-11-23, ferros docs/IDENTITY-SPACE.md "Capsules", source 2; the owner's order: the fleet's own devices before fgtw.org): a device of the fleet asks its siblings for a kist's capsule by its blake3, from `offset`. A sibling that holds it answers a `capsule_piece`, one that does not a `capsule_none`. Taken only from a member of the chain under the same handle proof; the bytes are checked by the asker's stower whoever sent them.
pub fn capsule_want(handle_proof: &[u8; 32], capsule: &[u8; 32], offset: u64, signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("capsule_want");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("cap", VsfType::hb(capsule.to_vec()));
    section.add_field("at", VsfType::u(offset as usize, false));
    signed_frame(section, signer, time)
}

/// Read a `capsule_want`: (handle proof, the capsule's blake3, the offset, the asking device).
pub fn parse_capsule_want(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], u64, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "capsule_want")?;
    let hp = field_handle_proof(&section, "hp").ok_or("capsule_want missing hp")?;
    let cap = section.bytes32("cap").ok_or("capsule_want missing cap")?;
    // Any width: an auto-sized u decodes as its smallest concrete width.
    let at = section.get_field("at").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or("capsule_want missing at")?;
    Ok((hp, cap, at, sender))
}

/// The `capsule_piece` frame: the capsule's bytes from `offset` (one piece of at most what the asker's transport carries), and its whole length.
pub fn capsule_piece(handle_proof: &[u8; 32], capsule: &[u8; 32], offset: u64, total: u64, piece: &[u8], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("capsule_piece");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("cap", VsfType::hb(capsule.to_vec()));
    section.add_field("at", VsfType::u(offset as usize, false));
    section.add_field("len", VsfType::u(total as usize, false));
    section.add_field("v", VsfType::v(b'r', piece.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `capsule_piece`: (handle proof, the capsule's blake3, the offset, the whole length, the bytes, the sending device).
pub fn parse_capsule_piece(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], u64, u64, Vec<u8>, [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "capsule_piece")?;
    let hp = field_handle_proof(&section, "hp").ok_or("capsule_piece missing hp")?;
    let cap = section.bytes32("cap").ok_or("capsule_piece missing cap")?;
    let num = |name: &str| section.get_field(name).and_then(|f| f.values.first()).and_then(|v| v.as_u64());
    let at = num("at").ok_or("capsule_piece missing at")?;
    let total = num("len").ok_or("capsule_piece missing len")?;
    let piece = match section.get_field("v").and_then(|f| f.values.first()) {
        Some(VsfType::v(_, b)) => b.clone(),
        _ => return Err("capsule_piece missing v".into()),
    };
    Ok((hp, cap, at, total, piece, sender))
}

/// The `capsule_none` frame: the sibling does not hold that capsule (the asker tries its other siblings, then fgtw.org).
pub fn capsule_none(handle_proof: &[u8; 32], capsule: &[u8; 32], signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let mut section = VsfSection::new("capsule_none");
    section.add_field("hp", VsfType::hP(handle_proof.to_vec()));
    section.add_field("cap", VsfType::hb(capsule.to_vec()));
    signed_frame(section, signer, time)
}

/// Read a `capsule_none`: (handle proof, the capsule's blake3, the sending device).
pub fn parse_capsule_none(bytes: &[u8]) -> Result<([u8; 32], [u8; 32], [u8; 32]), String> {
    let (section, sender) = open_named(bytes, "capsule_none")?;
    Ok((field_handle_proof(&section, "hp").ok_or("capsule_none missing hp")?, section.bytes32("cap").ok_or("capsule_none missing cap")?, sender))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::Egg;

    /// The capsule frames round-trip, a piece's bytes and lengths whatever their width, and none is read as another.
    #[test]
    fn capsule_frames_round_trip() {
        let kp = Keypair::from_seed(&[0x3Bu8; 32]);
        let want = capsule_want(&[9u8; 32], &[6u8; 32], 1 << 40, &kp, 77).unwrap();
        assert_eq!(parse_capsule_want(&want).unwrap(), ([9u8; 32], [6u8; 32], 1 << 40, kp.public.to_bytes()));
        let bytes: Vec<u8> = (0..(1u32 << 16)).map(|i| (i * 31) as u8).collect();
        let piece = capsule_piece(&[9u8; 32], &[6u8; 32], 1 << 16, 106_000_000, &bytes, &kp, 78).unwrap();
        assert_eq!(parse_capsule_piece(&piece).unwrap(), ([9u8; 32], [6u8; 32], 1 << 16, 106_000_000, bytes, kp.public.to_bytes()));
        let none = capsule_none(&[9u8; 32], &[6u8; 32], &kp, 79).unwrap();
        assert_eq!(parse_capsule_none(&none).unwrap(), ([9u8; 32], [6u8; 32], kp.public.to_bytes()));
        assert!(parse_capsule_want(&piece).is_err() && parse_capsule_piece(&want).is_err() && parse_capsule_none(&want).is_err());
        assert!(parse_space_want(&want).is_err());
    }

    /// A bind_select round-trips the fleet, the selected joiner and the selecting sponsor, and is not read as another frame.
    #[test]
    fn bind_select_round_trips() {
        let sponsor = Keypair::from_seed(&[0x3Eu8; 32]);
        let frame = bind_select(&[9u8; 32], &[7u8; 32], &sponsor, 77).unwrap();
        assert_eq!(parse_bind_select(&frame).unwrap(), ([9u8; 32], [7u8; 32], sponsor.public.to_bytes()));
        assert!(parse_fleet_req(&frame).is_err());
    }

    /// A space_push and a space_want round-trip.
    #[test]
    fn space_frames_round_trip() {
        let kp = Keypair::from_seed(&[0x3Du8; 32]);
        let sealed = crate::space::Sealed { kfp: [4u8; 32], wrap: vec![9u8; 64] };
        let frame = space_push(&[9u8; 32], &sealed, &kp, 77).unwrap();
        assert_eq!(parse_space_push(&frame).unwrap(), ([9u8; 32], sealed, kp.public.to_bytes()));
        let want = space_want(&[9u8; 32], &[5u8; 32], &kp, 78).unwrap();
        assert_eq!(parse_space_want(&want).unwrap(), ([9u8; 32], [5u8; 32], kp.public.to_bytes()));
        assert!(parse_space_want(&frame).is_err());
    }

    /// An fstate_push round-trips its handle proof, its sealed bytes and its signer.
    #[test]
    fn fstate_push_round_trips() {
        let kp = Keypair::from_seed(&[0x3Cu8; 32]);
        let frame = fstate_push(&[9u8; 32], &[1, 2, 3, 4], &kp, 77).unwrap();
        assert_eq!(parse_fstate_push(&frame).unwrap(), ([9u8; 32], vec![1, 2, 3, 4], kp.public.to_bytes()));
        assert!(parse_fanout_resp(&frame).is_err(), "a push is not a fan-out answer");
    }

    /// An avatar_want and an avatar_give round-trip their friend, their sealed bytes and their signer, and are never read as each other.
    #[test]
    fn avatar_want_and_give_round_trip() {
        let kp = Keypair::from_seed(&[0x3Du8; 32]);
        let want = avatar_want(&[9u8; 32], &[4u8; 32], &kp, 77).unwrap();
        assert_eq!(parse_avatar_want(&want).unwrap(), ([9u8; 32], [4u8; 32], kp.public.to_bytes()));
        let give = avatar_give(&[9u8; 32], &[4u8; 32], &[1, 2, 3], &kp, 78).unwrap();
        assert_eq!(parse_avatar_give(&give).unwrap(), ([9u8; 32], [4u8; 32], vec![1, 2, 3], kp.public.to_bytes()));
        assert!(parse_avatar_want(&give).is_err());
        assert!(parse_avatar_give(&want).is_err());
    }
    use crate::keys::Keypair;

    /// The departure request's section is byte-identical to photon's hand codec (photon protocol.rs `depart_req_derive_is_byte_identical_and_round_trips`), and the signed frame round-trips with intent and commitment, and a pre-intent request reads desk-less (0, None).
    #[test]
    fn depart_req_matches_the_hand_codec_and_round_trips() {
        let mut hand = VsfSection::new("depart_req");
        hand.add_field("t", VsfType::e(vsf::types::EtType::e6(9_999)));
        hand.add_field("cs", VsfType::ge(vec![7u8; 64]));
        hand.add_field("it", VsfType::u(1, false));
        hand.add_field("sl", VsfType::hb(vec![3u8; 32]));
        let req = DepartReq { t: 9_999, consent_sig: vec![7u8; 64], intent: 1, salt: [3u8; 32] };
        let kp = Keypair::from_seed(&[0x5Au8; 32]);
        let frame = depart_req(&req, &kp, 42).unwrap();
        let (section, signer) = open_frame(&frame).unwrap();
        assert_eq!(section.encode(), hand.encode(), "the section must be the hand codec's bytes");
        assert_eq!(parse_depart_req(&frame).unwrap(), (req, kp.public.to_bytes()));
        let no_intent = depart_req(&DepartReq { t: 5, consent_sig: vec![1u8; 64], intent: 0, salt: [9u8; 32] }, &kp, 42).unwrap();
        let (back, _) = parse_depart_req(&no_intent).unwrap();
        assert_eq!((back.intent, back.salt), (0, [9u8; 32]));
        assert_eq!(signer, kp.public.to_bytes());
        // A request from before 2026-11-10 (words, no salt) is refused.
        let mut old = VsfSection::new("depart_req");
        old.add_field("t", VsfType::e(vsf::types::EtType::e6(5)));
        old.add_field("cs", VsfType::ge(vec![1u8; 64]));
        old.add_field("wc", VsfType::hp(vec![3u8; 32]));
        assert!(parse_depart_req(&signed_frame(old, &kp, 42).unwrap()).is_err());
        // A deny round-trips, naming the request by its salt and stamp.
        let deny = depart_deny(&[1u8; 32], &[2u8; 32], &[3u8; 32], 9_999, &kp, 43).unwrap();
        assert_eq!(parse_depart_deny(&deny).unwrap(), ([1u8; 32], [2u8; 32], [3u8; 32], 9_999, kp.public.to_bytes()));
    }

    #[test]
    fn bind_req_fleet_and_fanout_frames_round_trip() {
        let kp = Keypair::from_seed(&[0x55u8; 32]);
        let hp = [0x66u8; 32];
        let req = BindRequest { device_pubkey: kp.public.to_bytes(), t: 123_456, device_sig: vec![Egg { scheme: scheme::ED25519, sig: vec![9u8; 64] }], bundle: None, identity_sig: vec![8u8; 64], plate: Some([5u8; 32]), plate_kind: crate::fleet::plate::WIDEVINE, nfc_hash: [7u8; 32] };
        let frame = bind_req(&req, &hp, &kp, 1).unwrap();
        assert_eq!(parse_bind_req(&frame).unwrap(), (hp, req, kp.public.to_bytes()));
        assert_eq!(parse_fleet_req(&fleet_req(&hp, &kp, 1).unwrap()).unwrap(), (hp, kp.public.to_bytes()));
        let chain = vec![0xABu8; 2000];
        assert_eq!(parse_fleet_resp(&fleet_resp(&hp, &chain, &kp, 1).unwrap()).unwrap(), (hp, chain, kp.public.to_bytes()));
        let blob = vec![0xCDu8; 3000];
        assert_eq!(parse_fanout_resp(&fanout_resp(&hp, &blob, &kp, 1).unwrap()).unwrap(), (hp, blob.clone(), kp.public.to_bytes()));
        let rotation = vec![0xEFu8; 11000];
        assert_eq!(parse_rotation_push(&rotation_push(&hp, &rotation, &kp, 1).unwrap()).unwrap(), (hp, rotation, kp.public.to_bytes()));
        assert!(parse_rotation_push(&fanout_resp(&hp, &blob, &kp, 1).unwrap()).is_err(), "a fan-out is no rotation");
        // The held revision reads back at any width, small (one byte on the wire) or large.
        for rev in [0u64, 7, 2762, 1 << 40] {
            assert_eq!(parse_fanout_req(&fanout_req(&hp, rev, &kp, 1).unwrap()).unwrap(), (hp, rev, kp.public.to_bytes()));
        }
        // A frame of one kind never parses as another.
        assert!(parse_fleet_req(&frame).is_err());
        assert!(parse_fanout_req(&fleet_req(&hp, &kp, 1).unwrap()).is_err());
    }

    #[test]
    fn bind_request_commits_to_the_tap_secret_only_when_given() {
        let kp = Keypair::from_seed(&[0x11u8; 32]);
        let (seed, hp) = ([0x22u8; 32], [0x33u8; 32]);
        let none = bind_request(&kp, &seed, &hp, 77, &[0u8; 32]);
        assert_eq!(none.nfc_hash, [0u8; 32]);
        let s = [0x44u8; 32];
        let tap = bind_request(&kp, &seed, &hp, 77, &s);
        assert_eq!(tap.nfc_hash, crate::pair::nfc_secret_hash(&s, &kp.public.to_bytes(), 77));
        assert_ne!(tap.nfc_hash, crate::pair::nfc_secret_hash(&s, &kp.public.to_bytes(), 78), "the stamp is inside the commitment");
    }

    #[test]
    fn beacon_round_trips() {
        let b = beacon([0x77u8; 32], PORT, [0x88u8; 32], 5);
        assert_eq!(parse_beacon(&b), Some(([0x77u8; 32], PORT, Some([0x88u8; 32]))));
        assert_eq!(parse_beacon(&[1, 2, 3]), None);
    }
}
