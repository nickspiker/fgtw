//! The phonebook — the peer registry, as two hash-addressed registries over one uniform keyspace.
//!
//! Replaces the single global `peers.vsf` blob (read-modify-write, no concurrency control, whole-file rewrite per address change) with fixed-stride records addressed by BLAKE3, so a record's key IS its location: there is no index to build, and storing a key is storing a pointer.
//!
//! PRIMARY (identity → device set)   `IdentityCount` at `key_identity(handle_proof)`, `DevicePointer` at `key_pointer(handle_proof, i)` for dense `i ∈ [0, N)`.
//! SECONDARY (device → address)      `DeviceAddress` at `key_address(device_pubkey)`.
//! SECONDARY (device → every address)  `DeviceAddressSet` at `key_address_set(device_pubkey)`, pointing at a VSF set of every address the device has (docs/addresses.md in photon).
//!
//! SERVICES (key + label → every address)  `ServiceAddressSet` at `key_service(service_key, label, of)`, pointing at a VSF set of where that key's service answers (docs/SERVICES.md in ferros). A service is a key, never an identity: the record names no handle.
//!
//! Split so that an address change — the overwhelmingly common write — touches ONE slot in place: same key, same length, no run shift, no lock, no epoch bump.
//! Membership changes are rare and are the only thing that moves anything.
//!
//! Addressing is a shift and a mask.
//! Capacity is a power of two and keys are BLAKE3 output (uniform over 2^256), so the top bits of the key are literally the slice and slot index — no division, no float, no rounding, and the same 32-byte key doubles as the Kademlia id, which is the key→node mapping `docs/peers-are-fgtw.md` Phase D leaves undefined.
//!
//! ENUMERATION IS OPEN by design (peers-are-fgtw.md): every record is self-describing so a slice host can dump its whole range and a reader can make sense of it.
//! Privacy comes from the consent gate — a `handle_proof` grants nothing to someone who lacks the identity seed — never from address obscurity.
//!
//! `identity_seed` DERIVATION RULE (nothing here uses it today; addresses are all `handle_proof`-derived): it is the Ed25519 *secret* seed for the identity key, so it is never hashed raw.
//! Any future derivation goes through a domain separator and/or a keyed hash AND through `ihi::spaghettify` (which BLAKE3s internally) — the precedent is photon's log tag, `spaghettify(b"photon_log_v1" ‖ identity_seed)`, with a domain deliberately distinct from the encryption key so the two cannot collide.

use blake3::Hasher;

/// Bytes per record.
/// Divides 4 KiB exactly (16 records per block), which keeps a probe inside one read and leaves a block-level Merkle tree an option later without records straddling block boundaries.
use crate::fleet::{scheme, Egg};
use crate::pq::{FleetSigner, KeyBundle};
use alloc::string::String;
use alloc::vec::Vec;

pub const STRIDE: usize = 256;

/// Slots in one slice. 1 MiB / 256 B.
/// Power of two so the slot index is a bit-field of the key.
pub const SLICE_SLOTS: usize = 4096;
/// `log2(SLICE_SLOTS)` — the slot bit-field width.
pub const SLOT_BITS: u32 = 12;

/// The slice-index bit-field width the network is CURRENTLY using.
/// Not a constant of the format — growth is `n → n+1`, which halves every slice and lets each host keep the half matching its own handle (purely local; the sort order already puts the two halves contiguous).
/// Every addressing call takes `slice_bits` explicitly so a node can serve one width while the network moves to the next, and so a small width is testable. 2^24 = 16.7M slices ≈ 40B devices at ~58% fill in 1 MiB slices.
pub const SLICE_BITS_DEFAULT: u32 = 24;

/// Fill band.
/// Below `FILL_MIN` halve, above `FILL_MAX` double.
/// The gaps are not slack — they are what make the computed slot land EXACTLY instead of approximately.
/// A dense array's rank drifts binomially from the interpolated guess (±√N/2 ≈ 16k records at 1e9); a gapped one is off only by collision displacement, which the band caps.
pub const FILL_MIN: f32 = 0.375;
pub const FILL_MAX: f32 = 0.75;

/// Probe runway reserved at each end of a slice (~0.83%, 8.7 KiB).
/// A key crowding the tail belongs to a neighbouring slice that centres it; the probe must never wrap to slot 0, which would manufacture a seam in a structure whose sortedness the range scans depend on.
pub const EDGE_MARGIN: usize = 34;

// Domain separators.
// Every key is domain-tagged so the phonebook keyspace cannot collide with any other use of the same `handle_proof` or `device_pubkey` as a lookup key (fleet chain, fstate, fanout, bindreq, inbox all key on handle_proof today).
const DOMAIN_IDENTITY: &[u8] = b"PHOTON_PB_IDENTITY_v1";
const DOMAIN_POINTER: &[u8] = b"PHOTON_PB_POINTER_v1";
const DOMAIN_ADDRESS: &[u8] = b"PHOTON_PB_ADDRESS_v1";
const DOMAIN_ADDRESS_SET: &[u8] = b"PHOTON_PB_ADDRSET_v1";

// Signing domains, separate from the key domains so a signature can never be replayed as a key preimage or vice versa.
/// The device's own claim: "I consent to be a device of this identity, and I am at this address."
pub const SIGN_ADDRESS: &[u8] = b"PHOTON_PB_ADDR_SIG_v2";
/// The device's own claim: "I consent to be a device of this identity, and I am at every address in this set."
pub const SIGN_ADDRESS_SET: &[u8] = b"PHOTON_PB_ADDRSET_SIG_v1";
/// A current member's claim: "I placed this device's pointer at this index at this epoch."
pub const SIGN_PLACEMENT: &[u8] = b"PHOTON_PB_PLACE_SIG_v2";
/// A current member's claim: "the device count for this identity is N as of this epoch."
pub const SIGN_COUNT: &[u8] = b"PHOTON_PB_COUNT_SIG_v2";
/// The departing device's own claim: "I am leaving this identity." Consent-only removal — no device removes another, so this signature is required alongside a CURRENT member's witness.
pub const SIGN_DEPART: &[u8] = b"PHOTON_PB_DEPART_SIG_v2";
/// Content address of an egg blob: `derive_key(domain, blob)`. In a hash-addressed store the key IS the location AND the integrity, so the record needs no separate signature field — 32 bytes point at every signature the record has, whatever schemes and sizes they come in.
const DOMAIN_EGGS: &str = "PHOTON_PB_EGGS_v1";
/// Policy cap on an egg blob a reader will fetch and hash — the one bound, since the pointer carries no length. Two full three-scheme lists are ~17 KB; anything larger is not a record's eggs.
pub const EGGS_BLOB_MAX: usize = 32 * 1024;
/// Content address of an address-set blob: `derive_key(domain, blob)`, the same scheme as the eggs but its own domain, so a set can never stand in for an egg blob or the reverse.
const DOMAIN_ADDRESS_SET_BLOB: &str = "PHOTON_PB_ADDRSET_BLOB_v1";
/// The most addresses one set carries. A phone with a LAN v4, a reflexive v4 and v6, a handful of global v6 (stable plus temporaries) and a VPN sits near eight; thirty-two is room for a busy desktop, not for a spray of decoys.
pub const ADDRESS_SET_MAX: usize = 1 << 5;
/// Policy cap on a set blob a reader will fetch, hash and parse — the one bound, since the pointer carries no length. A full set of `ADDRESS_SET_MAX` entries encodes well under this.
pub const ADDRESS_SET_BLOB_MAX: usize = 1 << 13;

// The service set's own domains, every one of them: its slot key, its label, its signature and its set blob can never stand in for a device's.
const DOMAIN_SERVICE: &[u8] = b"PHOTON_PB_SERVICE_v1";
const DOMAIN_SERVICE_LABEL: &str = "PHOTON_PB_SERVICE_LABEL_v1";
/// The service key's own claim: "the service of this key under this label answers at every address in this set."
pub const SIGN_SERVICE_SET: &[u8] = b"PHOTON_PB_SERVICE_SIG_v1";
const DOMAIN_SERVICE_SET_BLOB: &str = "PHOTON_PB_SERVICE_BLOB_v1";
/// The most addresses one service set carries, the device set's cap: a service with a main and a spare sits at two.
pub const SERVICE_SET_MAX: usize = ADDRESS_SET_MAX;
/// Policy cap on a service set blob a reader will fetch, hash and parse, the device set's cap.
pub const SERVICE_SET_BLOB_MAX: usize = ADDRESS_SET_BLOB_MAX;
/// The schemes a service record's eggs cover, one of each family (owner, 2026-12-29: three eggs on a service record).
/// Both lattice schemes are named because it is read by family: as a signing request a key answers with the one lattice egg it holds, and as a reader's floor either lattice egg covers it.
pub const SERVICE_EGGS: scheme::Mask = scheme::MASK_KNOWN;

/// What kind of record occupies a slot.
/// Stored as the first byte, so a slice dump is interpretable without external context (the phonebook is enumerable by design).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    /// Slot has never been written, or was vacated.
    /// An empty slot terminates a probe: nothing is ever placed left of its ideal slot, so if the key existed it would be at or before this gap.
    Empty = 0,
    /// PRIMARY: how many devices this identity has.
    /// `key_identity(handle_proof)`.
    IdentityCount = 1,
    /// PRIMARY: the device at index `i` of this identity.
    /// `key_pointer(handle_proof, i)`.
    DevicePointer = 2,
    /// SECONDARY: where this device is.
    /// `key_address(device_pubkey)`.
    DeviceAddress = 3,
    /// SECONDARY: every address this device can be reached at, as a set behind a content-addressed pointer.
    /// `key_address_set(device_pubkey)`.
    /// Beside `DeviceAddress`, never instead of it: a build that predates this kind reads its byte as Empty and keeps resolving thru kind 3.
    DeviceAddressSet = 4,
    /// SERVICES: every address a key's service answers at, as a set behind a content-addressed pointer.
    /// `key_service(service_key, label, of)`.
    ServiceAddressSet = 5,
    /// A kind this build does not know: a newer writer's record.
    /// OCCUPIED, never empty: a probe steps past it and nothing is ever written over it, so a table holding a newer kind still answers for every kind this build reads.
    Unknown = 255,
}

impl RecordKind {
    fn from_byte(b: u8) -> Self {
        match b {
            0 => RecordKind::Empty,
            1 => RecordKind::IdentityCount,
            2 => RecordKind::DevicePointer,
            3 => RecordKind::DeviceAddress,
            4 => RecordKind::DeviceAddressSet,
            5 => RecordKind::ServiceAddressSet,
            _ => RecordKind::Unknown,
        }
    }
}

/// A 32-byte record address.
/// Uniform BLAKE3 output, so it is simultaneously the storage address, the sort key, and the Kademlia node-distance key.
pub type Key = [u8; 32];

/// `key_identity(handle_proof)` — where an identity's device count lives.
pub fn key_identity(handle_proof: &[u8; 32]) -> Key {
    let mut h = Hasher::new();
    h.update(DOMAIN_IDENTITY);
    h.update(handle_proof);
    *h.finalize().as_bytes()
}

/// `key_pointer(handle_proof, i)` — where the pointer to this identity's i-th device lives.
/// `i` is little-endian u32: indices are dense in `[0, N)`, maintained by pop-and-swap on removal.
pub fn key_pointer(handle_proof: &[u8; 32], index: u32) -> Key {
    let mut h = Hasher::new();
    h.update(DOMAIN_POINTER);
    h.update(handle_proof);
    h.update(&index.to_le_bytes());
    *h.finalize().as_bytes()
}

/// `key_address(device_pubkey)` — where a device's address record lives.
/// Keyed on the device alone, so a targeted lookup is one read at ANY fleet size — the relay needs exactly this, since `pipe_deliver` routes by device pubkey and has no handle in hand.
pub fn key_address(device_pubkey: &[u8; 32]) -> Key {
    let mut h = Hasher::new();
    h.update(DOMAIN_ADDRESS);
    h.update(device_pubkey);
    *h.finalize().as_bytes()
}

/// `key_address_set(device_pubkey)` — where a device's address SET lives. Keyed on the device alone, like [`key_address`], under its own domain.
pub fn key_address_set(device_pubkey: &[u8; 32]) -> Key {
    let mut h = Hasher::new();
    h.update(DOMAIN_ADDRESS_SET);
    h.update(device_pubkey);
    *h.finalize().as_bytes()
}

/// A service's label as the record holds it: the English phrase, hashed under its own domain. Every caller hashes the same bytes here, so the phrase is never written into a record or a key by hand.
/// The phrase reaches the hash as its VSF value, the ASCII type: one encoding in every build, with std or without, and no text codec to differ by. A label is a constant of the program, never text a person typed, so one that is not ASCII is the caller's bug and panics.
/// The phrase is forever once a record is published under it: "satellite images", "the gateway", "bootstrap", "carrier icon".
pub fn service_label(phrase: &str) -> [u8; 32] {
    let typed = vsf::VsfType::a(vsf::types::Ascii::new(phrase).expect("a service label is ASCII")).flatten();
    *blake3::Hasher::new_derive_key(DOMAIN_SERVICE_LABEL).update(&typed).finalize().as_bytes()
}

/// `key_service(service_key, label, of)`: where a service's address set lives. One key may run several services, so the label is part of the address; `of` tells apart many of one label (a carrier's network code), a number beside the label and never digits inside it.
/// `of` is hashed behind a presence byte, so "of nothing" and "of zero" are two addresses.
pub fn key_service(service: &[u8; 32], label: &[u8; 32], of: Option<u64>) -> Key {
    let mut h = Hasher::new();
    h.update(DOMAIN_SERVICE);
    h.update(service);
    h.update(label);
    match of {
        Some(n) => {
            h.update(&[1]);
            h.update(&n.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
    *h.finalize().as_bytes()
}

/// Which slice holds this key — the top `slice_bits` of the key, big-endian.
/// `slice_bits == 0` means one slice covers the whole keyspace.
pub fn slice_of(key: &Key, slice_bits: u32) -> u32 {
    if slice_bits == 0 { return 0; }
    let top = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
    top >> (32 - slice_bits)
}

/// Which slot within its slice — the `SLOT_BITS` immediately below the slice field.
/// Shift and mask only: the key IS the address, so there is no arithmetic to get wrong and no estimate to refine.
pub fn slot_of(key: &Key, slice_bits: u32) -> usize {
    let top = u64::from_be_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let shift = 64 - slice_bits - SLOT_BITS;
    ((top >> shift) & ((1u64 << SLOT_BITS) - 1)) as usize
}

/// The full (slice ‖ slot) address as one value — for the Kademlia bucket walk and for tests.
pub fn address_of(key: &Key, slice_bits: u32) -> u64 {
    let top = u64::from_be_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    top >> (64 - slice_bits - SLOT_BITS)
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// RECORD — a typed view over exactly STRIDE bytes.
//
// There is no separate serialisation: the record IS its bytes, which is what makes a slice mmap-able and an address update a byte patch at a computed offset rather than a re-encode.
//
// No record stores its own key.
// The key is RECOMPUTED from the fields that define it, so the two can never disagree — a record moved to the wrong slot is detectable, and a record whose contents were edited addresses itself somewhere else.
//
// Field offsets are explicit and every layout leaves reserve bytes.
// That reserve is the migration budget: a field added inside the stride costs nothing, a field that overflows 256 is a flag day.
// Spend it deliberately.
// ════════════════════════════════════════════════════════════════════════════════════════════

/// One slot's worth of bytes, interpreted by its leading kind byte.
#[derive(Clone, Copy)]
pub struct Record(pub [u8; STRIDE]);

impl core::fmt::Debug for Record {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Record").field("kind", &self.kind()).finish()
    }
}

// IdentityCount layout (PRIMARY). 141 used, 115 reserved.
const IC_HANDLE: usize = 1; // ..33
const IC_COUNT: usize = 33; // ..37   u32 LE
const IC_EPOCH: usize = 37; // ..45   i64 LE
const IC_WITNESS: usize = 45; // ..77   the CURRENT member that signed this transition
const IC_DEPARTING: usize = 77; // ..109  zero when the transition was an ADD
const IC_EGGS: usize = 109; // ..141  pointer to the blob holding the witness eggs AND the departing device's own consent eggs; no device removes another

// DevicePointer layout (PRIMARY). 141 used, 115 reserved.
const DP_HANDLE: usize = 1; // ..33
const DP_INDEX: usize = 33; // ..37   u32 LE
const DP_DEVICE: usize = 37; // ..69
const DP_EPOCH: usize = 69; // ..77   i64 LE
const DP_PLACER: usize = 77; // ..109
const DP_EGGS: usize = 109; // ..141  pointer to the placer's eggs

// DeviceAddress layout (SECONDARY). 139 used, 117 reserved.
const DA_DEVICE: usize = 1; // ..33
const DA_HANDLE: usize = 33; // ..65   signed, so a device cannot be planted under another identity
const DA_IP: usize = 65; // ..81   v6; v4 as ::ffff:a.b.c.d so the field is fixed width
const DA_PORT: usize = 81; // ..83   u16 LE
const DA_LOCAL_IP: usize = 83; // ..99
const DA_TIMESTAMP: usize = 99; // ..107  i64 LE eagle-time; the monotonic guard for address replay
const DA_EGGS: usize = 107; // ..139  pointer to the device's own eggs
const DA_LOCAL_PORT: usize = 139; // ..141  u16 LE: the port the device LISTENS on at `local_ip` (2026-10-15); 0 = not stated (records minted before it). The public `port` is the NAT's mapping and says nothing about the LAN side — a LAN candidate built from it could never connect.

// DeviceAddressSet layout (SECONDARY). Shares DeviceAddress's offsets for the device, handle, timestamp and eggs, so the accessors that read them serve both kinds; only the set pointer is its own. 139 used, 117 reserved.
const AS_SET: usize = 65; // ..97   content address of the set blob; covered by the signature, so the set is too

// ServiceAddressSet layout (SERVICES). The service key sits where a device key does, the set pointer, timestamp and eggs where the device set's do; the label takes the handle's place, because a service belongs to a key and names no identity. 148 used, 108 reserved.
const SV_KEY: usize = 1; // ..33   the key the service is named by, and the one that signs
const SV_LABEL: usize = 33; // ..65   `service_label(phrase)`
const SV_OF_SAID: usize = 97; // one byte: 1 when `of` is stated, 0 when the label stands alone
const SV_OF: usize = 139; // ..147  u64 LE, read only when stated

// The epoch offsets are the same as the single-signature layout's, so a stored v1 record still reads its epoch correctly and the slot's monotonic guard lets a v2 write replace it; its verification fails (no blob hashes to a 64-byte signature), which every reader treats as absence.

fn rd32(b: &[u8; STRIDE], at: usize) -> [u8; 32] {
    let mut o = [0u8; 32];
    o.copy_from_slice(&b[at..at + 32]);
    o
}
fn rd_u32(b: &[u8; STRIDE], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn rd_i64(b: &[u8; STRIDE], at: usize) -> i64 {
    i64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl Record {
    /// An unwritten slot.
    /// All zeros, so a zeroed page reads as empty and a sparse file needs no initialisation pass.
    pub fn empty() -> Self {
        Record([0u8; STRIDE])
    }

    pub fn kind(&self) -> RecordKind {
        RecordKind::from_byte(self.0[0])
    }
    pub fn is_empty(&self) -> bool {
        self.kind() == RecordKind::Empty
    }

    /// The address this record belongs at, recomputed from its own defining fields.
    /// `None` for an empty slot, and for a record of a kind this build does not know: its defining fields are a newer writer's.
    /// Because it is derived rather than stored, a record cannot claim a slot its contents do not entitle it to.
    pub fn key(&self) -> Option<Key> {
        match self.kind() {
            RecordKind::Empty | RecordKind::Unknown => None,
            RecordKind::IdentityCount => Some(key_identity(&rd32(&self.0, IC_HANDLE))),
            RecordKind::DevicePointer => Some(key_pointer(
                &rd32(&self.0, DP_HANDLE),
                rd_u32(&self.0, DP_INDEX),
            )),
            RecordKind::DeviceAddress => Some(key_address(&rd32(&self.0, DA_DEVICE))),
            RecordKind::DeviceAddressSet => Some(key_address_set(&rd32(&self.0, DA_DEVICE))),
            RecordKind::ServiceAddressSet => Some(key_service(&rd32(&self.0, SV_KEY), &rd32(&self.0, SV_LABEL), self.service_of())),
        }
    }

    /// The monotonic guard for this slot.
    /// Epoch for the primary records, timestamp for an address.
    /// One rule at every level: a write must be strictly GREATER than what the slot holds, or it is refused.
    /// That single comparison gives replay protection and serialises concurrent writers without any old/new bookkeeping.
    pub fn epoch(&self) -> i64 {
        match self.kind() {
            RecordKind::Empty | RecordKind::Unknown => i64::MIN,
            RecordKind::IdentityCount => rd_i64(&self.0, IC_EPOCH),
            RecordKind::DevicePointer => rd_i64(&self.0, DP_EPOCH),
            RecordKind::DeviceAddress | RecordKind::DeviceAddressSet | RecordKind::ServiceAddressSet => rd_i64(&self.0, DA_TIMESTAMP),
        }
    }

    // ── IdentityCount ──
    pub fn new_identity_count(
        handle_proof: &[u8; 32],
        count: u32,
        epoch: i64,
        witness: &[u8; 32],
        departing: Option<&[u8; 32]>,
        eggs_ptr: &[u8; 32],
    ) -> Self {
        let mut b = [0u8; STRIDE];
        b[0] = RecordKind::IdentityCount as u8;
        b[IC_HANDLE..IC_HANDLE + 32].copy_from_slice(handle_proof);
        b[IC_COUNT..IC_COUNT + 4].copy_from_slice(&count.to_le_bytes());
        b[IC_EPOCH..IC_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
        b[IC_WITNESS..IC_WITNESS + 32].copy_from_slice(witness);
        if let Some(dev) = departing {
            b[IC_DEPARTING..IC_DEPARTING + 32].copy_from_slice(dev);
        }
        b[IC_EGGS..IC_EGGS + 32].copy_from_slice(eggs_ptr);
        Record(b)
    }
    pub fn count(&self) -> u32 {
        rd_u32(&self.0, IC_COUNT)
    }
    pub fn witness(&self) -> [u8; 32] {
        rd32(&self.0, IC_WITNESS)
    }
    /// The device that left — `None` when this transition was an add.
    /// Removal requires BOTH its own departure eggs (list 1 of the blob) and a witness that is a CURRENT member: the leaver consents, a live member attests.
    /// Neither alone suffices, and a member that has itself departed is not a witness.
    pub fn departing(&self) -> Option<[u8; 32]> {
        let d = rd32(&self.0, IC_DEPARTING);
        if d == [0u8; 32] {
            return None;
        }
        Some(d)
    }

    // ── DevicePointer ──
    pub fn new_device_pointer(
        handle_proof: &[u8; 32],
        index: u32,
        device_pubkey: &[u8; 32],
        epoch: i64,
        placer: &[u8; 32],
        eggs_ptr: &[u8; 32],
    ) -> Self {
        let mut b = [0u8; STRIDE];
        b[0] = RecordKind::DevicePointer as u8;
        b[DP_HANDLE..DP_HANDLE + 32].copy_from_slice(handle_proof);
        b[DP_INDEX..DP_INDEX + 4].copy_from_slice(&index.to_le_bytes());
        b[DP_DEVICE..DP_DEVICE + 32].copy_from_slice(device_pubkey);
        b[DP_EPOCH..DP_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
        b[DP_PLACER..DP_PLACER + 32].copy_from_slice(placer);
        b[DP_EGGS..DP_EGGS + 32].copy_from_slice(eggs_ptr);
        Record(b)
    }
    pub fn index(&self) -> u32 {
        rd_u32(&self.0, DP_INDEX)
    }
    pub fn device_pubkey(&self) -> [u8; 32] {
        match self.kind() {
            RecordKind::DeviceAddress | RecordKind::DeviceAddressSet => rd32(&self.0, DA_DEVICE),
            _ => rd32(&self.0, DP_DEVICE),
        }
    }
    pub fn placer(&self) -> [u8; 32] {
        rd32(&self.0, DP_PLACER)
    }

    /// The content address of this record's egg blob. Every kind has exactly one; the record signs nothing about it — the eggs sign the record that points at them.
    pub fn eggs_ptr(&self) -> [u8; 32] {
        match self.kind() {
            RecordKind::IdentityCount => rd32(&self.0, IC_EGGS),
            RecordKind::DevicePointer => rd32(&self.0, DP_EGGS),
            RecordKind::DeviceAddress | RecordKind::DeviceAddressSet | RecordKind::ServiceAddressSet => rd32(&self.0, DA_EGGS),
            RecordKind::Empty | RecordKind::Unknown => [0u8; 32],
        }
    }

    // ── DeviceAddress ──
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn new_device_address(
        device_pubkey: &[u8; 32],
        handle_proof: &[u8; 32],
        ip: &[u8; 16],
        port: u16,
        local_ip: &[u8; 16],
        local_port: u16,
        timestamp: i64,
        eggs_ptr: &[u8; 32],
    ) -> Self {
        let mut b = [0u8; STRIDE];
        b[0] = RecordKind::DeviceAddress as u8;
        b[DA_DEVICE..DA_DEVICE + 32].copy_from_slice(device_pubkey);
        b[DA_HANDLE..DA_HANDLE + 32].copy_from_slice(handle_proof);
        b[DA_IP..DA_IP + 16].copy_from_slice(ip);
        b[DA_PORT..DA_PORT + 2].copy_from_slice(&port.to_le_bytes());
        b[DA_LOCAL_IP..DA_LOCAL_IP + 16].copy_from_slice(local_ip);
        b[DA_LOCAL_PORT..DA_LOCAL_PORT + 2].copy_from_slice(&local_port.to_le_bytes());
        b[DA_TIMESTAMP..DA_TIMESTAMP + 8].copy_from_slice(&timestamp.to_le_bytes());
        b[DA_EGGS..DA_EGGS + 32].copy_from_slice(eggs_ptr);
        Record(b)
    }
    /// Mint a SIGNED address record in one step: build, sign the covered bytes with every scheme in `mask` the signer holds, point the record at the blob. Returns the record AND its egg blob — both go to storage.
    ///
    /// The two-step dance is easy to get subtly wrong at a call site (sign the wrong bytes, or sign before a field is final and ship a record that cannot verify), and an address record that fails verification is silently dropped by every reader — so the mistake is invisible until nobody can be found.
    /// Doing it here once means a caller cannot express the broken version.
    /// `mask` is what the chain knows this device can sign with (its declared set) — an egg for an undeclared scheme fails closed at every verifier.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_device_address(
        signer: &impl FleetSigner,
        mask: scheme::Mask,
        handle_proof: &[u8; 32],
        ip: &[u8; 16],
        port: u16,
        local_ip: &[u8; 16],
        local_port: u16,
        timestamp: i64,
    ) -> (Self, Vec<u8>) {
        let device_pubkey = signer.keypair().public.to_bytes();
        let unsigned = Self::new_device_address(&device_pubkey, handle_proof, ip, port, local_ip, local_port, timestamp, &[0u8; 32]);
        let eggs = signer.eggs(&unsigned.address_signing_bytes(), mask);
        let blob = eggs_blob(&[&eggs]);
        (Self::new_device_address(&device_pubkey, handle_proof, ip, port, local_ip, local_port, timestamp, &eggs_ptr(&blob)), blob)
    }

    pub fn handle_proof(&self) -> [u8; 32] {
        match self.kind() {
            RecordKind::DeviceAddress | RecordKind::DeviceAddressSet => rd32(&self.0, DA_HANDLE),
            _ => rd32(&self.0, IC_HANDLE), // IC_HANDLE == DP_HANDLE == 1
        }
    }
    pub fn ip(&self) -> [u8; 16] {
        let mut o = [0u8; 16];
        o.copy_from_slice(&self.0[DA_IP..DA_IP + 16]);
        o
    }
    pub fn port(&self) -> u16 {
        u16::from_le_bytes(self.0[DA_PORT..DA_PORT + 2].try_into().unwrap())
    }
    /// The port the device listens on at its LAN address; 0 = not stated (a record minted before 2026-10-15).
    pub fn local_port(&self) -> u16 {
        u16::from_le_bytes(self.0[DA_LOCAL_PORT..DA_LOCAL_PORT + 2].try_into().unwrap())
    }
    pub fn local_ip(&self) -> [u8; 16] {
        let mut o = [0u8; 16];
        o.copy_from_slice(&self.0[DA_LOCAL_IP..DA_LOCAL_IP + 16]);
        o
    }
    /// The bytes a DEVICE signs to claim both membership and address: domain ‖ handle_proof ‖ device_pubkey ‖ ip ‖ port ‖ local_ip ‖ timestamp.
    /// Deliberately excludes any slot or index, so the record is portable — compaction can relocate it with the device offline, which is the whole reason removal never stalls on a device in a drawer.
    pub fn address_signing_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIGN_ADDRESS.len() + 32 + 32 + 16 + 2 + 16 + 8);
        v.extend_from_slice(SIGN_ADDRESS);
        v.extend_from_slice(&rd32(&self.0, DA_HANDLE));
        v.extend_from_slice(&rd32(&self.0, DA_DEVICE));
        v.extend_from_slice(&self.ip());
        v.extend_from_slice(&self.port().to_le_bytes());
        v.extend_from_slice(&self.local_ip());
        v.extend_from_slice(&self.epoch().to_le_bytes());
        // The LAN port is covered only when stated: a record minted before the field (0 there) signs and verifies exactly as it always did, so the registry and every updated reader accept both.
        let lp = self.local_port();
        if lp != 0 {
            v.extend_from_slice(b"local_port");
            v.extend_from_slice(&lp.to_le_bytes());
        }
        v
    }

    // ── DeviceAddressSet ──
    pub fn new_device_address_set(device_pubkey: &[u8; 32], handle_proof: &[u8; 32], set_ptr: &[u8; 32], timestamp: i64, eggs_ptr: &[u8; 32]) -> Self {
        let mut b = [0u8; STRIDE];
        b[0] = RecordKind::DeviceAddressSet as u8;
        b[DA_DEVICE..DA_DEVICE + 32].copy_from_slice(device_pubkey);
        b[DA_HANDLE..DA_HANDLE + 32].copy_from_slice(handle_proof);
        b[AS_SET..AS_SET + 32].copy_from_slice(set_ptr);
        b[DA_TIMESTAMP..DA_TIMESTAMP + 8].copy_from_slice(&timestamp.to_le_bytes());
        b[DA_EGGS..DA_EGGS + 32].copy_from_slice(eggs_ptr);
        Record(b)
    }
    /// Mint a SIGNED address-set record in one step, as [`sign_device_address`](Self::sign_device_address) does for one address: encode the set, point at it, sign, point at the eggs.
    /// Returns the record, its egg blob and its set blob — all three go to storage.
    /// `timestamp` stamps the set too, and is the slot's monotonic guard: the set a device publishes REPLACES the one before it whole, so an address it no longer has simply is not in the next one.
    pub fn sign_device_address_set(signer: &impl FleetSigner, mask: scheme::Mask, handle_proof: &[u8; 32], entries: &[SetAddr], timestamp: i64) -> (Self, Vec<u8>, Vec<u8>) {
        let device_pubkey = signer.keypair().public.to_bytes();
        let set = address_set_blob(entries, timestamp);
        let set_ptr = address_set_ptr(&set);
        let unsigned = Self::new_device_address_set(&device_pubkey, handle_proof, &set_ptr, timestamp, &[0u8; 32]);
        let eggs = signer.eggs(&unsigned.address_set_signing_bytes(), mask);
        let blob = eggs_blob(&[&eggs]);
        (Self::new_device_address_set(&device_pubkey, handle_proof, &set_ptr, timestamp, &eggs_ptr(&blob)), blob, set)
    }
    /// The content address of this record's set blob.
    pub fn set_ptr(&self) -> [u8; 32] {
        rd32(&self.0, AS_SET)
    }
    /// The bytes a DEVICE signs to claim membership and every address in its set: domain ‖ handle_proof ‖ device_pubkey ‖ set_ptr ‖ timestamp.
    /// The set is covered thru its content address, so a substituted or edited set does not hash to what was signed.
    /// No slot or index, for the same portability `address_signing_bytes` keeps.
    pub fn address_set_signing_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIGN_ADDRESS_SET.len() + 32 + 32 + 32 + 8);
        v.extend_from_slice(SIGN_ADDRESS_SET);
        v.extend_from_slice(&rd32(&self.0, DA_HANDLE));
        v.extend_from_slice(&rd32(&self.0, DA_DEVICE));
        v.extend_from_slice(&self.set_ptr());
        v.extend_from_slice(&self.epoch().to_le_bytes());
        v
    }

    // ── ServiceAddressSet ──
    pub fn new_service_address_set(service: &[u8; 32], label: &[u8; 32], of: Option<u64>, set_ptr: &[u8; 32], timestamp: i64, eggs_ptr: &[u8; 32]) -> Self {
        let mut b = [0u8; STRIDE];
        b[0] = RecordKind::ServiceAddressSet as u8;
        b[SV_KEY..SV_KEY + 32].copy_from_slice(service);
        b[SV_LABEL..SV_LABEL + 32].copy_from_slice(label);
        b[AS_SET..AS_SET + 32].copy_from_slice(set_ptr);
        if let Some(n) = of {
            b[SV_OF_SAID] = 1;
            b[SV_OF..SV_OF + 8].copy_from_slice(&n.to_le_bytes());
        }
        b[DA_TIMESTAMP..DA_TIMESTAMP + 8].copy_from_slice(&timestamp.to_le_bytes());
        b[DA_EGGS..DA_EGGS + 32].copy_from_slice(eggs_ptr);
        Record(b)
    }
    /// Mint a SIGNED service set record in one step: encode the set, point at it, hand the covered bytes to `sign`, point at the eggs it returns.
    /// Returns the record, its egg blob and its set blob; all three go to storage.
    /// `sign` is the service key's holder: bytes in, eggs out. This crate never holds a service key, and the signer need not be a device or a member of anything.
    /// A reader asks for [`SERVICE_EGGS`]; a list short of it is refused there, and by the store.
    pub fn sign_service_address_set(service: &[u8; 32], label: &[u8; 32], of: Option<u64>, entries: &[ServiceAddr], timestamp: i64, sign: impl FnOnce(&[u8]) -> Vec<Egg>) -> (Self, Vec<u8>, Vec<u8>) {
        let set = service_set_blob(entries, timestamp);
        let set_ptr = service_set_ptr(&set);
        let unsigned = Self::new_service_address_set(service, label, of, &set_ptr, timestamp, &[0u8; 32]);
        let eggs = sign(&unsigned.service_set_signing_bytes());
        let blob = eggs_blob(&[&eggs]);
        (Self::new_service_address_set(service, label, of, &set_ptr, timestamp, &eggs_ptr(&blob)), blob, set)
    }
    /// The key this service is named by. Meaningful on a `ServiceAddressSet` only.
    pub fn service_key(&self) -> [u8; 32] {
        rd32(&self.0, SV_KEY)
    }
    /// The hashed label, as [`service_label`] gives it. Meaningful on a `ServiceAddressSet` only.
    pub fn service_label(&self) -> [u8; 32] {
        rd32(&self.0, SV_LABEL)
    }
    /// Which one of its label this record is, where the label covers many; `None` where the label stands alone.
    pub fn service_of(&self) -> Option<u64> {
        (self.0[SV_OF_SAID] == 1).then(|| u64::from_le_bytes(self.0[SV_OF..SV_OF + 8].try_into().unwrap()))
    }
    /// The bytes a SERVICE KEY signs: domain ‖ service_key ‖ label ‖ of (a presence byte, then the number when stated) ‖ set_ptr ‖ timestamp.
    /// The set is covered thru its content address, as a device's is. No handle: a service belongs to a key.
    pub fn service_set_signing_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIGN_SERVICE_SET.len() + 32 + 32 + 1 + 8 + 32 + 8);
        v.extend_from_slice(SIGN_SERVICE_SET);
        v.extend_from_slice(&rd32(&self.0, SV_KEY));
        v.extend_from_slice(&rd32(&self.0, SV_LABEL));
        match self.service_of() {
            Some(n) => {
                v.push(1);
                v.extend_from_slice(&n.to_le_bytes());
            }
            None => v.push(0),
        }
        v.extend_from_slice(&self.set_ptr());
        v.extend_from_slice(&self.epoch().to_le_bytes());
        v
    }

    /// The bytes a CURRENT MEMBER signs to place a pointer: domain ‖ handle_proof ‖ index ‖ epoch ‖ device_pubkey.
    /// The index IS covered here — that is what stops a placement being replayed into a different slot.
    /// Combined with the slot's monotonic epoch (which this placement itself set), a placement can never be replayed into its own slot either.
    pub fn placement_signing_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIGN_PLACEMENT.len() + 32 + 4 + 8 + 32);
        v.extend_from_slice(SIGN_PLACEMENT);
        v.extend_from_slice(&rd32(&self.0, DP_HANDLE));
        v.extend_from_slice(&self.index().to_le_bytes());
        v.extend_from_slice(&self.epoch().to_le_bytes());
        v.extend_from_slice(&rd32(&self.0, DP_DEVICE));
        v
    }

    /// The bytes a CURRENT MEMBER signs to attest a device count: domain ‖ handle_proof ‖ count ‖ epoch ‖ departing_pubkey.
    /// The departing pubkey is inside the signature so a witness cannot be replayed to attest a different removal.
    pub fn count_signing_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIGN_COUNT.len() + 32 + 4 + 8 + 32);
        v.extend_from_slice(SIGN_COUNT);
        v.extend_from_slice(&rd32(&self.0, IC_HANDLE));
        v.extend_from_slice(&self.count().to_le_bytes());
        v.extend_from_slice(&self.epoch().to_le_bytes());
        v.extend_from_slice(&rd32(&self.0, IC_DEPARTING));
        v
    }

    /// The bytes a DEPARTING DEVICE signs to consent to its own removal: domain ‖ handle_proof ‖ device_pubkey ‖ epoch.
    /// Consent-only: no device removes another, so this is required alongside the witness — and it is the departing device's own key, which nobody else holds.
    pub fn departure_signing_bytes(handle_proof: &[u8; 32], device: &[u8; 32], epoch: i64) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIGN_DEPART.len() + 32 + 32 + 8);
        v.extend_from_slice(SIGN_DEPART);
        v.extend_from_slice(handle_proof);
        v.extend_from_slice(device);
        v.extend_from_slice(&epoch.to_le_bytes());
        v
    }
}


// ════════════════════════════════════════════════════════════════════════════════════════════
// EGG BLOBS — the signatures live OUT of the record, behind a content-addressed pointer.
//
// A record is a fixed 256-byte stride; a three-scheme signature set is ~8.6 KB. Inlining was never going to fit, and a variable slot would break the one-read layout. So a record carries the 32-byte hash of a blob holding its egg lists, and the blob lives beside it in the same store. The hash is the integrity: a substituted or truncated blob does not hash to the pointer, and the eggs in a genuine blob sign the record's covered bytes.
// One list for an address or a placement; two for a count — the witness's eggs, then the departing device's consent (empty on an add).
// ════════════════════════════════════════════════════════════════════════════════════════════

/// Pack egg lists into one blob: for each list, `u16 LE` byte length then the list's wire form (empty list → length 0).
pub fn eggs_blob(lists: &[&[Egg]]) -> Vec<u8> {
    let mut v = Vec::new();
    for l in lists {
        let bytes = if l.is_empty() { Vec::new() } else { crate::pq::eggs_to_bytes(l) };
        v.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        v.extend_from_slice(&bytes);
    }
    v
}

/// Unpack exactly `n` lists from a blob. `None` on any framing fault, trailing bytes, or a list that is not a well-formed egg list.
pub fn eggs_blob_lists(blob: &[u8], n: usize) -> Option<Vec<Vec<Egg>>> {
    let mut out = Vec::with_capacity(n);
    let mut rest = blob;
    for _ in 0..n {
        // WHY/PROOF: the blob is fetched from storage a peer wrote — a length prefix or list may run past the end, and plain slicing would panic.
        let len = u16::from_le_bytes(rest.get(..2)?.try_into().ok()?) as usize;
        rest = &rest[2..];
        let bytes = rest.get(..len)?;
        rest = &rest[len..];
        out.push(if len == 0 { Vec::new() } else { crate::pq::eggs_from_bytes(bytes).ok()? });
    }
    if !rest.is_empty() {
        return None;
    }
    Some(out)
}

/// The content address a record stores for its blob.
pub fn eggs_ptr(blob: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(DOMAIN_EGGS).update(blob).finalize().as_bytes()
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// ADDRESS SETS — every address a device has, behind a content-addressed pointer.
//
// One 256-byte slot holds one v6 and one LAN address at most; a device can have several of each (two or four global v6, a reflexive v4 and v6, a VPN, a Wi-Fi Direct group). So the set lives out of the slot, as the eggs do: a complete VSF document, one `addr` section per address, its content address in the record and under the device's signature.
// Staleness is the publish itself: every set replaces the last whole, the slot's epoch guard refuses an older one, and within a set `seen` orders the entries so a reader tries the freshest first. Nothing ages on a timer.
// ════════════════════════════════════════════════════════════════════════════════════════════

/// What an address in a set is to the device that published it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrKind {
    /// Bound on one of the device's own interfaces: a LAN v4, a global v6 (stable or temporary), a VPN.
    Interface = 0,
    /// Where the outside world saw the device — a NAT's mapping, v4 or v6, from a reflexive probe.
    Reflexive = 1,
    /// The Wi-Fi Direct group address, present only while a group is up.
    WifiDirect = 2,
    /// A kind this build does not know: a newer writer's. Still an address worth trying, so it is kept, never dropped.
    Unknown = 255,
}

impl AddrKind {
    fn from_u64(n: u64) -> Self {
        match n {
            0 => AddrKind::Interface,
            1 => AddrKind::Reflexive,
            2 => AddrKind::WifiDirect,
            _ => AddrKind::Unknown,
        }
    }
}

/// One address of a device's set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetAddr {
    pub addr: core::net::SocketAddr,
    pub kind: AddrKind,
    /// Eagle time (oscillations) the device last saw itself at this address.
    pub seen: i64,
}

/// The section name each address rides in.
const ADDR_SECTION: &str = "addr";

/// Encode a set as a complete VSF document stamped `timestamp`: one `addr` section per entry, the IP as its honest type (`ni` v4, `nj` v6), the port as `np`, the kind as an unsigned, `seen` as Eagle time.
/// More than [`ADDRESS_SET_MAX`] entries is the caller's bug, and panics: a reader would refuse the set, and the device would be unreachable without a word.
pub fn address_set_blob(entries: &[SetAddr], timestamp: i64) -> Vec<u8> {
    use vsf::VsfType;
    assert!(entries.len() <= ADDRESS_SET_MAX, "an address set of {} entries is over the cap every reader holds", entries.len());
    let mut b = vsf::VsfBuilder::new().creation_time_oscillations(timestamp).provenance_only();
    for e in entries {
        let ip = match e.addr.ip() {
            core::net::IpAddr::V4(v4) => VsfType::ni(v4.octets()),
            core::net::IpAddr::V6(v6) => VsfType::nj(v6.octets()),
        };
        b = b.add_section(
            ADDR_SECTION,
            alloc::vec![
                (String::from("ip"), ip),
                (String::from("port"), VsfType::np(e.addr.port())),
                (String::from("kind"), VsfType::u(e.kind as usize, false)),
                (String::from("seen"), VsfType::e(vsf::types::EtType::e6(e.seen))),
            ],
        );
    }
    b.build().expect("an address set of typed fields always encodes")
}

/// The content address a set record stores for its set blob.
pub fn address_set_ptr(blob: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(DOMAIN_ADDRESS_SET_BLOB).update(blob).finalize().as_bytes()
}

/// Read a set back, freshest first. `None` when the document does not verify, holds more than [`ADDRESS_SET_MAX`] entries, or an entry lacks its address or port — a malformed set is absence, never a partial read.
/// A missing `kind` or `seen` reads as `Unknown` / 0, so a field a newer writer moves does not lose the address.
pub fn address_set_entries(blob: &[u8]) -> Option<Vec<SetAddr>> {
    use vsf::VsfType;
    // WHY/PROOF: the blob is peer-written — the cap bounds the parse before any of it is trusted.
    if blob.len() > ADDRESS_SET_BLOB_MAX {
        return None;
    }
    let (header, end) = vsf::verification::read_verified(blob, None).ok()?;
    let sections = header.sections(blob, end).ok()?;
    // WHY/PROOF: peer-written — a set past the cap is not a device's addresses, and every reader would spend a candidate per entry; counted before any entry is read, bogus ones included.
    if sections.iter().filter(|s| s.name == ADDR_SECTION).count() > ADDRESS_SET_MAX {
        return None;
    }
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.name == ADDR_SECTION) {
        let ip = match s.get_field("ip").and_then(|f| f.values.first())? {
            VsfType::ni(b) => core::net::IpAddr::from(*b),
            VsfType::nj(b) => core::net::IpAddr::from(*b),
            _ => return None,
        };
        let port = match s.get_field("port").and_then(|f| f.values.first())? {
            VsfType::np(p) => *p,
            _ => return None,
        };
        let addr = core::net::SocketAddr::new(ip, port);
        // An address no peer can be reached at (unspecified, multicast, v4 broadcast, port zero) is dropped, never merged: the set is peer-written, and the gate is the one every candidate passes (security audit FGTW-07). Private and link-local stay; they are the LAN.
        if crate::traverse::gather::is_bogus_addr(&addr) {
            continue;
        }
        out.push(SetAddr {
            addr,
            kind: s.uint("kind").map(AddrKind::from_u64).unwrap_or(AddrKind::Unknown),
            seen: s.eagle("seen").unwrap_or(0),
        });
    }
    out.sort_by(|a, b| b.seen.cmp(&a.seen));
    Some(out)
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// SERVICE SETS — where a key's service answers, behind a content-addressed pointer.
//
// A device's set says where a device is; a service's says where a server is, and a server may have no number of its own (a bucket behind a shared front is reached by its name) or be one thing at a fixed place on somebody else's host (a carrier's own icon).
// So an entry is a number or a name, says what is spoken there, and may name a place on the host.
// The order is the signer's: a reader tries the first entry first, which is how a move is published (the new address first, the old one second).
// ════════════════════════════════════════════════════════════════════════════════════════════

/// What is spoken at a service's address. The numbers are forever: a set already published says them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceWay {
    /// Plain HTTP over TCP.
    Http = 0,
    /// HTTP over TLS.
    Https = 1,
    /// Photon Transport.
    PhotonTransport = 2,
    /// The phonebook's own frames.
    Phonebook = 3,
    /// A way this build does not speak: a newer writer's. The entry is kept as written and a reader skips it.
    Unknown = 255,
}

impl ServiceWay {
    pub fn from_u64(n: u64) -> Self {
        match n {
            0 => ServiceWay::Http,
            1 => ServiceWay::Https,
            2 => ServiceWay::PhotonTransport,
            3 => ServiceWay::Phonebook,
            _ => ServiceWay::Unknown,
        }
    }
}

/// Where one entry of a service set points: a number, or a name where the host has none of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAt {
    Number(core::net::SocketAddr),
    Name { host: String, port: u16 },
}

/// One address of a service's set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAddr {
    pub at: ServiceAt,
    /// What is spoken there, as written: a [`ServiceWay`] number. Kept raw so a way this build does not know survives a read and a re-encode.
    pub way: u64,
    /// The place on the host, as the host spells it, where the service is one thing at a fixed place and not a server of its own.
    pub path: Option<String>,
}

impl ServiceAddr {
    pub fn way(&self) -> ServiceWay {
        ServiceWay::from_u64(self.way)
    }
}

/// Whether `host` is a DNS name a set may carry: one to 253 bytes of letters, digits, hyphens and dots.
/// WHY/PROOF: the name is peer-written on read, and on the wire it is NUL-terminated text handed to a resolver; a byte outside this set (a NUL, a slash, a space) would end the field early or reach the resolver as something other than a name.
fn service_host_ok(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Encode a service set as a complete VSF document stamped `timestamp`: one `addr` section per entry in the order given, a number as `ip` (`ni` v4, `nj` v6) or a name as `name` (`nn`), the port as `np`, the way as an unsigned, the path as ASCII text where there is one.
/// More than [`SERVICE_SET_MAX`] entries, a name that is not a DNS name, or a path that is not ASCII is the caller's bug, and panics: a reader would refuse the set, and the service would be unreachable without a word.
pub fn service_set_blob(entries: &[ServiceAddr], timestamp: i64) -> Vec<u8> {
    use vsf::VsfType;
    assert!(entries.len() <= SERVICE_SET_MAX, "a service set of {} entries is over the cap every reader holds", entries.len());
    let mut b = vsf::VsfBuilder::new().creation_time_oscillations(timestamp).provenance_only();
    for e in entries {
        let mut fields = Vec::new();
        let port = match &e.at {
            ServiceAt::Number(addr) => {
                let ip = match addr.ip() {
                    core::net::IpAddr::V4(v4) => VsfType::ni(v4.octets()),
                    core::net::IpAddr::V6(v6) => VsfType::nj(v6.octets()),
                };
                fields.push((String::from("ip"), ip));
                addr.port()
            }
            ServiceAt::Name { host, port } => {
                assert!(service_host_ok(host), "a service set names a host that is not a DNS name");
                fields.push((String::from("name"), VsfType::nn(host.clone())));
                *port
            }
        };
        fields.push((String::from("port"), VsfType::np(port)));
        fields.push((String::from("way"), VsfType::u(e.way as usize, false)));
        if let Some(path) = &e.path {
            fields.push((String::from("path"), VsfType::a(vsf::types::Ascii::new(path.clone()).expect("a service path is ASCII"))));
        }
        b = b.add_section(ADDR_SECTION, fields);
    }
    b.build().expect("a service set of typed fields always encodes")
}

/// The content address a service record stores for its set blob.
pub fn service_set_ptr(blob: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(DOMAIN_SERVICE_SET_BLOB).update(blob).finalize().as_bytes()
}

/// Read a service set back in the order it was written. `None` when the document does not verify, holds more than [`SERVICE_SET_MAX`] entries, or an entry is neither a number nor a name, is both, lacks its port or its way, or carries a malformed name or path: a malformed set is absence, never a partial read.
/// A numbered entry no peer can be reached at is dropped, as a device's is.
pub fn service_set_entries(blob: &[u8]) -> Option<Vec<ServiceAddr>> {
    use vsf::VsfType;
    // WHY/PROOF: the blob is peer-written, and the cap bounds the parse before any of it is trusted.
    if blob.len() > SERVICE_SET_BLOB_MAX {
        return None;
    }
    let (header, end) = vsf::verification::read_verified(blob, None).ok()?;
    let sections = header.sections(blob, end).ok()?;
    // WHY/PROOF: peer-written, and a reader spends a connection attempt per entry; counted before any entry is read.
    if sections.iter().filter(|s| s.name == ADDR_SECTION).count() > SERVICE_SET_MAX {
        return None;
    }
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.name == ADDR_SECTION) {
        let port = match s.get_field("port").and_then(|f| f.values.first())? {
            VsfType::np(p) => *p,
            _ => return None,
        };
        let way = s.uint("way")?;
        let path = match s.get_field("path").and_then(|f| f.values.first()) {
            None => None,
            Some(VsfType::a(p)) => Some(String::from(p.as_str())),
            Some(_) => return None,
        };
        let ip = s.get_field("ip").and_then(|f| f.values.first());
        let name = s.get_field("name").and_then(|f| f.values.first());
        let at = match (ip, name) {
            (Some(VsfType::ni(b)), None) => ServiceAt::Number(core::net::SocketAddr::new(core::net::IpAddr::from(*b), port)),
            (Some(VsfType::nj(b)), None) => ServiceAt::Number(core::net::SocketAddr::new(core::net::IpAddr::from(*b), port)),
            // A port of zero names nothing to connect to, on a name as on a number.
            (None, Some(VsfType::nn(host))) if service_host_ok(host) && port != 0 => ServiceAt::Name { host: host.clone(), port },
            _ => return None,
        };
        if let ServiceAt::Number(addr) = &at {
            if crate::traverse::gather::is_bogus_addr(addr) {
                continue;
            }
        }
        out.push(ServiceAddr { at, way, path });
    }
    Some(out)
}

/// The store's shape check on a service record's eggs: one list, with an egg of every family in [`SERVICE_EGGS`].
/// A store holds no service key's bundle, so it verifies the anchor egg alone; this refuses a record that could never pass a reader, before it takes a slot.
pub fn service_eggs_complete(blob: &[u8]) -> bool {
    // WHY/PROOF: the blob is peer-written, and the cap bounds the parse.
    if blob.len() > EGGS_BLOB_MAX {
        return false;
    }
    let Some(lists) = eggs_blob_lists(blob, 1) else { return false };
    scheme::covers_family(crate::pq::egg_mask(&lists[0]), SERVICE_EGGS)
}

/// How a reader judges a record's eggs: for a given signer, which bundle verifies it and which schemes its egg list must cover — or `None` for the anchor alone (Ed25519 from the key named in the record, nothing more required).
/// [`anchor_only`](Self::anchor_only) answers `None` for everyone; that is what a reader without the chain can apply, and is exactly the assurance the old inline signature gave. A reader holding the fold answers a current member with the chain's declared bundle at its floor (a stripped list fails there), and a signer it does not know — a device that has since departed, consenting to its own removal — with `None`.
pub struct EggPolicy<'a> {
    pub for_signer: &'a dyn Fn(&[u8; 32]) -> Option<(KeyBundle, scheme::Mask)>,
}

fn anchor(_: &[u8; 32]) -> Option<(KeyBundle, scheme::Mask)> {
    None
}

impl EggPolicy<'_> {
    pub fn anchor_only() -> EggPolicy<'static> {
        EggPolicy { for_signer: &anchor }
    }
    fn judge(&self, signer: &[u8; 32]) -> (KeyBundle, scheme::Mask) {
        (self.for_signer)(signer).unwrap_or_else(|| (KeyBundle::ed25519_only(signer), scheme::MASK_BASE))
    }
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// SLICE — a gapped, sorted, fixed-stride array of one slice's records.
//
// TWO INVARIANTS, and every operation exists to preserve them:
// (1) SORTED by key ascending.
// (2) NO RECORD LEFT OF ITS IDEAL SLOT — `slot_of(key) <= actual`.
//
// (2) is what makes an empty slot prove absence: a lookup starts at the ideal slot and walks RIGHT, so anything that existed would be at or before the first gap.
// Break (2) and records silently become unfindable while still sitting in the file.
//
// The gaps are not slack.
// They are why the computed slot lands exactly rather than approximately, and why a lookup is one block read instead of a multi-probe search.
// ════════════════════════════════════════════════════════════════════════════════════════════

/// Why a write was refused.
/// Every variant is a refusal to corrupt an invariant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceError {
    /// No gap between the ideal slot and the end of the slice — the slice must grow, or the key belongs to a neighbour.
    Full,
    /// Not strictly greater than the epoch the slot already holds.
    /// The monotonic rule doing its job: replay, a stale writer, or the loser of a concurrent write.
    StaleEpoch { stored: i64, incoming: i64 },
    /// The record's own contents do not hash into this slice.
    WrongSlice { expected: u32, got: u32 },
    /// An empty record was offered for insertion.
    EmptyRecord,
}

/// One slice:
/// `SLICE_SLOTS` records, flat, addressed by slot index.
/// A flat byte buffer rather than parsed structs, because that IS the on-disk / mmap layout — an address update is a byte patch at `slot * STRIDE`, not a re-encode.
pub struct Slice {
    slice_bits: u32,
    slice_id: u32,
    buf: Vec<u8>,
    fill: usize,
}

impl Slice {
    pub fn new(slice_bits: u32, slice_id: u32) -> Self {
        Slice { slice_bits, slice_id, buf: vec![0u8; SLICE_SLOTS * STRIDE], fill: 0 }
    }

    pub fn slice_id(&self) -> u32 { self.slice_id }
    pub fn slice_bits(&self) -> u32 { self.slice_bits }
    pub fn fill(&self) -> usize { self.fill }
    pub fn fill_ratio(&self) -> f32 { self.fill as f32 / SLICE_SLOTS as f32 }
    /// Past the band's top the network should move to `slice_bits + 1`; below its floor, back down.
    /// The caller owns storage, so it owns the resize.
    pub fn wants_grow(&self) -> bool { self.fill_ratio() > FILL_MAX }
    pub fn wants_shrink(&self) -> bool { self.fill_ratio() < FILL_MIN }

    fn ideal(&self, key: &Key) -> usize { slot_of(key, self.slice_bits) }

    pub fn at(&self, slot: usize) -> Record {
        let mut r = [0u8; STRIDE];
        r.copy_from_slice(&self.buf[slot * STRIDE..(slot + 1) * STRIDE]);
        Record(r)
    }
    fn put(&mut self, slot: usize, rec: &Record) {
        self.buf[slot * STRIDE..(slot + 1) * STRIDE].copy_from_slice(&rec.0);
    }
    fn clear(&mut self, slot: usize) {
        self.buf[slot * STRIDE..(slot + 1) * STRIDE].fill(0);
    }

    /// Find a key.
    /// Walks right from the ideal slot; stops on a match, on an empty slot (absence proven), or once sort order has passed the target (also absence).
    /// Returns the slot so callers can patch in place — an address update is same key, same length, same slot, which is why it takes no lock and shifts nothing.
    pub fn lookup(&self, key: &Key) -> Option<(usize, Record)> {
        let mut s = self.ideal(key);
        while s < SLICE_SLOTS {
            let rec = self.at(s);
            if rec.is_empty() {
                return None;
            }
            match rec.key() {
                // A newer writer's kind: occupied, its key unknowable here, so it is stepped past and never ends the probe.
                None => s += 1,
                Some(k) if &k == key => return Some((s, rec)),
                Some(k) if k.as_slice() > key.as_slice() => return None,
                _ => s += 1,
            }
        }
        None
    }

    /// Insert or replace, enforcing the monotonic epoch rule on replace.
    ///
    /// At the ideal slot: step right past SMALLER keys; on a LARGER key, shift that run one slot right and drop in.
    /// Shifting on larger is what preserves sort order — stepping past everything would let a late arrival land after a bigger key, and range scans (a handle's devices, a slice dump) would quietly stop being ordered while every lookup still passed.
    pub fn insert(&mut self, rec: &Record) -> Result<usize, SliceError> {
        let key = rec.key().ok_or(SliceError::EmptyRecord)?;
        let sid = slice_of(&key, self.slice_bits);
        if sid != self.slice_id {
            return Err(SliceError::WrongSlice { expected: self.slice_id, got: sid });
        }

        let mut s = self.ideal(&key);
        while s < SLICE_SLOTS {
            let occ = self.at(s);
            if occ.is_empty() {
                self.put(s, rec);
                self.fill += 1;
                return Ok(s);
            }
            match occ.key() {
                // A newer writer's kind is never written over and never moved by its own order (unknowable here): the insert steps past it.
                None => s += 1,
                Some(k) if k == key => {
                    if rec.epoch() <= occ.epoch() {
                        return Err(SliceError::StaleEpoch { stored: occ.epoch(), incoming: rec.epoch() });
                    }
                    self.put(s, rec);
                    return Ok(s);
                }
                Some(k) if k.as_slice() < key.as_slice() => s += 1,
                Some(_) => {
                    let gap = self.next_gap(s).ok_or(SliceError::Full)?;
                    let mut j = gap;
                    while j > s {
                        let prev = self.at(j - 1);
                        self.put(j, &prev);
                        j -= 1;
                    }
                    self.put(s, rec);
                    self.fill += 1;
                    return Ok(s);
                }
            }
        }
        Err(SliceError::Full)
    }

    fn next_gap(&self, from: usize) -> Option<usize> {
        (from..SLICE_SLOTS).find(|&s| self.at(s).is_empty())
    }

    /// Remove — the exact inverse of insert, so nothing accumulates.
    /// No tombstones: whatever insert does, remove undoes, and the slice is indistinguishable from one the record never entered.
    ///
    /// Pulls the following run LEFT into the freed slot, but only while a record's ideal slot is at or before its destination.
    /// A record dragged left of its own ideal becomes permanently unfindable, because lookups start at the ideal and only ever scan right.
    /// Sorted order means the first record that cannot move left implies none after it can — every later key is larger, so its ideal is at least as far right.
    pub fn remove(&mut self, key: &Key) -> bool {
        let Some((slot, _)) = self.lookup(key) else { return false };
        self.clear(slot);
        self.fill -= 1;

        let mut free = slot;
        let mut j = slot + 1;
        while j < SLICE_SLOTS {
            let rec = self.at(j);
            let Some(k) = rec.key() else { break };
            if self.ideal(&k) > free { break; }
            self.put(free, &rec);
            free = j;
            j += 1;
        }
        self.clear(free);
        true
    }

    /// Every occupied slot in key order — the enumeration a slice host serves.
    /// The phonebook is deliberately open and every record is self-describing, so a dump is meaningful to any reader.
    pub fn iter(&self) -> impl Iterator<Item = (usize, Record)> + '_ {
        (0..SLICE_SLOTS).filter_map(move |s| {
            let r = self.at(s);
            (!r.is_empty()).then_some((s, r))
        })
    }

    /// The raw fixed-stride body — what an mmap'd file holds verbatim and what ships inside a VSF document.
    pub fn as_bytes(&self) -> &[u8] { &self.buf }

    /// Adopt a raw body, recounting fill.
    /// Rejects a body that is not exactly one slice.
    pub fn from_bytes(slice_bits: u32, slice_id: u32, buf: Vec<u8>) -> Option<Self> {
        if buf.len() != SLICE_SLOTS * STRIDE { return None; }
        let mut s = Slice { slice_bits, slice_id, buf, fill: 0 };
        s.fill = (0..SLICE_SLOTS).filter(|&i| !s.at(i).is_empty()).count();
        Some(s)
    }

    /// Do both invariants hold?
    /// The property tests lean on this; it is also the cheapest possible repair check for a host that has just adopted a slice from a peer.
    pub fn check_invariants(&self) -> Result<(), String> {
        let mut last: Option<Key> = None;
        for (slot, rec) in self.iter() {
            // A newer writer's kind has no key this build can compute; its place is that writer's to check.
            let Some(k) = rec.key() else { continue };
            if self.ideal(&k) > slot {
                return Err(format!("record left of its ideal: ideal {} at slot {slot}", self.ideal(&k)));
            }
            if let Some(prev) = last {
                if k.as_slice() <= prev.as_slice() {
                    return Err(format!("out of order at slot {slot}"));
                }
            }
            last = Some(k);
        }
        Ok(())
    }
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// VERIFICATION
//
// Each check answers exactly one question, and the split matters: a signature proves WHO wrote something, never that they were ENTITLED to.
// Membership is the caller's check, because only the caller holds the registry state to answer it.
// ════════════════════════════════════════════════════════════════════════════════════════════

impl Record {
    /// The common check: the blob is within the cap and hashes to the record's pointer, unpacks to `n_lists`, and list `idx` verifies against the signer's bundle over `msg` at the policy's required set.
    fn verify_list(&self, blob: &[u8], idx: usize, n_lists: usize, signer: &[u8; 32], msg: &[u8], policy: &EggPolicy<'_>) -> bool {
        // WHY/PROOF: the blob is peer-written — the size cap bounds the work spent hashing and parsing hostile input.
        if blob.len() > EGGS_BLOB_MAX || eggs_ptr(blob) != self.eggs_ptr() {
            return false;
        }
        let Some(lists) = eggs_blob_lists(blob, n_lists) else { return false };
        let (bundle, required) = policy.judge(signer);
        // DECLARED, not strict: a device signs with every scheme it holds, while a reader without the chain holds only the anchor. The strict rule rejected every such record for want of a Falcon key (2026-09-20 → 2026-10-21: every one of a fleet's phonebook records "Unverified", address lookups dead for a month). Each egg the reader CAN check must verify, the rest are skipped, and the policy's floor must still be covered by verified eggs — an anchor-only reader gets exactly the Ed25519 assurance it always had.
        crate::pq::verify_eggs_declared(&lists[idx], &bundle, msg, required)
    }

    /// Self-verifying: the device signed its own address, and the key it signed with is in the record.
    /// Proves "the holder of this device key claims this address under this identity".
    ///
    /// Does NOT prove the device belongs to that identity's fleet — a stranger can sign a row for any `handle_proof` they scraped.
    /// That binding is the PRIMARY registry's job (a current member placed a pointer to this device).
    pub fn verify_address_with(&self, blob: &[u8], policy: &EggPolicy<'_>) -> bool {
        self.kind() == RecordKind::DeviceAddress
            && self.verify_list(blob, 0, 1, &self.device_pubkey(), &self.address_signing_bytes(), policy)
    }
    pub fn verify_address(&self, blob: &[u8]) -> bool {
        self.verify_address_with(blob, &EggPolicy::anchor_only())
    }

    /// The set record's check: the device signed it (as [`verify_address_with`](Self::verify_address_with), and with the same caveat — a signature is not membership), the set blob is within its cap and hashes to the signed pointer, and it parses as a set.
    /// A set that fails any of these is absence, never a partial read.
    pub fn verify_address_set_with(&self, eggs: &[u8], set: &[u8], policy: &EggPolicy<'_>) -> bool {
        self.kind() == RecordKind::DeviceAddressSet
            // WHY/PROOF: the set is peer-written — the cap bounds the work spent hashing and parsing hostile input.
            && set.len() <= ADDRESS_SET_BLOB_MAX
            && address_set_ptr(set) == self.set_ptr()
            && address_set_entries(set).is_some()
            && self.verify_list(eggs, 0, 1, &self.device_pubkey(), &self.address_set_signing_bytes(), policy)
    }
    pub fn verify_address_set(&self, eggs: &[u8], set: &[u8]) -> bool {
        self.verify_address_set_with(eggs, set, &EggPolicy::anchor_only())
    }

    /// The service record's check: the service key signed it, the set blob is within its cap and hashes to the signed pointer, and it parses as a set.
    /// `policy` is where the three eggs are asked for: a reader that ships the service key's bundle answers that key with the bundle and [`SERVICE_EGGS`]; [`EggPolicy::anchor_only`] checks the Ed25519 egg alone, which is what a store can do.
    /// A record that passes says the key's holder wrote it, and nothing about what the service serves.
    pub fn verify_service_set_with(&self, eggs: &[u8], set: &[u8], policy: &EggPolicy<'_>) -> bool {
        self.kind() == RecordKind::ServiceAddressSet
            // WHY/PROOF: the set is peer-written, and the cap bounds the work spent hashing and parsing hostile input.
            && set.len() <= SERVICE_SET_BLOB_MAX
            && service_set_ptr(set) == self.set_ptr()
            && service_set_entries(set).is_some()
            && self.verify_list(eggs, 0, 1, &self.service_key(), &self.service_set_signing_bytes(), policy)
    }
    pub fn verify_service_set(&self, eggs: &[u8], set: &[u8]) -> bool {
        self.verify_service_set_with(eggs, set, &EggPolicy::anchor_only())
    }

    /// The placement was signed by the device that claims to have made it.
    ///
    /// The caller MUST separately confirm that `placer()` is a CURRENT member — a departed member's signature is still cryptographically valid forever, and treating it as authority would let a device removed months ago keep rearranging the registry.
    pub fn verify_placement_with(&self, blob: &[u8], policy: &EggPolicy<'_>) -> bool {
        self.kind() == RecordKind::DevicePointer
            && self.verify_list(blob, 0, 1, &self.placer(), &self.placement_signing_bytes(), policy)
    }
    pub fn verify_placement(&self, blob: &[u8]) -> bool {
        self.verify_placement_with(blob, &EggPolicy::anchor_only())
    }

    /// The count was attested by the device that claims to have witnessed it.
    /// Same caveat: the caller confirms the witness is current.
    pub fn verify_count_with(&self, blob: &[u8], policy: &EggPolicy<'_>) -> bool {
        self.kind() == RecordKind::IdentityCount
            && self.verify_list(blob, 0, 2, &self.witness(), &self.count_signing_bytes(), policy)
    }
    pub fn verify_count(&self, blob: &[u8]) -> bool {
        self.verify_count_with(blob, &EggPolicy::anchor_only())
    }

    /// A removal is only consented if the DEPARTING device signed its own departure.
    /// No device removes another, so this is required in addition to a current member's witness — and it is the leaver's own key, which nobody else holds.
    ///
    /// `true` for an add (nothing departed).
    /// A removal missing these eggs is NOT consent.
    pub fn verify_departure_with(&self, blob: &[u8], policy: &EggPolicy<'_>) -> bool {
        if self.kind() != RecordKind::IdentityCount { return false; }
        let Some(dev) = self.departing() else { return true };
        let msg = Record::departure_signing_bytes(&self.handle_proof(), &dev, self.epoch());
        self.verify_list(blob, 1, 2, &dev, &msg, policy)
    }
    pub fn verify_departure(&self, blob: &[u8]) -> bool {
        self.verify_departure_with(blob, &EggPolicy::anchor_only())
    }
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// PROJECTION — the fold is the truth, the registry is its readable shadow.
//
// Any CURRENT member converges its own identity's registry onto the folded member set: appends get placement-signed pointers at fresh tail indices, removals pop-and-swap (the tail pointer relocates into the hole — the address core is index-free by design, so relocation needs nobody online), and the count re-attests.
// Writes are idempotent and epoch-guarded, so racing siblings settle on whichever plan lands last — race-and-converge, no lease, no owner.
// ════════════════════════════════════════════════════════════════════════════════════════════

/// The stored primary-registry state for one identity, as read back from storage: the count record, the dense pointer run, and the egg blobs they point at (keyed by content address, so order and duplicates are irrelevant).
/// `pointers[i]` is expected to carry index `i`.
#[derive(Debug, Clone, Default)]
pub struct RegistryView {
    pub count: Option<Record>,
    pub pointers: Vec<Record>,
    pub blobs: alloc::collections::BTreeMap<[u8; 32], Vec<u8>>,
}

impl RegistryView {
    /// File an egg blob under its content address.
    pub fn add_blob(&mut self, blob: Vec<u8>) {
        // WHY/PROOF: blobs arrive from storage peers wrote — an oversize one is refused before it is filed in memory.
        if blob.len() <= EGGS_BLOB_MAX {
            self.blobs.insert(eggs_ptr(&blob), blob);
        }
    }
    /// The blob a record points at, if we hold it.
    pub fn blob(&self, rec: &Record) -> Option<&[u8]> {
        self.blobs.get(&rec.eggs_ptr()).map(|v| v.as_slice())
    }

    /// Structural + cryptographic verification at the anchor: right kinds, right identity, dense indices, every Ed25519 egg checks.
    pub fn verify(&self, handle_proof: &[u8; 32]) -> bool {
        self.verify_with(handle_proof, &EggPolicy::anchor_only())
    }

    /// `verify` under a reader's own policy — the chain's declared bundles at its floor, for a reader that holds the fold.
    /// Membership of the SIGNERS is deliberately not checked here — that needs the fold, which the caller holds (verify_placement's caveat applies).
    pub fn verify_with(&self, handle_proof: &[u8; 32], policy: &EggPolicy<'_>) -> bool {
        if let Some(c) = &self.count {
            let Some(blob) = self.blob(c) else { return false };
            if !c.verify_count_with(blob, policy) || !c.verify_departure_with(blob, policy) || c.handle_proof() != *handle_proof {
                return false;
            }
            if c.count() as usize != self.pointers.len() {
                return false;
            }
        } else if !self.pointers.is_empty() {
            return false; // pointers without a count have no attested extent
        }
        for (i, p) in self.pointers.iter().enumerate() {
            let Some(blob) = self.blob(p) else { return false };
            if !p.verify_placement_with(blob, policy) || p.handle_proof() != *handle_proof || p.index() as usize != i {
                return false;
            }
        }
        true
    }

    /// The device set the registry currently points at, in index order.
    pub fn devices(&self) -> Vec<[u8; 32]> {
        self.pointers.iter().map(|p| p.device_pubkey()).collect()
    }
}

/// The minimal record writes that converge the stored registry onto the folded member set, each with the egg blob its record points at.
/// Empty when already in sync.
/// Every emitted record carries `epoch` (strictly newer than any stored, or storage rejects it — pass eagle-now).
/// `mask` is the signer's chain-declared scheme set. `departing` is the leaver's own consent eggs over [`Record::departure_signing_bytes`] when this convergence removes it; a fold-driven removal whose consent already lives in the CHAIN may pass `None` — chain readers still see the consent, registry-only readers see an unconsented shrink and can fetch the chain.
pub fn registry_plan(
    signer: &impl FleetSigner,
    mask: scheme::Mask,
    handle_proof: &[u8; 32],
    fold: &[[u8; 32]],
    view: &RegistryView,
    epoch: i64,
    departing: Option<(&[u8; 32], &[Egg])>,
) -> Vec<(Record, Vec<u8>)> {
    let placer: [u8; 32] = signer.keypair().public.to_bytes();
    let current = view.devices();

    // Pop-and-swap: a removed slot takes the tail pointer, the run stays dense, untouched indices keep their records (and their epochs) exactly as stored.
    let mut list = current.clone();
    let mut i = 0;
    while i < list.len() {
        if fold.contains(&list[i]) {
            i += 1;
        } else {
            let last = list.len() - 1;
            list.swap(i, last);
            list.pop();
            // Do not advance: the swapped-in tail needs the same check.
        }
    }
    for d in fold {
        if !list.contains(d) {
            list.push(*d);
        }
    }

    let mut out = Vec::new();
    for (idx, dev) in list.iter().enumerate() {
        // WHY/PROOF: internal, but not in range: `list` gains the fold's new devices, so it can be longer than `current` and indexing would panic.
        if current.get(idx) == Some(dev) {
            continue; // this slot is already right — leave its stored record alone
        }
        let unsigned = Record::new_device_pointer(handle_proof, idx as u32, dev, epoch, &placer, &[0u8; 32]);
        let eggs = signer.eggs(&unsigned.placement_signing_bytes(), mask);
        let blob = eggs_blob(&[&eggs]);
        out.push((Record::new_device_pointer(handle_proof, idx as u32, dev, epoch, &placer, &eggs_ptr(&blob)), blob));
    }

    let count_stale = view
        .count
        .as_ref()
        .map(|c| c.count() as usize != list.len())
        .unwrap_or(true);
    if !out.is_empty() || count_stale {
        let leaver = departing.map(|(d, _)| d);
        let unsigned = Record::new_identity_count(handle_proof, list.len() as u32, epoch, &placer, leaver, &[0u8; 32]);
        let eggs = signer.eggs(&unsigned.count_signing_bytes(), mask);
        let blob = eggs_blob(&[&eggs, departing.map(|(_, e)| e).unwrap_or(&[])]);
        out.push((Record::new_identity_count(handle_proof, list.len() as u32, epoch, &placer, leaver, &eggs_ptr(&blob)), blob));
    }
    out
}

// ════════════════════════════════════════════════════════════════════════════════════════════
// TRANSPORT — a slice body inside a complete VSF document.
//
// COMPLETE FILES ONLY: the body ships with a header carrying its geometry (slice_bits, slice_id, fill) and a BLAKE3 provenance hash, so a receiving host knows how to address what it was handed and can reject a torn transfer.
// The body itself is an UNBOXED section — raw fixed-stride bytes, byte-addressable, exactly what an mmap'd file holds — because wrapping a million records as schema fields would defeat the entire point of the layout.
//
// The provenance hash covers a SNAPSHOT in transit.
// It is not maintained across in-place updates (that would be 33 minutes of BLAKE3 per IP change at 10 TB); per-record signatures are the durable integrity, and this hash only says "the bytes you received are the bytes that were sent".
// ════════════════════════════════════════════════════════════════════════════════════════════

/// The unboxed section holding the fixed-stride body.
pub const SLICE_SECTION: &str = "pb_slice";

impl Slice {
    /// Wrap this slice as a complete VSF document for transport.
    pub fn to_document(&self) -> Result<Vec<u8>, String> {
        use vsf::VsfType;
        vsf::VsfBuilder::new()
            .creation_time_oscillations(crate::now_oscillations())
            .provenance_only()
            .add_inline_field("slice_bits", vec![VsfType::u3(self.slice_bits as u8)])
            .add_inline_field("slice_id", vec![VsfType::u5(self.slice_id)])
            .add_inline_field("fill", vec![VsfType::u5(self.fill as u32)])
            .add_unboxed(SLICE_SECTION, self.buf.clone())
            .build()
    }

    /// Read a slice back from a transport document.
    /// Verified: the header must decode and its provenance hash must be self-consistent before a single record is trusted.
    ///
    /// Geometry comes from the document, not from the caller's assumption — a host serving width `n` while the network moves to `n+1` must not silently reinterpret a body at the wrong width.
    pub fn from_document(doc: &[u8]) -> Result<Self, String> {
        let (header, _) = vsf::verification::read_verified(doc, None)
            .map_err(|e| format!("phonebook slice failed verified read: {e}"))?;

        let field = header
            .fields
            .iter()
            .find(|f| f.name == SLICE_SECTION)
            .ok_or_else(|| format!("no '{SLICE_SECTION}' section in document TOC"))?;
        let start = field.offset_bytes;
        // WHY/PROOF: offset and size come from a fetched document header — a hostile pair can overflow usize, and the range must also fit the document before it is sliced.
        let end = start
            .checked_add(field.size_bytes)
            .ok_or("slice byte range overflows")?;
        if end > doc.len() {
            return Err(format!("slice range {start}..{end} out of bounds ({} bytes)", doc.len()));
        }

        let read_num = |name: &str| -> Result<u64, String> {
            header
                .fields
                .iter()
                .find(|f| f.name == name)
                .and_then(|f| f.inline_values.first())
                .and_then(vsf_u64)
                .ok_or_else(|| format!("missing header field '{name}'"))
        };
        let slice_bits = read_num("slice_bits")? as u32;
        let slice_id = read_num("slice_id")? as u32;

        Slice::from_bytes(slice_bits, slice_id, doc[start..end].to_vec())
            .ok_or_else(|| format!("body is {} bytes, expected {}", end - start, SLICE_SLOTS * STRIDE))
    }
}

/// Unsigned VSF integers arrive at whatever width fits, so match every one rather than assuming.
fn vsf_u64(v: &vsf::VsfType) -> Option<u64> {
    use vsf::VsfType as T;
    Some(match v {
        T::u3(n) => *n as u64,
        T::u4(n) => *n as u64,
        T::u5(n) => *n as u64,
        T::u6(n) => *n,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests run at `slice_bits = 0` — ONE slice covering the whole keyspace — so a few thousand records land in it directly.
    /// At the production width (2^24 slices) hitting one specific slice by brute force would take ~3e10 hashes.
    /// The slot arithmetic under test is identical either way; only the field above it moves.
    const TB: u32 = 0;

    fn ptr(seed: u32, epoch: i64) -> Record {
        let hp = *blake3::hash(&seed.to_le_bytes()).as_bytes();
        Record::new_device_pointer(&hp, seed % 7, &[9u8; 32], epoch, &[8u8; 32], &[0u8; 32])
    }

    fn populate(n: usize) -> (Slice, Vec<Record>) {
        let mut s = Slice::new(TB, 0);
        let mut made = Vec::new();
        for seed in 0..n as u32 {
            let r = ptr(seed, 100);
            if s.insert(&r).is_ok() { made.push(r); }
        }
        (s, made)
    }

    // ── addressing ──

    /// The slot must be a pure bit-field of the key.
    /// If this ever needs a division or a float, the "one read, no refine step" guarantee is gone.
    #[test]
    fn slot_is_a_bitfield_not_arithmetic() {
        for n in 0u32..2000 {
            let key = *blake3::hash(&n.to_le_bytes()).as_bytes();
            let top = u64::from_be_bytes(key[..8].try_into().unwrap());
            for bits in [0u32, 4, 12, 24] {
                let expect_slot = ((top >> (64 - bits - SLOT_BITS)) & ((1 << SLOT_BITS) - 1)) as usize;
                assert_eq!(slot_of(&key, bits), expect_slot);
                assert!(slot_of(&key, bits) < SLICE_SLOTS);
            }
            assert_eq!(slice_of(&key, 0), 0, "width 0 = one slice for everything");
        }
    }

    /// Domain separation. handle_proof already keys the fleet chain, fstate, fanout, bindreq and inbox — an undomained hash would put the phonebook in all of their keyspaces at once.
    #[test]
    fn domains_do_not_collide() {
        let x = [7u8; 32];
        assert_ne!(key_identity(&x), key_pointer(&x, 0));
        assert_ne!(key_pointer(&x, 0), key_address(&x));
        assert_ne!(key_identity(&x), key_address(&x));
        assert_ne!(key_pointer(&x, 0), key_pointer(&x, 1), "index must change the address");
    }

    /// Consecutive device indices must scatter.
    /// If they clustered, one identity's devices would collide with each other by construction and probe distance would scale with fleet size — the clumping this addressing exists to avoid.
    #[test]
    fn pointer_indices_scatter() {
        let hp = [3u8; 32];
        let mut slots: Vec<usize> = (0..8).map(|i| slot_of(&key_pointer(&hp, i), TB)).collect();
        slots.sort_unstable();
        slots.dedup();
        assert_eq!(slots.len(), 8, "eight indices must not share slots");
    }

    /// A record's key is DERIVED, never stored, so contents and address cannot disagree.
    #[test]
    fn key_is_derived_from_contents() {
        let hp = [1u8; 32];
        let r = Record::new_device_pointer(&hp, 3, &[2u8; 32], 5, &[4u8; 32], &[0u8; 32]);
        assert_eq!(r.key().unwrap(), key_pointer(&hp, 3));
        assert!(Record::empty().key().is_none());
    }

    // ── slice invariants ──

    /// The core promise: findable at or after the computed slot, and the walk stays inside one 4 KiB block (16 slots).
    /// If this regresses, "one read per lookup" is gone.
    #[test]
    fn every_record_findable_within_one_block() {
        let (s, made) = populate(2400); // ~58% fill, the production design point
        assert!(made.len() > 2000);
        for r in &made {
            let k = r.key().unwrap();
            let (slot, found) = s.lookup(&k).expect("must be findable");
            assert_eq!(found.key().unwrap(), k);
            assert!(slot - slot_of(&k, TB) < 16, "walk escaped one block");
        }
    }

    /// Invariant (2).
    /// Violating it is silent corruption: the record is still in the file, but a lookup starting at its ideal and scanning right never reaches it.
    #[test]
    fn no_record_left_of_its_ideal_slot() {
        let (s, _) = populate(3000);
        s.check_invariants().expect("invariants hold after inserts");
    }

    /// Invariant (1).
    /// Catches stepping right past a LARGER key instead of shifting it — every lookup would still pass while the array quietly stopped being sorted.
    #[test]
    fn insert_preserves_sort_order() {
        let (s, made) = populate(3000);
        let keys: Vec<Key> = s.iter().map(|(_, r)| r.key().unwrap()).collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted, "slice must read back in ascending key order");
        let mut d = keys.clone();
        d.dedup();
        assert_eq!(d.len(), made.len(), "no key lost or duplicated");
    }

    /// An empty slot must PROVE absence — that is what bounds the walk.
    #[test]
    fn empty_slot_proves_absence() {
        let (s, _) = populate(1200);
        assert!(s.lookup(&ptr(999_999, 1).key().unwrap()).is_none());
    }

    /// Remove is the exact inverse of insert.
    /// Both invariants must survive every single removal.
    #[test]
    fn remove_is_the_inverse_of_insert() {
        let (mut s, made) = populate(2000);
        for (n, r) in made.iter().enumerate() {
            let k = r.key().unwrap();
            assert!(s.remove(&k), "remove must find the key");
            assert!(s.lookup(&k).is_none(), "removed key must be gone");
            s.check_invariants().unwrap_or_else(|e| panic!("after removal {n}: {e}"));
        }
        assert_eq!(s.fill(), 0);
    }

    /// Interleaved churn — the case a hand-written sequence misses.
    /// A wrong left-shift guard shows up here as a record still in the buffer but unfindable.
    #[test]
    fn random_churn_keeps_every_record_findable() {
        let (mut s, made) = populate(1500);
        let mut live = made;
        let mut rng = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };

        for _ in 0..400 {
            if live.is_empty() { break; }
            let i = (next() % live.len() as u64) as usize;
            if next() % 2 == 0 {
                assert!(s.remove(&live[i].key().unwrap()));
                live.swap_remove(i);
            } else {
                let b = live[i];
                let bumped = Record::new_device_pointer(
                    &b.handle_proof(), b.index(), &b.device_pubkey(),
                    b.epoch() + 1, &b.placer(), &b.eggs_ptr());
                s.insert(&bumped).expect("epoch bump accepted");
                live[i] = bumped;
            }
            s.check_invariants().expect("invariants hold through churn");
        }
        for r in &live {
            assert!(s.lookup(&r.key().unwrap()).is_some(), "live record became unfindable");
        }
    }

    // ── the monotonic rule, and the attacks it closes ──

    /// Strictly greater or nothing.
    /// Equal is refused too — that is what serialises two concurrent writers without any old/new bookkeeping.
    #[test]
    fn epoch_must_strictly_increase() {
        let mut s = Slice::new(TB, 0);
        let r = ptr(1, 100);
        s.insert(&r).expect("first insert");
        for e in [100i64, 99, 0, -5] {
            let same = Record::new_device_pointer(
                &r.handle_proof(), r.index(), &r.device_pubkey(), e, &r.placer(), &r.eggs_ptr());
            assert!(matches!(s.insert(&same), Err(SliceError::StaleEpoch { .. })),
                "epoch {e} must be refused against stored 100");
        }
        let newer = Record::new_device_pointer(
            &r.handle_proof(), r.index(), &r.device_pubkey(), 101, &r.placer(), &r.eggs_ptr());
        assert!(s.insert(&newer).is_ok());
    }

    /// The shuffle attack, all three replay targets.
    /// Each is closed by a DIFFERENT rule, so this asserts all three are still present.
    /// Remove any one and reordering opens up.
    #[test]
    fn placement_replay_fails_at_every_target() {
        let mut s = Slice::new(TB, 0);
        let victim = ptr(11, 100);
        let vkey = victim.key().unwrap();
        s.insert(&victim).expect("place victim");

        // (a) into its OWN slot: the placement itself set that epoch, and epochs only rise.
        assert!(matches!(s.insert(&victim), Err(SliceError::StaleEpoch { .. })),
            "a placement can never be replayed into the slot it belongs to");

        // (b) into a DIFFERENT index: the index is inside both the key derivation and the placement signature, so it cannot be moved without becoming a different record.
        let moved = Record::new_device_pointer(
            &victim.handle_proof(), victim.index() + 1, &victim.device_pubkey(),
            victim.epoch(), &victim.placer(), &victim.eggs_ptr());
        assert_ne!(moved.key().unwrap(), vkey, "changing the index changes the address");
        assert_ne!(moved.placement_signing_bytes(), victim.placement_signing_bytes(),
            "the signature covers the index, so it does not carry over");

        // (c) into an EMPTIED slot: only the tail is ever emptied, and it is emptied because it is now out of range.
        // Landing there is inert until the count rises, which needs a current member's witness signature.
        s.remove(&vkey);
        assert!(s.insert(&victim).is_ok(), "an emptied slot accepts it");
        assert!(s.lookup(&vkey).is_some(), "…but readers gate on index < N, so it is never read");
    }

    /// Signing bytes must be domain-separated and must commit to what they claim.
    /// A signature over one role must never verify in another.
    #[test]
    fn signing_bytes_are_domain_separated() {
        let hp = [1u8; 32];
        let p = Record::new_device_pointer(&hp, 0, &[2u8; 32], 5, &[3u8; 32], &[0u8; 32]);
        let a = Record::new_device_address(&[2u8; 32], &hp, &[0u8; 16], 80, &[0u8; 16], 0, 5, &[0u8; 32]);
        let c = Record::new_identity_count(&hp, 3, 5, &[3u8; 32], None, &[0u8; 32]);

        assert!(p.placement_signing_bytes().starts_with(SIGN_PLACEMENT));
        assert!(a.address_signing_bytes().starts_with(SIGN_ADDRESS));
        assert!(c.count_signing_bytes().starts_with(SIGN_COUNT));
        assert!(Record::departure_signing_bytes(&hp, &[2u8; 32], 5).starts_with(SIGN_DEPART));

        // The address signature covers handle_proof, so a device cannot be planted under another identity — the gap that lets a stranger mint a row for any scraped handle_proof today.
        let other = Record::new_device_address(&[2u8; 32], &[9u8; 32], &[0u8; 16], 80, &[0u8; 16], 0, 5, &[0u8; 32]);
        assert_ne!(a.address_signing_bytes(), other.address_signing_bytes());
    }

    /// Removal is consent-only: the departing device's own signature AND a current member's witness.
    /// The record carries both, and the witness commits to WHICH device departed, so a witness cannot be replayed to attest a different removal.
    #[test]
    fn removal_carries_consent_and_witness() {
        let hp = [1u8; 32];
        let leaver = [7u8; 32];
        let add = Record::new_identity_count(&hp, 3, 10, &[3u8; 32], None, &[1u8; 32]);
        assert!(add.departing().is_none(), "an add has no departing device");

        let rem = Record::new_identity_count(&hp, 2, 11, &[3u8; 32], Some(&leaver), &[1u8; 32]);
        let dev = rem.departing().expect("a removal names the departing device");
        assert_eq!(dev, leaver);
        assert_eq!(rem.eggs_ptr(), [1u8; 32], "the consent eggs ride the blob the record points at");
        assert_ne!(add.count_signing_bytes(), rem.count_signing_bytes(),
            "the witness signature commits to which device departed");
    }

    // ── structure ──

    /// A record must not be insertable into a slice its own contents do not address.
    #[test]
    fn record_must_belong_to_its_slice() {
        let mut s = Slice::new(4, 15); // width 4, slice 15
        let r = ptr(1, 100);
        let actual = slice_of(&r.key().unwrap(), 4);
        if actual != 15 {
            assert!(matches!(s.insert(&r), Err(SliceError::WrongSlice { .. })));
        }
    }

    /// Round-tripping the raw body preserves both invariants and the fill count — the body is what an mmap'd file holds and what ships inside a VSF document, so it must survive verbatim.
    #[test]
    fn raw_body_round_trips() {
        let (s, made) = populate(1500);
        let restored = Slice::from_bytes(TB, 0, s.as_bytes().to_vec()).expect("valid body");
        assert_eq!(restored.fill(), made.len());
        restored.check_invariants().expect("invariants survive a round trip");
        for r in &made {
            assert!(restored.lookup(&r.key().unwrap()).is_some());
        }
        assert!(Slice::from_bytes(TB, 0, vec![0u8; 10]).is_none(), "a short body is rejected");
    }

    // ── signatures ──

    fn kp(seed: u8) -> crate::keys::Keypair {
        crate::keys::Keypair::from_seed(&[seed; 32])
    }
    fn pk(k: &crate::keys::Keypair) -> [u8; 32] {
        k.public.to_bytes()
    }
    /// A one-list blob signed by `k` over `msg` at the anchor, and its pointer.
    fn blob_for(k: &crate::keys::Keypair, msg: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let blob = eggs_blob(&[&k.eggs(msg, scheme::MASK_BASE)]);
        let ptr = eggs_ptr(&blob);
        (blob, ptr)
    }
    const B: scheme::Mask = scheme::MASK_BASE;

    /// THE LAN PORT (2026-10-15): stated, it is signed — a tampered port does not verify; unstated (0), the record signs byte-for-byte as it did before the field, so a registry and readers built with this crate accept both generations.
    #[test]
    fn the_lan_port_is_signed_when_stated_and_old_records_still_verify() {
        let dev = kp(1);
        let hp = [7u8; 32];
        let (r, blob) = Record::sign_device_address(&dev, B, &hp, &[1u8; 16], 49189, &[2u8; 16], 4383, 42);
        assert!(r.verify_address(&blob));
        assert_eq!(r.local_port(), 4383);
        let ptr = eggs_ptr(&blob);
        let moved = Record::new_device_address(&pk(&dev), &hp, &[1u8; 16], 49189, &[2u8; 16], 4384, 42, &ptr);
        assert!(!moved.verify_address(&blob), "a changed LAN port must not verify");
        let (old, old_blob) = Record::sign_device_address(&dev, B, &hp, &[1u8; 16], 49189, &[2u8; 16], 0, 42);
        assert!(old.verify_address(&old_blob));
        assert!(!old.address_signing_bytes().windows(10).any(|w| w == b"local_port"), "an unstated port adds nothing to the signed bytes");
    }

    /// A FULL-BUNDLE device (Ed25519 + Falcon + SPHINCS+, as every attested device signs) publishes a record an anchor-only reader verifies: the Ed25519 egg checks, the PQ eggs it holds no key for are skipped, and a tampered field still fails (field 2026-10-21: the strict rule had rejected every such record for a month).
    #[cfg(feature = "client")]
    #[test]
    fn a_full_bundle_record_verifies_for_an_anchor_only_reader() {
        let dev = crate::pq::SigningBundle::derive(b"a phone with all three schemes");
        let (r, blob) = Record::sign_device_address(&dev, crate::fleet::scheme::MASK_ALL, &[9u8; 32], &[1u8; 16], 4383, &[2u8; 16], 0, 7);
        assert_eq!(eggs_blob_lists(&blob, 1).unwrap()[0].len(), 3, "the record carries all three eggs");
        assert!(r.verify_address(&blob), "an anchor-only reader verifies the Ed25519 egg and skips the rest");
        let mut tampered = r.clone();
        tampered.0[DA_HANDLE] ^= 1;
        assert!(!tampered.verify_address(&blob), "a covered field still binds");
    }

    /// The one-step mint must produce exactly what the hand-rolled two-step produces, and must verify.
    /// This is the helper the client publishes through, so a regression here is an unfindable device rather than a visible error.
    #[test]
    fn sign_device_address_mints_a_verifying_record() {
        let dev = kp(3);
        let hp = [8u8; 32];
        let (minted, blob) = Record::sign_device_address(&dev, B, &hp, &[4u8; 16], 4383, &[5u8; 16], 0, 99);
        assert!(minted.verify_address(&blob), "a minted record must verify");

        let unsigned = Record::new_device_address(&pk(&dev), &hp, &[4u8; 16], 4383, &[5u8; 16], 0, 99, &[0u8; 32]);
        let (blob2, ptr) = blob_for(&dev, &unsigned.address_signing_bytes());
        let expected = Record::new_device_address(&pk(&dev), &hp, &[4u8; 16], 4383, &[5u8; 16], 0, 99, &ptr);
        assert_eq!(minted.0, expected.0, "the one-step mint must equal the two-step");
        assert_eq!(blob, blob2);
        assert_eq!(minted.key(), Some(key_address(&pk(&dev))), "keyed by device pubkey alone");
    }

    fn sample_set() -> Vec<SetAddr> {
        use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        let v6 = |last: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last));
        alloc::vec![
            SetAddr { addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23)), 4383), kind: AddrKind::Interface, seen: 10 },
            SetAddr { addr: SocketAddr::new(v6(1), 4383), kind: AddrKind::Interface, seen: 30 },
            SetAddr { addr: SocketAddr::new(v6(2), 4383), kind: AddrKind::Interface, seen: 20 },
            SetAddr { addr: SocketAddr::new(v6(3), 4383), kind: AddrKind::Interface, seen: 40 },
            SetAddr { addr: SocketAddr::new(v6(4), 4383), kind: AddrKind::Interface, seen: 5 },
            SetAddr { addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 51234), kind: AddrKind::Reflexive, seen: 50 },
        ]
    }

    /// An address no peer can be reached at is dropped from a set on read, and the rest of the set still reads (security audit FGTW-07).
    #[test]
    fn a_bogus_set_address_is_dropped_not_merged() {
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        let mut entries = sample_set();
        entries.push(SetAddr { addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 4383), kind: AddrKind::Interface, seen: 60 });
        entries.push(SetAddr { addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 0), kind: AddrKind::Reflexive, seen: 70 });
        let back = address_set_entries(&address_set_blob(&entries, 77)).expect("the set still reads");
        assert_eq!(back.len(), sample_set().len());
        assert!(back.iter().all(|e| !crate::traverse::gather::is_bogus_addr(&e.addr)));
    }

    /// FOUR v6 ADDRESSES (Nick 2026-11-01: "I could have two ipv6 addy's per device, or four"): a set carries every one, signs, verifies, and reads back freshest first, under its own key.
    #[test]
    fn an_address_set_carries_every_address_and_verifies() {
        let dev = kp(5);
        let hp = [6u8; 32];
        let entries = sample_set();
        let (rec, eggs, set) = Record::sign_device_address_set(&dev, B, &hp, &entries, 77);
        assert!(rec.verify_address_set(&eggs, &set));
        assert_eq!(rec.kind(), RecordKind::DeviceAddressSet);
        assert_eq!(rec.key(), Some(key_address_set(&pk(&dev))));
        assert_ne!(rec.key(), Some(key_address(&pk(&dev))), "the set lives beside the single-address record, never on top of it");
        assert_eq!((rec.device_pubkey(), rec.handle_proof(), rec.epoch()), (pk(&dev), hp, 77));
        let back = address_set_entries(&set).expect("a set we encoded reads back");
        assert_eq!(back.len(), entries.len());
        assert!(back.windows(2).all(|w| w[0].seen >= w[1].seen), "freshest first");
        for e in &entries {
            assert!(back.contains(e), "every address survives the round trip: {:?}", e);
        }
        assert!(set.len() < ADDRESS_SET_BLOB_MAX);
    }

    /// The set is under the signature thru its pointer: another set, an edited set, or a record re-pointed at another set does not verify.
    #[test]
    fn a_substituted_address_set_does_not_verify() {
        let dev = kp(6);
        let (rec, eggs, set) = Record::sign_device_address_set(&dev, B, &[1u8; 32], &sample_set(), 9);
        let other = address_set_blob(&sample_set()[..2], 9);
        assert!(!rec.verify_address_set(&eggs, &other), "a different set does not hash to the signed pointer");
        let repointed = Record::new_device_address_set(&pk(&dev), &[1u8; 32], &address_set_ptr(&other), 9, &rec.eggs_ptr());
        assert!(!repointed.verify_address_set(&eggs, &other), "re-pointing breaks the signature");
        let mut edited = set.clone();
        let last = edited.len() - 1;
        edited[last] ^= 1;
        assert!(!rec.verify_address_set(&eggs, &edited));
        assert!(!rec.verify_address(&eggs), "a set record is not an address record");
    }

    /// An older build reads kind 4 as Empty, so publishing the set beside the single-address record breaks no reader in the field.
    #[test]
    fn an_old_reader_sees_a_set_record_as_empty() {
        let (rec, _, _) = Record::sign_device_address_set(&kp(7), B, &[2u8; 32], &sample_set(), 3);
        assert_eq!(rec.0[0], 4);
        assert_eq!(RecordKind::from_byte(6), RecordKind::Unknown, "a kind byte this build does not know is occupied, never empty");
    }

    /// The record crosses the wire to the seed as its raw 256 bytes (the blob beside it) and is reconstructed there before `verify_address` runs.
    /// A stride change or a lossy copy would break publication silently, so pin the exact byte-for-byte round trip the worker's `pb_put` performs.
    #[test]
    fn address_record_survives_a_raw_stride_round_trip() {
        let dev = kp(4);
        let (r, blob) = Record::sign_device_address(&dev, B, &[2u8; 32], &[7u8; 16], 4383, &[6u8; 16], 0, 1234);

        let wire: Vec<u8> = r.0.to_vec();
        assert_eq!(wire.len(), STRIDE, "the wire form is exactly one stride");

        let mut back = [0u8; STRIDE];
        back.copy_from_slice(&wire);
        let restored = Record(back);
        assert!(restored.verify_address(&blob), "a round-tripped record still verifies");
        assert_eq!(restored.key(), r.key());
        assert_eq!(restored.epoch(), 1234, "the monotonic guard reads the same epoch back");
    }

    /// A device signs its own address, and the record self-verifies against the key inside it.
    /// Tampering with ANY covered field must break it — that is the whole integrity story, since there is no whole-file hash maintained across updates.
    /// The pointer is not covered: the eggs sign the record, the record merely locates them — so a swapped blob fails the hash, and a swapped field fails the eggs.
    #[test]
    fn address_record_self_verifies_and_detects_tampering() {
        let dev = kp(1);
        let hp = [5u8; 32];
        let (r, blob) = Record::sign_device_address(&dev, B, &hp, &[1u8; 16], 7953, &[2u8; 16], 0, 42);
        let ptr = r.eggs_ptr();
        assert!(r.verify_address(&blob), "a correctly signed address must verify");

        // Every covered field: flip it, the eggs must fail.
        let bad_ip = Record::new_device_address(&pk(&dev), &hp, &[9u8; 16], 7953, &[2u8; 16], 0, 42, &ptr);
        assert!(!bad_ip.verify_address(&blob), "a redirected IP must not verify");
        let bad_port = Record::new_device_address(&pk(&dev), &hp, &[1u8; 16], 1, &[2u8; 16], 0, 42, &ptr);
        assert!(!bad_port.verify_address(&blob), "a changed port must not verify");
        let bad_ts = Record::new_device_address(&pk(&dev), &hp, &[1u8; 16], 7953, &[2u8; 16], 0, 43, &ptr);
        assert!(!bad_ts.verify_address(&blob), "a replayed timestamp must not verify");
        let bad_hp = Record::new_device_address(&pk(&dev), &[6u8; 32], &[1u8; 16], 7953, &[2u8; 16], 0, 42, &ptr);
        assert!(!bad_hp.verify_address(&blob), "planting the device under another identity must not verify");

        // The blob must be THE blob: a byte flipped, a truncation, or a different (even valid) blob fails the pointer.
        let mut flipped = blob.clone();
        flipped[3] ^= 1;
        assert!(!r.verify_address(&flipped), "a blob that does not hash to the pointer is not this record's");
        assert!(!r.verify_address(&blob[..blob.len() - 1]));
        let (other, _) = blob_for(&dev, b"something else");
        assert!(!r.verify_address(&other));
        let mut huge = blob.clone();
        huge.resize(EGGS_BLOB_MAX + 1, 0);
        assert!(!r.verify_address(&huge), "over the cap is refused before hashing");

        // Another device cannot sign this device's row.
        let attacker = kp(2);
        let (forged, fptr) = blob_for(&attacker, &r.address_signing_bytes());
        let bad_key = Record::new_device_address(&pk(&dev), &hp, &[1u8; 16], 7953, &[2u8; 16], 0, 42, &fptr);
        assert!(!bad_key.verify_address(&forged), "eggs by another key must not verify");
    }

    /// A reader with the chain holds a record to the fleet's floor: eggs verify against the declared bundle, and a list short of the required set fails even though its Ed25519 egg is good.
    #[cfg(feature = "client")]
    #[test]
    fn policy_holds_a_record_to_the_floor() {
        let dev = crate::pq::SigningBundle::derive(b"phonebook-device");
        let full = dev.public();
        let hp = [5u8; 32];
        let all = full.mask();
        let (r, blob) = Record::sign_device_address(&dev, all, &hp, &[1u8; 16], 7953, &[2u8; 16], 0, 42);
        let for_signer = |who: &[u8; 32]| (who == &full.ed25519()).then(|| (full.clone(), all));
        let strict = EggPolicy { for_signer: &for_signer };
        assert!(r.verify_address_with(&blob, &strict), "the full set verifies at the full floor");
        // Nick 2026-10-21 (option 1): an anchor-only reader checks the Ed25519 egg and skips the eggs it holds no key for — the strict "every listed egg must verify" rule had rejected every full-bundle record for a month; the chain policy above still holds the record to the full floor.
        assert!(r.verify_address(&blob), "anchor-only verifies the Ed25519 egg and skips the post-quantum ones");

        let (short, short_blob) = Record::sign_device_address(dev.keypair(), B, &hp, &[1u8; 16], 7953, &[2u8; 16], 0, 43);
        assert!(short.verify_address(&short_blob), "Ed25519 alone is fine below the floor");
        assert!(!short.verify_address_with(&short_blob, &strict), "and a stripped list fails at it");
    }

    /// A placement verifies against the placer named in it — but that is only WHO, never WHETHER they were entitled.
    /// A departed member's signature stays valid forever, so the caller must check current membership separately; this test pins that the check is genuinely absent here.
    #[test]
    fn placement_verifies_signer_but_not_membership() {
        let placer = kp(3);
        let hp = [1u8; 32];
        let base = Record::new_device_pointer(&hp, 2, &[7u8; 32], 10, &pk(&placer), &[0u8; 32]);
        let (blob, ptr) = blob_for(&placer, &base.placement_signing_bytes());
        let r = Record::new_device_pointer(&hp, 2, &[7u8; 32], 10, &pk(&placer), &ptr);
        assert!(r.verify_placement(&blob));

        // Same eggs, different index → different signing bytes → fails.
        // This is target (b) of the shuffle attack, closed cryptographically rather than by convention.
        let moved = Record::new_device_pointer(&hp, 3, &[7u8; 32], 10, &pk(&placer), &ptr);
        assert!(!moved.verify_placement(&blob), "a placement cannot be replayed at another index");

        // A stranger's placement verifies as THEIRS — proving the caller must gate on membership.
        let stranger = kp(9);
        let sbase = Record::new_device_pointer(&hp, 2, &[7u8; 32], 11, &pk(&stranger), &[0u8; 32]);
        let (sblob, sptr) = blob_for(&stranger, &sbase.placement_signing_bytes());
        let srec = Record::new_device_pointer(&hp, 2, &[7u8; 32], 11, &pk(&stranger), &sptr);
        assert!(srec.verify_placement(&sblob), "eggs are valid — membership is the CALLER's check");
    }

    /// Consent-only removal: the departing device's own eggs are required, and an unsigned or wrongly-signed departure is not consent.
    /// An add has nothing to prove.
    #[test]
    fn departure_requires_the_leavers_own_signature() {
        let leaver = kp(4);
        let witness = kp(5);
        let hp = [1u8; 32];

        let add_blob = eggs_blob(&[&witness.eggs(b"x", B), &[]]);
        let add = Record::new_identity_count(&hp, 3, 10, &pk(&witness), None, &eggs_ptr(&add_blob));
        assert!(add.verify_departure(&add_blob), "an add has no departure to prove");

        let msg = Record::departure_signing_bytes(&hp, &pk(&leaver), 11);
        let good_blob = eggs_blob(&[&witness.eggs(b"x", B), &leaver.eggs(&msg, B)]);
        let good = Record::new_identity_count(&hp, 2, 11, &pk(&witness), Some(&pk(&leaver)), &eggs_ptr(&good_blob));
        assert!(good.verify_departure(&good_blob), "the leaver's own eggs are consent");

        let forged_blob = eggs_blob(&[&witness.eggs(b"x", B), &witness.eggs(&msg, B)]); // a member signing on the leaver's behalf
        let bad = Record::new_identity_count(&hp, 2, 11, &pk(&witness), Some(&pk(&leaver)), &eggs_ptr(&forged_blob));
        assert!(!bad.verify_departure(&forged_blob), "no device removes another — a member cannot sign for the leaver");

        let empty_blob = eggs_blob(&[&witness.eggs(b"x", B), &[]]);
        let unsigned = Record::new_identity_count(&hp, 2, 11, &pk(&witness), Some(&pk(&leaver)), &eggs_ptr(&empty_blob));
        assert!(!unsigned.verify_departure(&empty_blob), "a removal with no consent eggs is not consent");

        let wrong_epoch = Record::new_identity_count(&hp, 2, 12, &pk(&witness), Some(&pk(&leaver)), &eggs_ptr(&good_blob));
        assert!(!wrong_epoch.verify_departure(&good_blob), "the departure is bound to its epoch");
    }

    /// The witness attests the count AND which device departed, so it cannot be replayed against a different removal.
    #[test]
    fn count_witness_commits_to_the_departure() {
        let witness = kp(6);
        let hp = [1u8; 32];
        let leaver = [7u8; 32];
        let base = Record::new_identity_count(&hp, 2, 11, &pk(&witness), Some(&leaver), &[0u8; 32]);
        let blob = eggs_blob(&[&witness.eggs(&base.count_signing_bytes(), B), &[]]);
        let ptr = eggs_ptr(&blob);
        let r = Record::new_identity_count(&hp, 2, 11, &pk(&witness), Some(&leaver), &ptr);
        assert!(r.verify_count(&blob));

        let other_leaver = Record::new_identity_count(&hp, 2, 11, &pk(&witness), Some(&[8u8; 32]), &ptr);
        assert!(!other_leaver.verify_count(&blob), "the witness names WHICH device departed");
        let other_count = Record::new_identity_count(&hp, 5, 11, &pk(&witness), Some(&leaver), &ptr);
        assert!(!other_count.verify_count(&blob), "the witness attests a specific count");
    }

    /// The blob codec frames each list, refuses trailing bytes, and round-trips an empty list.
    #[test]
    fn egg_blob_round_trips_and_fails_closed() {
        let k = kp(1);
        let a = k.eggs(b"a", B);
        let blob = eggs_blob(&[&a, &[]]);
        let lists = eggs_blob_lists(&blob, 2).unwrap();
        assert_eq!(lists, vec![a.clone(), vec![]]);
        assert!(eggs_blob_lists(&blob, 1).is_none(), "wrong list count is trailing bytes");
        assert!(eggs_blob_lists(&blob, 3).is_none(), "wrong list count is truncation");
        assert!(eggs_blob_lists(&blob[..blob.len() - 1], 2).is_none());
        assert_ne!(eggs_ptr(&blob), eggs_ptr(&eggs_blob(&[&a])), "the pointer commits to the framing");
    }

    // ── transport ──

    /// A slice ships as a COMPLETE VSF file: header, provenance hash, geometry, and the raw fixed-stride body as an unboxed section.
    /// Round-trip must preserve every record and both invariants, and the geometry must come from the document rather than the caller.
    #[test]
    fn slice_round_trips_through_a_vsf_document() {
        let (s, made) = populate(1500);
        let doc = s.to_document().expect("build document");
        assert!(doc.starts_with(b"R\xc3\x85<"), "must carry the R\u{c5}< magic");
        let (header, _) = vsf::verification::read_verified(&doc, None).expect("verified read");
        assert!(matches!(header.provenance_hash, vsf::VsfType::hp(ref h) if h.len() == 32),
            "a slice in transit carries a provenance hash so a torn transfer is detectable");

        let back = Slice::from_document(&doc).expect("read back");
        assert_eq!(back.slice_bits(), s.slice_bits(), "geometry comes from the document");
        assert_eq!(back.slice_id(), s.slice_id());
        assert_eq!(back.fill(), made.len());
        back.check_invariants().expect("invariants survive transport");
        for r in &made {
            assert!(back.lookup(&r.key().unwrap()).is_some());
        }
    }

    /// A corrupted document must be refused before any record is trusted.
    #[test]
    fn corrupt_document_is_rejected() {
        let (s, _) = populate(200);
        let mut doc = s.to_document().expect("build");
        let n = doc.len();
        doc[n / 2] ^= 0xFF;
        assert!(Slice::from_document(&doc).is_err(), "a tampered body must not load");
        assert!(Slice::from_document(b"not a vsf document").is_err());
    }

    /// Every layout must fit the stride with reserve left over — the reserve is the migration budget, and a field that overflows 256 is a flag day rather than a free addition.
    #[test]
    fn layouts_fit_the_stride_with_reserve() {
        assert_eq!(STRIDE, 256);
        assert_eq!(SLICE_SLOTS * STRIDE, 1024 * 1024, "one slice is 1 MiB");
        assert_eq!(STRIDE * 16, 4096, "16 records per 4 KiB block");
        assert!(IC_EGGS + 32 <= STRIDE, "IdentityCount overflows");
        assert!(DP_EGGS + 32 <= STRIDE, "DevicePointer overflows");
        assert!(DA_EGGS + 32 <= STRIDE, "DeviceAddress overflows");
    }

    /// Test-side registry storage: apply a plan's records the way per-key storage would (count replaces, a pointer lands at its index, every blob is filed), then trim to the attested extent.
    fn apply_plan(view: &mut RegistryView, plan: &[(Record, Vec<u8>)]) {
        for (r, blob) in plan {
            view.add_blob(blob.clone());
            match r.kind() {
                RecordKind::IdentityCount => view.count = Some(*r),
                RecordKind::DevicePointer => {
                    let i = r.index() as usize;
                    while view.pointers.len() <= i {
                        view.pointers.push(Record::empty());
                    }
                    view.pointers[i] = *r;
                }
                _ => panic!("a plan only emits count + pointer records"),
            }
        }
        let n = view.count.as_ref().map(|c| c.count() as usize).unwrap_or(0);
        view.pointers.truncate(n);
    }

    #[test]
    fn plan_converges_from_empty_then_goes_quiet() {
        let member = kp(1);
        let hp = [9u8; 32];
        let fold = [pk(&kp(1)), pk(&kp(2))];
        let mut view = RegistryView::default();
        let plan = registry_plan(&member, B, &hp, &fold, &view, 100, None);
        assert_eq!(plan.len(), 3, "two pointers + the count");
        apply_plan(&mut view, &plan);
        assert!(view.verify(&hp), "a plan minted by one member must verify for any reader");
        assert_eq!(view.devices(), fold.to_vec());
        // In sync → the next plan is empty, so racing siblings settle instead of ping-ponging writes.
        assert!(registry_plan(&member, B, &hp, &fold, &view, 101, None).is_empty());
    }

    #[test]
    fn plan_appends_without_touching_stored_slots() {
        let member = kp(1);
        let hp = [9u8; 32];
        let mut view = RegistryView::default();
        let plan0 = registry_plan(&member, B, &hp, &[pk(&kp(1)), pk(&kp(2))], &view, 100, None);
        apply_plan(&mut view, &plan0);
        let stored_first = view.pointers[0];
        let fold3 = [pk(&kp(1)), pk(&kp(2)), pk(&kp(3))];
        let plan = registry_plan(&member, B, &hp, &fold3, &view, 200, None);
        assert_eq!(plan.len(), 2, "one new pointer + the count — stored slots stay untouched");
        apply_plan(&mut view, &plan);
        assert!(view.verify(&hp));
        assert_eq!(view.devices(), fold3.to_vec());
        assert_eq!(view.pointers[0].0, stored_first.0, "an untouched slot keeps its record (and epoch) exactly as stored");
    }

    #[test]
    fn plan_removes_by_pop_and_swap_with_consent() {
        let member = kp(1);
        let hp = [9u8; 32];
        let leaver = kp(2);
        let mut view = RegistryView::default();
        let fold3 = [pk(&kp(1)), pk(&leaver), pk(&kp(3))];
        let plan0 = registry_plan(&member, B, &hp, &fold3, &view, 100, None);
        apply_plan(&mut view, &plan0);
        // The leaver consents with its OWN key over the departure bytes at the new epoch.
        let fold2 = [pk(&kp(1)), pk(&kp(3))];
        let leaver_pk = pk(&leaver);
        let consent = leaver.eggs(&Record::departure_signing_bytes(&hp, &leaver_pk, 200), B);
        let plan = registry_plan(&member, B, &hp, &fold2, &view, 200, Some((&leaver_pk, &consent)));
        assert_eq!(plan.len(), 2, "the relocated tail pointer + the count");
        apply_plan(&mut view, &plan);
        assert!(view.verify(&hp), "verify covers the departure consent riding the count");
        assert_eq!(view.devices(), vec![pk(&kp(1)), pk(&kp(3))], "the tail popped into the hole — indices stay dense");
        let count = view.count.unwrap();
        assert_eq!(count.departing().unwrap(), leaver_pk);
        assert!(count.verify_departure(view.blob(&count).unwrap()));
    }

    #[test]
    fn view_verify_rejects_tampering() {
        let member = kp(1);
        let hp = [9u8; 32];
        let mut view = RegistryView::default();
        let plan0 = registry_plan(&member, B, &hp, &[pk(&kp(1)), pk(&kp(2))], &view, 100, None);
        apply_plan(&mut view, &plan0);
        assert!(view.verify(&hp));
        // A pointer moved to the wrong slot fails (index is inside the placement signature).
        view.pointers.swap(0, 1);
        assert!(!view.verify(&hp), "a shuffled pointer run must not verify");
        view.pointers.swap(0, 1);
        // A count that disagrees with the pointer run fails.
        view.pointers.pop();
        assert!(!view.verify(&hp), "count and pointer extent must agree");
        // A missing blob is a missing signature.
        let mut stripped = view.clone();
        stripped.pointers = view.pointers.clone();
        stripped.pointers.push(plan0[1].0);
        stripped.blobs.clear();
        assert!(!stripped.verify(&hp), "records without their blobs cannot verify");
    }

    /// The first eight bytes of `service_label("bootstrap")`, written down on 2026-12-29.
    const PINNED_BOOTSTRAP_LABEL: [u8; 8] = [239, 34, 178, 122, 161, 186, 93, 56];

    fn sample_service() -> Vec<ServiceAddr> {
        use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        vec![
            ServiceAddr { at: ServiceAt::Number(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40)), 4383)), way: ServiceWay::PhotonTransport as u64, path: None },
            ServiceAddr { at: ServiceAt::Number(SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)), 80)), way: ServiceWay::Http as u64, path: None },
            ServiceAddr { at: ServiceAt::Name { host: "kists.example.org".into(), port: 443 }, way: ServiceWay::Https as u64, path: Some("/favicon.ico".into()) },
            ServiceAddr { at: ServiceAt::Number(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41)), 9)), way: 77, path: Some("/a".into()) },
        ]
    }

    /// A service's slot is its key, its label and which one of the label it is: each of the three moves it, "of nothing" and "of zero" are two slots, and no device's slot is one of them.
    #[test]
    fn a_service_slot_is_its_key_label_and_of() {
        let (k, l) = ([3u8; 32], service_label("satellite images"));
        let base = key_service(&k, &l, None);
        assert_ne!(base, key_service(&[4u8; 32], &l, None));
        assert_ne!(base, key_service(&k, &service_label("the gateway"), None));
        assert_ne!(base, key_service(&k, &l, Some(0)), "of zero is not of nothing");
        assert_ne!(key_service(&k, &l, Some(0)), key_service(&k, &l, Some(310410)));
        assert_ne!(base, key_address_set(&k));
        assert_ne!(base, key_address(&k));
        assert_ne!(service_label("bootstrap"), *blake3::hash(b"bootstrap").as_bytes(), "the label is hashed under its own domain");
        // PINNED: a label's hash is forever once a record is published under it, so a change to the derivation must fail here first.
        assert_eq!(service_label("bootstrap")[..8], PINNED_BOOTSTRAP_LABEL);
    }

    /// A service set keeps the order it was written in, numbers and names and paths and a way this build does not know, and its record verifies by the key named in it.
    #[test]
    fn a_service_set_reads_back_as_written_and_verifies() {
        let svc = kp(11);
        let label = service_label("carrier icon");
        let entries = sample_service();
        let (rec, eggs, set) = Record::sign_service_address_set(&pk(&svc), &label, Some(310410), &entries, 55, |msg| svc.eggs(msg, B));
        assert_eq!(rec.0[0], 5);
        assert_eq!(rec.kind(), RecordKind::ServiceAddressSet);
        assert!(rec.verify_service_set(&eggs, &set));
        assert_eq!(rec.key(), Some(key_service(&pk(&svc), &label, Some(310410))));
        assert_eq!((rec.service_key(), rec.service_label(), rec.service_of(), rec.epoch(), rec.set_ptr()), (pk(&svc), label, Some(310410), 55, service_set_ptr(&set)));
        let back = service_set_entries(&set).expect("a set we encoded reads back");
        assert_eq!(back, entries, "the written order is the reader's order");
        assert_eq!(back[3].way(), ServiceWay::Unknown, "a newer way is kept, for the reader to skip");
        assert_eq!(back[3].way, 77);
        assert!(set.len() < SERVICE_SET_BLOB_MAX);
        assert!(!rec.verify_address_set(&eggs, &set), "a service record is not a device's set");
        assert!(address_set_ptr(&set) != rec.set_ptr(), "nor does its set hash under the device set's domain");

        let (alone, e2, s2) = Record::sign_service_address_set(&pk(&svc), &label, None, &entries, 55, |msg| svc.eggs(msg, B));
        assert!(alone.verify_service_set(&e2, &s2));
        assert_eq!(alone.service_of(), None);
        assert_ne!(alone.key(), rec.key());
        assert_ne!(alone.service_set_signing_bytes(), rec.service_set_signing_bytes());
        assert_ne!(alone.service_set_signing_bytes(), Record::new_service_address_set(&pk(&svc), &label, Some(0), &alone.set_ptr(), 55, &[0u8; 32]).service_set_signing_bytes(), "of zero signs differently from of nothing");
    }

    /// Another key, another label, another of, another set or an edited set: none verifies under the eggs of the first.
    #[test]
    fn a_service_record_moved_or_edited_does_not_verify() {
        let svc = kp(12);
        let label = service_label("the gateway");
        let entries = sample_service();
        let (rec, eggs, set) = Record::sign_service_address_set(&pk(&svc), &label, None, &entries, 9, |msg| svc.eggs(msg, B));
        let with = |service: &[u8; 32], label: &[u8; 32], of, set_ptr: &[u8; 32], at| Record::new_service_address_set(service, label, of, set_ptr, at, &rec.eggs_ptr());
        assert!(with(&pk(&svc), &label, None, &rec.set_ptr(), 9).verify_service_set(&eggs, &set), "the same fields are the same record");
        assert!(!with(&pk(&kp(13)), &label, None, &rec.set_ptr(), 9).verify_service_set(&eggs, &set), "another key");
        assert!(!with(&pk(&svc), &service_label("bootstrap"), None, &rec.set_ptr(), 9).verify_service_set(&eggs, &set), "another label");
        assert!(!with(&pk(&svc), &label, Some(0), &rec.set_ptr(), 9).verify_service_set(&eggs, &set), "another of");
        assert!(!with(&pk(&svc), &label, None, &rec.set_ptr(), 10).verify_service_set(&eggs, &set), "another time");
        let other = service_set_blob(&entries[..1], 9);
        assert!(!rec.verify_service_set(&eggs, &other));
        assert!(!with(&pk(&svc), &label, None, &service_set_ptr(&other), 9).verify_service_set(&eggs, &other), "re-pointing breaks the signature");
        let mut edited = set.clone();
        let last = edited.len() - 1;
        edited[last] ^= 1;
        assert!(!rec.verify_service_set(&eggs, &edited));
    }

    /// An entry that is a number and a name at once, or neither, or a name no resolver should be handed, makes the whole set absent; a numbered entry nobody can reach is dropped and the rest reads.
    #[test]
    fn a_malformed_service_entry_makes_the_set_absent() {
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        use vsf::VsfType;
        let doc = |fields: Vec<(String, VsfType)>| vsf::VsfBuilder::new().creation_time_oscillations(1).provenance_only().add_section(ADDR_SECTION, fields).build().unwrap();
        let f = |n: &str, v: VsfType| (String::from(n), v);
        let good = doc(vec![f("ip", VsfType::ni([203, 0, 113, 1])), f("port", VsfType::np(80)), f("way", VsfType::u(0, false))]);
        assert_eq!(service_set_entries(&good).map(|v| v.len()), Some(1));
        let both = doc(vec![f("ip", VsfType::ni([203, 0, 113, 1])), f("name", VsfType::nn("a.example".into())), f("port", VsfType::np(80)), f("way", VsfType::u(0, false))]);
        assert!(service_set_entries(&both).is_none(), "a number and a name at once");
        let neither = doc(vec![f("port", VsfType::np(80)), f("way", VsfType::u(0, false))]);
        assert!(service_set_entries(&neither).is_none(), "neither a number nor a name");
        let no_way = doc(vec![f("ip", VsfType::ni([203, 0, 113, 1])), f("port", VsfType::np(80))]);
        assert!(service_set_entries(&no_way).is_none(), "nothing said of what is spoken there");
        for bad in ["", "a b.example", "a.example/x", "a.example:80"] {
            let named = doc(vec![f("name", VsfType::nn(bad.into())), f("port", VsfType::np(80)), f("way", VsfType::u(0, false))]);
            assert!(service_set_entries(&named).is_none(), "{bad:?} is not a DNS name");
        }
        let no_port = doc(vec![f("name", VsfType::nn("a.example".into())), f("port", VsfType::np(0)), f("way", VsfType::u(1, false))]);
        assert!(service_set_entries(&no_port).is_none(), "a name with no port to connect to");

        let mut entries = sample_service();
        entries.insert(1, ServiceAddr { at: ServiceAt::Number(SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 80)), way: 0, path: None });
        let back = service_set_entries(&service_set_blob(&entries, 3)).expect("the rest still reads");
        assert_eq!(back, sample_service(), "the unreachable number is dropped and the order holds");
    }

    /// THREE EGGS (owner, 2026-12-29): a reader that ships the service key's bundle holds the record to all three families, and the store refuses by shape a record that carries fewer.
    #[cfg(feature = "client")]
    #[test]
    fn a_service_record_is_held_to_three_eggs() {
        let svc = crate::pq::SigningBundle::derive(b"a service key");
        let full = svc.public();
        let label = service_label("satellite images");
        let entries = sample_service();
        let (rec, eggs, set) = Record::sign_service_address_set(&full.ed25519(), &label, None, &entries, 21, |msg| svc.eggs(msg, SERVICE_EGGS));
        let for_signer = |who: &[u8; 32]| (who == &full.ed25519()).then(|| (full.clone(), SERVICE_EGGS));
        let three = EggPolicy { for_signer: &for_signer };
        assert!(rec.verify_service_set_with(&eggs, &set, &three));
        assert!(rec.verify_service_set(&eggs, &set), "the store's anchor check passes the same record");
        assert!(service_eggs_complete(&eggs));

        let (short, short_eggs, short_set) = Record::sign_service_address_set(&full.ed25519(), &label, None, &entries, 22, |msg| svc.eggs(msg, B));
        assert!(short.verify_service_set(&short_eggs, &short_set), "its one egg is good");
        assert!(!short.verify_service_set_with(&short_eggs, &short_set, &three), "and a reader refuses it");
        assert!(!service_eggs_complete(&short_eggs), "as the store does, by shape");
        assert!(!service_eggs_complete(&eggs_blob(&[&[], &[]])));
    }

    /// A kind this build does not know is occupied: a probe steps past it, an insert never lands on it, and a removal never drags it.
    #[test]
    fn an_unknown_kind_is_stepped_past_never_taken_for_empty() {
        let (mut s, made) = populate(64);
        let target = made[40];
        let key = target.key().unwrap();
        let (slot, _) = s.lookup(&key).unwrap();
        let mut newer = Record::empty();
        newer.0[0] = 6;
        newer.0[1] = 0xAB;
        assert_eq!(newer.kind(), RecordKind::Unknown);
        assert!(!newer.is_empty());
        assert_eq!(newer.key(), None);
        // The newer record sits at the target's ideal slot, the target one slot on: the probe must pass over the first to reach the second.
        let ideal = slot_of(&key, TB);
        let mut t = Slice::new(TB, 0);
        t.put(ideal, &newer);
        t.put(ideal + 1, &target);
        t.fill = 2;
        assert_eq!(t.lookup(&key).map(|(at, _)| at), Some(ideal + 1));
        t.check_invariants().expect("a newer kind breaks no invariant this build can check");
        let again = Record::new_device_pointer(&target.handle_proof(), target.index(), &[9u8; 32], 200, &[8u8; 32], &[0u8; 32]);
        assert_eq!(t.insert(&again), Ok(ideal + 1), "a later write of the same key replaces it in place");
        assert_eq!(t.at(ideal).0, newer.0, "and the newer record is untouched");
        assert_eq!(t.iter().count(), 2);
        assert_eq!(Slice::from_bytes(TB, 0, t.as_bytes().to_vec()).unwrap().fill(), 2, "it counts as occupied");
        let _ = (&mut s, slot);
    }

}
