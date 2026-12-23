//! Fleet membership blob — the network-held, signed, authenticated log of the devices that constitute one identity (the user's fleet).
//! This is the v1 keyring: a list of device public keys you can add to and remove from, where **every change is signed by a device that was valid in the previous state**, chained by hash so the whole history is tamper-evident and replayable.
//! Peers verify a friend's fleet by folding the chain; FGTW gates updates by the same rule.
//! (Supersedes the v0 Merkle-root keyring: count-hiding is deferred to a future modulus accumulator, which layers over this set without changing membership logic.)
//!
//! ## One source of truth for signer and verifier
//!
//! This module is shared verbatim by the FGTW worker (verify-only: parse a posted chain and fold it) and by clients (fetch-then-sign builders).
//! `signing_bytes`, `chain_hash`, `verify_sigs`, `fold`, and the VSF op layout are the same code on both sides, so a chain a device signs always folds where the worker checks it.
//! The `known_answer_vector_for_worker_parity` test pins a fixed blob's fold — the drift guard from when signer and verifier were two hand-mirrored copies.
//!
//! ## Model (decided 2026-06-30)
//!
//! - Devices are **blind, stateless signing oracles** — each knows only its own private key.
//!   The blob lives wholly on the network; a device fetches it, finds its own pubkey, signs an op, done.
//!   No local fleet state.
//! - **Authorisation = signature from a prior-valid member.**
//!   No shared secret (the handle is disclosable; the only real secret is the per-device key), so "an authorised device approved this" can only be a signature from a key that was in the set before this op.
//! - **Genesis is first-come, self-signed** (the first device claims the handle, like the handle itself).
//!
//! ## Signatures — Ed25519 now, egg-list shaped
//!
//! Each op carries a LIST of `(scheme, sig)` eggs and the rule is **every listed egg must verify**.
//! v1 lists only Ed25519 (the device's existing identity key); adding Falcon-512 / SPHINCS+ later is appending an egg, gated by a credential-format version bump — not a reshape.
//! A forger then has to break *every* family.
//!
//! ## Sovereign records (2026-07-13, docs/pairing-v2.md)
//!
//! The subject signs; others verify or withhold.
//! - **Add is bilateral**: the sponsor's egg authorises, and the op carries the added device's own consent — its binding-request signature ([`bindreq_signing_bytes`]) as `consent_sig`. An op without valid consent does not fold, so conscription (and the virgin-pubkey ownership squat it enabled) is structurally impossible.
//! - **Remove is self-signed departure ONLY**: `signer == device`, no exceptions. Nobody can be expelled; eviction is withholding (re-key around the device), never erasure.
//! - Consent freshness: `|eagle_time − consent_t| ≤` [`CONSENT_WINDOW_OSC`], so a departed device's ancient consent can't be replayed to re-add it.
//! - Stamp sanity: every op's `eagle_time` is non-negative and below [`OP_TIME_MAX_OSC`], judged against the number alone and never a clock; a consumer adopts a fetched chain by EXTENSION ([`Adoption`]), never by tip time, so no member can throw the tip into the future and have every later honest op read as stale.

use ed25519_dalek::{Signature, VerifyingKey};
use vsf::VsfType;
use alloc::string::{String, ToString};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Signature-scheme tag (the egg label). Wire-stable: append, never renumber.
pub mod scheme {
    /// Elliptic-curve family (ECDLP). The device key itself, so EVERY device can always produce this one.
    pub const ED25519: u8 = vsf::eggs::SCHEME_ED25519;
    /// Lattice family (NTRU/SIS). 897 B key, 666 B signature.
    pub const FALCON512: u8 = vsf::eggs::SCHEME_FALCON512;
    /// Hash family (preimage resistance) — the backstop if curves and lattices both fall. 32 B key, 7856 B signature.
    pub const SPHINCS_PLUS: u8 = vsf::eggs::SCHEME_SPHINCS_PLUS;
    // The tags are vsf's: the egg codec, the `gm` basket and the single-egg `ge`/`gf`/`gs` types all name a scheme by the same number, and `vsf::eggs::algo_letter` is the one place that maps it to a type letter.

    /// A set of schemes as a bitmask, bit N = scheme N. The currency of the fleet's capability floor.
    pub type Mask = u16;

    /// The mask every device satisfies unconditionally — its device key IS an Ed25519 key, so a member that has declared nothing still honestly has this much.
    pub const MASK_BASE: Mask = 1 << ED25519;

    /// Lattice family again, the signer's arithmetic in Spirix (vsf 0.11.4): Falcon-512's sizes and its verifier, a scheme of its own because a key must never be signed with by both signers.
    /// A chain scheme from the one identity flag day (owner, 2026-12-22: "We can fix timings. We can't fix different signatures."): every key fgtw derives takes its lattice half here, and Falcon stays only as what the record already holds.
    pub const FN_DSA_512_SPIRIX: u8 = vsf::eggs::SCHEME_FN_DSA_512_SPIRIX;

    /// The three families with the Spirix signer as the lattice one (owner via the ferros session, 2026-12-18: "Three sigs on release builds, let's use the new spirix falcon").
    pub const MASK_SPIRIX: Mask = (1 << ED25519) | (1 << FN_DSA_512_SPIRIX) | (1 << SPHINCS_PLUS);

    /// All three families. What a fully-upgraded fleet reaches.
    pub const MASK_ALL: Mask = (1 << ED25519) | (1 << FALCON512) | (1 << SPHINCS_PLUS);

    /// `true` if `mask` contains every scheme in `required`.
    pub fn covers(mask: Mask, required: Mask) -> bool {
        mask & required == required
    }

    /// The lattice family's two schemes. A bundle holds a key of one of them at most ([`crate::pq::KeyBundle::new_within`]), since they are one family and a device has one lattice key.
    pub const MASK_LATTICE: Mask = (1 << FALCON512) | (1 << FN_DSA_512_SPIRIX);

    /// `mask` by FAMILY: the Spirix lattice bit read as the lattice bit of [`MASK_ALL`], so a floor, a tally and a required set are in one currency whichever lattice scheme a device holds.
    pub fn families(mask: Mask) -> Mask {
        if mask & (1 << FN_DSA_512_SPIRIX) != 0 {
            (mask & !(1 << FN_DSA_512_SPIRIX)) | (1 << FALCON512)
        } else {
            mask
        }
    }

    /// `true` if `mask` holds every FAMILY in `required`: a lattice requirement is met by either lattice scheme.
    /// Which key an egg must verify under is not decided here: an egg is checked against the bundle its signer declared, and one for a scheme that bundle lacks fails.
    pub fn covers_family(mask: Mask, required: Mask) -> bool {
        covers(families(mask), families(required))
    }

    /// Whether a device the chain knows by `declared` has nothing to declare to reach `want`: the chain holds every scheme asked, or it holds the device's Spirix lattice key already.
    /// The second arm is for a signer still holding its Falcon bundle against a chain that moved: it must never ask the chain to go back, which the fold refuses ([`super::FoldError::CapabilityRegression`]).
    pub fn settled(declared: Mask, want: Mask) -> bool {
        covers(declared, want) || (declared & (1 << FN_DSA_512_SPIRIX) != 0 && covers_family(declared, want))
    }

    /// Schemes this build knows how to verify. An op demanding anything outside this is rejected rather than skipped — a verifier must never silently treat an unknown scheme as satisfied.
    pub const MASK_KNOWN: Mask = MASK_ALL | (1 << FN_DSA_512_SPIRIX);
}

/// One signature egg: which scheme, and the signature bytes. Defined at the lowest layer (`vsf::eggs`) so the chain, the registry, the handshake, the phonebook pointer and the VSF header all share one type and one wire form.
pub use vsf::eggs::Egg;

/// What a fleet op does. `u8` discriminant is the on-wire `kind`; wire-stable.
/// Checkpoint (2026-08-12) is the fleet-plane epoch spine (photon docs/braid.md §14.4): a chain-format flag-day — pre-checkpoint builds hard-fail the parse on kind 3, which is the approved atomic-update behaviour, never a tolerated fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    Genesis = 0,
    Add = 1,
    Remove = 2,
    Checkpoint = 3,
    /// A member publishes its own key bundle, raising what it can sign with. Self-signed only — you may declare your keys and nobody else's. The transition instrument: existing members declare to lift the fleet's floor, while devices joining afterwards carry their bundle on the Add itself.
    Declare = 4,
    /// A current member marks `device_pubkey` LOCKED OUT (treat-as-stolen). Membership is untouched — a device leaves the chain by its own hand only, and a lost one never will — but a locked device is dropped from the fleet's capability floor and may sign no later op. Without this a device at the bottom of the ocean (2026-09-20) pins every fleet it was in at Ed25519 forever.
    Lock = 5,
    /// The owner's deliberate reversal of a `Lock`, by a current unlocked member. The device counts toward the floor and may sign again.
    Unlock = 6,
    /// A current unlocked member locks out a device that is NOT a member: a Photon the alias's device list names that never joins the chain (a ferros one, docs/PHOTON.md M3), lost, stolen or gone without signing out (the owner 2026-11-18).
    /// Every Photon of the person holds the same alias, so a stolen one could sign a device list naming itself again; the chain is the one record the alias alone cannot write, so a list naming a device locked here is refused wherever it is checked ([`crate::alias_devices::check`]).
    /// No unlock op: the lock stands for that key for good, and a device that is wiped comes back under a new key.
    /// A chain-format flag day like Checkpoint: a build before this kind refuses the parse on 7, and a chain carries one only from the moment the owner locks such a device out.
    LockListed = 7,
}

impl OpKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(OpKind::Genesis),
            1 => Some(OpKind::Add),
            2 => Some(OpKind::Remove),
            3 => Some(OpKind::Checkpoint),
            4 => Some(OpKind::Declare),
            5 => Some(OpKind::Lock),
            6 => Some(OpKind::Unlock),
            7 => Some(OpKind::LockListed),
            _ => None,
        }
    }
}

/// One link in the fleet chain: an authorised change to the device set.
#[derive(Clone, Debug, PartialEq)]
pub struct FleetOp {
    /// The identity (public network id) this op's chain belongs to — bound into every op's signature so a valid chain can't be transplanted under a different (e.g. unclaimed) handle_proof to brick it.
    pub handle_proof: [u8; 32],
    /// Hash of the previous op (`chain_hash`), linking the chain. `[0; 32]` for genesis.
    pub prev_hash: [u8; 32],
    pub kind: OpKind,
    /// The device being added/removed (for genesis: the founding device).
    pub device_pubkey: [u8; 32],
    /// Eagle-time the op was made (ordering / display; not load-bearing for auth).
    pub eagle_time: i64,
    /// The device that SIGNED this op — must have been a member in the previous state (genesis: == device; remove: == device, self-departure only).
    pub signer_pubkey: [u8; 32],
    /// GENESIS ONLY: the identity public key `Ed25519(identity_seed)` — the key only the holder of the handle's secret seed can produce, co-signing the genesis so the fleet is provably founded by the identity owner (not just whoever scraped the public `handle_proof`).
    /// `[0; 32]` on add/remove ops.
    pub identity_pubkey: [u8; 32],
    /// GENESIS ONLY: signature over [`FleetOp::signing_bytes`] by `identity_pubkey`. Empty on add/remove ops.
    pub identity_sig: Vec<u8>,
    /// ADD ONLY: the eagle-time stamp of the binding request whose signature rides `consent_sig`. 0 elsewhere.
    pub consent_t: i64,
    /// ADD and consented REMOVE: the subject device's OWN eggs over [`bindreq_signing_bytes`] / [`departreq_signing_bytes`] — the subject consenting to its membership or its exit (bilateral; the sovereign-records rule). NOT signatures over this op's signing bytes, so they are data the sponsor's egg commits to. On an Add the consent must cover every scheme in the joiner's bundle: this is where a joiner PROVES the keys it declares, since the Add itself is signed by the sponsor. Empty on genesis/checkpoint/declare and on a legacy self-departure. v1 ops carry exactly one Ed25519 egg.
    pub consent: Vec<Egg>,
    /// CHECKPOINT ONLY: the monotonic checkpoint sequence number, strictly prev+1 starting at 1 — the epoch index `k` the fleet's key schedule advances on. 0 elsewhere.
    pub ckpt_k: u64,
    /// CHECKPOINT ONLY: blake3 commitment to the SECRET settled-root (the merkle root over the fleet's settled message rows) — the chain carries only this preimage-hiding commitment, never the root. `[0; 32]` elsewhere.
    pub ckpt_commit: [u8; 32],
    /// CHECKPOINT ONLY: the fan-out fleet-key epoch this checkpoint folds into its derivation, so a catching-up sibling knows WHICH fleet key enters `epoch_k`. Already-public information (the fan-out slot shows its epoch). 0 elsewhere.
    pub ckpt_fanout_epoch: u64,
    /// Signature eggs over [`FleetOp::signing_bytes`]; every listed egg must verify (the egg-list rule).
    pub sigs: Vec<Egg>,
    /// Which preimage rule this op's signatures were made under — see [`OpVersion`]. Absent on the wire for every op written before the egg work, which decodes as `V1` and is what keeps existing chains folding.
    pub version: OpVersion,
    /// ADD and DECLARE only: the subject device's full public-key bundle. Carried in the chain — not just committed — because the worker holds nothing else and must be able to verify the PQ eggs on every later op by this device. `None` on every other kind, and on an Add whose device has declared nothing yet. Outside the chain the bundle is named by [`KeyBundle::commit`](crate::pq::KeyBundle::commit).
    pub bundle: Option<crate::pq::KeyBundle>,
    /// GENESIS, ADD and DECLARE only, v3 only: the subject device's PLATE, the stable public name of its hardware (Android `BLAKE3(Widevine id ‖ signing certificate)`, Linux `BLAKE3` of the TPM endorsement key). It survives a wipe where the device key does not, so a wiped device coming back under a new key is still the same plate, and a plate the fleet has locked is recognised wherever the chain is read. Self-declared on genesis and declare; on add it is the joiner's own, bound under the joiner's consent signature, never the sponsor's claim.
    pub plate: Option<[u8; 32]>,
    /// GENESIS, ADD and DECLARE only, v4 only: what the plate names, from [`plate`]; `plate::UNSTATED` on every older op. The device's own statement of its hardware, from which a reader derives its assurance level ([`plate::level`]); a statement, not a proof, until a PIPE answer is carried beside it.
    pub plate_kind: u8,
}

/// Domain tag so a fleet-op signature can never be confused with any other signature in the system. v1 = the sovereign-records break (consent egg on Add, self-departure-only Remove).
const SIGNING_DOMAIN_V1: &[u8] = b"PHOTON_FLEET_OP_v1";

/// v2 = LENGTH-FRAMED preimages (see [`frame_into`]), the prerequisite for eggs of differing lengths.
const SIGNING_DOMAIN_V2: &[u8] = b"PHOTON_FLEET_OP_v2";
/// v3 = v2 plus the subject's PLATE framed after the bundle on genesis, add and declare (2026-11-02). Minted only when an op carries a plate, so a fleet with no plated device keeps writing v2.
const SIGNING_DOMAIN_V3: &[u8] = b"PHOTON_FLEET_OP_v3";
/// v4 = v3 plus the plate's KIND, one byte after the plate frame on the same kinds (2026-11-02). The kind says what hardware the plate names, and the reader derives the device's assurance level from it; v3 is never minted again.
const SIGNING_DOMAIN_V4: &[u8] = b"PHOTON_FLEET_OP_v4";
/// v5 = v4 with the plate frame and the kind byte on EVERY op kind (owner, 2026-12-23: the plate is recorded at every modify). On a remove, a lock, an unlock or a checkpoint they are the SIGNING device's own: a device speaks for its own hardware and no other.
const SIGNING_DOMAIN_V5: &[u8] = b"PHOTON_FLEET_OP_v5";

/// What a device's plate names, as the device states it (see [`FleetOp::plate_kind`]). The vocabulary is the chain's; `tohu` reports the source and the app maps it here.
pub mod plate {
    /// The op predates kinds, or the device said nothing: no level can be read off it.
    pub const UNSTATED: u8 = 0;
    /// No plate; the root is a file any local code can read (`machine-id`, `MachineGuid`).
    pub const FILE: u8 = 1;
    /// No plate; the root is a firmware fact any local code can read (`IOPlatformUUID`).
    pub const FIRMWARE: u8 = 2;
    /// The Widevine device id with the signing certificate; the key folds in a per-signer value, so other apps cannot complete it.
    pub const WIDEVINE: u8 = 3;
    /// The TPM endorsement key; the device key is an HMAC primary that never leaves the chip.
    pub const TPM_EK: u8 = 4;
    /// PIPE: the chip answers a challenge a verifier can check came from real silicon.
    pub const PIPE: u8 = 5;
    /// A Mac's hardware UUID, hashed: set at the factory, it outlives a reinstall and an erase, and any local code (or a virtual machine) can state one.
    pub const MAC: u8 = 6;
    /// A ferros device: not a plate at all but the public half of a key its kernel derives from the die's own secret ([`super::Anchor::Ferros`]). Private in origin as papers are, unchanging as a plate is.
    pub const FERROS: u8 = 7;

    /// The assurance LEVEL a kind states, by what an attacker needs to become the device: 0 any local code or a disk image, 1 any local code, 2 root or the app's signing key, 3 the box itself, 4 the chip itself with a verifier able to tell. `None` for an unstated kind.
    /// Levels 0 to 4 are the device's own statement; only a proof carried beside a PIPE plate makes level 4 more than a statement, and nothing a stated level unlocks may exceed what a proven one would.
    pub fn level(kind: u8) -> Option<u8> {
        match kind {
            FILE => Some(0),
            FIRMWARE => Some(1),
            WIDEVINE => Some(2),
            TPM_EK => Some(3),
            PIPE => Some(4),
            MAC => Some(1),
            // One below a TPM until PIPE (the owner, 2026-12-14: a ferros flashed with a changed image could export the die's secret); his to correct.
            FERROS => Some(2),
            _ => None,
        }
    }

    /// A kind this build knows; an op stating another is malformed, not a higher level.
    pub fn known(kind: u8) -> bool {
        kind <= FERROS
    }

    /// Whether a device stating `kind` with the 32 bytes that go with it is bound to its hardware so that reinstalling or resetting the software cannot produce a fresh one (the owner's rule, 2026-12-14, photon docs/identity-anchor.md): what an identity is minted from and must keep one of.
    /// A file's id resets with a reinstall, and a statement with no bytes names nothing.
    pub fn anchors(kind: u8) -> bool {
        matches!(kind, WIDEVINE | TPM_EK | PIPE | MAC | FERROS)
    }
}

/// What binds a device to its hardware, as the device states it: the typed form of a chain's plate and kind (the owner, 2026-12-14: "the Rust variants, not user settings"; a ferros device "needs to be a distinct Rust type").
/// The device's own word, taken as given for now; a proven anchor is a later kind, not another type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// Nothing a reinstall cannot renew: a PC with no TPM, a device that stated nothing, an op from before anchors.
    None,
    /// A public name the hardware carries, and what it comes from ([`plate`]: Widevine, a TPM's endorsement key, a Mac's hardware UUID, PIPE).
    Plate { plate: [u8; 32], source: u8 },
    /// A ferros device: the public half of the key its kernel derives from the die's secret, used for nothing else.
    Ferros { key: [u8; 32] },
}

impl Anchor {
    /// The anchor a chain's `(plate, kind)` pair states. A kind that anchors with no bytes beside it, or bytes under a kind that does not, is no anchor.
    pub fn of(bytes: Option<[u8; 32]>, kind: u8) -> Anchor {
        match bytes {
            Some(key) if kind == plate::FERROS => Anchor::Ferros { key },
            Some(p) if plate::anchors(kind) => Anchor::Plate { plate: p, source: kind },
            _ => Anchor::None,
        }
    }

    /// The `(plate, kind)` pair a chain op carries for this anchor.
    pub fn parts(&self) -> (Option<[u8; 32]>, u8) {
        match *self {
            Anchor::None => (None, plate::UNSTATED),
            Anchor::Plate { plate, source } => (Some(plate), source),
            Anchor::Ferros { key } => (Some(key), plate::FERROS),
        }
    }

    /// The 32 bytes one identity alone may hold: the plate, or the ferros key. None for no anchor.
    pub fn name(&self) -> Option<[u8; 32]> {
        self.parts().0
    }

    pub fn is_some(&self) -> bool {
        !matches!(self, Anchor::None)
    }
}

/// Which preimage rule an op's signatures were made under. A PER-OP property, never a global one.
///
/// The genesis op's [`FleetOp::chain_hash`] is the fleet's generation id, and every friend TOFU-pins it (docs/lifecycle.md — "free must not mean inheritable"). Recomputing it under a new rule changes that hash, so every friend would see a stranger and refuse the fold. Gating per op keeps v1 ops byte-identical forever: the genesis hash a friend pinned still equals what today's code computes, and the chain extends rather than restarts.
///
/// This mirrors the rule the checkpoint fields already follow in [`FleetOp::signing_bytes`] — kind-gated precisely so pre-checkpoint ops keep byte-identical signing bytes. An unconditional change breaks every deployed fleet's signatures at once.
///
/// Safe to trust off the wire: the version is the FIRST thing in the preimage, so relabelling an op changes its preimage and the signature simply fails to verify. Forging a downgrade needs the signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum OpVersion {
    /// Unframed preimages, Ed25519-only. Every op written before the egg work. The default when an op carries no version field, which is how existing chains keep folding.
    #[default]
    V1 = 1,
    /// Length-framed preimages; the shape eggs of differing lengths require.
    V2 = 2,
    /// v2 plus the subject's plate, framed after the bundle on genesis, add and declare. Minted for one day; kept so that day's ops fold.
    V3 = 3,
    /// v3 plus the plate's kind byte after the plate frame. What every plated or kind-stating genesis, add and declare is minted as.
    V4 = 4,
    /// v4 with the plate and its kind on any op kind. What a remove, a lock, an unlock or a checkpoint is minted as when its signer states its hardware; one stating nothing stays v2.
    V5 = 5,
}

impl OpVersion {
    fn domain(self) -> &'static [u8] {
        match self {
            OpVersion::V1 => SIGNING_DOMAIN_V1,
            OpVersion::V2 => SIGNING_DOMAIN_V2,
            OpVersion::V3 => SIGNING_DOMAIN_V3,
            OpVersion::V4 => SIGNING_DOMAIN_V4,
            OpVersion::V5 => SIGNING_DOMAIN_V5,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(OpVersion::V1),
            2 => Some(OpVersion::V2),
            3 => Some(OpVersion::V3),
            4 => Some(OpVersion::V4),
            5 => Some(OpVersion::V5),
            _ => None,
        }
    }

    /// Whether this version's preimage covers a plate (v3 and later).
    fn plated(self) -> bool {
        matches!(self, OpVersion::V3 | OpVersion::V4 | OpVersion::V5)
    }

    /// Whether this version's preimage covers the plate's kind byte (v4 and later).
    fn kinded(self) -> bool {
        matches!(self, OpVersion::V4 | OpVersion::V5)
    }

    /// Whether an op of `kind` under this version has the plate frame in its preimage: the kinds that name a device from v3, every kind under v5.
    fn carries_plate(self, kind: OpKind) -> bool {
        self.plated() && (plate_kind_op(kind) || self == OpVersion::V5)
    }

    /// Whether this version frames its preimage (v2 and later); v1 appends the single Ed25519 consent bare.
    fn framed(self) -> bool {
        self != OpVersion::V1
    }
}

/// What `signer` states of its own hardware on a remove, a lock, an unlock or a checkpoint: a v5 op, which no build from before the one identity flag day parses, so nothing is stated until the move's switch is thrown ([`crate::pq::LATTICE_MOVE`]).
fn stated_at_modify(signer: &impl crate::pq::FleetSigner) -> (Option<[u8; 32]>, u8) {
    if crate::pq::LATTICE_MOVE {
        signer.hardware()
    } else {
        (None, plate::UNSTATED)
    }
}

/// The op kinds a plate rides on under v3 and v4: the ones that name a device by its own hand or its sponsor's. Under v5 the signer's own rides every other kind too.
fn plate_kind_op(kind: OpKind) -> bool {
    matches!(kind, OpKind::Genesis | OpKind::Add | OpKind::Declare)
}

/// Append a variable-length element to a preimage as `u32 LE length ‖ bytes`.
///
/// EVERY variable-length element in a signature or chain-hash preimage must go through this. Unframed concatenation is injective only while every element has one fixed width — true while Ed25519 was the only scheme, since a run of `scheme ‖ 64-byte sig` parses back apart unambiguously. With a second scheme of a different length it is not: one Falcon egg (666 B) is byte-identical to a crafted run of shorter eggs, so two DIFFERENT signature sets can produce the same [`FleetOp::chain_hash`] — and that hash is `prev_hash`, the generation id, and `head()`. The same hazard applies to the trailing `consent_sig` in [`FleetOp::signing_bytes`].
fn frame_into(v: &mut Vec<u8>, bytes: &[u8]) {
    v.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    v.extend_from_slice(bytes);
}

/// [`frame_into`] for a hasher — same framing rule, same reason.
fn frame_hash(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

/// The exact bytes a binding request signs: the device attests "I consent to join fleet `handle_proof`" at time `t`. Signed TWICE at the registry (device key + `Ed25519(identity_seed)` — the write gate), and the device signature is re-verified forever after as the Add op's `consent_sig` (the fold gate). Lives here rather than `pair` because the worker folds chains without the `fanout` feature.
pub fn bindreq_signing_bytes(handle_proof: &[u8; 32], device_pubkey: &[u8; 32], t: i64) -> Vec<u8> {
    let mut v = Vec::with_capacity(18 + 64 + 8);
    v.extend_from_slice(b"PHOTON_BINDREQ_v1");
    v.extend_from_slice(handle_proof);
    v.extend_from_slice(device_pubkey);
    v.extend_from_slice(&t.to_le_bytes());
    v
}

/// [`bindreq_signing_bytes`] when the joiner states a plate or its kind: a v2 domain with the kind byte and the plate (when there is one) appended, so a request stating hardware and one stating nothing can never share a preimage; the lengths differ, so a kind alone and a kind with a plate cannot either. With nothing stated the v1 bytes are unchanged, so every existing joiner and sponsor keeps verifying.
pub fn bindreq_signing_bytes_plated(handle_proof: &[u8; 32], device_pubkey: &[u8; 32], t: i64, plate: Option<&[u8; 32]>, plate_kind: u8) -> Vec<u8> {
    if plate.is_none() && plate_kind == plate::UNSTATED {
        return bindreq_signing_bytes(handle_proof, device_pubkey, t);
    }
    let mut v = Vec::with_capacity(18 + 64 + 8 + 1 + 32);
    v.extend_from_slice(b"PHOTON_BINDREQ_v2");
    v.extend_from_slice(handle_proof);
    v.extend_from_slice(device_pubkey);
    v.extend_from_slice(&t.to_le_bytes());
    v.push(plate_kind);
    if let Some(p) = plate {
        v.extend_from_slice(p);
    }
    v
}

/// The exact bytes a departure request signs: the device attests "I request removal from fleet `handle_proof`" at time `t`. Signed by the LEAVING device; the signature becomes the Remove op's `consent_sig`, countersigned (egg) by a surviving member — the exact mirror of Add's bilateral shape. Why bilateral: a unilateral self-remove lets whoever briefly holds one unlocked device sign it out — forcing a fleet-wide key rotation AND laundering the hardware into a clean re-attestable device for their own handle.
pub fn departreq_signing_bytes(handle_proof: &[u8; 32], device_pubkey: &[u8; 32], t: i64) -> Vec<u8> {
    let mut v = Vec::with_capacity(19 + 64 + 8);
    v.extend_from_slice(b"PHOTON_DEPARTREQ_v1");
    v.extend_from_slice(handle_proof);
    v.extend_from_slice(device_pubkey);
    v.extend_from_slice(&t.to_le_bytes());
    v
}

/// How far an Add's `eagle_time` may sit from its consent stamp: 1 hour — generous for a live ceremony (the request re-posts every ~3.5 min anyway), fatal for replaying a departed device's ancient consent.
pub const CONSENT_WINDOW_OSC: i64 = 3600 * vsf::OSCILLATIONS_PER_SECOND as i64;

/// The first `eagle_time` no op may carry: `1 << 62` oscillations, about a century after the Eagle epoch.
/// Derivation: [`vsf::OSCILLATIONS_PER_SECOND`] = 1_420_407_826 ≈ `1 << 30.4`, so `1 << 62` oscillations ≈ `1 << 31.6` s ≈ 3.2e9 s ≈ 103 years, and every real stamp until long after this code is gone sits below it.
/// A sanity bound judged against nothing but the number itself, never a clock, so every device folds a chain to the same verdict; it is not a freshness rule, and adoption is gated by chain extension instead ([`Adoption`]).
pub const OP_TIME_MAX_OSC: i64 = 1 << 62;

/// The largest chain document a parser reads, in bytes (security audit FGTW-04): `1 << 24` = 16 MiB, past a hundred times the ~140 KB of a real chain, and about 1800 ops even when every op carries all three eggs.
pub const CHAIN_BYTES_MAX: usize = 1 << 24;
/// The most ops a parser reads from one chain (security audit FGTW-04): `1 << 12` = 4096, where a real chain holds tens.
pub const CHAIN_OPS_MAX: usize = 1 << 12;

/// Binding requests older than this are lapsed (worker refuses at put, skips at list; clients skip too). The author refreshes at ~3.5 min while its ceremony screen is up; an abandoned ceremony self-cleans by expiry — the worker NEVER consumes a request (no third-party deletion, per the sovereign-records rule).
pub const BINDREQ_FRESH_OSC: i64 = 300 * vsf::OSCILLATIONS_PER_SECOND as i64;

/// The largest binding request the worker accepts, in bytes. A request carries one egg per scheme the joiner holds plus its key bundle — Ed25519 + Falcon-512 + SPHINCS+ (one SLH-DSA-SHA2-128s signature alone is 7856 bytes) is about 10 KB, so the old 4096-byte cap refused every device with a full bundle (Emma, 2026-10-17: "bindreq_put too_large").
/// Sized with room for another scheme; the test `a_full_bundle_bindreq_fits_the_worker_cap` holds a real request under it.
pub const BINDREQ_MAX_BYTES: usize = 64 * 1024;

/// A binding request: a device's signed, identity-co-signed ask to join a fleet — the registry entry the old device's matcher screens candidates from, and the source of the Add op's consent egg.
#[derive(Clone, Debug, PartialEq)]
pub struct BindRequest {
    pub device_pubkey: [u8; 32],
    /// Eagle-time stamp — freshness at the registry, and the `consent_t` the Add op carries.
    pub t: i64,
    /// The device's eggs over [`bindreq_signing_bytes`] — the consent (becomes the Add op's `consent`). One per scheme in `bundle`, so posting a request IS proving possession of every key it declares.
    pub device_sig: Vec<Egg>,
    /// The joiner's public-key bundle, if it has one beyond Ed25519. Rides the registry so the sponsor can put it on the Add (`add_declared`) and so the worker can verify the PQ consent eggs at the door. `None` = Ed25519 alone, which a promoted fleet will refuse as `BelowFloor` at bind time.
    pub bundle: Option<crate::pq::KeyBundle>,
    /// `Ed25519(identity_seed)`'s signature over the same bytes — an ANTI-SPAM gate on the pending-request slot: posting requires knowing the handle STRING, which `handle_proof` (public, it is the slot key) does not. NOTE: this is NOT "only the owner can enter the set" — `identity_seed = BLAKE3(handle)` is public-derivable, and entering the member set still requires a member sponsor's Add. Checked against the chain's genesis identity pubkey; never enters the chain itself. See docs/fleet-identity-remediation.md.
    pub identity_sig: Vec<u8>,
    /// The joiner's PLATE, when its hardware has one (see [`FleetOp::plate`]). Covered by both signatures thru [`bindreq_signing_bytes_plated`], so the sponsor carries it onto the Add as the joiner's own word.
    pub plate: Option<[u8; 32]>,
    /// What the plate names ([`plate`] constants), stated by the joiner and covered by both signatures like the plate.
    pub plate_kind: u8,
    /// NFC instant-add commitment: `pair::nfc_secret_hash(S, device_pubkey, t)` where `S` is the 32-byte random secret the joiner serves over the NFC tap. All-zero = no NFC offered. DELIBERATELY OUTSIDE `bindreq_signing_bytes` — those bytes are the chain's consent verification forever (every future fold re-checks consent_sig against them), so a new field there is a protocol-wide flag-day; the binding lives inside the keyed hash instead (recomputed per candidate with ITS pubkey+t), so a tampered/transplanted hash simply never matches — fail-closed, never wrong-device.
    pub nfc_hash: [u8; 32],
}

impl BindRequest {
    /// Verify both signatures: the device's own consent, and the identity co-signature under `identity_pubkey`. NOTE: the identity co-signature is a handle-knowledge ANTI-SPAM gate, NOT an ownership/membership gate (see the `identity_sig` field doc and docs/fleet-identity-remediation.md). The worker screens writes with this; the old device re-checks at list time. Actual membership still requires a member sponsor's Add.
    pub fn verify(&self, handle_proof: &[u8; 32], identity_pubkey: &[u8; 32]) -> bool {
        let msg = bindreq_signing_bytes_plated(handle_proof, &self.device_pubkey, self.t, self.plate.as_ref(), self.plate_kind);
        let subject = self.bundle.clone().unwrap_or_else(|| crate::pq::KeyBundle::ed25519_only(&self.device_pubkey));
        // The bundle must be this device's, and the consent must cover every scheme in it — declaring a key is proving it.
        subject.ed25519() == self.device_pubkey
            && crate::pq::verify_eggs(&self.device_sig, &subject, &msg, subject.mask())
            && verify_ed25519(identity_pubkey, &msg, &self.identity_sig)
    }
}

impl FleetOp {
    /// The exact bytes every egg signs: domain + all content fields, fixed-width and deterministic.
    /// Excludes the sigs themselves (you can't sign the signature) — but INCLUDES `consent_sig`, which is a signature over DIFFERENT bytes (the binding request), so the sponsor's egg commits to the exact consent it saw.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let domain = self.version.domain();
        let mut b = Vec::with_capacity(domain.len() + 32 + 32 + 1 + 32 + 8 + 32 + 32 + 8 + 4 + self.consent.iter().map(|e| 5 + e.sig.len()).sum::<usize>());
        b.extend_from_slice(domain);
        b.extend_from_slice(&self.handle_proof);
        b.extend_from_slice(&self.prev_hash);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.device_pubkey);
        b.extend_from_slice(&self.eagle_time.to_le_bytes());
        b.extend_from_slice(&self.signer_pubkey);
        b.extend_from_slice(&self.identity_pubkey); // bound in so the device sig also commits to the identity key (it can't be swapped)
        b.extend_from_slice(&self.consent_t.to_le_bytes());
        // Bound in so the consent can't be swapped under the sponsor's egg. v1 appends the single Ed25519 signature bare, so v1 preimages stay byte-identical; v2 frames the egg-list blob (see `frame_into`).
        if self.version.framed() {
            frame_into(&mut b, &crate::pq::eggs_to_bytes(&self.consent));
        } else {
            b.extend_from_slice(self.consent.first().map(|e| e.sig.as_slice()).unwrap_or(&[]));
        }
        // Checkpoint fields append KIND-GATED: every pre-checkpoint op kind keeps byte-identical signing bytes, so chains signed by pre-2026-08-12 builds still verify — an unconditional append would break every deployed fleet's signatures at once.
        if self.kind == OpKind::Checkpoint {
            b.extend_from_slice(&self.ckpt_k.to_le_bytes());
            b.extend_from_slice(&self.ckpt_commit);
            b.extend_from_slice(&self.ckpt_fanout_epoch.to_le_bytes());
        }
        // The key bundle, bound in so a device's advertised capability can't be edited under its own signature. Kind-gated like the checkpoint triple, v2-only because no v1 op ever carried it, and ALWAYS framed — an absent bundle frames as zero bytes, so "no bundle" and "some bundle" can never share a preimage.
        if self.version.framed() && matches!(self.kind, OpKind::Add | OpKind::Declare) {
            let bytes = self.bundle.as_ref().map(|k| k.to_bytes()).unwrap_or_default();
            frame_into(&mut b, &bytes);
        }
        // The plate, v3 and later, kind-gated like the bundle, framed so an absent plate (empty frame) and a present one can never collide; v2 bytes stay byte-identical. v4 adds the plate's kind byte after it.
        // v5 carries both on every kind; v4 and v3 bytes stay byte-identical.
        if self.version.carries_plate(self.kind) {
            frame_into(&mut b, self.plate.as_ref().map(|p| p.as_slice()).unwrap_or(&[]));
            if self.version.kinded() {
                b.push(self.plate_kind);
            }
        }
        b
    }

    /// The chain link for the NEXT op's `prev_hash`: a hash over the signed content AND every signature, so the whole op (including who signed it and how) is immutable once chained.
    ///
    /// From v2 the egg count is committed before the eggs themselves and each signature is length-framed. Without both, a chain hash does not uniquely determine the signature set it covers once schemes of differing lengths exist — see [`frame_into`]. v1 keeps the bare concatenation, which is unambiguous there because Ed25519 is its only scheme, and which MUST NOT change: this hash is the generation id every friend pinned.
    pub fn chain_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&self.signing_bytes());
        if self.version.framed() {
            h.update(&(self.sigs.len() as u32).to_le_bytes());
            for egg in &self.sigs {
                h.update(&[egg.scheme]);
                frame_hash(&mut h, &egg.sig);
            }
            frame_hash(&mut h, &self.identity_sig);
        } else {
            for egg in &self.sigs {
                h.update(&[egg.scheme]);
                h.update(&egg.sig);
            }
            h.update(&self.identity_sig);
        }
        *h.finalize().as_bytes()
    }

    /// Verify the GENESIS identity binding: `identity_sig` is a valid signature over [`FleetOp::signing_bytes`] by `identity_pubkey`.
    /// NOTE: `identity_seed = BLAKE3(handle)` is a PUBLIC function of the handle, so this binding proves only that the signer KNEW the handle string — NOT that they own it (anyone who knows the handle reproduces `Ed25519(identity_seed)`). It is not an ownership proof. Real identity assurance is the TOFU genesis-hash pin plus device-secret-gated membership; see docs/fleet-identity-remediation.md.
    fn verify_identity_binding(&self) -> bool {
        self.identity_pubkey != [0u8; 32]
            && self.identity_sig.len() == 64
            && verify_ed25519(&self.identity_pubkey, &self.signing_bytes(), &self.identity_sig)
    }

    /// Verify the ADD consent binding: `consent_sig` is the ADDED device's own signature over its binding request — the subject signing its own membership. Forging it requires the device's private key, which is what makes conscription (and the ownership squat) impossible.
    fn verify_consent(&self, subject: &crate::pq::KeyBundle, required: scheme::Mask) -> bool {
        // The joiner's consent covers its plate when it declared one, so the plate on the Add is the joiner's own word, not the sponsor's.
        let msg = bindreq_signing_bytes_plated(&self.handle_proof, &self.device_pubkey, self.consent_t, self.plate.as_ref(), self.plate_kind);
        crate::pq::verify_eggs(&self.consent, subject, &msg, required)
    }

    /// Verify the REMOVE consent binding: `consent_sig` is the LEAVING device's own signature over its departure request — the subject signing its own exit, countersigned by the approver's egg. The mirror of [`FleetOp::verify_consent`].
    fn verify_depart_consent(&self, subject: &crate::pq::KeyBundle, required: scheme::Mask) -> bool {
        let msg = departreq_signing_bytes(&self.handle_proof, &self.device_pubkey, self.consent_t);
        crate::pq::verify_eggs(&self.consent, subject, &msg, required)
    }

    /// Verify every signature egg against `signer_pubkey`.
    /// v1 understands Ed25519; an op carrying an egg whose scheme this build doesn't implement is REJECTED (fail-closed — never silently accept an unverifiable op, the no-fork rule).
    /// An empty egg list is invalid.
    /// `bundle` holds the signer's public keys, one per scheme. An egg for a scheme the bundle lacks — or one this build cannot verify — fails closed. The Ed25519 entry is always checked against `signer_pubkey` itself, never the bundle, so the chain's own naming of the device is what anchors everything else.
    pub fn verify_sigs(&self, bundle: &crate::pq::KeyBundle) -> bool {
        if self.sigs.is_empty() {
            return false;
        }
        let msg = self.signing_bytes();
        for egg in &self.sigs {
            let ok = match egg.scheme {
                scheme::ED25519 => verify_ed25519(&self.signer_pubkey, &msg, &egg.sig),
                other => match bundle.pubkey(other) {
                    Some(pk) => crate::pq::verify_egg(other, pk, &msg, &egg.sig),
                    None => false,
                },
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

/// Pure Ed25519 verify.
/// `verify_strict` (security audit VSF-14): a small-order key or a non-canonical R is refused, the malleable forms plain `verify` admits; an honest key and signature always pass.
fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(&sig_arr)).is_ok()
}

/// A device's current signing mask in the fold: its first bundle entry's, or Ed25519 alone.
fn mask_of(bundles: &[([u8; 32], crate::pq::KeyBundle)], bundle_at: &BTreeMap<[u8; 32], usize>, device: &[u8; 32]) -> scheme::Mask {
    bundle_at.get(device).map(|&at| bundles[at].1.mask()).unwrap_or(scheme::MASK_BASE)
}

/// Count a live member's missing scheme bits into (`enter`) or out of the fold's `lacking` tally.
/// Only bits of `MASK_ALL` are counted, the only bits the floor's AND can hold.
fn tally(lacking: &mut [usize; 16], mask: scheme::Mask, enter: bool) {
    // By family: a member holding either lattice scheme does not lack the lattice bit.
    let mask = scheme::families(mask);
    for (b, n) in lacking.iter_mut().enumerate() {
        if scheme::MASK_ALL >> b & 1 == 1 && mask >> b & 1 == 0 {
            if enter {
                *n += 1;
            } else {
                *n -= 1;
            }
        }
    }
}

/// The devices of a fold index, in the step order they entered it.
fn in_step_order(index: BTreeMap<[u8; 32], usize>) -> Vec<[u8; 32]> {
    let mut v: Vec<([u8; 32], usize)> = index.into_iter().collect();
    v.sort_unstable_by_key(|&(_, at)| at);
    v.into_iter().map(|(d, _)| d).collect()
}

/// Everything one chain walk yields — one traversal, every answer, so no two accessors can disagree about the same chain.
struct FoldState {
    members: Vec<[u8; 32]>,
    floor: scheme::Mask,
    bundles: Vec<([u8; 32], crate::pq::KeyBundle)>,
    locked: Vec<[u8; 32]>,
    /// Devices outside the membership the chain has locked out ([`OpKind::LockListed`]), in the order they were locked.
    listed_locked: Vec<[u8; 32]>,
    /// Every plate a device ever declared, keyed by device, the newest declaration winning. Kept for departed devices too: a plate locked or departed stays known.
    plates: Vec<([u8; 32], [u8; 32])>,
    /// What each device last said its plate names ([`plate`] constants), newest wins; absent = unstated.
    kinds: Vec<([u8; 32], u8)>,
}

/// Why a blob failed to fold. Surfaced so the UI/logs can say *what* was wrong, not just "invalid".
#[derive(Debug, PartialEq)]
pub enum FoldError {
    Empty,
    NotGenesisFirst,
    GenesisNotSelfSigned,
    /// Genesis lacks a valid identity-key co-signature (not founded by the handle owner).
    BadIdentityBinding,
    /// A non-genesis op carries identity-binding fields it has no business carrying.
    StrayIdentityBinding { index: usize },
    /// An Add lacks a valid consent signature from the device being added (conscription attempt, or a forged/absent binding-request signature).
    BadConsent { index: usize },
    /// An Add's consent stamp sits outside [`CONSENT_WINDOW_OSC`] of the op — a replayed ancient consent.
    ConsentStale { index: usize },
    /// An op's `eagle_time` is negative or at least [`OP_TIME_MAX_OSC`] — a crafted stamp (`i64::MAX`, a negative) that no clock ever produced. Every kind is held to it, genesis included.
    ImpossibleTime { index: usize },
    /// A non-Add op carries consent fields it has no business carrying.
    StrayConsent { index: usize },
    /// A non-Checkpoint op carries checkpoint fields it has no business carrying.
    StrayCheckpoint { index: usize },
    /// A Checkpoint with `k == 0` or an all-zero commit — structurally void.
    CheckpointMalformed { index: usize },
    /// A Checkpoint whose `k` is not exactly the previous checkpoint's `k + 1` (first is 1) — a skipped or replayed epoch index.
    CheckpointOutOfSequence { index: usize },
    /// Bundle fields on an op kind that never carries them — only Add and Declare do.
    StrayBundle { index: usize },
    /// A plate on an op whose signature does not cover it: before v3, or on a kind other than genesis, add and declare before v5.
    StrayPlate { index: usize },
    /// A plate kind on an op whose signature does not cover it (before v4, or on a kind other than genesis, add and declare before v5), or one this build does not know.
    StrayPlateKind { index: usize },
    /// A declared scheme mask that is internally impossible: missing Ed25519 (every device has it), naming a scheme this build cannot verify, or claiming schemes with no commitment to the keys behind them.
    BadBundle { index: usize },
    /// A Declare signed by somebody other than its subject. A device may raise its OWN capability and nobody else's.
    DeclareNotSelfSigned { index: usize },
    /// A Declare that drops a scheme the device had already proved. Capability is monotonic per device, or renouncing would be a way to lower the fleet floor without adding anyone.
    CapabilityRegression { index: usize },
    /// An Add whose device cannot sign with everything the fleet already requires. THE RATCHET: admitting it would lower the floor, so it does not fold at all.
    BelowFloor { index: usize },
    /// A Declare whose eggs do not cover every scheme in its own bundle. Declaring a key you cannot sign with would let a device raise the floor on paper only; possession is proved on the spot or the op does not fold.
    DeclareUnproven { index: usize },
    /// An op signed with fewer schemes than the fleet floor demanded at that point in the chain. The floor is the required set, read from the chain itself — it cannot be stripped from the payload.
    InsufficientEggs { index: usize },
    /// A bundle whose Ed25519 entry is not the op's `device_pubkey`. The bundle must belong to the device the chain already names.
    BundleMismatch { index: usize },
    /// A Remove signed by anyone but the departing device itself — expulsion doesn't exist (self-signed departure only).
    RemoveNotSelfSigned { index: usize },
    /// A consented Remove whose approver egg is the leaving device's own — the countersignature must come from a DIFFERENT surviving member (two devices, two signatures).
    RemoveApproverIsLeaver { index: usize },
    /// An op carries a different `handle_proof` than the genesis — a spliced/transplanted chain.
    InconsistentHandleProof { index: usize },
    BrokenChain { index: usize },
    BadSignature { index: usize },
    SignerNotMember { index: usize },
    /// The op's signer is locked out — a locked device holds no authority over the chain, least of all the authority to unlock itself.
    SignerLocked { index: usize },
    /// A Lock names a non-member, an already-locked device, or the signer itself; an Unlock names a device that is not locked; a LockListed names a current member or a device it already locked.
    LockMalformed { index: usize },
    AddExistingMember { index: usize },
    RemoveNonMember { index: usize },
}

/// How a chain just fetched relates to the one a consumer last adopted for the same slot — what adoption is gated on, in place of tip time (security audit FGTW-03: one member's far-future stamp made every later honest fold read as stale, its own Remove included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Adoption {
    /// Nothing adopted yet: the first fold lands.
    First,
    /// The adopted chain is a strict prefix of this one: it only grew, so it lands.
    Extended,
    /// Op for op the chain already adopted: nothing new, and landing it again is harmless.
    Unchanged,
    /// This chain is a strict prefix of the adopted one: a lagging read (R2 eventual consistency, a peer behind the seed), refused.
    Stale,
    /// Same genesis, neither a prefix of the other: two members appended at once with nothing to serialise them; the caller's fork rule decides.
    Fork,
    /// A different genesis under the same slot: a re-claimant of a freed name, a stranger to the pinned generation; the caller's succession rule decides.
    DifferentGenesis,
}

impl Adoption {
    /// Does this verdict land the fetched chain as-is, with no further rule to consult?
    pub fn lands(self) -> bool {
        matches!(self, Adoption::First | Adoption::Extended | Adoption::Unchanged)
    }
}

/// The fleet membership blob: the ordered op chain.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MembershipBlob {
    pub ops: Vec<FleetOp>,
}

impl MembershipBlob {
    /// The GENERATION ID: the genesis op's chain-hash — a blake3 over the signed genesis content INCLUDING its signatures and eagle time, so it is unique per claim and unforgeable by a later claimant of the same (freed) handle. Friends pin this at first-met; a chain whose genesis hash differs from the pin is a SUCCESSOR holding a re-claimed name — a stranger — never the pinned identity. `None` only on an empty blob. (Callers wanting a VERIFIED generation id fold first; this accessor is cheap and does no validation itself.)
    pub fn genesis_hash(&self) -> Option<[u8; 32]> {
        self.ops.first().map(|op| op.chain_hash())
    }

    /// Fold the chain to the CURRENT member set, validating every rule along the way.
    /// This is the heart of the design and the part FGTW must mirror exactly: each op must (1) link to the prior op by hash, (2) carry valid signature(s), and (3) be signed by a device that was a member *before* this op (genesis excepted — it's self-signed into an empty set).
    /// Returns the live device pubkeys in insertion order, or the first rule it violated.
    pub fn fold(&self) -> Result<Vec<[u8; 32]>, FoldError> {
        self.fold_inner().map(|f| f.members)
    }

    /// The single chain walk behind [`fold`](MembershipBlob::fold) and [`scheme_floor`](MembershipBlob::scheme_floor) — one traversal, both answers, so the two can never disagree about the same chain.
    fn fold_inner(&self) -> Result<FoldState, FoldError> {
        if self.ops.is_empty() {
            return Err(FoldError::Empty);
        }
        // Every lookup below is an ordered index, not a scan (security audit FGTW-04): a hostile chain of M members over L ops cost O(L x M x B) when each op scanned the member, locked and bundle lists, and now costs O(L log M).
        // Current members, each with the step it joined at; the answer lists them in that order, the order a Vec push-and-retain kept.
        let mut members: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        // Members the fleet has locked out, each with the step it was locked at. Still members — still hosts — but they carry no authority and the floor stops waiting on them.
        let mut locked: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        // Devices outside the membership the fleet has locked out (LockListed), each with the step it was locked at. Never members, so never in the tally.
        let mut listed_locked: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        // What each member has declared it can sign with — the full public bundle, so later ops by that device can be verified against it. Absent = Ed25519 alone: no special "undeclared" state, because every device genuinely holds an Ed25519 key.
        // A device's bundle is its FIRST entry here (an Add pushes even for a device that was a member before, and the lookup always found the first); `bundle_at` names that entry.
        let mut bundles: Vec<([u8; 32], crate::pq::KeyBundle)> = Vec::new();
        let mut bundle_at: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        // Each device's plate as it last declared it (see FleetOp::plate), never dropped: a locked or departed device's plate is exactly the one worth remembering.
        let mut plates: Vec<([u8; 32], [u8; 32])> = Vec::new();
        let mut plate_at: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        let mut kinds: Vec<([u8; 32], u8)> = Vec::new();
        let mut kind_at: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        // For each scheme bit, how many live members (members not locked) lack it: the AND of the live members' masks is the bits no one lacks, kept current op by op instead of recomputed over every member.
        let mut lacking = [0usize; 16];
        // The fleet's capability floor, RATCHETED. It only ever rises, so a device joining with less cannot drag the fleet back to single-egg — that op simply does not fold.
        let mut floor: scheme::Mask = scheme::MASK_BASE;
        let mut expected_prev = [0u8; 32];
        let mut last_ckpt_k = 0u64;
        let identity = self.ops[0].handle_proof;

        for (i, op) in self.ops.iter().enumerate() {
            if op.handle_proof != identity {
                return Err(FoldError::InconsistentHandleProof { index: i });
            }
            if op.prev_hash != expected_prev {
                return Err(FoldError::BrokenChain { index: i });
            }
            // WHY/PROOF: a chain is input from another device, and a stamp of i64::MAX or below zero is a crafted value no clock produced; left in, it rode the tip into every consumer's freshness compare and made each later honest op read as stale (security audit FGTW-03), and it is judged against the number alone so every device reaches the same verdict without reading a clock.
            if op.eagle_time < 0 || op.eagle_time >= OP_TIME_MAX_OSC {
                return Err(FoldError::ImpossibleTime { index: i });
            }
            // Structural checks before the sig check: only genesis carries an identity binding, only Add carries consent, only Checkpoint carries the epoch triple (all are in signing_bytes, so a stray one would otherwise surface as a confusing BadSignature).
            if op.kind != OpKind::Genesis && (op.identity_pubkey != [0u8; 32] || !op.identity_sig.is_empty()) {
                return Err(FoldError::StrayIdentityBinding { index: i });
            }
            // Consent rides Add (join request) AND Remove (departure request) — the two bilateral membership ops. Genesis/Checkpoint never carry it; a Remove carries BOTH halves or NEITHER (a lone stamp or lone sig is malformed).
            if !matches!(op.kind, OpKind::Add | OpKind::Remove)
                && (op.consent_t != 0 || !op.consent.is_empty())
            {
                return Err(FoldError::StrayConsent { index: i });
            }
            if op.kind == OpKind::Remove && (op.consent_t != 0) != (!op.consent.is_empty()) {
                return Err(FoldError::StrayConsent { index: i });
            }
            if op.kind != OpKind::Checkpoint && (op.ckpt_k != 0 || op.ckpt_commit != [0u8; 32] || op.ckpt_fanout_epoch != 0) {
                return Err(FoldError::StrayCheckpoint { index: i });
            }
            if !matches!(op.kind, OpKind::Add | OpKind::Declare) && op.bundle.is_some() {
                return Err(FoldError::StrayBundle { index: i });
            }
            // A plate rides only where the preimage covers it (the kinds that name a device from v3, every kind under v5); anywhere else it would be an unsigned claim.
            if op.plate.is_some() && !op.version.carries_plate(op.kind) {
                return Err(FoldError::StrayPlate { index: i });
            }
            if op.plate_kind != plate::UNSTATED && (!op.version.kinded() || !op.version.carries_plate(op.kind) || !plate::known(op.plate_kind)) {
                return Err(FoldError::StrayPlateKind { index: i });
            }
            // Whose hardware the op states: the device it names on a genesis, an add (the joiner's, under its own consent) and a declare; the device that signed it on every other kind, since no device speaks for another's hardware.
            let stated_by = if plate_kind_op(op.kind) { op.device_pubkey } else { op.signer_pubkey };
            if let Some(p) = op.plate {
                match plate_at.get(&stated_by) {
                    Some(&at) => plates[at].1 = p,
                    None => {
                        plate_at.insert(stated_by, plates.len());
                        plates.push((stated_by, p));
                    }
                }
            }
            if op.plate_kind != plate::UNSTATED {
                match kind_at.get(&stated_by) {
                    Some(&at) => kinds[at].1 = op.plate_kind,
                    None => {
                        kind_at.insert(stated_by, kinds.len());
                        kinds.push((stated_by, op.plate_kind));
                    }
                }
            }
            // A carried bundle must belong to the op's subject: its Ed25519 entry IS the device key the chain names. (Well-formedness — known schemes, right lengths, Ed25519 present — was enforced at parse by `KeyBundle::from_bytes`.)
            if let Some(b) = &op.bundle {
                if b.ed25519() != op.device_pubkey {
                    return Err(FoldError::BundleMismatch { index: i });
                }
            }
            // A locked device signs nothing that folds — not a Declare, not an Add, not its own Unlock. Only the healthy fleet holds the chain. Checked before the floor so the refusal names the real reason: a locked device is usually below the floor too, and "not enough eggs" would hide the lock.
            if locked.contains_key(&op.signer_pubkey) {
                return Err(FoldError::SignerLocked { index: i });
            }
            // THE FLOOR AS THE REQUIRED SET. Before checking any signature, the op must CARRY every scheme the fleet had reached by the previous op. Read off the chain the verifier is already folding, so unlike a version pin in the payload it cannot be stripped — dropping the Falcon egg from a post-promotion op leaves it short, and it does not fold.
            if !scheme::covers_family(crate::pq::egg_mask(&op.sigs), floor) {
                return Err(FoldError::InsufficientEggs { index: i });
            }
            // Which public keys verify this op's eggs: a Declare is verified against the bundle it carries (self-certifying, anchored by the Ed25519 egg under the device key the chain already knows); every other op against what its signer last declared, or Ed25519 alone if nothing.
            let verify_with: crate::pq::KeyBundle = match (op.kind, &op.bundle) {
                (OpKind::Declare, Some(b)) => b.clone(),
                _ => bundle_at
                    .get(&op.signer_pubkey)
                    .map(|&at| bundles[at].1.clone())
                    .unwrap_or_else(|| crate::pq::KeyBundle::ed25519_only(&op.signer_pubkey)),
            };
            if !op.verify_sigs(&verify_with) {
                return Err(FoldError::BadSignature { index: i });
            }
            match op.kind {
                OpKind::Genesis => {
                    if i != 0 || !members.is_empty() {
                        return Err(FoldError::NotGenesisFirst);
                    }
                    if op.signer_pubkey != op.device_pubkey {
                        return Err(FoldError::GenesisNotSelfSigned);
                    }
                    // Genesis must carry an identity_pubkey (both v1 and v2 set it — the bindreq anti-spam gate keys off it).
                    if op.identity_pubkey == [0u8; 32] {
                        return Err(FoldError::BadIdentityBinding);
                    }
                    // v1 genesis carries the identity self-cosignature; verify it WHEN PRESENT. v2 genesis (docs/identity-succession.md) omits it (empty identity_sig) and is accepted — the binding only ever proved handle-string knowledge, never ownership (docs/fleet-identity-remediation.md). A non-empty but INVALID sig stays a hard reject (a corrupt v1 op).
                    if !op.identity_sig.is_empty() && !op.verify_identity_binding() {
                        return Err(FoldError::BadIdentityBinding);
                    }
                    members.insert(op.device_pubkey, i);
                    tally(&mut lacking, mask_of(&bundles, &bundle_at, &op.device_pubkey), true);
                }
                OpKind::Declare => {
                    // Self-declaration only: a device may raise what IT can sign with, never what another device claims.
                    if op.signer_pubkey != op.device_pubkey {
                        return Err(FoldError::DeclareNotSelfSigned { index: i });
                    }
                    if !members.contains_key(&op.device_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    let Some(bundle) = &op.bundle else {
                        return Err(FoldError::BadBundle { index: i });
                    };
                    // Possession, proved on the spot: the Declare is signed with EVERY scheme it declares, so a bundle can never raise the floor on the strength of a key nobody has shown they hold.
                    if !scheme::covers(crate::pq::egg_mask(&op.sigs), bundle.mask()) {
                        return Err(FoldError::DeclareUnproven { index: i });
                    }
                    // Capability is monotonic per device too — a device cannot quietly renounce a scheme it already proved, which would otherwise be the way to drag the floor down without adding anybody.
                    // The declarer is live (a member, and the SignerLocked gate above refused it if locked), so its old mask leaves the tally and its new one enters.
                    let before = mask_of(&bundles, &bundle_at, &op.device_pubkey);
                    if let Some(&at) = bundle_at.get(&op.device_pubkey) {
                        // By family, so the one move a lattice key may make is allowed: Falcon to the Spirix scheme, a new key under the new signer. Never back: a device that declared the Spirix scheme signs with no other lattice key again.
                        let held = bundles[at].1.mask();
                        let back = held & (1 << scheme::FN_DSA_512_SPIRIX) != 0 && bundle.mask() & (1 << scheme::FN_DSA_512_SPIRIX) == 0;
                        if back || !scheme::covers_family(bundle.mask(), held) {
                            return Err(FoldError::CapabilityRegression { index: i });
                        }
                        bundles[at].1 = bundle.clone();
                    } else {
                        bundle_at.insert(op.device_pubkey, bundles.len());
                        bundles.push((op.device_pubkey, bundle.clone()));
                    }
                    tally(&mut lacking, before, false);
                    tally(&mut lacking, bundle.mask(), true);
                }
                OpKind::Add => {
                    if !members.contains_key(&op.signer_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    if members.contains_key(&op.device_pubkey) {
                        return Err(FoldError::AddExistingMember { index: i });
                    }
                    // THE RATCHET. A device joining below the fleet's established floor would lower it, so it is refused outright rather than admitted and tolerated. This is what stops a single-egg device silently undoing a completed upgrade.
                    let joined = op.bundle.clone().unwrap_or_else(|| crate::pq::KeyBundle::ed25519_only(&op.device_pubkey));
                    if !scheme::covers_family(joined.mask(), floor) {
                        return Err(FoldError::BelowFloor { index: i });
                    }
                    // Bilateral, and the joiner's proof of possession: the added device consented with its OWN keys — every scheme in the bundle it is being added with, plus whatever the floor demands. The Add op itself is the sponsor's signature, so this consent is the only place the joiner signs, which makes it the only place its declared PQ keys can be proved. A bundle nobody can sign for never enters the chain.
                    if !op.verify_consent(&joined, joined.mask() | floor) {
                        return Err(FoldError::BadConsent { index: i });
                    }
                    // The consent must be from THIS ceremony, not a departed device's replayed past.
                    // abs_diff, not (a - b).abs(): both stamps are peer-supplied, and a crafted consent_t overflowed the subtraction — a panic in debug, and in release a wrap to i64::MIN whose negative abs() passed the window check.
                    if op.eagle_time.abs_diff(op.consent_t) > CONSENT_WINDOW_OSC as u64 {
                        return Err(FoldError::ConsentStale { index: i });
                    }
                    members.insert(op.device_pubkey, i);
                    bundle_at.entry(op.device_pubkey).or_insert(bundles.len());
                    bundles.push((op.device_pubkey, joined));
                    // A device that was not a member is not locked (a lock needs a member, and a departure clears it), so it joins live.
                    tally(&mut lacking, mask_of(&bundles, &bundle_at, &op.device_pubkey), true);
                }
                OpKind::Remove => {
                    if !members.contains_key(&op.signer_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    if op.consent.is_empty() {
                        // LEGACY self-signed departure (pre-consent chains keep folding). New bare departures are refused at the worker's publish gate — a unilateral sign-out lets a device thief launder the hardware into their own fleet.
                        if op.signer_pubkey != op.device_pubkey {
                            return Err(FoldError::RemoveNotSelfSigned { index: i });
                        }
                    } else {
                        // CONSENTED removal — the mirror of Add: the leaving device signed its departure request with its own eggs (at least the floor's schemes, against the bundle it declared), a DIFFERENT surviving member's egg authorises it. Expulsion still doesn't exist: without the leaving device's request signature the op can't fold.
                        if op.signer_pubkey == op.device_pubkey {
                            return Err(FoldError::RemoveApproverIsLeaver { index: i });
                        }
                        let leaver = bundle_at
                            .get(&op.device_pubkey)
                            .map(|&at| bundles[at].1.clone())
                            .unwrap_or_else(|| crate::pq::KeyBundle::ed25519_only(&op.device_pubkey));
                        if !op.verify_depart_consent(&leaver, floor) {
                            return Err(FoldError::BadConsent { index: i });
                        }
                        if op.eagle_time.abs_diff(op.consent_t) > CONSENT_WINDOW_OSC as u64 {
                            return Err(FoldError::ConsentStale { index: i });
                        }
                    }
                    if members.remove(&op.device_pubkey).is_none() {
                        return Err(FoldError::RemoveNonMember { index: i });
                    }
                    // A locked leaver was already out of the tally; a live one leaves it now.
                    if locked.remove(&op.device_pubkey).is_none() {
                        tally(&mut lacking, mask_of(&bundles, &bundle_at, &op.device_pubkey), false);
                    }
                }
                OpKind::Lock => {
                    if !members.contains_key(&op.signer_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    // The subject is a member, not the signer, not already locked.
                    if !members.contains_key(&op.device_pubkey) || op.device_pubkey == op.signer_pubkey || locked.contains_key(&op.device_pubkey) {
                        return Err(FoldError::LockMalformed { index: i });
                    }
                    locked.insert(op.device_pubkey, i);
                    tally(&mut lacking, mask_of(&bundles, &bundle_at, &op.device_pubkey), false);
                }
                OpKind::Unlock => {
                    if !members.contains_key(&op.signer_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    if locked.remove(&op.device_pubkey).is_none() {
                        return Err(FoldError::LockMalformed { index: i });
                    }
                    // Only a member can be locked and a departure clears the lock, so the unlocked device is a member and comes back into the tally.
                    tally(&mut lacking, mask_of(&bundles, &bundle_at, &op.device_pubkey), true);
                }
                OpKind::LockListed => {
                    if !members.contains_key(&op.signer_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    // The subject is outside the membership (a member is locked with Lock) and not locked here already; the signer, a member, can never be it.
                    if members.contains_key(&op.device_pubkey) || listed_locked.contains_key(&op.device_pubkey) {
                        return Err(FoldError::LockMalformed { index: i });
                    }
                    listed_locked.insert(op.device_pubkey, i);
                }
                OpKind::Checkpoint => {
                    // Membership is untouched; the op only pins the epoch spine, so the gates are: a current member signed it, the fields are non-void, and k advances by exactly one.
                    if !members.contains_key(&op.signer_pubkey) {
                        return Err(FoldError::SignerNotMember { index: i });
                    }
                    if op.ckpt_k == 0 || op.ckpt_commit == [0u8; 32] || op.device_pubkey != op.signer_pubkey {
                        return Err(FoldError::CheckpointMalformed { index: i });
                    }
                    if op.ckpt_k != last_ckpt_k + 1 {
                        return Err(FoldError::CheckpointOutOfSequence { index: i });
                    }
                    last_ckpt_k = op.ckpt_k;
                }
            }
            // Recompute the floor from the CURRENT membership after every op, then ratchet: the AND across members is what the whole fleet can do, and `max` with the running value is what stops a departure or a fresh fold from lowering it.
            // Locked-out members are left out of the AND: a device the fleet has written off must not be the one thing holding everyone else at Ed25519. It is not a downgrade route — an unlock puts the device back in the AND, but the ratchet keeps the floor where it was, and the device then has to declare up to it before its next op folds.
            // The AND starts from MASK_ALL, so a scheme bit is in it exactly when no live member lacks it; with no live member it is MASK_ALL, as the fold over an empty list was.
            let live = (0..16).filter(|&b| scheme::MASK_ALL >> b & 1 == 1 && lacking[b] == 0).fold(0, |m, b| m | (1 << b));
            floor |= live;
            expected_prev = op.chain_hash();
        }
        Ok(FoldState { members: in_step_order(members), floor, bundles, locked: in_step_order(locked), listed_locked: in_step_order(listed_locked), plates, kinds })
    }

    /// The devices outside the membership the chain has LOCKED OUT ([`OpKind::LockListed`]): Photons on the alias alone that the owner locked from a member.
    pub fn listed_locked(&self) -> Result<Vec<[u8; 32]>, FoldError> {
        self.fold_inner().map(|f| f.listed_locked)
    }

    /// Every device the chain has locked out, members ([`OpKind::Lock`]) and the rest ([`OpKind::LockListed`]): what a device list may not name.
    pub fn all_locked(&self) -> Result<Vec<[u8; 32]>, FoldError> {
        self.fold_inner().map(|f| f.locked.into_iter().chain(f.listed_locked).collect())
    }

    /// The devices the chain has LOCKED OUT: still members, but excluded from the floor and from signing. What a host checks beside the epoch proof, and what a fleet UI shows as "locked".
    pub fn locked_out(&self) -> Result<Vec<[u8; 32]>, FoldError> {
        self.fold_inner().map(|f| f.locked)
    }

    /// The plate `device` last declared (see [`FleetOp::plate`]), current member or not; `None` if it never declared one or the chain does not fold.
    pub fn declared_plate(&self, device: &[u8; 32]) -> Option<[u8; 32]> {
        self.fold_inner()
            .ok()
            .and_then(|f| f.plates.into_iter().find(|(d, _)| d == device).map(|(_, p)| p))
    }

    /// Every `(device, plate)` the chain has ever been told, departed devices included.
    pub fn plates(&self) -> Result<Vec<([u8; 32], [u8; 32])>, FoldError> {
        self.fold_inner().map(|f| f.plates)
    }

    /// The plates of the devices the chain has LOCKED OUT: the hardware the owner declared stolen or lost. A device answering under any key from one of these plates is that hardware, whatever it now calls itself.
    pub fn locked_plates(&self) -> Result<Vec<[u8; 32]>, FoldError> {
        self.fold_inner().map(|f| {
            f.plates.into_iter().filter(|(d, _)| f.locked.contains(d)).map(|(_, p)| p).collect()
        })
    }

    /// The anchor `device` last stated ([`Anchor`]), current member or not; `Anchor::None` if it stated none or the chain does not fold.
    pub fn anchor_of(&self, device: &[u8; 32]) -> Anchor {
        Anchor::of(self.declared_plate(device), self.declared_plate_kind(device))
    }

    /// Whether a current member that the chain has not locked out is anchored: what an identity must keep one of (photon docs/identity-anchor.md, rule 0). False when the chain does not fold.
    pub fn holds_anchor(&self) -> bool {
        self.holds_anchor_without(None)
    }

    /// [`holds_anchor`](Self::holds_anchor) as it would read with `leaving` gone: what a removal or a departure is checked against, so the last anchor is never the one removed.
    pub fn holds_anchor_without(&self, leaving: Option<&[u8; 32]>) -> bool {
        let (Ok(members), Ok(locked)) = (self.fold(), self.all_locked()) else {
            return false;
        };
        members.iter().any(|d| Some(d) != leaving && !locked.contains(d) && self.anchor_of(d).is_some())
    }

    /// What `device` last said its plate names ([`plate`] constants), `plate::UNSTATED` if it never said or the chain does not fold. A statement, read for display and for a reader's own policy; never a proof.
    pub fn declared_plate_kind(&self, device: &[u8; 32]) -> u8 {
        self.fold_inner()
            .ok()
            .and_then(|f| f.kinds.into_iter().find(|(d, _)| d == device).map(|(_, k)| k))
            .unwrap_or(plate::UNSTATED)
    }

    /// The public-key bundle the chain holds for `device` — what any consent, vouch or handshake from that device is verified against. `None` if it has never declared, which means Ed25519 alone (the device key the chain already names).
    pub fn declared_bundle(&self, device: &[u8; 32]) -> Option<crate::pq::KeyBundle> {
        self.fold_inner()
            .ok()
            .and_then(|f| f.bundles.into_iter().find(|(d, _)| d == device).map(|(_, b)| b))
    }

    /// Every device the chain holds a declared bundle for, with that bundle, departed devices included: what a reader that keeps the chain checks each device's signatures against, read in one fold.
    pub fn bundles(&self) -> Result<Vec<([u8; 32], crate::pq::KeyBundle)>, FoldError> {
        self.fold_inner().map(|f| {
            // A device's bundle is its first entry in the fold's list ([`declared_bundle`](Self::declared_bundle) reads it the same way).
            let mut out: Vec<([u8; 32], crate::pq::KeyBundle)> = Vec::new();
            for (device, bundle) in f.bundles {
                if !out.iter().any(|(d, _)| *d == device) {
                    out.push((device, bundle));
                }
            }
            out
        })
    }

    /// Which schemes the chain knows `device` can sign with — its declared bundle's mask, or Ed25519 alone if it has never declared. What a builder signs the device's next op under. Falls back to Ed25519 on a chain that does not fold, which then fails at the fold anyway.
    pub fn declared_mask(&self, device: &[u8; 32]) -> scheme::Mask {
        self.fold_inner()
            .ok()
            .and_then(|f| f.bundles.into_iter().find(|(d, _)| d == device).map(|(_, b)| b.mask()))
            .unwrap_or(scheme::MASK_BASE)
    }

    /// The fleet's signature-capability FLOOR: the schemes every current member has proved it can sign with.
    ///
    /// Derived, never stored. Two devices reaching the same conclusion at the same moment is not a race, a truncated chain cannot understate it any more than it can understate membership (the same tip monotonicity guards both), and there is no flag to forge — lifting the floor means producing a [`OpKind::Declare`] op, which needs the device key.
    ///
    /// This is the automatic promotion: when the LAST member declares a scheme, the AND across members gains that bit and the whole fleet is at the higher floor with nothing published to announce it. Ratcheted inside [`MembershipBlob::fold`], so it never falls.
    pub fn scheme_floor(&self) -> Result<scheme::Mask, FoldError> {
        self.fold_full().map(|(_, floor)| floor)
    }

    /// [`MembershipBlob::fold`] plus the ratcheted [`scheme_floor`](MembershipBlob::scheme_floor), for callers that want both without folding twice.
    pub fn fold_full(&self) -> Result<(Vec<[u8; 32]>, scheme::Mask), FoldError> {
        self.fold_inner().map(|f| (f.members, f.floor))
    }

    /// Fold to the current member set AND return the tip op's eagle time (the timestamp of the last applied op). `(members, tip_et)`. The freshness signal a consumer uses to never regress to a stale (pre-removal) view of someone's membership: a fold with an older tip than one already adopted is ignored. `tip_et` is 0 only for the impossible empty-but-Ok case (fold errors on empty).
    /// The tip is a REPORT, not a gate: any member stamps whatever its clock (or its malice) says, so a consumer that refused a fold with a smaller tip than its last could be wedged by one far-future op (security audit FGTW-03); adopt by [`adoption`](MembershipBlob::adoption) instead, and carry the tip only for display and the freshness tripwire.
    pub fn fold_with_ts(&self) -> Result<(Vec<[u8; 32]>, i64), FoldError> {
        let members = self.fold()?;
        let tip = self.ops.last().map(|op| op.eagle_time).unwrap_or(0);
        Ok((members, tip))
    }

    /// Convenience: is `device_pubkey` a current member? (`fold` + membership test.)
    pub fn is_member(&self, device_pubkey: &[u8; 32]) -> bool {
        self.fold().map(|m| m.contains(device_pubkey)).unwrap_or(false)
    }

    /// Was `device_pubkey` a member at eagle time `t`: the chain folded thru its ops stamped at or before `t`, in chain order.
    /// The walk stops at the first op stamped after `t`, so a member's far-future stamp only ever shortens the history read, never lengthens it.
    /// A device the WHOLE chain has locked out answers false at every `t`: whoever holds a stolen key can date a record to before the theft, so nothing it signed is vouched for.
    /// For a record a departed device signed while it was a member (a phone that moved to a new key, a device that left): judge it by the fleet it signed in, not the fleet of today.
    pub fn was_member_at(&self, device_pubkey: &[u8; 32], t: i64) -> bool {
        if self.locked_out().map(|l| l.contains(device_pubkey)).unwrap_or(true) {
            return false;
        }
        let upto = self.ops.iter().take_while(|op| op.eagle_time <= t).count();
        if upto == 0 {
            return false;
        }
        let prefix = MembershipBlob { ops: self.ops[..upto].to_vec() };
        prefix.fold().map(|m| m.contains(device_pubkey)).unwrap_or(false)
    }

    /// The hash the NEXT op must reference as `prev_hash` (the tail link, or `[0;32]` if empty).
    pub fn head(&self) -> [u8; 32] {
        self.ops.last().map(|op| op.chain_hash()).unwrap_or([0u8; 32])
    }

    /// The identity this chain belongs to (the genesis op's handle_proof), or `None` if empty.
    pub fn handle_proof(&self) -> Option<[u8; 32]> {
        self.ops.first().map(|op| op.handle_proof)
    }

    /// Is `prior` an exact prefix of this chain? FGTW uses this to accept only forward extensions of the stored chain (optimistic concurrency: a writer who appended to a stale head fails this and re-fetches).
    pub fn extends(&self, prior: &MembershipBlob) -> bool {
        // WHY/PROOF: either chain may be the stored or the fetched one — a longer `prior` is simply not a prefix, and slicing past our end would panic.
        prior.ops.len() <= self.ops.len() && self.ops[..prior.ops.len()] == prior.ops[..]
    }

    /// How this chain, just fetched, relates to `adopted`, the one a consumer last adopted for the same slot — the verdict adoption is gated on. Structure, never tip time: the chain only growing is what "fresher" means, and no stamp a member chooses can change it.
    pub fn adoption(&self, adopted: Option<&MembershipBlob>) -> Adoption {
        let Some(old) = adopted else { return Adoption::First };
        if self.genesis_hash() != old.genesis_hash() {
            return Adoption::DifferentGenesis;
        }
        if self.ops.len() == old.ops.len() && self.extends(old) {
            return Adoption::Unchanged;
        }
        if self.extends(old) {
            return Adoption::Extended;
        }
        if old.extends(self) {
            return Adoption::Stale;
        }
        Adoption::Fork
    }

    /// Does the genesis identity key equal `Ed25519(identity_seed)`, the canonical key derived from the handle?
    /// NOTE: since `identity_seed = BLAKE3(handle)` is public, a squatter who knows the handle uses the SAME canonical key and passes this too — so it is NOT proof against a squatted fleet, only a check that the founder used the canonical derivation (a weak integrity signal). Retained as a utility; production trust decisions use `genesis_handle_proof` + the TOFU genesis-hash pin instead. See docs/fleet-identity-remediation.md.
    pub fn genesis_identity_matches(&self, identity_seed: &[u8; 32]) -> bool {
        let expect = ed25519_dalek::SigningKey::from_bytes(identity_seed).verifying_key().to_bytes();
        self.ops.first().map(|op| op.identity_pubkey == expect).unwrap_or(false)
    }

    /// The genesis identity pubkey (the key `identity_sig`s verify under) — what the worker checks a binding request's identity co-signature against.
    pub fn genesis_identity_pubkey(&self) -> Option<[u8; 32]> {
        self.ops.first().map(|op| op.identity_pubkey)
    }

    /// The genesis op's `handle_proof` — the slot this chain claims. A caller that fetched by a known `handle_proof` compares against this to reject a relay that swapped in a structurally-valid chain from a DIFFERENT slot (the probe-time TOCTOU). `handle_proof` is public (it IS the slot key), so this is a slot-consistency check, NOT an ownership proof.
    pub fn genesis_handle_proof(&self) -> Option<[u8; 32]> {
        self.ops.first().map(|op| op.handle_proof)
    }

    // ── builders (sign with the local device key; the device is the only thing that can authorise) ──

    /// Start a brand-new fleet: the founding device self-signs itself in, bound to `handle_proof`, and the identity key `Ed25519(identity_seed)` co-signs. NOTE: `identity_seed = BLAKE3(handle)` is public, so the co-signature proves only knowledge of the handle string, NOT ownership (see docs/fleet-identity-remediation.md); it is retained for wire compatibility. The real binding is the device self-signature over `handle_proof`, and founding already requires producing the memory-hard `handle_proof`. Genesis needs no separate consent: the founding device is both the subject and the sole authoriser.
    pub fn genesis(
        device_key: &impl crate::pq::FleetSigner,
        handle_proof: [u8; 32],
        identity_seed: &[u8; 32],
        eagle_time: i64,
    ) -> Self {
        let sign_with: scheme::Mask = scheme::MASK_BASE;
        let pk = device_key.keypair().public.to_bytes();
        let identity_key = ed25519_dalek::SigningKey::from_bytes(identity_seed);
        let op = sign_op(
            device_key,
            handle_proof,
            [0u8; 32],
            OpKind::Genesis,
            pk,
            eagle_time,
            pk,
            identity_key.verifying_key().to_bytes(),
            Some(&identity_key),
            None,
            None,
            None,
            sign_with,
        );
        MembershipBlob { ops: vec![op] }
    }

    /// Add `new_device` carrying its public key bundle — the join a promoted fleet requires, since `add` (no bundle) is refused as `BelowFloor` once the floor has risen. The `consent` must be signed with every scheme in `bundle`: that is the joiner proving it holds the keys the sponsor is adding it with.
    pub fn add_declared(&mut self, device_key: &impl crate::pq::FleetSigner, new_device: [u8; 32], eagle_time: i64, consent_t: i64, consent: Vec<Egg>, bundle: crate::pq::KeyBundle) {
        self.add_with(device_key, new_device, eagle_time, consent_t, consent, Some(bundle), None, plate::UNSTATED);
    }

    /// A member publishes its own key bundle, raising what it can sign with.
    ///
    /// Self-signed by construction: `sign_op` is handed the declaring device's key as both signer and subject, so a device can only ever raise its OWN capability. When the last member declares a scheme, [`scheme_floor`](MembershipBlob::scheme_floor) gains that bit on its own — that is the whole promotion, with nothing published to announce it.
    pub fn declare(&mut self, device_key: &impl crate::pq::FleetSigner, eagle_time: i64) {
        self.declare_plated(device_key, eagle_time, None, plate::UNSTATED);
    }

    /// [`declare`](Self::declare) with the device's own plate (see [`FleetOp::plate`]): the declaration is v3 when a plate is given, and the plate is self-signed like the bundle.
    pub fn declare_plated(&mut self, device_key: &impl crate::pq::FleetSigner, eagle_time: i64, plate: Option<[u8; 32]>, plate_kind: u8) {
        let hp = self.ops[0].handle_proof;
        let pk = device_key.keypair().public.to_bytes();
        // A signer with nothing beyond Ed25519 declares the Ed25519-only bundle — legal, and a no-op for the floor.
        let bundle = device_key.bundle().unwrap_or_else(|| crate::pq::KeyBundle::ed25519_only(&pk));
        let sign_with: scheme::Mask = bundle.mask();
        let op = sign_op_plated(
            device_key,
            hp,
            self.head(),
            OpKind::Declare,
            pk,
            eagle_time,
            pk,
            [0u8; 32],
            None,
            None,
            None,
            Some(bundle),
            plate,
            plate_kind,
            sign_with,
        );
        self.ops.push(op);
    }

    /// Lock `device` out (treat-as-stolen), signed by `signer` — a current, unlocked member other than the device. See [`OpKind::Lock`]. Signs at the signer's chain-declared mask.
    pub fn lock(&mut self, signer: &impl crate::pq::FleetSigner, device: [u8; 32], eagle_time: i64) {
        self.lock_op(signer, device, eagle_time, OpKind::Lock);
    }

    /// Reverse a [`lock`](Self::lock). See [`OpKind::Unlock`].
    pub fn unlock(&mut self, signer: &impl crate::pq::FleetSigner, device: [u8; 32], eagle_time: i64) {
        self.lock_op(signer, device, eagle_time, OpKind::Unlock);
    }

    /// Lock out `device`, a device outside the membership (a Photon the alias's list names), signed by `signer`, a current unlocked member. See [`OpKind::LockListed`].
    pub fn lock_listed(&mut self, signer: &impl crate::pq::FleetSigner, device: [u8; 32], eagle_time: i64) {
        self.lock_op(signer, device, eagle_time, OpKind::LockListed);
    }

    fn lock_op(&mut self, signer: &impl crate::pq::FleetSigner, device: [u8; 32], eagle_time: i64, kind: OpKind) {
        let hp = self.ops[0].handle_proof;
        let me = signer.keypair().public.to_bytes();
        let sign_with = self.declared_mask(&me);
        let (plate, plate_kind) = stated_at_modify(signer);
        let op = sign_op_plated(signer, hp, self.head(), kind, device, eagle_time, me, [0u8; 32], None, None, None, None, plate, plate_kind, sign_with);
        self.ops.push(op);
    }

    /// Start a brand-new **v2** fleet (docs/identity-succession.md): identical to [`genesis`] except the genesis carries NO `identity_sig` — only the `identity_pubkey` the bindreq anti-spam gate keys off. The inert self-cosignature (which proved only handle-string knowledge, never ownership — docs/fleet-identity-remediation.md) is gone from the wire. `signing_bytes` is unchanged (the device egg still commits to `identity_pubkey`), and `chain_hash` naturally excludes the now-empty `identity_sig` (blake3 over zero bytes is a no-op), so a v2 genesis links exactly like a v1 one minus that field. `fold` accepts it. This is what new fleets found under.
    pub fn genesis_v2(
        device_key: &impl crate::pq::FleetSigner,
        handle_proof: [u8; 32],
        identity_seed: &[u8; 32],
        eagle_time: i64,
    ) -> Self {
        Self::genesis_v2_plated(device_key, handle_proof, identity_seed, eagle_time, None, plate::UNSTATED)
    }

    /// [`genesis_v2`](Self::genesis_v2) with the founding device's plate (see [`FleetOp::plate`]); the op is v3 when a plate is given.
    pub fn genesis_v2_plated(
        device_key: &impl crate::pq::FleetSigner,
        handle_proof: [u8; 32],
        identity_seed: &[u8; 32],
        eagle_time: i64,
        plate: Option<[u8; 32]>,
        plate_kind: u8,
    ) -> Self {
        let sign_with: scheme::Mask = scheme::MASK_BASE;
        let pk = device_key.keypair().public.to_bytes();
        let identity_pubkey =
            ed25519_dalek::SigningKey::from_bytes(identity_seed).verifying_key().to_bytes();
        let op = sign_op_plated(
            device_key,
            handle_proof,
            [0u8; 32],
            OpKind::Genesis,
            pk,
            eagle_time,
            pk,
            identity_pubkey,
            None, // v2: embed the pubkey, do NOT sign the inert identity_sig
            None,
            None,
            None,
            plate,
            plate_kind,
            sign_with,
        );
        MembershipBlob { ops: vec![op] }
    }

    /// Append an Add: the sponsor `device_key` (a current member) signs, carrying the added device's consent — `(consent_t, consent_sig)` straight off its binding request. Without valid consent the result won't fold.
    pub fn add(&mut self, device_key: &impl crate::pq::FleetSigner, new_device: [u8; 32], eagle_time: i64, consent_t: i64, consent: Vec<Egg>) {
        self.add_with(device_key, new_device, eagle_time, consent_t, consent, None, None, plate::UNSTATED);
    }

    /// The one Add builder: the joiner's bundle (if it declared one) and its plate (if its hardware has one), both from the joiner's own signed binding request. Plated adds are v3.
    #[allow(clippy::too_many_arguments)]
    pub fn add_with(&mut self, device_key: &impl crate::pq::FleetSigner, new_device: [u8; 32], eagle_time: i64, consent_t: i64, consent: Vec<Egg>, bundle: Option<crate::pq::KeyBundle>, plate: Option<[u8; 32]>, plate_kind: u8) {
        let sign_with: scheme::Mask = self.declared_mask(&device_key.keypair().public.to_bytes());
        let hp = self.handle_proof().unwrap_or([0u8; 32]);
        let op = sign_op_plated(
            device_key,
            hp,
            self.head(),
            OpKind::Add,
            new_device,
            eagle_time,
            device_key.keypair().public.to_bytes(),
            [0u8; 32],
            None,
            Some((consent_t, consent)),
            None,
            bundle,
            plate,
            plate_kind,
            sign_with,
        );
        self.ops.push(op);
    }

    /// Append this device's own departure — the ONLY remove the fold accepts (`signer == device`). Expelling another device is not a chain verb; eviction is withholding at the key layer.
    pub fn depart(&mut self, device_key: &impl crate::pq::FleetSigner, eagle_time: i64) {
        let sign_with: scheme::Mask = self.declared_mask(&device_key.keypair().public.to_bytes());
        let hp = self.handle_proof().unwrap_or([0u8; 32]);
        let pk = device_key.keypair().public.to_bytes();
        let (plate, plate_kind) = stated_at_modify(device_key);
        let op = sign_op_plated(device_key, hp, self.head(), OpKind::Remove, pk, eagle_time, pk, [0u8; 32], None, None, None, None, plate, plate_kind, sign_with);
        self.ops.push(op);
    }

    /// Append a CONSENTED removal: the approver `device_key` (a surviving member, never the leaver) signs, carrying the leaving device's departure-request signature — `(consent_t, consent_sig)` over [`departreq_signing_bytes`]. The exact mirror of [`MembershipBlob::add`]. Without valid consent the result won't fold; with `approver == leaving` it won't fold either.
    pub fn remove_consented(&mut self, approver_key: &impl crate::pq::FleetSigner, leaving: [u8; 32], eagle_time: i64, consent_t: i64, consent: Vec<Egg>) {
        let sign_with: scheme::Mask = self.declared_mask(&approver_key.keypair().public.to_bytes());
        let hp = self.handle_proof().unwrap_or([0u8; 32]);
        // The plate stated is the approver's own, the device signing; the leaver's is whatever the chain already holds for it.
        let (plate, plate_kind) = stated_at_modify(approver_key);
        let op = sign_op_plated(approver_key, hp, self.head(), OpKind::Remove, leaving, eagle_time, approver_key.keypair().public.to_bytes(), [0u8; 32], None, Some((consent_t, consent)), None, None, plate, plate_kind, sign_with);
        self.ops.push(op);
    }

    /// Append a Checkpoint: any current member pins epoch `k` with the settled-root commitment and the fan-out epoch it folds. Single winner per k by the same `extends()` forward-only discipline every append rides — a loser's push fails the extension check and it re-derives against the winner.
    pub fn checkpoint(&mut self, device_key: &impl crate::pq::FleetSigner, eagle_time: i64, k: u64, commit: [u8; 32], fanout_epoch: u64) {
        let sign_with: scheme::Mask = self.declared_mask(&device_key.keypair().public.to_bytes());
        let hp = self.handle_proof().unwrap_or([0u8; 32]);
        let pk = device_key.keypair().public.to_bytes();
        let (plate, plate_kind) = stated_at_modify(device_key);
        let op = sign_op_plated(device_key, hp, self.head(), OpKind::Checkpoint, pk, eagle_time, pk, [0u8; 32], None, None, Some((k, commit, fanout_epoch)), None, plate, plate_kind, sign_with);
        self.ops.push(op);
    }

    /// The newest checkpoint's `(k, commit, fanout_epoch)`, or `None` if the chain has no checkpoint yet. Does no validation itself — callers fold first, which enforces sequencing and signatures.
    pub fn latest_checkpoint(&self) -> Option<(u64, [u8; 32], u64)> {
        self.ops.iter().rev().find(|op| op.kind == OpKind::Checkpoint).map(|op| (op.ckpt_k, op.ckpt_commit, op.ckpt_fanout_epoch))
    }

    /// The fleet epoch that followed `device`'s lock: the `k` of the first Checkpoint after the op that locked it (Lock or LockListed), the first epoch whose fold has it locked out; with no checkpoint after the lock yet, the one the next checkpoint will carry.
    /// What a re-key the lock owes waits for, wherever a device stands when it learns of the lock: an epoch it already holds past this one means the re-key goes at once. `None` when the chain never locked the device. Does no validation itself; callers fold first.
    pub fn epoch_after_lock(&self, device: &[u8; 32]) -> Option<u64> {
        let at = self.ops.iter().rposition(|op| matches!(op.kind, OpKind::Lock | OpKind::LockListed) && op.device_pubkey == *device)?;
        let after = self.ops[at..].iter().find(|op| op.kind == OpKind::Checkpoint).map(|op| op.ckpt_k);
        Some(after.unwrap_or_else(|| self.latest_checkpoint().map_or(0, |(k, _, _)| k) + 1))
    }

    // ── VSF wire form: section "fleet" with one repeated "op" multi-value field per op (same shape as PhonebookResponse's "peer" fields, so the FGTW worker mirrors the parse with the existing pattern).
    //    Positional op layout: hP(handle_proof) hb(prev) u(kind) ke(device) e6(time) ke(signer), then GENESIS-ONLY ke(identity_pubkey) ge(identity_sig), then ADD-ONLY e6(consent_t) ge(consent_sig), then CHECKPOINT-ONLY u(k) hb(commit) u(fanout_epoch), then (u scheme, ge sig) egg pairs to the end.
    //    The identity/consent/checkpoint groups are gated by kind (known at value index 2) and mutually exclusive, so no op carries waste and the egg tail stays unambiguous. Appending a PQ egg = two more trailing values; nothing before them moves. ──

    /// Encode to a complete VSF file (header + provenance + the "fleet" section). Network/disk transport.
    pub fn to_vsf_bytes(&self) -> Result<Vec<u8>, String> {
        let mut section = vsf::VsfSection::new("fleet");
        for op in &self.ops {
            section.add_field_multi("op", op_field_values(op));
        }
        // Default build carries hp + hb — a provenance-only doc is unverifiable under read_verified, and from_vsf_bytes below refuses to parse one.
        vsf::VsfBuilder::new()
            .creation_time_oscillations(crate::now_oscillations())
            .add_section_direct(section)
            .build()
            .map_err(|e| format!("fleet to_vsf: {e}"))
    }

    /// Parse from a complete VSF file.
    /// The document must verify (hp + hb | signature) before any op is read; op-level signatures are then validated by [`fold`].
    /// A malformed op aborts the whole parse (the chain is only meaningful intact); returns the blob for [`fold`] to then validate cryptographically.
    pub fn from_vsf_bytes(bytes: &[u8]) -> Result<Self, String> {
        // WHY/PROOF: a chain arrives from the wire (a peer, the seed, a sponsor), and its hash and op parse ran over whatever length it claimed (security audit FGTW-04).
        if bytes.len() > CHAIN_BYTES_MAX {
            return Err(format!("fleet chain: {} bytes is past the {CHAIN_BYTES_MAX} a chain may be", bytes.len()));
        }
        let (header, header_end) = vsf::verification::read_verified(bytes, None)
            .map_err(|e| format!("fleet chain verification: {e}"))?;
        // primary_section: name resolution + header-only tolerance live in the vsf crate (an empty chain would encode header-only; fold still rejects it as Empty).
        let section = header
            .primary_section(bytes, header_end)
            .map_err(|e| format!("fleet section: {e}"))?;

        let mut ops = Vec::new();
        for field in section.get_fields("op") {
            // WHY/PROOF: wire input; the op count bounds the fold's work, so it is refused before a single op past the cap is parsed (security audit FGTW-04).
            if ops.len() == CHAIN_OPS_MAX {
                return Err(format!("fleet chain: more than {CHAIN_OPS_MAX} ops"));
            }
            ops.push(parse_op(&field.values)?);
        }
        Ok(MembershipBlob { ops })
    }
}

// ───────────────────────────── Identity succession ─────────────────────────────
// docs/identity-succession.md. A re-founded identity proves continuity with its predecessor so a contact who pinned the OLD genesis auto-migrates the pin — no delete-and-re-add. The trust anchor is a DEVICE KEY of the old chain (a fingerprint-oracle secret, never handle-derived), so it is unforgeable by anyone who merely knows the (public) handle.

/// Domain tag so a continuity signature can never be confused with a fleet-op or bindreq signature.
/// The version is a binary numeral after the text, 2 since the record names the successor's handle proof (2026-12-23, before any record existed in the wild).
pub const SUCCESSION_DOMAIN: &[u8] = b"PHOTON_SUCCESSION_v\x02";

/// The exact bytes a continuity egg signs: "the chain at `handle_proof` moves from `old_genesis_hash` to `new_genesis_hash`, which lives at `new_handle_proof`".
/// `new_handle_proof` equals `handle_proof` for a re-found (same handle, same proof) and differs for a rename, where the successor is another handle's chain.
pub fn succession_signing_bytes(
    handle_proof: &[u8; 32],
    old_genesis_hash: &[u8; 32],
    new_genesis_hash: &[u8; 32],
    new_handle_proof: &[u8; 32],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(SUCCESSION_DOMAIN.len() + 128);
    v.extend_from_slice(SUCCESSION_DOMAIN);
    v.extend_from_slice(handle_proof);
    v.extend_from_slice(old_genesis_hash);
    v.extend_from_slice(new_genesis_hash);
    v.extend_from_slice(new_handle_proof);
    v
}

/// One re-founding device's signature vouching for the successor. `device_pubkey` must be a member of the PREDECESSOR chain — that is what the verifier checks it against.
#[derive(Clone, Debug, PartialEq)]
pub struct ContinuityEgg {
    pub device_pubkey: [u8; 32],
    pub scheme: u8,
    pub sig: Vec<u8>,
}

/// A self-contained proof that the new chain (`new_genesis_hash`) succeeds the embedded `predecessor`,
/// vouched by one or more predecessor-member devices. Published once per re-found; a contact holding the predecessor's genesis-hash pin verifies it and migrates the pin. See docs/identity-succession.md.
#[derive(Clone, Debug, PartialEq)]
pub struct SuccessorRecord {
    pub handle_proof: [u8; 32],
    pub new_genesis_hash: [u8; 32],
    /// The handle proof the successor chain lives at: `handle_proof` again for a re-found, another for a rename (owner 2026-11-03, "we can also rotate it"; in the record from 2026-12-23 so a rename is never a format change).
    /// Signed by every continuity egg, so nobody can point a true succession at another slot.
    pub new_handle_proof: [u8; 32],
    pub predecessor: MembershipBlob,
    pub continuity_eggs: Vec<ContinuityEgg>,
}

impl SuccessorRecord {
    /// Build a successor: each device in `signers` (members of BOTH the old and new chains) signs a continuity egg over `(handle_proof, predecessor.genesis_hash, new_genesis_hash)`. Signing with every current device maximises the chance a contact matches one against the predecessor set.
    pub fn new<S: crate::pq::FleetSigner>(
        predecessor: MembershipBlob,
        new_genesis_hash: [u8; 32],
        handle_proof: [u8; 32],
        new_handle_proof: [u8; 32],
        signers: &[&S],
    ) -> Result<Self, String> {
        let old_gh = predecessor.genesis_hash().ok_or("predecessor has no genesis")?;
        let msg = succession_signing_bytes(&handle_proof, &old_gh, &new_genesis_hash, &new_handle_proof);
        // Each voucher signs with what the PREDECESSOR chain knows it holds — that is what a contact verifies against, and it is what makes a vouch as strong as the old fleet's floor rather than as weak as Ed25519 alone.
        let mut continuity_eggs = Vec::new();
        for s in signers {
            let pk = s.keypair().public.to_bytes();
            let mask = predecessor.declared_mask(&pk);
            for egg in s.eggs(&msg, mask) {
                continuity_eggs.push(ContinuityEgg { device_pubkey: pk, scheme: egg.scheme, sig: egg.sig });
            }
        }
        Ok(Self { handle_proof, new_genesis_hash, new_handle_proof, predecessor, continuity_eggs })
    }

    /// Whether the successor is another handle's chain: a rename, which moves a contact's row to a new slot, where a re-found only re-pins the genesis.
    pub fn is_rename(&self) -> bool {
        self.new_handle_proof != self.handle_proof
    }

    /// Contact-side verification. `pinned_genesis` is the genesis hash the contact currently trusts for this identity. On `Ok`, the caller migrates its pin to `new_genesis_hash` (adopting the new chain's fold, fetched separately, after confirming its genesis hash equals `new_genesis_hash`).
    ///
    /// Proves: (1) the predecessor folds, (2) it hashes to the CURRENT pin (monotonic — succeed only
    /// FROM where the contact is, so a replay can't walk them backward), (3) it is for this
    /// `handle_proof`, and (4) at least one continuity egg is signed by a PREDECESSOR MEMBER over the exact transition. (4) is load-bearing: only a holder of an old-chain device secret can produce it, so a handle-only attacker cannot forge a re-pin.
    pub fn verify_for_pin(&self, pinned_genesis: &[u8; 32]) -> Result<(), String> {
        let pred = self
            .predecessor
            .fold_inner()
            .map_err(|e| format!("successor predecessor invalid: {e:?}"))?;
        let (pred_members, pred_floor, pred_bundles) = (pred.members, pred.floor, pred.bundles);
        let old_gh = self.predecessor.genesis_hash().ok_or("successor predecessor has no genesis")?;
        if &old_gh != pinned_genesis {
            return Err("successor predecessor does not match the pinned genesis".into());
        }
        if self.predecessor.genesis_handle_proof() != Some(self.handle_proof) {
            return Err("successor handle_proof does not match its predecessor".into());
        }
        let msg = succession_signing_bytes(&self.handle_proof, &old_gh, &self.new_genesis_hash, &self.new_handle_proof);
        // An egg naming a scheme this build cannot verify is a hard reject, never a skip. Succession re-founds the identity; silently ignoring what cannot be checked is exactly the gap a forged vouch would walk through.
        // WHY/PROOF: the scheme byte is peer-supplied and Mask is u16 — a shift of 16+ panics in debug and wraps in release, aliasing an unknown scheme onto a known bit; 15 is outside MASK_KNOWN, so it still rejects.
        if self.continuity_eggs.iter().any(|e| !scheme::covers(scheme::MASK_KNOWN, 1 << e.scheme.min(15))) {
            return Err("continuity egg names an unknown scheme".into());
        }
        // ANY predecessor member may vouch, but a device's vouch is ALL of its eggs: they verify against the bundle the old chain holds for it and cover the old fleet's floor. A single Ed25519 vouch from a fleet that had reached three schemes is not a vouch — it is what a curve break would let an attacker forge.
        let mut devices: Vec<[u8; 32]> = self.continuity_eggs.iter().map(|e| e.device_pubkey).collect();
        devices.sort();
        devices.dedup();
        let vouched = devices.iter().any(|d| {
            if !pred_members.contains(d) {
                return false;
            }
            let bundle = pred_bundles
                .iter()
                .find(|(p, _)| p == d)
                .map(|(_, b)| b.clone())
                .unwrap_or_else(|| crate::pq::KeyBundle::ed25519_only(d));
            let eggs: Vec<Egg> = self
                .continuity_eggs
                .iter()
                .filter(|e| e.device_pubkey == *d)
                .map(|e| Egg { scheme: e.scheme, sig: e.sig.clone() })
                .collect();
            crate::pq::verify_eggs(&eggs, &bundle, &msg, pred_floor)
        });
        if !vouched {
            return Err("no valid continuity vouch from a predecessor member at the predecessor's floor".into());
        }
        Ok(())
    }

    /// The "succession" section: `hp`, `new`, the predecessor's `op` fields verbatim (reusing the fleet op codec), and one `cegg` field `[ke device, u scheme, ge sig]` per egg. Exposed so the member-gated publish can wrap it in a device-signed envelope.
    pub fn to_section(&self) -> vsf::VsfSection {
        let mut section = vsf::VsfSection::new("succession");
        section.add_field("hp", VsfType::hP(self.handle_proof.to_vec()));
        section.add_field("new", VsfType::hb(self.new_genesis_hash.to_vec()));
        section.add_field("nhp", VsfType::hP(self.new_handle_proof.to_vec()));
        for op in &self.predecessor.ops {
            section.add_field_multi("op", op_field_values(op));
        }
        for egg in &self.continuity_eggs {
            section.add_field_multi(
                "cegg",
                vec![
                    VsfType::ke(egg.device_pubkey.to_vec()),
                    VsfType::u(egg.scheme as usize, false),
                    VsfType::ge(egg.sig.clone()),
                ],
            );
        }
        section
    }

    /// Encode to a complete (unsigned) VSF file — the form served from the succession slot and re-parsed by a contact.
    pub fn to_vsf_bytes(&self) -> Result<Vec<u8>, String> {
        vsf::VsfBuilder::new()
            .creation_time_oscillations(crate::now_oscillations())
            .add_section_direct(self.to_section())
            .build()
            .map_err(|e| format!("succession to_vsf: {e}"))
    }

    /// Parse from a complete VSF file. Structural only — [`verify_for_pin`] does the cryptographic checks.
    pub fn from_vsf_bytes(bytes: &[u8]) -> Result<Self, String> {
        // WHY/PROOF: a successor record is peer-supplied and carries a whole predecessor chain, so it is held to the chain's caps (security audit FGTW-04).
        if bytes.len() > CHAIN_BYTES_MAX {
            return Err(format!("succession: {} bytes is past the {CHAIN_BYTES_MAX} a chain may be", bytes.len()));
        }
        let (header, header_end) = vsf::verification::read_verified(bytes, None)
            .map_err(|e| format!("succession verification: {e}"))?;
        let section = header
            .primary_section(bytes, header_end)
            .map_err(|e| format!("succession section: {e}"))?;
        let handle_proof = take_hp32(
            section.get_field("hp").and_then(|f| f.values.first()).ok_or("succession: missing hp")?,
            "hp",
        )?;
        let new_genesis_hash = take_hb32(
            section.get_field("new").and_then(|f| f.values.first()).ok_or("succession: missing new")?,
            "new",
        )?;
        let new_handle_proof = take_hp32(
            section.get_field("nhp").and_then(|f| f.values.first()).ok_or("succession: missing nhp")?,
            "nhp",
        )?;
        let mut predecessor = MembershipBlob::default();
        for field in section.get_fields("op") {
            // WHY/PROOF: wire input, the same op cap as a chain (security audit FGTW-04).
            if predecessor.ops.len() == CHAIN_OPS_MAX {
                return Err(format!("succession: more than {CHAIN_OPS_MAX} predecessor ops"));
            }
            predecessor.ops.push(parse_op(&field.values)?);
        }
        let mut continuity_eggs = Vec::new();
        for field in section.get_fields("cegg") {
            let v = &field.values;
            // WHY/PROOF: a succession record is peer-supplied and a cegg may carry fewer than three values — indexing would panic.
            let device_pubkey = take_ke32(v.first().ok_or("cegg: missing device")?, "cegg device")?;
            // Same fallback as the egg-tail scheme decode: the codec may round-trip a small `u` as a narrower type, so accept `u(_, false)` OR anything `u8::from_vsf_type` can read.
            let scheme = match v.get(1) {
                // WHY/PROOF: the scheme comes off the wire as a usize, and `as u8` read 256 as Ed25519 (security audit FGTW-08); out of range is a malformed record.
                Some(VsfType::u(s, false)) => u8::try_from(*s).map_err(|_| "cegg: bad scheme".to_string())?,
                Some(other) => {
                    use vsf::schema::FromVsfType;
                    u8::from_vsf_type(other).map_err(|_| "cegg: bad scheme".to_string())?
                }
                None => return Err("cegg: missing scheme".into()),
            };
            let sig = match v.get(2) {
                Some(VsfType::ge(s)) => s.clone(),
                _ => return Err("cegg: bad sig".into()),
            };
            continuity_eggs.push(ContinuityEgg { device_pubkey, scheme, sig });
        }
        Ok(Self { handle_proof, new_genesis_hash, new_handle_proof, predecessor, continuity_eggs })
    }
}

/// Build + sign one op. Each enabled scheme contributes an egg over the op's signing bytes; v1 = Ed25519. `consent` = the added device's `(t, binding-request signature)`, Add only. `checkpoint` = `(k, commit, fanout_epoch)`, Checkpoint only.
#[allow(clippy::too_many_arguments)]
fn sign_op(
    signer: &impl crate::pq::FleetSigner,
    handle_proof: [u8; 32],
    prev_hash: [u8; 32],
    kind: OpKind,
    device_pubkey: [u8; 32],
    eagle_time: i64,
    signer_pubkey: [u8; 32],
    // GENESIS identity binding: `identity_pubkey` is the canonical `Ed25519(identity_seed)` embedded in the op (and in signing_bytes, so the device egg commits to it — the bindreq anti-spam gate keys off it). `identity_signer` is Some ONLY for a v1 genesis, where it also produces the `identity_sig` self-cosignature; a v2 genesis passes the pubkey with `None` (empty identity_sig, docs/identity-succession.md); non-genesis ops pass `[0;32]` + `None`.
    identity_pubkey: [u8; 32],
    identity_signer: Option<&ed25519_dalek::SigningKey>,
    consent: Option<(i64, Vec<Egg>)>,
    checkpoint: Option<(u64, [u8; 32], u64)>,
    // `bundle`: ADD / DECLARE carry the subject's public-key bundle. None everywhere else, and on an Add whose device has declared nothing yet.
    bundle: Option<crate::pq::KeyBundle>,
    // `sign_with`: which schemes to sign under — what the chain knows the signer holds (see `FleetSigner::eggs`). Builders derive it from the chain; a Declare uses its own bundle's mask.
    sign_with: scheme::Mask,
) -> FleetOp {
    sign_op_plated(signer, handle_proof, prev_hash, kind, device_pubkey, eagle_time, signer_pubkey, identity_pubkey, identity_signer, consent, checkpoint, bundle, None, plate::UNSTATED, sign_with)
}

/// [`sign_op`] with the subject's plate: a plated op is minted v3, the one preimage that covers the plate; without a plate the op stays v2, byte for byte what it was.
#[allow(clippy::too_many_arguments)]
fn sign_op_plated(
    signer: &impl crate::pq::FleetSigner,
    handle_proof: [u8; 32],
    prev_hash: [u8; 32],
    kind: OpKind,
    device_pubkey: [u8; 32],
    eagle_time: i64,
    signer_pubkey: [u8; 32],
    identity_pubkey: [u8; 32],
    identity_signer: Option<&ed25519_dalek::SigningKey>,
    consent: Option<(i64, Vec<Egg>)>,
    checkpoint: Option<(u64, [u8; 32], u64)>,
    bundle: Option<crate::pq::KeyBundle>,
    plate: Option<[u8; 32]>,
    plate_kind: u8,
    sign_with: scheme::Mask,
) -> FleetOp {
    use ed25519_dalek::Signer;
    let (consent_t, consent) = consent.unwrap_or((0, Vec::new()));
    let (ckpt_k, ckpt_commit, ckpt_fanout_epoch) = checkpoint.unwrap_or((0, [0u8; 32], 0));
    let mut op = FleetOp {
        // Newly minted ops are v2 — framed preimages, the shape multi-scheme eggs need — or, when they state a plate or its kind, v4 on the kinds that name a device and v5 on every other. Existing ops keep whatever version they were written under.
        version: match (plate.is_some() || plate_kind != plate::UNSTATED, plate_kind_op(kind)) {
            (false, _) => OpVersion::V2,
            (true, true) => OpVersion::V4,
            (true, false) => OpVersion::V5,
        },
        plate,
        plate_kind,
        bundle,
        handle_proof,
        prev_hash,
        kind,
        device_pubkey,
        eagle_time,
        signer_pubkey,
        identity_pubkey,
        identity_sig: Vec::new(),
        consent_t,
        consent,
        ckpt_k,
        ckpt_commit,
        ckpt_fanout_epoch,
        sigs: Vec::new(),
    };
    let msg = op.signing_bytes();
    op.sigs = signer.eggs(&msg, sign_with);
    if let Some(idk) = identity_signer {
        op.identity_sig = idk.sign(&msg).to_bytes().to_vec();
    }
    op
}

/// The consent as it rides the wire: a v1 op carries its single Ed25519 signature bare (so existing bytes are untouched); a v2 op carries the framed egg-list blob.
fn consent_to_wire(op: &FleetOp) -> Vec<u8> {
    if op.version.framed() {
        crate::pq::eggs_to_bytes(&op.consent)
    } else {
        op.consent.first().map(|e| e.sig.clone()).unwrap_or_default()
    }
}

/// Inverse of [`consent_to_wire`], keyed on the op's version.
fn consent_from_wire(version: OpVersion, bytes: &[u8]) -> Result<Vec<Egg>, String> {
    if version.framed() {
        crate::pq::eggs_from_bytes(bytes).map_err(|e| format!("fleet op: consent {e}"))
    } else {
        Ok(vec![Egg { scheme: scheme::ED25519, sig: bytes.to_vec() }])
    }
}

/// Encode one op to its positional "op" field values (the exact layout [`parse_op`] reads). Shared by the fleet chain codec and the succession record (which embeds a predecessor chain's ops verbatim).
pub(crate) fn op_field_values(op: &FleetOp) -> Vec<VsfType> {
    let mut values = Vec::new();
    // A v1 op begins with `hP(handle_proof)`; every later version begins with `u(version)`. The TYPE at position 0 is what tells them apart, so a v1 op's bytes stay exactly as they were written and its chain_hash — the generation id every friend pinned — never moves.
    if op.version != OpVersion::V1 {
        values.push(VsfType::u(op.version as usize, false));
    }
    values.extend([
        VsfType::hP(op.handle_proof.to_vec()),
        VsfType::hb(op.prev_hash.to_vec()),
        VsfType::u(op.kind as usize, false),
        VsfType::ke(op.device_pubkey.to_vec()),
        VsfType::e(vsf::types::EtType::e6(op.eagle_time)),
        VsfType::ke(op.signer_pubkey.to_vec()),
    ]);
    if op.kind == OpKind::Genesis {
        values.push(VsfType::ke(op.identity_pubkey.to_vec()));
        // v1 carries the identity self-cosignature; v2 (docs/identity-succession.md) OMITS it. The `ge` type stores `len-1`, so a zero-length value is unrepresentable — we don't emit it. The egg tail always begins with a `u` scheme (never a `ge`), so the parser discriminates the two layouts by type at this position.
        if !op.identity_sig.is_empty() {
            values.push(VsfType::ge(op.identity_sig.clone()));
        }
    }
    if op.kind == OpKind::Add {
        values.push(VsfType::e(vsf::types::EtType::e6(op.consent_t)));
        values.push(VsfType::ge(consent_to_wire(op)));
    }
    // Consented Remove appends the same (e6 t, ge sig) pair; legacy self-departure appends nothing. The parser discriminates by TYPE at position 6 (the egg tail always begins with a `u` scheme, never an `e`), same trick as the genesis v1/v2 split.
    if op.kind == OpKind::Remove && !op.consent.is_empty() {
        values.push(VsfType::e(vsf::types::EtType::e6(op.consent_t)));
        values.push(VsfType::ge(consent_to_wire(op)));
    }
    if op.kind == OpKind::Checkpoint {
        values.push(VsfType::u(op.ckpt_k as usize, false));
        values.push(VsfType::hb(op.ckpt_commit.to_vec()));
        values.push(VsfType::u(op.ckpt_fanout_epoch as usize, false));
    }
    // ADD / DECLARE: the key bundle as one opaque `ge`. It never appears at this position otherwise — the egg tail always starts with a `u` scheme — so type discriminates it, the same trick the genesis and consented-remove splits use. Omitted when there is no bundle, so an Add from an undeclared device encodes byte-identically to before.
    if let (OpKind::Add | OpKind::Declare, Some(bundle)) = (op.kind, &op.bundle) {
        values.push(VsfType::ge(bundle.to_bytes()));
    }
    // GENESIS / ADD / DECLARE, and every kind under v5: v4 and later first write the plate's kind as a `u`, always, so its position is fixed; then the plate as one `hb` when there is one, which the egg tail's leading `u` can never be mistaken for.
    if plate_kind_op(op.kind) || op.version == OpVersion::V5 {
        if op.version.kinded() {
            values.push(VsfType::u(op.plate_kind as usize, false));
        }
        if let Some(plate) = op.plate {
            // By its type marker, never its place: a ferros anchor is a key and rides as one, a plate is a hash.
            values.push(if op.plate_kind == plate::FERROS { VsfType::ke(plate.to_vec()) } else { VsfType::hb(plate.to_vec()) });
        }
    }
    for egg in &op.sigs {
        values.push(VsfType::u(egg.scheme as usize, false));
        values.push(VsfType::ge(egg.sig.clone()));
    }
    values
}

/// Decode one positional "op" field's values back into a [`FleetOp`].
pub(crate) fn parse_op(all: &[VsfType]) -> Result<FleetOp, String> {
    if all.is_empty() {
        return Err("fleet op: no values".into());
    }
    // Mirror of `op_field_values`: `hP` at position 0 means a v1 op written before the version field existed, anything else is the version itself. Defaulting to v1 rather than rejecting is what lets every chain already in the field keep folding.
    let (version, base) = match &all[0] {
        VsfType::hP(_) => (OpVersion::V1, 0usize),
        other => {
            use vsf::schema::FromVsfType;
            let v = u8::from_vsf_type(other).map_err(|_| "fleet op: bad version type".to_string())?;
            let ver = OpVersion::from_byte(v).ok_or_else(|| format!("fleet op: unknown version {v}"))?;
            (ver, 1usize)
        }
    };
    let values = &all[base..];
    // WHY/PROOF: ops are parsed from a peer-supplied chain — fewer than six values would panic the fixed indexing below; the kind-gated extras below stay `.get` for the same reason.
    if values.len() < 6 {
        return Err(format!("fleet op: need >=6 values, got {}", values.len()));
    }
    let handle_proof = take_hp32(&values[0], "hp")?;
    let prev_hash = take_hb32(&values[1], "prev")?;
    let kind = match &values[2] {
        // WHY/PROOF: the kind comes off the wire as a usize, and `as u8` read 259 as Checkpoint (security audit FGTW-08); out of range is no kind at all.
        VsfType::u(v, false) => u8::try_from(*v).ok().and_then(OpKind::from_u8).ok_or_else(|| format!("bad kind {v}"))?,
        other => {
            use vsf::schema::FromVsfType;
            let v = u8::from_vsf_type(other).map_err(|_| "fleet op: bad kind type".to_string())?;
            OpKind::from_u8(v).ok_or_else(|| format!("bad kind {v}"))?
        }
    };
    let device_pubkey = take_ke32(&values[3], "device")?;
    let eagle_time = match &values[4] {
        VsfType::e(et) => try_et_to_osc(et).ok_or("fleet op: time out of range")?,
        _ => return Err("fleet op: bad time".into()),
    };
    let signer_pubkey = take_ke32(&values[5], "signer")?;

    // GENESIS carries the identity binding (ke pubkey, ge sig), ADD carries the consent (e6 t, ge sig), CHECKPOINT carries the epoch triple (u k, hb commit, u fanout_epoch), each before the egg pairs; the groups are kind-gated and mutually exclusive.
    let mut i = 6;
    let mut identity_pubkey = [0u8; 32];
    let mut identity_sig = Vec::new();
    let mut consent_t = 0i64;
    let mut consent: Vec<Egg> = Vec::new();
    let mut ckpt_k = 0u64;
    let mut ckpt_commit = [0u8; 32];
    let mut ckpt_fanout_epoch = 0u64;
    if kind == OpKind::Genesis {
        identity_pubkey = take_ke32(values.get(6).ok_or("fleet op: genesis missing identity pubkey")?, "identity")?;
        // v1 genesis carries a `ge(identity_sig)` at position 7; v2 (docs/identity-succession.md) omits it. Discriminate by TYPE: a `ge` here is the v1 sig (egg tail begins at 8); anything else is the egg tail itself (v2, identity_sig empty, tail begins at 7). The egg tail always starts with a `u` scheme, never a `ge`, so this is unambiguous, and a genesis always carries at least the device egg so position 7 is never past the end.
        match values.get(7) {
            Some(VsfType::ge(s)) => {
                identity_sig = s.clone();
                i = 8;
            }
            _ => {
                i = 7;
            }
        }
    }
    if kind == OpKind::Add {
        consent_t = match values.get(6) {
            Some(VsfType::e(et)) => try_et_to_osc(et).ok_or("fleet op: consent time out of range")?,
            _ => return Err("fleet op: add missing consent time".into()),
        };
        consent = match values.get(7) {
            Some(VsfType::ge(s)) => consent_from_wire(version, s)?,
            _ => return Err("fleet op: add missing consent sig".into()),
        };
        i = 8;
    }
    if kind == OpKind::Remove {
        // Consented form carries (e6 consent_t, ge consent_sig) before the egg tail; legacy self-departure goes straight to eggs. Type-discriminated: an `e` at 6 is the consent stamp, a `u` is the first egg's scheme.
        if let Some(VsfType::e(et)) = values.get(6) {
            consent_t = try_et_to_osc(et).ok_or("fleet op: consent time out of range")?;
            consent = match values.get(7) {
                Some(VsfType::ge(s)) => consent_from_wire(version, s)?,
                _ => return Err("fleet op: consented remove missing consent sig".into()),
            };
            i = 8;
        }
    }
    if kind == OpKind::Checkpoint {
        ckpt_k = take_u64(values.get(6).ok_or("fleet op: checkpoint missing k")?, "k")?;
        ckpt_commit = take_hb32(values.get(7).ok_or("fleet op: checkpoint missing commit")?, "commit")?;
        ckpt_fanout_epoch = take_u64(values.get(8).ok_or("fleet op: checkpoint missing fanout epoch")?, "fanout epoch")?;
        i = 9;
    }

    // ADD / DECLARE may carry the bundle here, discriminated by `ge` against the egg tail's leading `u`. A bundle that does not parse is a malformed op, not an absent bundle.
    let mut bundle = None;
    if matches!(kind, OpKind::Add | OpKind::Declare) {
        if let Some(VsfType::ge(b)) = values.get(i) {
            bundle = Some(crate::pq::KeyBundle::from_bytes(b).map_err(|e| format!("fleet op: {e}"))?);
            i += 1;
        }
    }
    // v4 and later: the plate's kind, a `u` that is REQUIRED wherever the version carries one (the naming kinds under v4, every kind under v5), so its position is fixed and the egg tail's leading `u` is never mistaken for it.
    let mut plate_kind = plate::UNSTATED;
    if version.kinded() && version.carries_plate(kind) {
        plate_kind = match values.get(i) {
            // WHY/PROOF: wire usize; `as u8` truncated it (security audit FGTW-08).
            Some(VsfType::u(k, false)) => u8::try_from(*k).map_err(|_| "fleet op: bad plate kind".to_string())?,
            Some(other) => {
                use vsf::schema::FromVsfType;
                u8::from_vsf_type(other).map_err(|_| "fleet op: bad plate kind".to_string())?
            }
            None => return Err("fleet op: an op of a version that states a plate kind, without one".into()),
        };
        i += 1;
    }
    // The plate, an `hb` on the kinds that carry one. Refused outright under a version that does not sign it: nothing else did.
    let mut plate = None;
    if plate_kind_op(kind) || version == OpVersion::V5 {
        // A plate is a hash (`hb`); a ferros anchor is a key (`ke`) and nothing else under that kind is. The egg tail after it starts with a scheme number, so neither marker is mistaken for it.
        match values.get(i) {
            Some(v @ VsfType::hb(_)) => {
                if !version.plated() {
                    return Err("fleet op: a plate under a version that does not sign it".into());
                }
                if plate_kind == plate::FERROS {
                    return Err("fleet op: a ferros anchor that is not a key".into());
                }
                plate = Some(take_hb32(v, "plate")?);
                i += 1;
            }
            Some(v @ VsfType::ke(_)) => {
                if !version.plated() || plate_kind != plate::FERROS {
                    return Err("fleet op: a key where a plate goes, under a kind that is not a ferros device's".into());
                }
                plate = Some(take_ke32(v, "ferros anchor")?);
                i += 1;
            }
            _ => {}
        }
    }

    // Remaining values are (scheme:u, sig:ge) egg pairs.
    let mut sigs = Vec::new();
    // WHY/PROOF: an op from the wire may end on an odd value — the pair read below indexes i + 1.
    while i + 1 < values.len() {
        let scheme = match &values[i] {
            // WHY/PROOF: wire usize; `as u8` read scheme 256 as Ed25519 (security audit FGTW-08).
            VsfType::u(v, false) => u8::try_from(*v).map_err(|_| "fleet egg: bad scheme".to_string())?,
            other => {
                use vsf::schema::FromVsfType;
                u8::from_vsf_type(other).map_err(|_| "fleet egg: bad scheme".to_string())?
            }
        };
        let sig = match &values[i + 1] {
            VsfType::ge(s) => s.clone(),
            _ => return Err("fleet egg: bad sig".into()),
        };
        sigs.push(Egg { scheme, sig });
        i += 2;
    }
    Ok(FleetOp {
        version,
        bundle,
        plate,
        plate_kind,
        handle_proof,
        prev_hash,
        kind,
        device_pubkey,
        eagle_time,
        signer_pubkey,
        identity_pubkey,
        identity_sig,
        consent_t,
        consent,
        ckpt_k,
        ckpt_commit,
        ckpt_fanout_epoch,
        sigs,
    })
}

fn take_u64(v: &VsfType, what: &str) -> Result<u64, String> {
    match v {
        VsfType::u(n, false) => Ok(*n as u64),
        other => {
            use vsf::schema::FromVsfType;
            u64::from_vsf_type(other).map_err(|_| format!("fleet op: bad {what} (u)"))
        }
    }
}

fn take_hp32(v: &VsfType, what: &str) -> Result<[u8; 32], String> {
    match v {
        VsfType::hP(b) if b.len() == 32 => Ok(b.as_slice().try_into().unwrap()),
        _ => Err(format!("fleet op: bad {what} (hP32)")),
    }
}
fn take_hb32(v: &VsfType, what: &str) -> Result<[u8; 32], String> {
    match v {
        VsfType::hb(b) if b.len() == 32 => Ok(b.as_slice().try_into().unwrap()),
        _ => Err(format!("fleet op: bad {what} (hb32)")),
    }
}
fn take_ke32(v: &VsfType, what: &str) -> Result<[u8; 32], String> {
    match v {
        VsfType::ke(b) if b.len() == 32 => Ok(b.as_slice().try_into().unwrap()),
        _ => Err(format!("fleet op: bad {what} (ke32)")),
    }
}

/// Decode a VSF eagle-time value to oscillations. Public so the FGTW client (pairing/fan-out parse) can reuse the exact same conversion.
/// An `e7` beyond the i64 range reads as `i64::MIN`, a stamp no clock produced, which the fold's time gate and every freshness window refuse (security audit FGTW-08); a parser that can say "malformed" uses [`try_et_to_osc`] instead.
pub fn et_to_osc(et: &vsf::types::EtType) -> i64 {
    try_et_to_osc(et).unwrap_or(i64::MIN)
}

/// [`et_to_osc`], refusing an `e7` beyond the i64 range rather than truncating it (security audit FGTW-08): `as i64` kept the low 64 bits, so one signed stamp rode the wire in many encodings and a crafted one landed wherever its low half said.
pub fn try_et_to_osc(et: &vsf::types::EtType) -> Option<i64> {
    use vsf::types::EtType;
    match et {
        EtType::e5(o) => Some(*o as i64),
        EtType::e6(o) => Some(*o),
        // WHY/PROOF: an e7 comes off the wire and may hold any i128; only the i64 range is a time any writer of ours stamps.
        EtType::e7(o) => i64::try_from(*o).ok(),
        _ => Some(0), // deprecated float forms; we only ever emit e6
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use crate::pq::{FleetSigner, KeyBundle, SigningBundle};

    const HP: [u8; 32] = [0xab; 32];
    const SEED: [u8; 32] = [0xcd; 32]; // stand-in identity_seed for the founder

    fn key(seed: u8) -> Keypair {
        Keypair::from_seed(&[seed; 32])
    }
    fn pk(k: &Keypair) -> [u8; 32] {
        k.public.to_bytes()
    }
    /// The added device signs its own binding request — the consent every Add must carry.
    /// A joiner's consent: its eggs over the bindreq bytes, with every scheme it holds — so a `SigningBundle` consents three-deep and proves its bundle, and a bare `Keypair` consents with Ed25519 alone.
    fn consent_for(device: &impl FleetSigner, t: i64) -> (i64, Vec<Egg>) {
        let pk = device.keypair().public.to_bytes();
        let mask = device.bundle().map(|b| b.mask()).unwrap_or(scheme::MASK_BASE);
        (t, device.eggs(&bindreq_signing_bytes(&HP, &pk, t), mask))
    }

    /// A leaver's consent over its departure request, Ed25519 alone (the departure tests use bare keypairs).
    fn depart_consent(device: &Keypair, t: i64) -> Vec<Egg> {
        device.eggs(&departreq_signing_bytes(&HP, &device.public.to_bytes(), t), scheme::MASK_BASE)
    }

    /// The identity point with R = identity, S = 0 satisfies the plain Ed25519 equation for any message; the chain's verifier refuses it (security audit VSF-14), and an honest signature still passes.
    #[test]
    fn a_small_order_key_never_verifies() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        assert!(!verify_ed25519(&identity, b"a fleet op", &sig));
        let a = key(1);
        assert!(verify_ed25519(&pk(&a), b"a fleet op", &a.sign(b"a fleet op").to_bytes()));
    }

    /// A wire value past its type's range is refused at parse, never truncated into a valid one (security audit FGTW-08): kind 256 + Genesis, scheme 256 + Ed25519, and an e7 stamp whose low 64 bits are the honest time.
    #[test]
    fn out_of_range_wire_values_do_not_parse() {
        let a = key(1);
        let blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let honest = op_field_values(&blob.ops[0]);
        assert!(parse_op(&honest).is_ok(), "the honest op parses");
        let base = if matches!(honest[0], VsfType::hP(_)) { 0 } else { 1 };
        let mut kind = honest.clone();
        kind[base + 2] = VsfType::u(256 + OpKind::Genesis as usize, false);
        assert!(parse_op(&kind).is_err(), "kind 256 is not Genesis");
        let mut egg = honest.clone();
        let scheme_at = egg.len() - 2;
        assert_eq!(egg[scheme_at], VsfType::u(scheme::ED25519 as usize, false));
        egg[scheme_at] = VsfType::u(256 + scheme::ED25519 as usize, false);
        assert!(parse_op(&egg).is_err(), "scheme 256 is not Ed25519");
        let mut time = honest.clone();
        time[base + 4] = VsfType::e(vsf::types::EtType::e7((1i128 << 64) + 100));
        assert!(parse_op(&time).is_err(), "an e7 past i64 is not its low half");
        let mut wide = honest.clone();
        wide[base + 4] = VsfType::e(vsf::types::EtType::e7(100));
        assert_eq!(parse_op(&wide).unwrap().eagle_time, 100, "an in-range e7 still reads");
        assert_eq!(et_to_osc(&vsf::types::EtType::e7(1i128 << 64)), i64::MIN);
    }

    #[test]
    fn genesis_then_adds_then_departure_folds_to_live_set() {
        let a = key(1);
        let b = key(2);
        let c = key(3);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        assert_eq!(blob.fold().unwrap(), vec![pk(&a)]);
        assert_eq!(blob.handle_proof(), Some(HP));

        let (t1, s1) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t1, s1); // a sponsors b, b consents
        let (t2, s2) = consent_for(&c, 290);
        blob.add(&b, pk(&c), 300, t2, s2); // b (now a member) sponsors c
        assert_eq!(blob.fold().unwrap(), vec![pk(&a), pk(&b), pk(&c)]);

        blob.depart(&a, 400); // a resigns — the only remove that exists
        assert_eq!(blob.fold().unwrap(), vec![pk(&b), pk(&c)]);
        assert!(!blob.is_member(&pk(&a)));
        assert!(blob.is_member(&pk(&c)));
    }

    /// A departed device was a member between its add and its departure, and at no other time; a locked device is a member at no time.
    #[test]
    fn was_member_at_reads_the_fleet_a_record_was_signed_in() {
        let a = key(1);
        let b = key(2);
        let c = key(3);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t1, s1) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t1, s1);
        blob.depart(&b, 300);
        assert!(!blob.was_member_at(&pk(&b), 150), "before its add");
        assert!(blob.was_member_at(&pk(&b), 250), "between its add and its departure");
        assert!(!blob.was_member_at(&pk(&b), 350), "after its departure");
        assert!(blob.was_member_at(&pk(&a), 100) && blob.was_member_at(&pk(&a), 999), "the founder, from genesis on");
        assert!(!blob.was_member_at(&pk(&a), 99), "nobody before the genesis");
        let (t2, s2) = consent_for(&c, 390);
        blob.add(&a, pk(&c), 400, t2, s2);
        blob.lock(&a, pk(&c), 500);
        assert!(!blob.was_member_at(&pk(&c), 450), "a locked device vouches for nothing, whatever date its record names");
    }

    #[test]
    fn consented_removal_folds_and_round_trips() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t1, s1) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t1, s1);
        // b requests removal (signs its departure request); a countersigns and appends.
        let dt = 390i64;
        let dsig = depart_consent(&b, dt);
        blob.remove_consented(&a, pk(&b), 400, dt, dsig);
        assert_eq!(blob.fold().unwrap(), vec![pk(&a)]);
        // Wire round-trip keeps the consent group intact.
        let bytes = blob.to_vsf_bytes().unwrap();
        let back = MembershipBlob::from_vsf_bytes(&bytes).unwrap();
        assert_eq!(back.fold().unwrap(), vec![pk(&a)]);
    }

    #[test]
    fn consented_removal_rejects_self_approval_and_forged_request() {
        let a = key(1);
        let b = key(2);
        let mk = |a: &Keypair, b: &Keypair| {
            let mut blob = MembershipBlob::genesis(a, HP, &SEED, 100);
            let (t1, s1) = consent_for(b, 190);
            blob.add(a, pk(b), 200, t1, s1);
            blob
        };
        // The leaver approving its own consented removal — two signatures must be two devices.
        let mut blob = mk(&a, &b);
        let dt = 390i64;
        let dsig = depart_consent(&b, dt);
        blob.remove_consented(&b, pk(&b), 400, dt, dsig);
        assert_eq!(blob.fold(), Err(FoldError::RemoveApproverIsLeaver { index: 2 }));
        // The approver forging the leaver's request signature — expulsion attempt.
        let mut blob = mk(&a, &b);
        let forged = depart_consent(&a, dt);
        blob.remove_consented(&a, pk(&b), 400, dt, forged);
        assert_eq!(blob.fold(), Err(FoldError::BadConsent { index: 2 }));
        // A stale request replayed past the window.
        let mut blob = mk(&a, &b);
        let dsig = depart_consent(&b, dt);
        blob.remove_consented(&a, pk(&b), dt + CONSENT_WINDOW_OSC + 1, dt, dsig);
        assert_eq!(blob.fold(), Err(FoldError::ConsentStale { index: 2 }));
    }

    #[test]
    fn op_signed_by_non_member_is_rejected() {
        let a = key(1);
        let stranger = key(9);
        let victim = key(5);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // A stranger (not in the fleet) tries to sponsor an add — even WITH the victim's valid consent, the sponsor gate fails first.
        let (t, s) = consent_for(&victim, 190);
        blob.add(&stranger, pk(&victim), 200, t, s);
        assert_eq!(blob.fold(), Err(FoldError::SignerNotMember { index: 1 }));
    }

    #[test]
    fn add_without_valid_consent_is_conscription_and_rejected() {
        let a = key(1);
        let victim = key(5);
        // No consent at all.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.add(&a, pk(&victim), 200, 0, Vec::new());
        assert_eq!(blob.fold(), Err(FoldError::BadConsent { index: 1 }));
        // Consent signed by the WRONG key (the sponsor forging on the victim's behalf).
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let forged = a.eggs(&bindreq_signing_bytes(&HP, &pk(&victim), 190), scheme::MASK_BASE);
        blob.add(&a, pk(&victim), 200, 190, forged);
        assert_eq!(blob.fold(), Err(FoldError::BadConsent { index: 1 }));
    }

    #[test]
    fn replayed_ancient_consent_is_rejected() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // b consented long ago (departed since, say); re-adding with the old consent must fail the window.
        let (t, s) = consent_for(&b, 200);
        blob.add(&a, pk(&b), 200 + CONSENT_WINDOW_OSC + 1, t, s);
        assert_eq!(blob.fold(), Err(FoldError::ConsentStale { index: 1 }));
    }

    #[test]
    fn remove_must_be_self_signed() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        // a tries to expel b — expulsion doesn't exist.
        let expel = sign_op(&a, HP, blob.head(), OpKind::Remove, pk(&b), 300, pk(&a), [0u8; 32], None, None, None, None, scheme::MASK_BASE);
        blob.ops.push(expel);
        assert_eq!(blob.fold(), Err(FoldError::RemoveNotSelfSigned { index: 2 }));
    }

    #[test]
    fn genesis_must_be_self_signed_and_first() {
        let a = key(1);
        let b = key(2);
        // A genesis whose signer != device is forged.
        let forged = sign_op(&a, HP, [0u8; 32], OpKind::Genesis, pk(&b), 100, pk(&a), [0u8; 32], None, None, None, None, scheme::MASK_BASE);
        let blob = MembershipBlob { ops: vec![forged] };
        assert_eq!(blob.fold(), Err(FoldError::GenesisNotSelfSigned));
    }

    #[test]
    fn tampering_breaks_the_chain_or_signature() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        assert!(blob.fold().is_ok());

        // Tamper with the add op's device pubkey AFTER signing → signature no longer covers it.
        blob.ops[1].device_pubkey = pk(&key(7));
        assert_eq!(blob.fold(), Err(FoldError::BadSignature { index: 1 }));

        // Re-sign the tampered op correctly but leave its prev_hash stale → chain breaks instead.
        let a2 = key(1);
        let (t7, s7) = consent_for(&key(7), 190);
        blob.ops[1] = sign_op(&a2, HP, [1u8; 32], OpKind::Add, pk(&key(7)), 200, pk(&a2), [0u8; 32], None, Some((t7, s7)), None, None, scheme::MASK_BASE);
        assert_eq!(blob.fold(), Err(FoldError::BrokenChain { index: 1 }));

        // Swap the consent under the sponsor's egg — consent is in signing_bytes, so the egg breaks.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        let (t2, s2) = consent_for(&b, 195);
        blob.ops[1].consent_t = t2;
        blob.ops[1].consent = s2;
        assert_eq!(blob.fold(), Err(FoldError::BadSignature { index: 1 }));
    }

    #[test]
    fn transplanted_chain_under_wrong_identity_is_rejected() {
        // A valid chain whose later op was re-stamped with a different handle_proof must fail. (Genuine transplant — re-keying ops[1].handle_proof without re-signing — trips the consistency check.)
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.ops[1].handle_proof = [0x11; 32];
        assert_eq!(blob.fold(), Err(FoldError::InconsistentHandleProof { index: 1 }));
    }

    #[test]
    fn extends_accepts_forward_only() {
        let a = key(1);
        let b = key(2);
        let base = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let mut grown = base.clone();
        let (t, s) = consent_for(&b, 190);
        grown.add(&a, pk(&b), 200, t, s);
        assert!(grown.extends(&base)); // forward extension
        assert!(!base.extends(&grown)); // shorter can't extend longer

        // A divergent branch (different op at the same height) is NOT an extension.
        let mut fork = base.clone();
        let (t8, s8) = consent_for(&key(8), 190);
        fork.add(&a, pk(&key(8)), 200, t8, s8);
        assert!(!fork.extends(&grown) && !grown.extends(&fork));
    }

    #[test]
    fn vsf_round_trips_and_still_folds() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.depart(&b, 300);
        let bytes = blob.to_vsf_bytes().unwrap();
        let parsed = MembershipBlob::from_vsf_bytes(&bytes).unwrap();
        assert_eq!(parsed, blob);
        assert_eq!(parsed.fold().unwrap(), vec![pk(&a)]);
    }

    /// A real chain written by the PRE-egg build (2026-08-12): genesis a, add b, b departs. Carries no version field, so it parses as v1 and must fold under v1 rules forever. Shared by the two tests that guard the migration.
    const PINNED_HEX: &str = "52c3853c7a330979330962337e6c3404136536237edeb2824c5c006870331f4d0baa0b8e1566fe11128f43a2a4e9483f82a5af4acd27a94e6df043bdc6a37f6862331f4f3f5a57908e2951a9b7d385510994b16ae44ba669157fc37af6b0d700a4f93b6e330128643305666c6565743a6f337e2c623403952c6e3303293e5b286433026f703a6850331fabababababababababababababababababababababababababababababababab2c6862331f00000000000000000000000000000000000000000000000000000000000000002c7533002c6b65331f8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c2c653600000000000000642c6b65331f8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c2c6b65331ffc947730f49eb01427a66e050733294d9e520e545c7a27125a780634e0860a272c6765333f39148ed5a51baf7f765600b277f8ac2fddf445b55ed8c261d3a8eca449a7286614d00939188337bd07f1248654b86bc5c6659f14f9d504ce0fc5fded4b3d30092c7533002c6765333feb2b722e7d441cec833a63f76026ae7aadb29316d0164bfb61d4c2f34866bf3a4e53c5c6d628f12f32613316cabece5e32a53c4b4ff3bb147ccecfd9cc2e580b29286433026f703a6850331fabababababababababababababababababababababababababababababababab2c6862331f934c5a5c68855e63a020b9a8da384f37b3cb0ccf7d6a090c56130cbad4a90d912c7533012c6b65331f8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3942c653600000000000000c82c6b65331f8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c2c653600000000000000be2c6765333f0d5b6753187a455f5f2ae54016ecbc96b082e5d58f2bc768ebe6686baf21f18ad5527b359610eeda8ac917e04f4d92ddc242ed26bbd7bf4cb0f210e7ea292b082c7533002c6765333f1aa37898dea850c91e4c57c133fa3ef49f648f62b96d55b768adba460a463db2a031e1d92e1b923c2490e61ff237490227cc795ce61ae1969f7ee9a3047f240e29286433026f703a6850331fabababababababababababababababababababababababababababababababab2c6862331fbb1daf28635b791d0c66592c912d78bd71ade425974d947601464709b16c65712c7533022c6b65331f8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3942c6536000000000000012c2c6b65331f8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3942c7533002c6765333f75b772ee48e506047eca02a0db47b81d9bb708caa6478172a001eb5cbb8f3cee45de3fcc818477127f87142ced6f4c89fa008d3ca19aa4e4923347a3e7699b09295d";

    /// Two real three-scheme devices. Derivation is deterministic, so these are stable across runs.
    fn bundles() -> (SigningBundle, SigningBundle) {
        (SigningBundle::derive(b"test-machine-A"), SigningBundle::derive(b"test-machine-B"))
    }

    /// The promotion is automatic: the floor rises the moment the LAST member declares, with nothing published to announce it.
    #[test]
    fn floor_rises_when_the_last_member_declares() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, sig) = consent_for(b.keypair(), 190);
        blob.add(&a, pk(b.keypair()), 200, t, sig);

        // Nobody has declared: every device honestly holds an Ed25519 key and nothing more is proved.
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_BASE);

        // One of two declares — the fleet is NOT promoted, because the other member still cannot sign that way.
        blob.declare(&a, 300);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_BASE, "a partial upgrade must not promote the fleet");

        // The last one declares, and the floor rises by itself — to all three families.
        blob.declare(&b, 400);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL, "the floor is the AND across members");
        // And it survives the wire: bundles and PQ eggs round-trip, and the parsed chain reaches the same floor.
        let round = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(round, blob);
        assert_eq!(round.scheme_floor().unwrap(), scheme::MASK_ALL);
    }

    /// The floor IS the required set: once promoted, an op carrying fewer schemes does not fold, whoever signed it.
    /// The fold as it was before its lookups were indexed (security audit FGTW-04): Vec scans, and the floor's AND recomputed over every member after every op.
    /// Kept only here, as the reference the indexed fold must match on every prefix of a chain.
    fn reference_fold(ops: &[FleetOp]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>, Vec<([u8; 32], KeyBundle)>, scheme::Mask) {
        let mut members: Vec<[u8; 32]> = Vec::new();
        let mut locked: Vec<[u8; 32]> = Vec::new();
        let mut bundles: Vec<([u8; 32], KeyBundle)> = Vec::new();
        let mut floor = scheme::MASK_BASE;
        for op in ops {
            let d = op.device_pubkey;
            match op.kind {
                OpKind::Genesis => members.push(d),
                OpKind::Declare => {
                    let b = op.bundle.clone().unwrap();
                    match bundles.iter_mut().find(|(x, _)| *x == d) {
                        Some(slot) => slot.1 = b,
                        None => bundles.push((d, b)),
                    }
                }
                OpKind::Add => {
                    members.push(d);
                    bundles.push((d, op.bundle.clone().unwrap_or_else(|| KeyBundle::ed25519_only(&d))));
                }
                OpKind::Remove => {
                    members.retain(|m| *m != d);
                    locked.retain(|m| *m != d);
                }
                OpKind::Lock => locked.push(d),
                OpKind::Unlock => locked.retain(|m| *m != d),
                OpKind::Checkpoint | OpKind::LockListed => {}
            }
            let live = members
                .iter()
                .filter(|m| !locked.contains(m))
                .map(|m| bundles.iter().find(|(x, _)| x == m).map(|(_, b)| b.mask()).unwrap_or(scheme::MASK_BASE))
                .fold(scheme::MASK_ALL, |a, b| a & b);
            floor |= live;
        }
        (members, locked, bundles, floor)
    }

    /// The indexed fold reaches the reference fold's members, lock list, bundles and floor on every prefix of a chain that joins, departs, rejoins, checkpoints, declares, locks, unlocks and locks again (security audit FGTW-04).
    /// The rejoin of `e` pins the first-bundle-entry rule: its Add pushes a second bundle entry, the fold reads the first, and the Declare after it raises that first one.
    #[cfg(feature = "client")]
    #[test]
    fn indexed_fold_matches_the_reference_on_every_prefix() {
        use crate::pq::SigningBundle;
        let a = SigningBundle::derive(b"index-a");
        let e = SigningBundle::derive(b"index-e");
        let d = Keypair::from_seed(&[0x44; 32]);
        let (pa, pe, pd) = (a.keypair().public.to_bytes(), e.keypair().public.to_bytes(), pk(&d));
        let mut blob = MembershipBlob::genesis_v2(&a, HP, &SEED, 1);
        blob.add(&a, pd, 2, 2, d.eggs(&bindreq_signing_bytes(&HP, &pd, 2), scheme::MASK_BASE));
        blob.add(&a, pe, 3, 3, e.keypair().eggs(&bindreq_signing_bytes(&HP, &pe, 3), scheme::MASK_BASE));
        blob.depart(&e, 4);
        blob.add_declared(&a, pe, 5, 5, e.eggs(&bindreq_signing_bytes(&HP, &pe, 5), e.public().mask()), e.public());
        blob.checkpoint(&a, 6, 1, [0x11; 32], 1);
        blob.declare(&a, 7);
        blob.declare(&e, 8);
        blob.lock(&a, pd, 9);
        blob.unlock(&e, pd, 10);
        blob.lock(&a, pd, 11);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL, "the chain promotes once d is locked");
        for n in 1..=blob.ops.len() {
            let prefix = MembershipBlob { ops: blob.ops[..n].to_vec() };
            let got = prefix.fold_inner().unwrap_or_else(|e| panic!("prefix {n} folds: {e:?}"));
            let (members, locked, bundles, floor) = reference_fold(&prefix.ops);
            assert_eq!(got.members, members, "members after {n} ops");
            assert_eq!(got.locked, locked, "locked after {n} ops");
            assert_eq!(got.bundles, bundles, "bundles after {n} ops");
            assert_eq!(got.floor, floor, "floor after {n} ops");
        }
        assert_eq!(blob.fold().unwrap(), vec![pa, pd, pe]);
        assert_eq!(blob.locked_out().unwrap(), vec![pd]);
    }

    /// A chain past the byte cap is refused before it is hashed, and one op past the op cap before that op is parsed; a chain at the op cap still parses (security audit FGTW-04).
    #[test]
    fn chain_parse_is_capped() {
        assert!(MembershipBlob::from_vsf_bytes(&vec![0u8; CHAIN_BYTES_MAX + 1]).unwrap_err().contains("past the"));
        let a = key(1);
        let one = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let at_cap = MembershipBlob { ops: vec![one.ops[0].clone(); CHAIN_OPS_MAX] };
        assert_eq!(MembershipBlob::from_vsf_bytes(&at_cap.to_vsf_bytes().unwrap()).unwrap().ops.len(), CHAIN_OPS_MAX);
        let past = MembershipBlob { ops: vec![one.ops[0].clone(); CHAIN_OPS_MAX + 1] };
        assert!(MembershipBlob::from_vsf_bytes(&past.to_vsf_bytes().unwrap()).unwrap_err().contains("ops"));
    }

    /// A locked-out member is still a member but no longer holds the floor down: with the last undeclared device locked, the fleet promotes; an unlock puts it back in the AND without lowering the ratchet; and a locked device signs nothing that folds — including its own unlock.
    #[cfg(feature = "client")]
    /// The epoch a lock's re-key waits for is fixed by the chain, not by where a device stands when it learns of the lock: the first checkpoint after the lock, or the next one while none has come.
    #[test]
    fn the_epoch_after_a_lock_is_the_first_checkpoint_past_it() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let bpk = b.public.to_bytes();
        let consent = b.eggs(&bindreq_signing_bytes(&HP, &bpk, 101), scheme::MASK_BASE);
        blob.add(&a, bpk, 101, 101, consent);
        blob.checkpoint(&a, 102, 1, [0x11; 32], 1);
        assert_eq!(blob.epoch_after_lock(&bpk), None, "never locked");
        blob.lock(&a, bpk, 103);
        assert_eq!(blob.epoch_after_lock(&bpk), Some(2), "no checkpoint past the lock yet: the next one");
        blob.checkpoint(&a, 104, 2, [0x22; 32], 2);
        blob.checkpoint(&a, 105, 3, [0x33; 32], 3);
        assert!(blob.fold().is_ok());
        assert_eq!(blob.epoch_after_lock(&bpk), Some(2), "the first checkpoint past the lock, however far the chain has gone since");
        blob.lock_listed(&a, [0x8a; 32], 106);
        assert_eq!(blob.epoch_after_lock(&[0x8a; 32]), Some(4));
    }

    #[test]
    fn a_locked_device_stops_pinning_the_floor_and_holds_no_authority() {
        use crate::pq::SigningBundle;
        let a = SigningBundle::derive(b"lock-a");
        let b = SigningBundle::derive(b"lock-b");
        let drowned = Keypair::from_seed(&[7u8; 32]); // Ed25519 only, and at the bottom of the ocean
        let hp = [3u8; 32];
        let seed = [4u8; 32];
        let mut blob = MembershipBlob::genesis_v2(&a, hp, &seed, 1);
        let t = 2;
        let bconsent = b.eggs(&bindreq_signing_bytes(&hp, &b.keypair().public.to_bytes(), t), b.public().mask());
        blob.add_declared(&a, b.keypair().public.to_bytes(), t, t, bconsent, b.public());
        let dpk = drowned.public.to_bytes();
        let dconsent = drowned.eggs(&bindreq_signing_bytes(&hp, &dpk, 3), scheme::MASK_BASE);
        blob.add(&a, dpk, 3, 3, dconsent);
        blob.declare(&a, 4);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_BASE, "the drowned phone holds the floor at Ed25519");
        assert!(blob.locked_out().unwrap().is_empty());

        blob.lock(&a, dpk, 5);
        assert_eq!(blob.fold().unwrap().len(), 3, "locking removes nobody");
        assert_eq!(blob.locked_out().unwrap(), vec![dpk]);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL, "with the drowned phone locked, the fleet promotes on its own");

        // The locked device holds no authority: it cannot declare, add, or unlock itself.
        let mut bad = blob.clone();
        bad.unlock(&drowned, dpk, 6);
        assert!(matches!(bad.fold(), Err(FoldError::SignerLocked { .. })), "a locked device cannot unlock itself");
        let mut bad = blob.clone();
        bad.declare(&drowned, 6);
        assert!(matches!(bad.fold(), Err(FoldError::SignerLocked { .. })));

        // Malformed locks do not fold: a non-member, twice, or yourself.
        let mut bad = blob.clone();
        bad.lock(&a, dpk, 6);
        assert!(matches!(bad.fold(), Err(FoldError::LockMalformed { .. })), "already locked");
        let mut bad = blob.clone();
        bad.lock(&a, [9u8; 32], 6);
        assert!(matches!(bad.fold(), Err(FoldError::LockMalformed { .. })), "not a member");
        let mut bad = blob.clone();
        bad.lock(&a, a.keypair().public.to_bytes(), 6);
        assert!(matches!(bad.fold(), Err(FoldError::LockMalformed { .. })), "not yourself");
        let mut bad = blob.clone();
        bad.unlock(&a, b.keypair().public.to_bytes(), 6);
        assert!(matches!(bad.fold(), Err(FoldError::LockMalformed { .. })), "unlock of an unlocked device");

        // Unlock by the owner: back in the AND, but the ratchet holds — and the device is now below the floor, so its next op needs the floor's eggs, which it cannot produce.
        blob.unlock(&b, dpk, 7);
        assert!(blob.locked_out().unwrap().is_empty());
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL, "the floor never falls");
        let mut short = blob.clone();
        short.declare(&drowned, 8);
        assert!(matches!(short.fold(), Err(FoldError::InsufficientEggs { .. })), "an unlocked Ed25519-only device is below the floor it came back to");

        // Wire round trip carries the new kinds.
        let bytes = blob.to_vsf_bytes().unwrap();
        let back = MembershipBlob::from_vsf_bytes(&bytes).unwrap();
        assert_eq!(back.fold().unwrap(), blob.fold().unwrap());
        assert_eq!(back.scheme_floor().unwrap(), scheme::MASK_ALL);
    }

    #[test]
    fn floor_is_the_required_set() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, sig) = consent_for(b.keypair(), 190);
        blob.add(&a, pk(b.keypair()), 200, t, sig);
        blob.declare(&a, 300);
        blob.declare(&b, 400);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);

        // The same device, signing with only its Ed25519 key: short of the floor, refused.
        let mut short = blob.clone();
        short.checkpoint(a.keypair(), 500, 1, [0x11; 32], 1);
        assert_eq!(short.fold(), Err(FoldError::InsufficientEggs { index: 4 }));

        // Signing with everything it declared: folds.
        blob.checkpoint(&a, 500, 1, [0x11; 32], 1);
        assert_eq!(blob.fold().unwrap(), vec![pk(a.keypair()), pk(b.keypair())]);
    }

    /// The ratchet: once promoted, a fleet cannot be dragged back to single-egg by admitting a device that cannot keep up — and CAN admit one that can.
    #[test]
    fn a_device_below_the_floor_cannot_join_but_a_declared_one_can() {
        let (a, b) = bundles();
        let c = key(3);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.declare(&a, 200);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);

        // c joins declaring nothing — it would lower the floor, so the op does not fold at all.
        let mut bare = blob.clone();
        let (t, sig) = consent_for(&c, 290);
        bare.add(&a, pk(&c), 300, t, sig);
        assert_eq!(bare.fold(), Err(FoldError::BelowFloor { index: 2 }));

        // b joins WITH its bundle and a consent signed by all three of its keys: admitted, and the floor holds.
        let (t, sig) = consent_for(&b, 290);
        blob.add_declared(&a, pk(b.keypair()), 300, t, sig, b.public());
        assert_eq!(blob.fold().unwrap(), vec![pk(a.keypair()), pk(b.keypair())]);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);
    }

    /// A member cannot renounce a scheme it already proved — the other route to lowering the floor.
    ///
    /// A second, undeclared member keeps the floor at Ed25519, so the renouncing op is not short of the floor and reaches the regression check. (A sole member at the full floor could never get this far — `InsufficientEggs` fires first, which is the stricter and correct outcome.)
    #[test]
    fn capability_cannot_regress() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, sig) = consent_for(b.keypair(), 190);
        blob.add(&a, pk(b.keypair()), 200, t, sig);
        blob.declare(&a, 300);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_BASE, "b holds the floor down");
        let smaller = KeyBundle::ed25519_only(&pk(a.keypair()));
        let renounce = sign_op(&a, HP, blob.head(), OpKind::Declare, pk(a.keypair()), 400, pk(a.keypair()), [0u8; 32], None, None, None, Some(smaller.clone()), smaller.mask());
        blob.ops.push(renounce);
        assert_eq!(blob.fold(), Err(FoldError::CapabilityRegression { index: 3 }));
    }

    /// The one identity flag day on a chain: a member declares its Spirix lattice key over its Falcon one, the floor stays where it was, its ops fold under the new key, and Falcon is never its again.
    #[test]
    fn a_member_moves_its_lattice_key_to_the_spirix_scheme() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.declare(&a, 150);
        let (t, sig) = consent_for(&b, 190);
        blob.add_with(&a, pk(b.keypair()), 200, t, sig, Some(b.public()), None, plate::UNSTATED);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);
        let before = blob.clone();

        // a moves; b has not updated and stays on Falcon. The floor is by family, so it neither falls nor splits.
        let a2 = a.on_spirix().unwrap();
        blob.declare(&a2, 300);
        assert_eq!(blob.fold().map(|m| m.len()), Ok(2));
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);
        assert_eq!(blob.declared_mask(&pk(a.keypair())), scheme::MASK_SPIRIX);
        assert_eq!(blob.declared_mask(&pk(b.keypair())), scheme::MASK_ALL);
        // It round-trips: the chain's doors carry the scheme.
        assert_eq!(MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap().fold().map(|m| m.len()), Ok(2));

        // a's next op is signed under the mask the chain now knows it by, and folds; b's ops still fold under Falcon.
        let c = SigningBundle::derive(b"test-machine-C").on_spirix().unwrap();
        let (t, sig) = consent_for(&c, 390);
        blob.add_with(&a2, pk(c.keypair()), 400, t, sig, Some(c.public()), None, plate::UNSTATED);
        let d = SigningBundle::derive(b"test-machine-D");
        let (t, sig) = consent_for(&d, 490);
        blob.add_with(&b, pk(d.keypair()), 500, t, sig, Some(d.public()), None, plate::UNSTATED);
        assert_eq!(blob.fold().map(|m| m.len()), Ok(4));
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);

        // An op a signed with its Falcon key after the move does not fold: the chain knows it by the Spirix key alone.
        let mut stale = blob.clone();
        let e = SigningBundle::derive(b"test-machine-E");
        let (t, sig) = consent_for(&e, 590);
        stale.ops.push(sign_op(&a, HP, stale.head(), OpKind::Add, pk(e.keypair()), 600, pk(a.keypair()), [0u8; 32], None, Some((t, sig)), None, Some(e.public()), scheme::MASK_ALL));
        assert_eq!(stale.fold(), Err(FoldError::BadSignature { index: 6 }));

        // Nor may it declare Falcon again, even proving the key.
        let mut back = blob.clone();
        back.declare(&a, 700);
        assert_eq!(back.fold(), Err(FoldError::CapabilityRegression { index: 6 }));

        // A member that has not moved cannot sign under the new scheme either: before its Declare the chain holds its Falcon key.
        let mut early = before.clone();
        let (t, sig) = consent_for(&c, 290);
        early.ops.push(sign_op(&a2, HP, early.head(), OpKind::Add, pk(c.keypair()), 300, pk(a.keypair()), [0u8; 32], None, Some((t, sig)), None, Some(c.public()), scheme::MASK_ALL));
        assert_eq!(early.fold(), Err(FoldError::BadSignature { index: 3 }));

        // A chain of before the flag day folds as it always did.
        assert_eq!(before.fold().map(|m| m.len()), Ok(2));
    }

    /// Declaring is proving: a bundle signed with fewer schemes than it names does not fold.
    #[test]
    fn declare_must_prove_possession() {
        let (a, _) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // Full bundle, Ed25519-only eggs — the claim outruns the proof.
        let unproven = sign_op(a.keypair(), HP, blob.head(), OpKind::Declare, pk(a.keypair()), 200, pk(a.keypair()), [0u8; 32], None, None, None, Some(a.public()), scheme::MASK_BASE);
        blob.ops.push(unproven);
        assert_eq!(blob.fold(), Err(FoldError::DeclareUnproven { index: 1 }));
    }

    /// A device may raise its own capability and nobody else's.
    #[test]
    fn declare_must_be_self_signed() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, sig) = consent_for(b.keypair(), 190);
        blob.add(&a, pk(b.keypair()), 200, t, sig);
        // a signs a declaration whose SUBJECT is b, carrying b's real bundle — vouching for capability b never proved.
        let forged = sign_op(a.keypair(), HP, blob.head(), OpKind::Declare, pk(b.keypair()), 300, pk(a.keypair()), [0u8; 32], None, None, None, Some(b.public()), scheme::MASK_BASE);
        blob.ops.push(forged);
        assert_eq!(blob.fold(), Err(FoldError::DeclareNotSelfSigned { index: 2 }));
    }

    /// The anchor is a typed choice over the chain's plate and kind (the owner, 2026-12-14): a ferros device's is a key and rides the wire as one, a plate is a hash, and what resets with a reinstall is no anchor.
    #[test]
    fn anchors_are_typed_and_a_ferros_key_rides_as_a_key() {
        let a = crate::pq::SigningBundle::derive(b"ferros device");
        let key = [0x7Eu8; 32];
        let blob = MembershipBlob::genesis_v2_plated(&a, HP, &SEED, 100, Some(key), plate::FERROS);
        assert!(blob.fold().is_ok());
        let me = a.keypair().public.to_bytes();
        assert_eq!(blob.anchor_of(&me), Anchor::Ferros { key });
        assert!(blob.holds_anchor());
        let back = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(back.anchor_of(&me), Anchor::Ferros { key }, "the key survives the wire under its own marker");
        // The typed pairs: a plate under each source that anchors, nothing for a file's id or bytes with no kind.
        assert_eq!(Anchor::of(Some([1; 32]), plate::WIDEVINE), Anchor::Plate { plate: [1; 32], source: plate::WIDEVINE });
        assert_eq!(Anchor::of(Some([1; 32]), plate::MAC), Anchor::Plate { plate: [1; 32], source: plate::MAC });
        assert_eq!(Anchor::of(Some([1; 32]), plate::FILE), Anchor::None);
        assert_eq!(Anchor::of(None, plate::TPM_EK), Anchor::None);
        assert_eq!(Anchor::of(Some([1; 32]), plate::UNSTATED), Anchor::None);
        for an in [Anchor::None, Anchor::Plate { plate: [2; 32], source: plate::TPM_EK }, Anchor::Ferros { key: [3; 32] }] {
            let (bytes, kind) = an.parts();
            assert_eq!(Anchor::of(bytes, kind), an);
        }
        // A founder with no anchor founds a chain that holds none: the root's rule refuses it, the fold does not.
        let bare = MembershipBlob::genesis_v2(&a, HP, &SEED, 100);
        assert!(bare.fold().is_ok() && !bare.holds_anchor());
        assert_eq!(bare.anchor_of(&me), Anchor::None);
    }

    /// A device's plate rides genesis, add and declare under v3, folds to `declared_plate` and `locked_plates`, survives the wire, cannot be put on an Add by the sponsor, and is refused anywhere a signature does not cover it.
    #[test]
    fn plates_fold_lock_and_round_trip() {
        let (a, b) = bundles();
        let (pa, pb) = ([0xAAu8; 32], [0xBBu8; 32]);
        let mut blob = MembershipBlob::genesis_v2_plated(&a, HP, &SEED, 100, Some(pa), plate::TPM_EK);
        assert_eq!(blob.ops[0].version, OpVersion::V4);
        let bpk = pk(b.keypair());
        let t = 190;
        let consent = b.eggs(&bindreq_signing_bytes_plated(&HP, &bpk, t, Some(&pb), plate::WIDEVINE), b.public().mask());
        blob.add_with(&a, bpk, 200, t, consent, Some(b.public()), Some(pb), plate::WIDEVINE);
        assert_eq!(blob.fold().unwrap(), vec![pk(a.keypair()), bpk]);
        assert_eq!(blob.declared_plate(&pk(a.keypair())), Some(pa));
        assert_eq!(blob.declared_plate(&bpk), Some(pb));
        assert_eq!(blob.declared_plate_kind(&pk(a.keypair())), plate::TPM_EK);
        assert_eq!(plate::level(blob.declared_plate_kind(&bpk)), Some(2));
        // A kind the chain does not know, or one under a version that does not sign it, is malformed.
        let mut odd = blob.clone();
        odd.ops[1].plate_kind = plate::FERROS + 1;
        let msg = odd.ops[1].signing_bytes();
        odd.ops[1].sigs = a.eggs(&msg, scheme::MASK_BASE);
        assert_eq!(odd.fold(), Err(FoldError::StrayPlateKind { index: 1 }));
        // The sponsor cannot change the plate the joiner signed: its consent no longer verifies.
        let mut forged = blob.clone();
        forged.ops[1].plate = Some([0xCCu8; 32]);
        let msg = forged.ops[1].signing_bytes();
        forged.ops[1].sigs = a.eggs(&msg, scheme::MASK_BASE);
        assert_eq!(forged.fold(), Err(FoldError::BadConsent { index: 1 }));
        // A declare carries the plate again; one without leaves the known plate standing.
        blob.declare_plated(&a, 300, Some(pa), plate::TPM_EK);
        blob.declare(&b, 400);
        assert_eq!(blob.declared_plate(&bpk), Some(pb));
        // Locking b makes its plate a locked plate.
        blob.lock(&a, bpk, 500);
        assert_eq!(blob.locked_plates().unwrap(), vec![pb]);
        assert_eq!(blob.plates().unwrap().len(), 2);
        let round = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(round, blob);
        // A plate under v2 is an unsigned claim: refused in the fold and on the wire.
        let mut stray = MembershipBlob::genesis_v2(&a, HP, &SEED, 100);
        stray.ops[0].plate = Some(pa);
        assert_eq!(stray.fold(), Err(FoldError::StrayPlate { index: 0 }));
        assert!(MembershipBlob::from_vsf_bytes(&stray.to_vsf_bytes().unwrap()).is_err());
    }

    /// v5: a checkpoint, a lock and a departure state the SIGNING device's plate and kind, the fold keeps them for that device, and the same fields under a version that does not sign them there are refused.
    #[test]
    fn a_modify_states_its_signers_plate() {
        let (a, b) = bundles();
        let (apk, bpk) = (pk(a.keypair()), pk(b.keypair()));
        let (pa, pb) = ([0xA1u8; 32], [0xB1u8; 32]);
        let mut blob = MembershipBlob::genesis_v2(&a, HP, &SEED, 100);
        blob.declare(&a, 150);
        let t = 190;
        let consent = b.eggs(&bindreq_signing_bytes(&HP, &bpk, t), b.public().mask());
        blob.add_with(&a, bpk, 200, t, consent, Some(b.public()), None, plate::UNSTATED);
        assert_eq!(blob.plates().unwrap(), vec![], "nobody has stated a plate yet");
        // The builders state nothing until the move's switch is thrown, so a checkpoint is v2 as it always was.
        if !crate::pq::LATTICE_MOVE {
            let mut plain = blob.clone();
            plain.checkpoint(&a, 250, 1, [0x11; 32], 1);
            assert_eq!(plain.ops.last().unwrap().version, OpVersion::V2);
        }
        let modify = |blob: &MembershipBlob, signer: &crate::pq::SigningBundle, kind: OpKind, device: [u8; 32], at: i64, ckpt: Option<(u64, [u8; 32], u64)>, plate: Option<[u8; 32]>, plate_kind: u8| {
            let me = pk(signer.keypair());
            sign_op_plated(signer, HP, blob.head(), kind, device, at, me, [0u8; 32], None, None, ckpt, None, plate, plate_kind, blob.declared_mask(&me))
        };
        // A checkpoint by a states a's plate.
        let op = modify(&blob, &a, OpKind::Checkpoint, apk, 300, Some((1, [0x11; 32], 1)), Some(pa), plate::TPM_EK);
        assert_eq!(op.version, OpVersion::V5);
        blob.ops.push(op);
        assert_eq!(blob.fold().unwrap(), vec![apk, bpk]);
        assert_eq!(blob.declared_plate(&apk), Some(pa));
        assert_eq!(blob.declared_plate_kind(&apk), plate::TPM_EK);
        // A lock of b by a states a's hardware again, never b's: b's plate stays unknown and nothing is a locked plate.
        let op = modify(&blob, &a, OpKind::Lock, bpk, 400, None, Some(pa), plate::TPM_EK);
        blob.ops.push(op);
        assert_eq!(blob.locked_out().unwrap(), vec![bpk]);
        assert_eq!(blob.declared_plate(&bpk), None);
        assert!(blob.locked_plates().unwrap().is_empty());
        let op = modify(&blob, &a, OpKind::Unlock, bpk, 450, None, None, plate::FILE);
        blob.ops.push(op);
        assert_eq!(blob.declared_plate(&apk), Some(pa), "a kind stated with no plate leaves the known plate standing");
        assert_eq!(blob.declared_plate_kind(&apk), plate::FILE);
        // b departs by its own hand and states its plate as it goes: the chain keeps it for a device no longer a member.
        let op = modify(&blob, &b, OpKind::Remove, bpk, 500, None, Some(pb), plate::WIDEVINE);
        blob.ops.push(op);
        assert_eq!(blob.fold().unwrap(), vec![apk]);
        assert_eq!(blob.declared_plate(&bpk), Some(pb));
        let round = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(round, blob);
        // The same plate on a checkpoint under v4 or v2 is an unsigned claim, refused in the fold.
        for version in [OpVersion::V4, OpVersion::V2] {
            let mut stray = blob.clone();
            let mut op = modify(&stray, &a, OpKind::Checkpoint, apk, 600, Some((2, [0x22; 32], 1)), Some(pa), plate::TPM_EK);
            op.version = version;
            op.sigs = a.eggs(&op.signing_bytes(), stray.declared_mask(&apk));
            stray.ops.push(op);
            assert_eq!(stray.fold(), Err(FoldError::StrayPlate { index: 7 }));
            // The wire has no place for it there and the signature never covered it: the op arrives as the plain checkpoint it was signed as, the claim gone.
            let arrived = MembershipBlob::from_vsf_bytes(&stray.to_vsf_bytes().unwrap()).unwrap();
            assert_eq!((arrived.ops[7].plate, arrived.ops[7].plate_kind), (None, plate::UNSTATED));
            assert_eq!(arrived.fold().unwrap(), vec![apk]);
        }
        // A kind this build does not know is malformed under v5 as under v4.
        let mut odd = blob.clone();
        let op = modify(&odd, &a, OpKind::Checkpoint, apk, 600, Some((2, [0x22; 32], 1)), None, plate::FERROS + 1);
        odd.ops.push(op);
        assert_eq!(odd.fold(), Err(FoldError::StrayPlateKind { index: 7 }));
    }

    /// A Declare without a bundle, or carrying a bundle that belongs to a different device, is malformed.
    #[test]
    fn declare_needs_its_own_bundle() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let none = sign_op(&a, HP, blob.head(), OpKind::Declare, pk(a.keypair()), 200, pk(a.keypair()), [0u8; 32], None, None, None, None, scheme::MASK_BASE);
        blob.ops.push(none);
        assert_eq!(blob.fold(), Err(FoldError::BadBundle { index: 1 }));

        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let theirs = sign_op(&a, HP, blob.head(), OpKind::Declare, pk(a.keypair()), 200, pk(a.keypair()), [0u8; 32], None, None, None, Some(b.public()), scheme::MASK_BASE);
        blob.ops.push(theirs);
        assert_eq!(blob.fold(), Err(FoldError::BundleMismatch { index: 1 }));
    }

    /// A PQ egg is really checked: flip one byte of the Falcon signature and the op is rejected.
    #[test]
    fn tampered_pq_egg_is_rejected() {
        let (a, _) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.declare(&a, 200);
        blob.checkpoint(&a, 300, 1, [0x11; 32], 1);
        assert!(blob.fold().is_ok());
        let falcon = blob.ops[2].sigs.iter_mut().find(|e| e.scheme == scheme::FALCON512).unwrap();
        falcon.sig[10] ^= 0x01;
        assert_eq!(blob.fold(), Err(FoldError::BadSignature { index: 2 }));
    }

    /// Declaring on an Add is proving: a consent that does not cover the bundle the joiner is added with does not fold.
    #[test]
    fn add_consent_must_prove_the_declared_bundle() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // b's full bundle on the Add, but b consented with Ed25519 only — the claim outruns the proof.
        let (t, sig) = consent_for(b.keypair(), 190);
        blob.add_declared(&a, pk(b.keypair()), 200, t, sig, b.public());
        assert_eq!(blob.fold(), Err(FoldError::BadConsent { index: 1 }));
    }

    /// A departure from a promoted fleet is consented at the floor: the leaver signs with everything it declared.
    #[test]
    fn departure_consent_is_held_to_the_floor() {
        let (a, b) = bundles();
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, sig) = consent_for(&b, 190);
        blob.add_declared(&a, pk(b.keypair()), 200, t, sig, b.public());
        blob.declare(&a, 300);
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_ALL);
        let msg = departreq_signing_bytes(&HP, &pk(b.keypair()), 390);
        // Ed25519-only departure consent on a three-scheme fleet: refused.
        let mut short = blob.clone();
        short.remove_consented(&a, pk(b.keypair()), 400, 390, b.keypair().eggs(&msg, scheme::MASK_BASE));
        assert_eq!(short.fold(), Err(FoldError::BadConsent { index: 3 }));
        // Full consent: b leaves, a remains.
        blob.remove_consented(&a, pk(b.keypair()), 400, 390, b.eggs(&msg, scheme::MASK_ALL));
        assert_eq!(blob.fold().unwrap(), vec![pk(a.keypair())]);
    }

    /// Succession is a re-founding, so a vouch is held to the predecessor's floor: from a three-scheme fleet, an Ed25519-only vouch is exactly what a curve break would let an attacker forge, and it is refused.
    #[test]
    fn succession_vouch_is_held_to_the_predecessor_floor() {
        let (a, b) = bundles();
        let mut pred = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, sig) = consent_for(&b, 190);
        pred.add_declared(&a, pk(b.keypair()), 200, t, sig, b.public());
        pred.declare(&a, 300);
        assert_eq!(pred.scheme_floor().unwrap(), scheme::MASK_ALL);
        let pinned = pred.genesis_hash().unwrap();
        let new = MembershipBlob::genesis_v2(&a, HP, &SEED, 1000);
        let new_gh = new.genesis_hash().unwrap();

        // Vouched with everything a declared: accepted.
        let good = SuccessorRecord::new(pred.clone(), new_gh, HP, HP, &[&a]).unwrap();
        assert!(good.verify_for_pin(&pinned).is_ok());
        // Same device, Ed25519 alone: below the predecessor's floor, refused.
        let weak = SuccessorRecord::new(pred.clone(), new_gh, HP, HP, &[a.keypair()]).unwrap();
        assert!(weak.verify_for_pin(&pinned).is_err());
        // An egg naming a scheme this build cannot verify is a hard reject, not a skip.
        let mut unknown = good.clone();
        unknown.continuity_eggs.push(ContinuityEgg { device_pubkey: pk(a.keypair()), scheme: 200, sig: vec![0u8; 64] });
        assert!(unknown.verify_for_pin(&pinned).is_err());
    }

    /// The migration itself: a v1 chain EXTENDS with v2 ops rather than being replaced.
    ///
    /// This is the property that removes the wipe. The genesis hash is the fleet's generation id and every friend TOFU-pins it, so it must survive the egg work byte-for-byte while new ops still get the framed preimages multi-scheme eggs need. Both halves are asserted here: the pinned pre-egg genesis keeps its exact hash, and an op appended today folds on top of it.
    #[test]
    fn v1_chain_extends_with_v2_ops_and_keeps_its_genesis() {
        let bytes: Vec<u8> = (0..PINNED_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&PINNED_HEX[i..i + 2], 16).unwrap())
            .collect();
        let mut blob = MembershipBlob::from_vsf_bytes(&bytes).expect("v1 chain must parse");
        assert_eq!(blob.ops[0].version, OpVersion::V1, "a chain with no version field is v1");
        assert_eq!(blob.scheme_floor().unwrap(), scheme::MASK_BASE, "a v1 chain has declared nothing");
        let genesis_before = blob.genesis_hash();

        // Append under today's rules — sign_op mints v2.
        let a = key(1);
        let c = key(3);
        let (t, s) = consent_for(&c, 390);
        blob.add(&a, pk(&c), 400, t, s);
        assert_eq!(blob.ops.last().unwrap().version, OpVersion::V2, "new ops are framed");

        assert_eq!(blob.genesis_hash(), genesis_before, "the pinned generation id must not move");
        assert_eq!(blob.fold().expect("mixed-version chain must fold"), vec![pk(&a), pk(&c)]);

        // And it survives the wire in both directions.
        let round = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(round, blob);
        assert_eq!(round.genesis_hash(), genesis_before);
    }

    /// The preimages must stay injective once signatures of differing lengths exist.
    ///
    /// Before framing, `chain_hash` appended `scheme ‖ sig` with no length, so a single long egg hashed identically to a crafted run of shorter ones — two different signature SETS, one chain hash, and that hash is `prev_hash`. Splitting one egg's payload across two eggs is the cheapest witness: unframed, both spellings feed the hasher the same bytes.
    #[test]
    fn chain_hash_distinguishes_egg_boundaries() {
        let a = key(1);
        let base = MembershipBlob::genesis(&a, HP, &SEED, 100);

        let mut one_long = base.clone();
        one_long.ops[0].sigs.push(Egg { scheme: 7, sig: vec![0xAB; 64] });

        let mut two_short = base.clone();
        two_short.ops[0].sigs.push(Egg { scheme: 7, sig: vec![0xAB; 32] });
        two_short.ops[0].sigs.push(Egg { scheme: 0xAB, sig: vec![0xAB; 31] });

        assert_ne!(
            one_long.ops[0].chain_hash(),
            two_short.ops[0].chain_hash(),
            "one long egg must not hash the same as a run of shorter eggs"
        );
    }

    /// Same property for `signing_bytes`, whose trailing `consent_sig` is the other variable-length tail. A shorter consent plus attacker-chosen trailing content must not reproduce a longer consent's preimage.
    #[test]
    fn signing_bytes_frames_the_consent_tail() {
        let a = key(1);
        let mut short = MembershipBlob::genesis(&a, HP, &SEED, 100).ops[0].clone();
        let mut long = short.clone();
        short.consent = vec![Egg { scheme: scheme::ED25519, sig: vec![0xCD; 32] }];
        long.consent = vec![Egg { scheme: scheme::ED25519, sig: vec![0xCD; 64] }];
        assert_ne!(short.signing_bytes(), long.signing_bytes());
        // And the framed length is what separates them, not just the byte count.
        assert_ne!(
            short.signing_bytes().len(),
            long.signing_bytes().len(),
            "framing must carry the length explicitly"
        );
    }

    #[test]
    fn unknown_scheme_egg_fails_closed() {
        let a = key(1);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // Inject an extra egg with an unimplemented scheme — "every egg must verify" → reject.
        blob.ops[0].sigs.push(Egg { scheme: 250, sig: vec![0u8; 64] });
        assert_eq!(blob.fold(), Err(FoldError::BadSignature { index: 0 }));
    }

    /// Cross-crate drift guard: a fixed blob's bytes must fold to a fixed device set. Historically the FGTW worker carried a hand-mirrored copy of this module and this vector guarded their parity; now that both sides share this crate the vector is a belt-and-suspenders determinism check (signing_bytes / chain_hash / parse). Seeds + handle_proof are fixed and timestamps are constants, so the encoded bytes are deterministic.
    #[test]
    fn known_answer_vector_for_worker_parity() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        let members = blob.fold().unwrap();
        assert_eq!(members, vec![pk(&a), pk(&b)]);
        // Re-parsing the wire form yields the identical member set (what the worker computes from the POST).
        let parsed = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed.fold().unwrap(), members);
    }

    #[test]
    fn genesis_identity_binding_holds_and_matches_seed() {
        let a = key(1);
        let blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        assert!(blob.fold().is_ok());
        // A contact who knows the handle (→ SEED) can confirm the founder is the real owner...
        assert!(blob.genesis_identity_matches(&SEED));
        // ...and a different seed (different handle) does not match.
        assert!(!blob.genesis_identity_matches(&[0x99; 32]));
        // The binding survives the VSF round-trip.
        let parsed = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert!(parsed.fold().is_ok() && parsed.genesis_identity_matches(&SEED));
    }

    #[test]
    fn genesis_handle_proof_returns_the_claimed_slot() {
        // The accessor the anti-swap check (`current_members_verified`) reads: a chain's genesis handle_proof IS the slot it claims. A fetch-by-HP compares against this to reject a relay serving a chain from a different slot.
        let a = key(1);
        let blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        assert_eq!(blob.genesis_handle_proof(), Some(HP));
        // A chain founded at a DIFFERENT slot reports that different proof → the `!= Some(queried)` check fires.
        let other_hp = [0x55u8; 32];
        let foreign = MembershipBlob::genesis(&a, other_hp, &SEED, 100);
        assert_eq!(foreign.genesis_handle_proof(), Some(other_hp));
        assert_ne!(foreign.genesis_handle_proof(), Some(HP));
        // Empty blob claims no slot.
        assert_eq!(MembershipBlob::default().genesis_handle_proof(), None);
        // Survives the VSF round-trip.
        let parsed = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed.genesis_handle_proof(), Some(HP));
    }

    #[test]
    fn v2_genesis_folds_omits_sig_keeps_pubkey() {
        let a = key(1);
        let blob = MembershipBlob::genesis_v2(&a, HP, &SEED, 100);
        // Folds like any genesis.
        assert_eq!(blob.fold().unwrap(), vec![pk(&a)]);
        // The inert self-cosignature is gone from the wire…
        assert!(blob.ops[0].identity_sig.is_empty(), "v2 genesis carries no identity_sig");
        // …but the pubkey the bindreq gate keys off is still there (canonical Ed25519(seed)).
        let expect = ed25519_dalek::SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
        assert_eq!(blob.ops[0].identity_pubkey, expect);
        assert_eq!(blob.genesis_identity_pubkey(), Some(expect));
    }

    #[test]
    fn v2_genesis_round_trips_through_vsf() {
        // The load-bearing serialization check: an EMPTY `ge(identity_sig)` must survive encode→parse at its position, or the egg tail would misalign. If this passes, the empty-value discriminant holds.
        let a = key(1);
        let blob = MembershipBlob::genesis_v2(&a, HP, &SEED, 100);
        let parsed = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed.fold().unwrap(), vec![pk(&a)]);
        assert!(parsed.ops[0].identity_sig.is_empty(), "empty identity_sig round-trips as empty");
        assert_eq!(parsed.ops[0].identity_pubkey, blob.ops[0].identity_pubkey);
        // The parsed op equals the original field-for-field ⇒ the egg tail parsed at the right offset.
        // (Raw bytes differ only by the non-deterministic document creation timestamp, so compare the op.)
        assert_eq!(parsed.ops[0], blob.ops[0]);
    }

    #[test]
    fn v2_genesis_then_adds_fold_and_link() {
        // Chain linkage THROUGH a v2 genesis: prev_hash chains off the v2 genesis's chain_hash,
        // so if the v2 hash computation were wrong the Adds wouldn't link.
        let a = key(1);
        let b = key(2);
        let c = key(3);
        let mut blob = MembershipBlob::genesis_v2(&a, HP, &SEED, 100);
        let (t1, s1) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t1, s1);
        let (t2, s2) = consent_for(&c, 290);
        blob.add(&b, pk(&c), 300, t2, s2);
        assert_eq!(blob.fold().unwrap(), vec![pk(&a), pk(&b), pk(&c)]);
        // And the whole multi-op v2 chain survives the codec.
        let parsed = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed.fold().unwrap(), vec![pk(&a), pk(&b), pk(&c)]);
    }

    #[test]
    fn genesis_without_identity_pubkey_is_rejected() {
        // A genesis validly device-signed but carrying NO identity_pubkey (degenerate) — the bindreq gate would have no key, so fold refuses it. Built via sign_op directly (no public builder makes one).
        let a = key(1);
        let op = sign_op(&a, HP, [0u8; 32], OpKind::Genesis, pk(&a), 100, pk(&a), [0u8; 32], None, None, None, None, scheme::MASK_BASE);
        let blob = MembershipBlob { ops: vec![op] };
        assert_eq!(blob.fold(), Err(FoldError::BadIdentityBinding));
    }

    // ── Identity succession ──

    /// A predecessor (v1) chain, a new v2 chain (re-found), and a successor vouched by an old-chain device.
    fn succession_fixture() -> (MembershipBlob, [u8; 32], SuccessorRecord, Keypair) {
        let a = key(1); // a device of the OLD fleet (the continuity signer)
        let predecessor = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let old_gh = predecessor.genesis_hash().unwrap();
        let new_device = key(9);
        let new_chain = MembershipBlob::genesis_v2(&new_device, HP, &SEED, 500);
        let new_gh = new_chain.genesis_hash().unwrap();
        let record = SuccessorRecord::new(predecessor.clone(), new_gh, HP, HP, &[&a]).unwrap();
        (predecessor, old_gh, record, a)
    }

    #[test]
    fn succession_round_trips_through_vsf() {
        let (_pred, _old_gh, record, _a) = succession_fixture();
        let parsed = SuccessorRecord::from_vsf_bytes(&record.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed, record);
    }

    #[test]
    fn contact_auto_repins_on_valid_succession() {
        let (_pred, old_gh, record, _a) = succession_fixture();
        // The contact pins old_gh; the successor is vouched by a predecessor member → migrate ok.
        assert!(record.verify_for_pin(&old_gh).is_ok());
        // Survives the codec too (what a contact actually fetches).
        let parsed = SuccessorRecord::from_vsf_bytes(&record.to_vsf_bytes().unwrap()).unwrap();
        assert!(parsed.verify_for_pin(&old_gh).is_ok());
    }

    #[test]
    fn succession_rejected_without_old_member_egg() {
        // The attacker case: a successor whose continuity egg is signed by a device NOT in the predecessor's member set. Knowing the (public) handle does not grant an old device secret.
        let a = key(1);
        let predecessor = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let old_gh = predecessor.genesis_hash().unwrap();
        let new_gh = MembershipBlob::genesis_v2(&key(9), HP, &SEED, 500).genesis_hash().unwrap();
        let stranger = key(42); // not a member of `predecessor`
        let forged = SuccessorRecord::new(predecessor, new_gh, HP, HP, &[&stranger]).unwrap();
        assert!(forged.verify_for_pin(&old_gh).is_err());
    }

    #[test]
    fn succession_predecessor_must_match_pin() {
        let (_pred, _old_gh, record, _a) = succession_fixture();
        // A contact pinned to a DIFFERENT genesis must not be re-pinned by this successor.
        assert!(record.verify_for_pin(&[0x77; 32]).is_err());
    }

    #[test]
    fn succession_handle_proof_must_match_predecessor() {
        let (_pred, old_gh, mut record, _a) = succession_fixture();
        record.handle_proof = [0x55; 32]; // predecessor is for HP, not this
        assert!(record.verify_for_pin(&old_gh).is_err());
    }

    #[test]
    fn a_rename_names_its_new_slot_and_the_slot_is_signed() {
        let a = key(1);
        let predecessor = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let old_gh = predecessor.genesis_hash().unwrap();
        let renamed: [u8; 32] = [0x3c; 32];
        let new_gh = MembershipBlob::genesis_v2(&key(9), renamed, &SEED, 500).genesis_hash().unwrap();
        let record = SuccessorRecord::new(predecessor, new_gh, HP, renamed, &[&a]).unwrap();
        assert!(record.is_rename());
        let parsed = SuccessorRecord::from_vsf_bytes(&record.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed.new_handle_proof, renamed);
        assert!(parsed.verify_for_pin(&old_gh).is_ok());
        // The slot is under the eggs: pointing a true succession at another handle breaks every vouch.
        let mut moved = parsed.clone();
        moved.new_handle_proof = [0x3d; 32];
        assert!(moved.verify_for_pin(&old_gh).is_err());
        // A re-found names its own slot and is no rename.
        let (_pred, _old, refound, _a) = succession_fixture();
        assert!(!refound.is_rename());
    }

    #[test]
    fn succession_is_monotonic() {
        let (_pred, _old_gh, record, _a) = succession_fixture();
        // Once the contact has migrated to new_genesis_hash, replaying the same record (whose predecessor is the OLD chain) can't walk them back — its predecessor ≠ the new pin.
        assert!(record.verify_for_pin(&record.new_genesis_hash).is_err());
    }

    #[test]
    fn genesis_with_bad_identity_sig_is_rejected() {
        let a = key(1);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // Corrupt ONLY the identity signature — the device egg still covers signing_bytes (which excludes it), so this isolates the identity check.
        blob.ops[0].identity_sig = vec![0u8; 64];
        assert_eq!(blob.fold(), Err(FoldError::BadIdentityBinding));
    }

    #[test]
    fn swapping_identity_pubkey_breaks_the_device_sig() {
        let a = key(1);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        // identity_pubkey is folded into signing_bytes, so swapping it invalidates the device self-signature.
        blob.ops[0].identity_pubkey =
            ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]).verifying_key().to_bytes();
        assert_eq!(blob.fold(), Err(FoldError::BadSignature { index: 0 }));
    }

    #[test]
    fn stray_bindings_are_rejected() {
        let a = key(1);
        let b = key(2);
        // Identity binding on an Add — only genesis may carry one.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.ops[1].identity_pubkey = [0x77; 32];
        assert_eq!(blob.fold(), Err(FoldError::StrayIdentityBinding { index: 1 }));
        // Consent fields on a Remove — only Add may carry them.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.depart(&b, 300);
        blob.ops[2].consent_t = 42;
        assert_eq!(blob.fold(), Err(FoldError::StrayConsent { index: 2 }));
    }

    /// The signature-stability guard, now doing double duty. These bytes were generated by the PRE-checkpoint build (2026-08-12, before kind 3 existed) and carry NO version field, so they parse as `OpVersion::V1` and must fold under v1 rules — unframed preimages, bare `consent_sig` tail, Ed25519 only.
    ///
    /// This is the test that proves the egg work did not strand the field. A fleet's genesis `chain_hash` is its generation id and every friend TOFU-pins it; if framing were applied unconditionally that hash would move and every friendship would render as a stranger. Folding this vector unchanged is what says it did not.
    #[test]
    fn pinned_pre_checkpoint_chain_still_parses_and_folds() {
        let bytes: Vec<u8> = (0..PINNED_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&PINNED_HEX[i..i + 2], 16).unwrap())
            .collect();
        let blob = MembershipBlob::from_vsf_bytes(&bytes).expect("pre-checkpoint chain must parse");
        // genesis a, add b, b departs → the live set is a alone, and the genesis identity binding still verifies.
        let a = key(1);
        assert_eq!(blob.fold().expect("pre-checkpoint chain must fold"), vec![pk(&a)]);
        assert!(blob.genesis_identity_matches(&SEED));
        assert_eq!(blob.latest_checkpoint(), None);
    }

    #[test]
    fn checkpoint_folds_and_leaves_membership_untouched() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.checkpoint(&b, 300, 1, [0x11; 32], 4);
        blob.checkpoint(&a, 400, 2, [0x22; 32], 4);
        assert_eq!(blob.fold().unwrap(), vec![pk(&a), pk(&b)]);
        assert_eq!(blob.latest_checkpoint(), Some((2, [0x22; 32], 4)));
        // Membership ops keep working after a checkpoint — the spine interleaves, never blocks.
        blob.depart(&b, 500);
        assert_eq!(blob.fold().unwrap(), vec![pk(&a)]);
    }

    #[test]
    fn checkpoint_by_non_member_is_rejected() {
        let a = key(1);
        let stranger = key(9);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.checkpoint(&stranger, 200, 1, [0x11; 32], 1);
        assert_eq!(blob.fold(), Err(FoldError::SignerNotMember { index: 1 }));
    }

    #[test]
    fn checkpoint_sequence_must_advance_by_one() {
        let a = key(1);
        // First checkpoint must be k=1.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.checkpoint(&a, 200, 2, [0x11; 32], 1);
        assert_eq!(blob.fold(), Err(FoldError::CheckpointOutOfSequence { index: 1 }));
        // A skip after a valid one fails too.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.checkpoint(&a, 200, 1, [0x11; 32], 1);
        blob.checkpoint(&a, 300, 3, [0x22; 32], 1);
        assert_eq!(blob.fold(), Err(FoldError::CheckpointOutOfSequence { index: 2 }));
        // As does a replayed index.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.checkpoint(&a, 200, 1, [0x11; 32], 1);
        blob.checkpoint(&a, 300, 1, [0x22; 32], 1);
        assert_eq!(blob.fold(), Err(FoldError::CheckpointOutOfSequence { index: 2 }));
    }

    #[test]
    fn void_or_misattributed_checkpoint_is_rejected() {
        let a = key(1);
        // Zero commit is structurally void.
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        blob.checkpoint(&a, 200, 1, [0u8; 32], 1);
        assert_eq!(blob.fold(), Err(FoldError::CheckpointMalformed { index: 1 }));
        // A checkpoint whose device field names someone other than its signer is void (the minter speaks for itself only).
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let op = sign_op(&a, HP, blob.head(), OpKind::Checkpoint, pk(&key(7)), 200, pk(&a), [0u8; 32], None, None, Some((1, [0x11; 32], 1)), None, scheme::MASK_BASE);
        blob.ops.push(op);
        assert_eq!(blob.fold(), Err(FoldError::CheckpointMalformed { index: 1 }));
    }

    #[test]
    fn stray_checkpoint_fields_are_rejected() {
        // The checkpoint triple is kind-gated OUT of Add signing bytes (signature stability), so a bolted-on triple wouldn't break the egg — the structural gate is what rejects it.
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.ops[1].ckpt_k = 1;
        assert_eq!(blob.fold(), Err(FoldError::StrayCheckpoint { index: 1 }));
    }

    #[test]
    fn checkpoint_round_trips_thru_vsf() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.checkpoint(&b, 300, 1, [0x33; 32], 9);
        let parsed = MembershipBlob::from_vsf_bytes(&blob.to_vsf_bytes().unwrap()).unwrap();
        assert_eq!(parsed, blob);
        assert_eq!(parsed.fold().unwrap(), vec![pk(&a), pk(&b)]);
        assert_eq!(parsed.latest_checkpoint(), Some((1, [0x33; 32], 9)));
    }

    /// FGTW-03: a far-future stamp below the sanity bound FOLDS (an idle fleet must never be bricked by a gap rule), a later honest op with a smaller stamp folds after it, and that longer chain is adopted because it EXTENDS the earlier one, whatever the tips say. Impossible stamps, `i64::MAX` and negatives, are refused for every kind, genesis included, and the refusal surfaces from `fold_with_ts`.
    #[test]
    fn far_future_tip_folds_and_extension_not_tip_time_gates_adoption() {
        let a = key(1);
        let b = key(2);
        let mut base = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        base.add(&a, pk(&b), 200, t, s);

        // b (say, stolen) locks a with a stamp decades out, one below the bound: it folds.
        let far = OP_TIME_MAX_OSC - 1;
        let mut poisoned = base.clone();
        poisoned.lock(&b, pk(&a), far);
        assert_eq!(poisoned.fold_with_ts().unwrap().1, far);
        // The honest Remove of b, stamped at real time, folds on top of it with a SMALLER tip.
        let mut healed = poisoned.clone();
        healed.depart(&b, 300);
        let (members, tip) = healed.fold_with_ts().unwrap();
        assert_eq!(members, vec![pk(&a)]);
        assert_eq!(tip, 300);
        // And it is adopted, because the chain grew: the tip going backwards is no reason to refuse it.
        assert_eq!(healed.adoption(Some(&poisoned)), Adoption::Extended);
        assert!(healed.adoption(Some(&poisoned)).lands());

        // The crafted values are refused for every kind.
        let mut lock = base.clone();
        lock.lock(&b, pk(&a), i64::MAX);
        assert_eq!(lock.fold(), Err(FoldError::ImpossibleTime { index: 2 }));
        assert_eq!(lock.fold_with_ts(), Err(FoldError::ImpossibleTime { index: 2 }));
        let mut ckpt = base.clone();
        ckpt.checkpoint(&a, OP_TIME_MAX_OSC, 1, [0x11; 32], 1);
        assert_eq!(ckpt.fold(), Err(FoldError::ImpossibleTime { index: 2 }));
        let mut leave = base.clone();
        leave.depart(&b, -1);
        assert_eq!(leave.fold(), Err(FoldError::ImpossibleTime { index: 2 }));
        let c = key(3);
        let (tc, sc) = consent_for(&c, i64::MAX);
        let mut add = base.clone();
        add.add(&a, pk(&c), i64::MAX, tc, sc);
        assert_eq!(add.fold(), Err(FoldError::ImpossibleTime { index: 2 }));
        let mut unlock = base.clone();
        unlock.lock(&a, pk(&b), 300);
        unlock.unlock(&a, pk(&b), i64::MIN);
        assert_eq!(unlock.fold(), Err(FoldError::ImpossibleTime { index: 3 }));
        assert_eq!(MembershipBlob::genesis(&a, HP, &SEED, i64::MAX).fold(), Err(FoldError::ImpossibleTime { index: 0 }));
        assert_eq!(MembershipBlob::genesis(&a, HP, &SEED, -1).fold(), Err(FoldError::ImpossibleTime { index: 0 }));
        // Zero is a stamp, not a sentinel, and the last value below the bound passes too.
        assert!(MembershipBlob::genesis(&a, HP, &SEED, 0).fold().is_ok());
        assert_eq!(MembershipBlob::genesis(&a, HP, &SEED, far).fold_with_ts().unwrap().1, far);
    }

    /// Adoption is a verdict on structure: first, grown, same, lagging, forked or a different generation. A chain that is not an extension of the adopted one never lands on its own.
    #[test]
    fn adoption_lands_only_a_first_fold_or_an_extension() {
        let a = key(1);
        let b = key(2);
        let c = key(3);
        let base = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let mut grown = base.clone();
        let (t, s) = consent_for(&b, 190);
        grown.add(&a, pk(&b), 200, t, s);
        let mut fork = base.clone();
        let (tc, sc) = consent_for(&c, 190);
        fork.add(&a, pk(&c), 200, tc, sc);
        let other = MembershipBlob::genesis(&a, HP, &SEED, 101);

        assert_eq!(grown.adoption(None), Adoption::First);
        assert_eq!(grown.adoption(Some(&base)), Adoption::Extended);
        assert_eq!(grown.adoption(Some(&grown)), Adoption::Unchanged);
        assert_eq!(base.adoption(Some(&grown)), Adoption::Stale);
        assert_eq!(fork.adoption(Some(&grown)), Adoption::Fork);
        assert_eq!(other.adoption(Some(&base)), Adoption::DifferentGenesis);
        for refused in [Adoption::Stale, Adoption::Fork, Adoption::DifferentGenesis] {
            assert!(!refused.lands());
        }
    }

    /// A monotonic chain of every kind folds and the tip is the last stamp.
    #[test]
    fn monotonic_stamps_of_every_kind_fold_to_the_last_tip() {
        let a = key(1);
        let b = key(2);
        let mut blob = MembershipBlob::genesis(&a, HP, &SEED, 100);
        let (t, s) = consent_for(&b, 190);
        blob.add(&a, pk(&b), 200, t, s);
        blob.checkpoint(&b, 300, 1, [0x11; 32], 1);
        blob.lock(&a, pk(&b), 400);
        blob.unlock(&a, pk(&b), 500);
        blob.checkpoint(&a, 600, 2, [0x22; 32], 2);
        blob.depart(&b, 700);
        let (members, tip) = blob.fold_with_ts().unwrap();
        assert_eq!(members, vec![pk(&a)]);
        assert_eq!(tip, 700);
    }

    /// The registry door applies the same rule as the fold: a request that declares a bundle must consent with every scheme in it. This is what lets the worker refuse an unprovable bundle before a sponsor ever sees it.
    #[test]
    fn bindreq_with_a_bundle_must_consent_with_every_declared_scheme() {
        let (b, _) = bundles();
        let identity_key = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let identity_pubkey = identity_key.verifying_key().to_bytes();
        let t = 12345i64;
        let msg = bindreq_signing_bytes(&HP, &pk(b.keypair()), t);
        use ed25519_dalek::Signer;
        let full = BindRequest {
            device_pubkey: pk(b.keypair()),
            t,
            device_sig: b.eggs(&msg, scheme::MASK_ALL),
            identity_sig: identity_key.sign(&msg).to_bytes().to_vec(),
            nfc_hash: [0u8; 32],
            bundle: Some(b.public()),
            plate: None,
            plate_kind: plate::UNSTATED,
        };
        assert!(full.verify(&HP, &identity_pubkey), "three eggs over a three-scheme bundle");
        // Same bundle, Ed25519-only consent: the claim outruns the proof.
        let mut short = full.clone();
        short.device_sig = b.keypair().eggs(&msg, scheme::MASK_BASE);
        assert!(!short.verify(&HP, &identity_pubkey));
        // Somebody else's bundle under this device's key: refused before any signature is checked.
        let (_, other) = bundles();
        let mut theirs = full.clone();
        theirs.bundle = Some(other.public());
        assert!(!theirs.verify(&HP, &identity_pubkey));
    }

    #[test]
    fn bindreq_verifies_both_signatures() {
        let device = key(6);
        let identity_key = ed25519_dalek::SigningKey::from_bytes(&SEED);
        let identity_pubkey = identity_key.verifying_key().to_bytes();
        let t = 12345i64;
        let msg = bindreq_signing_bytes(&HP, &pk(&device), t);
        use ed25519_dalek::Signer;
        let req = BindRequest {
            device_pubkey: pk(&device),
            t,
            device_sig: device.eggs(&msg, scheme::MASK_BASE),
            identity_sig: identity_key.sign(&msg).to_bytes().to_vec(),
            nfc_hash: [0u8; 32],
            bundle: None,
            plate: None,
            plate_kind: plate::UNSTATED,
        };
        assert!(req.verify(&HP, &identity_pubkey));
        // Wrong fleet, wrong identity key, tampered stamp — each leg fails.
        assert!(!req.verify(&[0x11; 32], &identity_pubkey));
        assert!(!req.verify(&HP, &pk(&key(9))));
        let mut stale = req.clone();
        stale.t += 1;
        assert!(!stale.verify(&HP, &identity_pubkey));
    }
}


