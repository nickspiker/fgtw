//! Multi-scheme signing: the key bundle a device declares, verification dispatched by scheme tag, and (client-only) the signing side.
//!
//! # Why three families, not twelve
//!
//! Signature security comes from INDEPENDENT hardness assumptions, not from count. There are three families available — elliptic-curve (Ed25519), lattice (Falcon), hash-based (SPHINCS+) — and stacking more lattice schemes buys size, not independence: they fall to the same advance. Three deep is the whole menu, with SPHINCS+ as the backstop if curves and lattices both fall, since preimage resistance is the assumption everything else already rests on anyway.
//!
//! # Keys are committed, not carried — except in the chain
//!
//! Everywhere OUTSIDE the membership chain (phonebook records, the RustDesk handshake, fstate) a device is named by [`KeyBundle::commit`]: 32 bytes regardless of how many schemes the bundle holds, so nothing stored grows when a fourth family is added. The bundle itself rides at verification time and is checked against the commitment.
//!
//! INSIDE the chain the full bundle is carried once per device, on its `Declare` op. The FGTW worker holds nothing but the chain, so the chain must be self-verifying — a bundle it could not see is a bundle it could not check. Once per device, ~1 KB, against 8.6 KB of signatures on the same op.
//!
//! # Verify is base; sign is `client`
//!
//! The worker (wasm32) folds chains with this exact code, so [`verify_egg`] and [`KeyBundle`] compile in base with the verify-only crates (`fn-dsa-vrfy`, `fips205` without its RNG). Keygen and signing live behind `client`.
//!
//! # PQ keys derive from the machine, like the device key does
//!
//! [`SigningBundle::derive`] seeds each scheme's keygen from `BLAKE3(fingerprint ‖ scheme)`, so a wiped device on the same hardware re-derives the same Falcon and SPHINCS+ keys — the property the Ed25519 device key already has, extended to every scheme. Without it, "same hardware, same keys" would be true for one scheme out of three, and the stateless-host design would quietly not hold for the PQ half. (The fingerprint itself is hardware-backed on macOS only; see the plan's known-limits note.)

use crate::fleet::{scheme, Egg};
use alloc::string::String;
use alloc::vec::Vec;

/// Domain tag for [`KeyBundle::commit`], so a bundle commitment can never be confused with any other 32-byte hash in the system.
const COMMIT_DOMAIN: &str = "PHOTON_KEY_BUNDLE_v1";

/// Public-key size for each scheme, so a bundle can be validated before any crypto runs.
fn pubkey_len(scheme_tag: u8) -> Option<usize> {
    match scheme_tag {
        scheme::ED25519 => Some(32),
        scheme::FALCON512 => Some(fn_dsa_vrfy::vrfy_key_size(fn_dsa_vrfy::FN_DSA_LOGN_512)),
        scheme::SPHINCS_PLUS => Some(fips205::slh_dsa_sha2_128s::PK_LEN),
        // Falcon-512's key, byte for byte in shape; what differs is the signer, and the tag says which.
        scheme::FN_DSA_512_SPIRIX => Some(fn_dsa_vrfy::vrfy_key_size(fn_dsa_vrfy::FN_DSA_LOGN_512)),
        _ => None,
    }
}

/// A device's public keys, one per scheme it can sign with.
///
/// Always sorted by scheme tag with no duplicates, and always containing Ed25519 — the device key itself, which the chain already names as `device_pubkey`. The fold checks that entry against the op's `device_pubkey`, which is what binds a bundle to the device that declared it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBundle {
    keys: Vec<(u8, Vec<u8>)>,
}

impl KeyBundle {
    /// Build from `(scheme, pubkey)` pairs. Sorts by scheme; rejects duplicates, unknown schemes, wrong-length keys, and a bundle without Ed25519.
    /// The schemes are the chain's ([`scheme::MASK_KNOWN`]): every door a fleet op, a binding or a fan-out comes thru builds its bundles here, so a key of a scheme the chain does not know makes the document malformed on every build alike.
    pub fn new(keys: Vec<(u8, Vec<u8>)>) -> Result<Self, &'static str> {
        Self::new_within(keys, scheme::MASK_KNOWN)
    }

    /// [`new`](Self::new) for a bundle that is not a chain's: `allowed` names the schemes it may hold (a pinned release bundle with the Spirix lattice key, [`scheme::MASK_SPIRIX`]).
    pub fn new_within(mut keys: Vec<(u8, Vec<u8>)>, allowed: scheme::Mask) -> Result<Self, &'static str> {
        keys.sort_by_key(|(s, _)| *s);
        if keys.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err("key bundle: duplicate scheme");
        }
        for (s, k) in &keys {
            match pubkey_len(*s) {
                // A scheme `pubkey_len` knows is below 16, so the shift is in range.
                Some(n) if n == k.len() && scheme::covers(allowed, 1 << *s) => {}
                Some(n) if n == k.len() => return Err("key bundle: a scheme this bundle may not hold"),
                Some(_) => return Err("key bundle: wrong key length for scheme"),
                None => return Err("key bundle: unknown scheme"),
            }
        }
        if !keys.iter().any(|(s, _)| *s == scheme::ED25519) {
            return Err("key bundle: missing Ed25519 — every device holds one");
        }
        // One lattice key: the two lattice schemes are one family under two signers, and a holder of both would be asked which of them a lattice requirement means.
        if keys.iter().filter(|(s, _)| scheme::MASK_LATTICE >> *s & 1 == 1).count() > 1 {
            return Err("key bundle: two lattice keys");
        }
        Ok(Self { keys })
    }

    /// The Ed25519-only bundle, which is what an undeclared device honestly has.
    pub fn ed25519_only(device_pubkey: &[u8; 32]) -> Self {
        Self { keys: vec![(scheme::ED25519, device_pubkey.to_vec())] }
    }

    /// The public key for `scheme`, if this bundle holds one.
    pub fn pubkey(&self, scheme_tag: u8) -> Option<&[u8]> {
        self.keys.iter().find(|(s, _)| *s == scheme_tag).map(|(_, k)| k.as_slice())
    }

    /// Which schemes this bundle covers, as the fleet floor's currency.
    pub fn mask(&self) -> scheme::Mask {
        self.keys.iter().fold(0, |m, (s, _)| m | (1 << *s))
    }

    /// The bundle's Ed25519 key — present by construction.
    pub fn ed25519(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Some(k) = self.pubkey(scheme::ED25519) {
            out.copy_from_slice(k);
        }
        out
    }

    /// The 32-byte name for this bundle everywhere outside the chain. Domain-tagged BLAKE3 over the framed wire form, so two bundles with the same keys in any order commit identically and no other hash in the system can collide with it.
    pub fn commit(&self) -> [u8; 32] {
        blake3::derive_key(COMMIT_DOMAIN, &self.to_bytes())
    }

    /// Wire form: `u8 count`, then per key `u8 scheme ‖ u16 LE len ‖ bytes`. Every element framed, so it is safe to embed in a signing preimage.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + self.keys.iter().map(|(_, k)| 3 + k.len()).sum::<usize>());
        v.push(self.keys.len() as u8);
        for (s, k) in &self.keys {
            v.push(*s);
            v.extend_from_slice(&(k.len() as u16).to_le_bytes());
            v.extend_from_slice(k);
        }
        v
    }

    /// Inverse of [`to_bytes`](Self::to_bytes), with every validation [`new`](Self::new) applies. Trailing bytes are an error — a bundle is never a prefix of something else.
    pub fn from_bytes(b: &[u8]) -> Result<Self, &'static str> {
        Self::from_bytes_within(b, scheme::MASK_KNOWN)
    }

    /// [`from_bytes`](Self::from_bytes) for a bundle that is not a chain's, holding only schemes in `allowed` ([`new_within`](Self::new_within)).
    pub fn from_bytes_within(b: &[u8], allowed: scheme::Mask) -> Result<Self, &'static str> {
        let Some((&count, mut rest)) = b.split_first() else {
            return Err("key bundle: empty");
        };
        let mut keys = Vec::with_capacity(count as usize);
        for _ in 0..count {
            // WHY/PROOF: a key bundle is peer-supplied — a truncated entry header would panic the fixed indexing below.
            if rest.len() < 3 {
                return Err("key bundle: truncated entry");
            }
            let s = rest[0];
            let n = u16::from_le_bytes([rest[1], rest[2]]) as usize;
            rest = &rest[3..];
            // WHY/PROOF: the key length is peer-supplied and may run past the bundle — slicing would panic.
            if rest.len() < n {
                return Err("key bundle: truncated key");
            }
            keys.push((s, rest[..n].to_vec()));
            rest = &rest[n..];
        }
        if !rest.is_empty() {
            return Err("key bundle: trailing bytes");
        }
        Self::new_within(keys, allowed)
    }
}

/// Verify one egg against the public key for its scheme. Unknown scheme, wrong key length, or malformed signature all verify FALSE — a verifier must never treat what it cannot check as satisfied.
///
/// Every scheme signs the same message bytes. That is the intended hybrid: three independent keys over one preimage, all of which must hold.
pub fn verify_egg(scheme_tag: u8, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match scheme_tag {
        scheme::ED25519 => {
            use ed25519_dalek::{Signature, VerifyingKey};
            let Ok(pk): Result<[u8; 32], _> = pubkey.try_into() else { return false };
            let Ok(vk) = VerifyingKey::from_bytes(&pk) else { return false };
            let Ok(sig_arr): Result<[u8; 64], _> = sig.try_into() else { return false };
            // verify_strict (security audit VSF-14): it refuses a small-order key and a non-canonical R, the malleable forms plain verify lets thru; an honest key and signature always pass both.
            vk.verify_strict(msg, &Signature::from_bytes(&sig_arr)).is_ok()
        }
        // One verifier reads both lattice schemes (integer arithmetic only); the tag keeps their keys apart, since a key signed with by both signers gives away a short vector of its lattice.
        scheme::FALCON512 | scheme::FN_DSA_512_SPIRIX => {
            use fn_dsa_vrfy::{VerifyingKey, VerifyingKey512, DOMAIN_NONE, HASH_ID_RAW};
            let Some(vk) = VerifyingKey512::decode(pubkey) else { return false };
            vk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, msg)
        }
        scheme::SPHINCS_PLUS => {
            use fips205::slh_dsa_sha2_128s::{PublicKey, SIG_LEN};
            use fips205::traits::{SerDes, Verifier};
            let Ok(pk): Result<[u8; 32], _> = pubkey.try_into() else { return false };
            let Ok(vk) = PublicKey::try_from_bytes(&pk) else { return false };
            // Borrowed, never copied: a 7.8 KiB array by value sat in this frame on every verify (2026-11-14 stack budget).
            let Ok(sig_arr): Result<&[u8; SIG_LEN], _> = sig.try_into() else { return false };
            vk.verify(msg, sig_arr, &[])
        }
        _ => false,
    }
}

/// The egg-list wire form lives in `vsf::eggs` — the lowest layer — so the VSF header's `gm` slot and every slot above it share one codec. Re-exported so fgtw callers keep their paths.
pub use vsf::eggs::{eggs_from_bytes, eggs_to_bytes};

/// The one rule for a consent, a vouch, or a handshake: every listed egg verifies against `bundle`, AND the listed set covers `required`. An egg for a scheme the bundle lacks fails closed; a list that is short of `required` fails even if everything in it is valid.
pub fn verify_eggs(eggs: &[Egg], bundle: &KeyBundle, msg: &[u8], required: scheme::Mask) -> bool {
    if eggs.is_empty() {
        return false;
    }
    for e in eggs {
        let Some(pk) = bundle.pubkey(e.scheme) else { return false };
        if !verify_egg(e.scheme, pk, msg, &e.sig) {
            return false;
        }
    }
    scheme::covers_family(egg_mask(eggs), required)
}

/// THE LATTICE MOVE'S SWITCH (the one identity flag day): false, every holder keeps the lattice key the chain knows it by; true, a holder still on Falcon declares its Spirix key the next time it declares and signs Falcon no more.
/// One switch for every embedding (Photon, ferros, RustDesk), thrown in the release that carries the move and never before: a Declare cannot be taken back, and a build from before the move does not fold a chain that holds one.
/// A holder the chain already knows by its Spirix key signs with it whatever this says.
/// THROWN 2026-12-23, on the owner's word, in the commit the one identity release is cut from.
pub const LATTICE_MOVE: bool = true;

/// The schemes a per-message ENVELOPE carries: Ed25519 and the signer's lattice egg, whichever lattice scheme it holds. SPHINCS+ is left to the chain, where an op is rare and archival — at 7.8 KB a signature it has no place on every relay frame or status ping. The same tier the RustDesk handshake uses.
pub const ENVELOPE_TIER: scheme::Mask = scheme::MASK_BASE | scheme::MASK_LATTICE;

/// Signature length for each scheme — what a header slot must reserve. Falcon and SLH-DSA both have fixed (padded) signature sizes, which is what makes reserve-then-patch sound.
pub fn sig_len(scheme_tag: u8) -> Option<usize> {
    match scheme_tag {
        scheme::ED25519 => Some(64),
        scheme::FALCON512 | scheme::FN_DSA_512_SPIRIX => Some(fn_dsa_vrfy::signature_size(fn_dsa_vrfy::FN_DSA_LOGN_512)),
        scheme::SPHINCS_PLUS => Some(fips205::slh_dsa_sha2_128s::SIG_LEN),
        _ => None,
    }
}

/// The `(scheme, length)` slots a header must reserve to carry every scheme in `mask`, in scheme order — the argument to `VsfBuilder::signed_only_eggs`.
pub fn reserve_eggs(mask: scheme::Mask) -> Vec<(u8, usize)> {
    (0u8..16)
        .filter(|s| mask & (1 << s) != 0)
        .filter_map(|s| sig_len(s).map(|n| (s, n)))
        .collect()
}

/// What `signer` signs an envelope with: everything it holds, clipped to the envelope tier. Ed25519 always; Falcon when the signer has it; never SPHINCS+.
pub fn envelope_mask(signer: &(impl FleetSigner + ?Sized)) -> scheme::Mask {
    signer.bundle().map(|b| b.mask()).unwrap_or(scheme::MASK_BASE) & ENVELOPE_TIER
}

/// Sign a VSF document whose header was reserved with `signed_only_eggs(ke, &reserve_eggs(envelope_mask(signer)))`. vsf hands us the 32-byte file hash; every scheme signs it.
pub fn sign_envelope(unsigned: Vec<u8>, signer: &(impl FleetSigner + ?Sized)) -> Result<Vec<u8>, String> {
    let mask = envelope_mask(signer);
    vsf::verification::sign_file_with(unsigned, |file_hash| signer.eggs(file_hash, mask))
}

/// A device-signed envelope around `section`, stamped `time`: the header reserves one egg per scheme at the envelope tier and [`sign_envelope`] fills them.
/// Lives here, not in `protocol`, so a build without `fanout` (the FGTW worker) reads and writes the same frames every client does.
pub fn signed_frame(section: vsf::VsfSection, signer: &(impl FleetSigner + ?Sized), time: i64) -> Result<Vec<u8>, String> {
    let ke = signer.keypair().public.to_bytes();
    let unsigned = vsf::VsfBuilder::new()
        .creation_time_oscillations(time)
        .signed_only_eggs(vsf::VsfType::ke(ke.to_vec()), &reserve_eggs(envelope_mask(signer)))
        .add_section_direct(section)
        .build()
        .map_err(|e| alloc::format!("frame build: {e}"))?;
    sign_envelope(unsigned, signer)
}

/// Verify a device-signed envelope and read its section: (the section, the signing device). Fails unless the anchor egg verifies under the header's own `ke`.
pub fn open_frame(bytes: &[u8]) -> Result<(vsf::VsfSection, [u8; 32]), String> {
    let (header, end) = vsf::verification::read_verified(bytes, None).map_err(|e| alloc::format!("frame verification failed: {e}"))?;
    let signer = vsf::verification::extract_signer_pubkey(bytes)?;
    let section = header.primary_section(bytes, end).map_err(|e| alloc::format!("frame section: {e}"))?;
    Ok((section, signer))
}

/// Verify a signed VSF document's header eggs against the signer's declared `bundle`, requiring `required` — the policy half that vsf leaves to us. vsf has already checked the Ed25519 anchor; this checks the rest and that nothing required is missing. Returns the signer's device key.
/// The ENVELOPE rule, one step looser than [`verify_eggs`]: every egg for a scheme the bundle HAS must verify, and those verified eggs must cover `required`; an egg for a scheme the bundle lacks is skipped, not fatal.
///
/// Why the difference (field 2026-09-23): a device signs envelopes with everything it holds, but the chain only knows what it has DECLARED — and the Declare itself travels in an envelope. Under the strict rule a fresh phone with a bundle sent Ed25519 + Falcon, the worker verified against the Ed25519-only bundle the chain held, hit the Falcon egg, failed closed, and the phone could never attest, never declare, never get in. An egg nobody can check is noise, not a forgery: it proves nothing and it is not counted toward coverage, so ignoring it weakens no gate. Chain ops keep the strict rule — a fold sees the whole history and knows exactly which keys apply.
pub fn verify_eggs_declared(eggs: &[Egg], bundle: &KeyBundle, msg: &[u8], required: scheme::Mask) -> bool {
    let mut verified: scheme::Mask = 0;
    for e in eggs {
        let Some(pk) = bundle.pubkey(e.scheme) else { continue };
        if !verify_egg(e.scheme, pk, msg, &e.sig) {
            return false;
        }
        verified |= 1 << e.scheme;
    }
    verified != 0 && scheme::covers_family(verified, required)
}

pub fn verify_envelope(doc: &[u8], bundle: &KeyBundle, required: scheme::Mask) -> Result<[u8; 32], String> {
    let (signer, eggs, file_hash) = vsf::verification::header_eggs(doc)?;
    if bundle.ed25519() != signer {
        return Err("envelope: bundle is not the signer's".into());
    }
    if !verify_eggs_declared(&eggs, bundle, &file_hash, required) {
        return Err("envelope: eggs do not verify at the required tier".into());
    }
    Ok(signer)
}

/// The mask of schemes an egg list actually carries — what an op PROVED, as opposed to what its signer declared.
pub fn egg_mask(eggs: &[Egg]) -> scheme::Mask {
    eggs.iter().fold(0, |m, e| if (e.scheme as usize) < 16 { m | (1 << e.scheme) } else { m })
}

/// What a fleet-op builder needs from whoever is signing: the Ed25519 device keypair (identity, and the one egg every device can always produce), the full egg list over a message, and the public bundle to declare. Implemented for a bare [`Keypair`](crate::keys::Keypair) so every existing single-scheme caller keeps working unchanged, and for [`SigningBundle`] under `client`.
pub trait FleetSigner {
    /// The Ed25519 device keypair. Always present — it IS the device.
    fn keypair(&self) -> &crate::keys::Keypair;
    /// Sign `msg` with the schemes in `schemes` that this signer holds, Ed25519 first. Ed25519 is always emitted — it is the device key, and every op requires it.
    ///
    /// The mask is what the CHAIN knows this device can sign with: Ed25519 alone before its `Declare`, everything it declared afterwards, and the new bundle's full set on the `Declare` itself. Emitting an egg for a scheme the verifier holds no key for would fail closed under the every-egg-must-verify rule, so a signer never produces one.
    fn eggs(&self, msg: &[u8], schemes: scheme::Mask) -> Vec<Egg>;
    /// The public bundle to put on a `Declare`. `None` for an Ed25519-only signer, which has nothing beyond the device key the chain already knows.
    fn bundle(&self) -> Option<KeyBundle>;
    /// What this signer states of the hardware it runs on, as a chain op carries it: the plate (or a ferros anchor's key) and its kind ([`crate::fleet::plate`]).
    /// A remove, a lock, an unlock and a checkpoint record it beside the signature (owner, 2026-12-23: the plate is recorded at every modify); a signer that is not a device's own states nothing, which is the default.
    fn hardware(&self) -> (Option<[u8; 32]>, u8) {
        (None, crate::fleet::plate::UNSTATED)
    }
}

impl FleetSigner for crate::keys::Keypair {
    fn keypair(&self) -> &crate::keys::Keypair {
        self
    }
    fn eggs(&self, msg: &[u8], _schemes: scheme::Mask) -> Vec<Egg> {
        vec![Egg { scheme: scheme::ED25519, sig: self.sign(msg).to_bytes().to_vec() }]
    }
    fn bundle(&self) -> Option<KeyBundle> {
        None
    }
}

#[cfg(feature = "sign")]
pub use signing::{epoch_bundle, epoch_bundle_named, epoch_bundle_on, SigningBundle};

#[cfg(feature = "sign")]
mod signing {
    use super::{scheme, Egg, FleetSigner, KeyBundle};
    use crate::keys::Keypair;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    // ChaCha12Rng by name, never `rand::StdRng` (security audit FGTW-09): StdRng is free to change algorithm between rand versions, and every device key and re-signed egg below is a function of this stream.
    // rand 0.8's StdRng IS this generator, so the switch re-derived nothing; `keygen_kat` holds the answers.
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha12Rng;

    /// A signer's lattice half: the one key it signs with, and which signer's.
    /// The two are never one key: the Falcon signer and the Spirix signer round differently, so one key signing one hashed point under both would publish two short vectors whose difference is a short vector of its lattice.
    #[derive(Clone)]
    enum Lattice {
        /// The Falcon-512 key every build before the one identity flag day signs with, and the seed its Spirix successor is generated from ([`SigningBundle::on_spirix`]); no seed in a bundle read back from the seal of before the flag day.
        Falcon { sk: Vec<u8>, vk: Vec<u8>, next: Option<[u8; 32]> },
        /// The FN-DSA-512 key signed with in Spirix arithmetic (vsf's scheme 3): the only lattice key this signer has from here on.
        Spirix { sk: Vec<u8>, vk: Vec<u8> },
    }

    /// One device's secret keys across every scheme it can sign with.
    ///
    /// `Clone` because apps hold it beside a cloned `Keypair`. Derived, never generated at random: see [`derive`](Self::derive). Holds the Falcon and SPHINCS+ secrets as opaque byte forms and re-decodes them per signature, so nothing here has a lifetime tied to a library-internal type.
    #[derive(Clone)]
    pub struct SigningBundle {
        ed: Keypair,
        lattice: Lattice,
        sphincs_sk: [u8; fips205::slh_dsa_sha2_128s::SK_LEN],
        sphincs_pk: [u8; fips205::slh_dsa_sha2_128s::PK_LEN],
    }

    impl SigningBundle {
        /// Derive every scheme's keypair from the machine fingerprint, deterministically.
        ///
        /// The Ed25519 key comes from [`derive_device_keypair`](crate::keys::derive_device_keypair) exactly as today. Each PQ keygen is fed a `ChaCha12Rng` seeded from `BLAKE3(fingerprint)` under a per-scheme domain, so the same hardware yields the same keys on every run and after a wipe — the property that makes a host stateless for every scheme rather than only the first.
        pub fn derive(fingerprint: &[u8]) -> Self {
            let ed = crate::keys::derive_device_keypair(fingerprint);
            Self::with_pq(ed, |domain: &str| -> [u8; 32] { blake3::derive_key(domain, fingerprint) }, "PHOTON_DEVICE_FALCON512_v1", "PHOTON_DEVICE_FN_DSA_512_SPIRIX_v1", "PHOTON_DEVICE_SPHINCS_PLUS_v1")
        }

        /// The RELEASE key's bundle (2026-11-10): the Ed25519 half is the 32-byte release seed itself, so its public key is the one every Photon already pins (`AUTHOR_PUBKEY`, dff3af0c…), and the Falcon-512 and SPHINCS+ halves are derived from the same seed under release domains of their own.
        /// One secret holds every scheme, by the device bundle's own derivation, so the release key is as stable as a device's (`keygen_kat`).
        pub fn release(seed: &[u8; 32]) -> Self {
            Self::with_pq(Keypair::from_seed(seed), |domain: &str| -> [u8; 32] { blake3::derive_key(domain, seed) }, "PHOTON_RELEASE_FALCON512_v1", "PHOTON_RELEASE_FN_DSA_512_SPIRIX_v1", "PHOTON_RELEASE_SPHINCS_PLUS_v1")
        }

        /// A DEVELOPER key's bundle (2026-11-10, ferros kists): the release key's derivation for any developer seed, under the developer's own domains `{name}_FALCON512_v1` and `{name}_SPHINCS_PLUS_v1`.
        /// The Ed25519 half is the seed itself; `name` keeps one developer's post-quantum keys apart from every other's and from the release key's (e.g. `FERROS_DEVELOPER_NICK` for the owner's own apps). A name, once used, is never changed: it is part of the key.
        pub fn developer(seed: &[u8; 32], name: &str) -> Self {
            let falcon = alloc::format!("{name}_FALCON512_v1");
            // The Spirix key's domain is the one ferros's release tool derives under (tools/flash/src/eggs.rs), so a label has one Spirix key whoever derives it.
            let spirix = alloc::format!("{name}_FN_DSA_512_SPIRIX_v1");
            let sphincs = alloc::format!("{name}_SPHINCS_PLUS_v1");
            Self::with_pq(Keypair::from_seed(seed), |domain: &str| -> [u8; 32] { blake3::derive_key(domain, seed) }, &falcon, &spirix, &sphincs)
        }

        /// [`developer`](Self::developer) already on the Spirix lattice scheme: the bundle `developer(seed, name).on_spirix()` gives, made without the Falcon keygen that bundle is never asked to sign with (a keygen is tens of milliseconds on a phone, and an alias is derived at every start).
        pub fn developer_moved(seed: &[u8; 32], name: &str) -> Self {
            let ed = Keypair::from_seed(seed);
            let (sk, vk) = spirix_keygen(blake3::derive_key(&alloc::format!("{name}_FN_DSA_512_SPIRIX_v1"), seed));
            let (sphincs_pk, sphincs_sk) = sphincs_keygen(blake3::derive_key(&alloc::format!("{name}_SPHINCS_PLUS_v1"), seed));
            Self { ed, lattice: Lattice::Spirix { sk, vk }, sphincs_sk, sphincs_pk }
        }

        /// The post-quantum halves beside `ed`, each keygen fed a `ChaCha12Rng` seeded from `seed_for` under its own domain.
        fn with_pq(ed: Keypair, seed_for: impl Fn(&str) -> [u8; 32], falcon_domain: &str, spirix_domain: &str, sphincs_domain: &str) -> Self {
            let (sk, vk) = falcon_keygen(seed_for(falcon_domain));
            let (sphincs_pk, sphincs_sk) = sphincs_keygen(seed_for(sphincs_domain));
            Self { ed, lattice: Lattice::Falcon { sk, vk, next: Some(seed_for(spirix_domain)) }, sphincs_sk, sphincs_pk }
        }

        /// This signer MOVED to the Spirix lattice scheme (owner, 2026-12-22: every key fgtw derives takes its lattice half there, "a new type that we will exclusively be using"): the same Ed25519 and SLH-DSA halves, a lattice key of its own domain, and no Falcon key left to sign with.
        /// The move is the holder's to time: a device makes it once the chain may carry the scheme and declares the new bundle; from that Declare the chain refuses its Falcon eggs.
        /// None for a bundle read back from a seal of before the flag day, which holds no seed for the new key: its holder derives again from its source.
        pub fn on_spirix(&self) -> Option<Self> {
            let lattice = match &self.lattice {
                Lattice::Spirix { .. } => self.lattice.clone(),
                Lattice::Falcon { next: Some(seed), .. } => {
                    let (sk, vk) = spirix_keygen(*seed);
                    Lattice::Spirix { sk, vk }
                }
                Lattice::Falcon { next: None, .. } => return None,
            };
            Some(Self { ed: self.ed.clone(), lattice, sphincs_sk: self.sphincs_sk, sphincs_pk: self.sphincs_pk })
        }

        /// Which lattice scheme this signer signs with and declares.
        pub fn lattice_scheme(&self) -> u8 {
            match self.lattice {
                Lattice::Falcon { .. } => scheme::FALCON512,
                Lattice::Spirix { .. } => scheme::FN_DSA_512_SPIRIX,
            }
        }

        fn lattice_keys(&self) -> (&Vec<u8>, &Vec<u8>) {
            match &self.lattice {
                Lattice::Falcon { sk, vk, .. } | Lattice::Spirix { sk, vk } => (sk, vk),
            }
        }

        /// The whole bundle, secrets included, for a holder that keeps it sealed rather than deriving it again (the alias's bundle on ferros, sealed to the device in its kist: a Falcon and a SPHINCS+ keygen at every start otherwise, about 120 ms on the Pro; the owner 2026-11-17, "lock it and seal it").
        /// Form: the Ed25519 seed (32 bytes), for a signer on the Spirix scheme one byte naming it (3), the lattice secret and verifying keys each as `u16 LE length ‖ bytes`, then the SPHINCS+ secret and public keys at their fixed lengths. These are secret keys: the bytes go only into a seal.
        /// A signer still on Falcon seals in the form of before the flag day, with no scheme byte and without the seed of its Spirix successor.
        pub fn to_sealable_bytes(&self) -> Vec<u8> {
            let (lattice_sk, lattice_vk) = self.lattice_keys();
            let mut out = Vec::with_capacity(32 + 5 + lattice_sk.len() + lattice_vk.len() + self.sphincs_sk.len() + self.sphincs_pk.len());
            out.extend_from_slice(&self.ed.secret.to_bytes());
            if self.lattice_scheme() == scheme::FN_DSA_512_SPIRIX {
                out.push(scheme::FN_DSA_512_SPIRIX);
            }
            for part in [lattice_sk, lattice_vk] {
                out.extend_from_slice(&(part.len() as u16).to_le_bytes());
                out.extend_from_slice(part);
            }
            out.extend_from_slice(&self.sphincs_sk);
            out.extend_from_slice(&self.sphincs_pk);
            out
        }

        /// A bundle back from [`Self::to_sealable_bytes`], every length checked (the bytes come back from storage); `Err` for anything of another shape. The caller compares `public()` with the bundle it expects before signing with it.
        pub fn from_sealable_bytes(b: &[u8]) -> Result<Self, &'static str> {
            let take = |b: &mut &[u8], n: usize| -> Result<Vec<u8>, &'static str> {
                if b.len() < n {
                    return Err("a sealed signing bundle is cut short");
                }
                let (head, rest) = b.split_at(n);
                *b = rest;
                Ok(head.to_vec())
            };
            let mut rest = b;
            let seed: [u8; 32] = take(&mut rest, 32)?.try_into().map_err(|_| "a sealed signing bundle is cut short")?;
            let framed = |rest: &mut &[u8]| -> Result<Vec<u8>, &'static str> {
                let len = u16::from_le_bytes(take(rest, 2)?.try_into().map_err(|_| "a sealed signing bundle is cut short")?) as usize;
                take(rest, len)
            };
            // WHICH LATTICE KEY THIS IS decides which signer may ever touch it, so it is read from the bytes and never assumed. The form of before the flag day opens its Falcon secret with that key's length, 1281 as `u16 LE`, whose first byte is 1; the Spirix form puts the scheme byte 3 there.
            // WHY the length check: the bytes come back from storage, and a seal cut at the seed has no byte to read.
            let spirix = rest.first() == Some(&scheme::FN_DSA_512_SPIRIX);
            if spirix {
                take(&mut rest, 1)?;
            }
            let sk = framed(&mut rest)?;
            let vk = framed(&mut rest)?;
            let lattice = if spirix { Lattice::Spirix { sk, vk } } else { Lattice::Falcon { sk, vk, next: None } };
            let sphincs_sk = take(&mut rest, fips205::slh_dsa_sha2_128s::SK_LEN)?.try_into().map_err(|_| "a sealed signing bundle is cut short")?;
            let sphincs_pk = take(&mut rest, fips205::slh_dsa_sha2_128s::PK_LEN)?.try_into().map_err(|_| "a sealed signing bundle is cut short")?;
            if !rest.is_empty() {
                return Err("a sealed signing bundle runs long");
            }
            Ok(Self { ed: Keypair::from_seed(&seed), lattice, sphincs_sk, sphincs_pk })
        }

        /// The public bundle this signer will declare.
        pub fn public(&self) -> KeyBundle {
            KeyBundle::new(vec![
                (scheme::ED25519, self.ed.public.to_bytes().to_vec()),
                (self.lattice_scheme(), self.lattice_keys().1.clone()),
                (scheme::SPHINCS_PLUS, self.sphincs_pk.to_vec()),
            ])
            .expect("a derived bundle is well-formed by construction")
        }
    }

    /// The fleet's EPOCH signing bundle: the keys a member proves current, unlocked membership with — to a stateless verifier that holds nothing but the fan-out header.
    ///
    /// Derived from the fleet key under its own domain rather than wrapped as a second secret. Everyone holding the fleet key is, by definition, an unlocked member of the current epoch (the fan-out wraps it to exactly that set and re-mints on every lock or departure), so this adds no exposure and leaves the wrap format, `fanout_open` and every recovery path untouched. A locked device cannot open the re-minted key, so it cannot derive this bundle, so it cannot sign an epoch proof. That is what makes lock-out a HANDSHAKE fact and not merely a fan-out fact.
    ///
    /// The public half rides the fan-out header; members detect a tampered header by re-deriving and comparing.
    ///
    /// Its lattice key is on the scheme the move's switch names ([`super::LATTICE_MOVE`]): this is the bundle a NEW fan-out header carries. A header already published keeps the bundle it was written with until the fan-out is next written, so a proof against one is signed with [`epoch_bundle_named`].
    pub fn epoch_bundle(fleet_key: &[u8; 32]) -> SigningBundle {
        epoch_bundle_on(fleet_key, super::LATTICE_MOVE)
    }

    /// [`epoch_bundle`] with the lattice scheme said outright: `moved` false is the Falcon-512 bundle of every header written before the one identity flag day, true the bundle on the Spirix lattice scheme.
    pub fn epoch_bundle_on(fleet_key: &[u8; 32], moved: bool) -> SigningBundle {
        let falcon = SigningBundle::derive(&blake3::derive_key("PHOTON_FLEET_EPOCH_SIGNING_v1", fleet_key));
        if moved {
            falcon.on_spirix().expect("a derived bundle holds the seed of its successor")
        } else {
            falcon
        }
    }

    /// The epoch signer whose public half is `header`, a fan-out header's epoch bundle: the one the build's switch names, else the other; None when the fleet key derives neither, which is a header nobody holding the key wrote.
    /// Both are functions of the fleet key alone, so taking either gives a forger nothing: what a member refuses is a header it cannot reproduce, and it can reproduce exactly these two.
    /// MIGRATION-EXPIRES: 2027-02-01. The Falcon bundle is read here only while fan-outs written before the move are still the newest of their fleets; after it a header names the Spirix bundle or is refused.
    pub fn epoch_bundle_named(fleet_key: &[u8; 32], header: &KeyBundle) -> Option<SigningBundle> {
        [super::LATTICE_MOVE, !super::LATTICE_MOVE].into_iter().map(|moved| epoch_bundle_on(fleet_key, moved)).find(|b| b.public() == *header)
    }

    // Stack budget (2026-11-14): signing overflowed a 256 KiB thread on ferros, because `eggs` held a decoded Falcon key by value (a 116 KiB `SigningKeyStandard`, moved once out of its `Option`) and every scheme's locals shared one frame.
    // Each scheme now keygens and signs in a frame of its own, the Falcon key and generator live in a Box, and both are the degree-512 types: the same code at the same degree, with scratch sized for 512 alone, so every key and egg is the one it always was (`keygen_kat`).
    // `stack_budget` holds every path to a 256 KiB thread.

    /// Falcon-512 keygen from its seed; the generator's scratch is on the heap.
    #[inline(never)]
    fn falcon_keygen(seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use fn_dsa::{sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGenerator512, FN_DSA_LOGN_512};
        let mut rng = ChaCha12Rng::from_seed(seed);
        let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        let mut kg = Box::<KeyPairGenerator512>::default();
        kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut vk);
        (sk, vk)
    }

    /// FN-DSA-512 keygen for the Spirix signer from its seed (the fork at ../fn-dsa-spirix, feature `flr_spirix`); the generator's scratch is on the heap.
    #[inline(never)]
    fn spirix_keygen(seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        use fn_dsa_spirix::{sign_key_size, vrfy_key_size, KeyPairGenerator, KeyPairGenerator512, FN_DSA_LOGN_512};
        let mut rng = ChaCha12Rng::from_seed(seed);
        let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        let mut kg = Box::<KeyPairGenerator512>::default();
        kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut vk);
        (sk, vk)
    }

    /// SLH-DSA-SHA2-128s keygen from its seed, as `(public, secret)`.
    #[inline(never)]
    fn sphincs_keygen(seed: [u8; 32]) -> ([u8; fips205::slh_dsa_sha2_128s::PK_LEN], [u8; fips205::slh_dsa_sha2_128s::SK_LEN]) {
        use fips205::slh_dsa_sha2_128s;
        use fips205::traits::SerDes;
        let mut rng = ChaCha12Rng::from_seed(seed);
        // Keygen from a caller-seeded CSPRNG is deterministic by construction; the only failure mode is an internal invariant, which is a bug rather than a runtime condition.
        let (pk, sk) = slh_dsa_sha2_128s::try_keygen_with_rng(&mut rng).expect("slh-dsa keygen from a seeded rng");
        (pk.into_bytes(), sk.into_bytes())
    }

    /// The Falcon-512 egg over `msg`.
    /// Falcon signing is randomised; its RNG is seeded from the secret and the message so a given (key, message) always produces the same egg.
    /// Deterministic output is what makes a re-signed op byte-identical, and it removes the RNG as an input an attacker could influence.
    #[inline(never)]
    fn falcon_egg(falcon_sk: &[u8], msg: &[u8]) -> Egg {
        use fn_dsa::{signature_size, SigningKey, SigningKey512, DOMAIN_NONE, HASH_ID_RAW};
        let mut h = blake3::Hasher::new_derive_key("PHOTON_FALCON512_SIGN_NONCE_v1");
        h.update(falcon_sk);
        h.update(msg);
        let mut rng = ChaCha12Rng::from_seed(*h.finalize().as_bytes());
        // The key and its signing scratch are 58 KiB, and fn-dsa's `decode` returns them by value: one copy in its frame and one in ours while it decodes (about 119 KiB, the floor its API allows), then the key signs from the heap.
        let mut slot = Box::new(SigningKey512::decode(falcon_sk));
        let sk = Option::as_mut(&mut *slot).expect("stored falcon key decodes");
        let mut sig = vec![0u8; signature_size(sk.get_logn())];
        sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig);
        Egg { scheme: scheme::FALCON512, sig }
    }

    /// The Spirix lattice egg over `msg`: FN-DSA-512 signed with no IEEE-754 arithmetic, tagged scheme 3.
    /// Its randomness is seeded from the secret and the message, as the Falcon egg's was, so a given (key, message) always produces the same egg.
    #[inline(never)]
    fn spirix_egg(spirix_sk: &[u8], msg: &[u8]) -> Egg {
        use fn_dsa_spirix::{signature_size, SigningKey, SigningKey512, DOMAIN_NONE, HASH_ID_RAW};
        let mut h = blake3::Hasher::new_derive_key("PHOTON_FN_DSA_512_SPIRIX_SIGN_NONCE_v1");
        h.update(spirix_sk);
        h.update(msg);
        let mut rng = ChaCha12Rng::from_seed(*h.finalize().as_bytes());
        // Decoded in place on the heap (the fork's `decode_boxed`): a Spirix value is 16 bytes where binary64 has 8, so the key and its scratch are about 112 KiB, and `decode` by value took more than 320 KiB of stack with its copies (measured 2026-12-22, when the 256 KiB budget below first ran with the move's switch on).
        let mut sk = SigningKey512::decode_boxed(spirix_sk).expect("stored spirix lattice key decodes");
        let mut sig = vec![0u8; signature_size(sk.get_logn())];
        sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut sig);
        Egg { scheme: scheme::FN_DSA_512_SPIRIX, sig }
    }

    /// The SLH-DSA egg over `msg`.
    /// Hedged signing guards against fault attacks, and seeding the hedge from (secret, message) keeps the egg deterministic.
    #[inline(never)]
    fn sphincs_egg(sphincs_sk: &[u8; fips205::slh_dsa_sha2_128s::SK_LEN], msg: &[u8]) -> Egg {
        use fips205::slh_dsa_sha2_128s::PrivateKey;
        use fips205::traits::{SerDes, Signer};
        let mut h = blake3::Hasher::new_derive_key("PHOTON_SPHINCS_PLUS_SIGN_NONCE_v1");
        h.update(sphincs_sk);
        h.update(msg);
        let mut rng = ChaCha12Rng::from_seed(*h.finalize().as_bytes());
        let sk = PrivateKey::try_from_bytes(sphincs_sk).expect("stored slh-dsa key decodes");
        let sig = sk.try_sign_with_rng(&mut rng, msg, &[], true).expect("slh-dsa sign");
        Egg { scheme: scheme::SPHINCS_PLUS, sig: sig.to_vec() }
    }

    impl FleetSigner for SigningBundle {
        fn keypair(&self) -> &Keypair {
            &self.ed
        }

        fn eggs(&self, msg: &[u8], schemes: scheme::Mask) -> Vec<Egg> {
            let mut out = self.ed.eggs(msg, schemes);

            // In scheme order, as a header's reserved slots are: Falcon (1), SLH-DSA (2), the Spirix lattice scheme (3).
            if let Lattice::Falcon { sk, .. } = &self.lattice {
                if scheme::covers(schemes, 1 << scheme::FALCON512) {
                    out.push(falcon_egg(sk, msg));
                }
            }
            if scheme::covers(schemes, 1 << scheme::SPHINCS_PLUS) {
                out.push(sphincs_egg(&self.sphincs_sk, msg));
            }
            // A signer that moved answers a lattice request under either name with its one lattice egg: a caller still asking by the chain's old mask gets the egg the signer can honestly make, and no Falcon egg can come from here.
            if let Lattice::Spirix { sk, .. } = &self.lattice {
                if schemes & scheme::MASK_LATTICE != 0 {
                    out.push(spirix_egg(sk, msg));
                }
            }
            out
        }

        fn bundle(&self) -> Option<KeyBundle> {
            Some(self.public())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sealed bundle comes back as the same signer (its public bundle, its signatures), and bytes of another shape are refused.
    #[cfg(feature = "sign")]
    #[test]
    fn a_sealed_signing_bundle_comes_back_whole() {
        let s = SigningBundle::developer(&[9u8; 32], "FGTW_TEST_DEVELOPER");
        let bytes = s.to_sealable_bytes();
        let back = SigningBundle::from_sealable_bytes(&bytes).unwrap();
        assert_eq!(back.public().to_bytes(), s.public().to_bytes());
        assert_eq!(back.to_sealable_bytes(), bytes);
        assert!(SigningBundle::from_sealable_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(SigningBundle::from_sealable_bytes(&long).is_err());
        assert!(SigningBundle::from_sealable_bytes(&[]).is_err());
    }

    #[test]
    fn bundle_round_trips_and_commits_stably() {
        let b = KeyBundle::new(vec![
            (scheme::SPHINCS_PLUS, vec![7u8; 32]),
            (scheme::ED25519, vec![1u8; 32]),
        ])
        .unwrap();
        // Sorted by scheme regardless of input order, so the commitment is order-independent.
        assert_eq!(b.mask(), (1 << scheme::ED25519) | (1 << scheme::SPHINCS_PLUS));
        let back = KeyBundle::from_bytes(&b.to_bytes()).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.commit(), b.commit());
        assert_eq!(b.ed25519(), [1u8; 32]);
    }

    #[test]
    fn malformed_bundles_are_rejected() {
        assert!(KeyBundle::new(vec![(scheme::FALCON512, vec![0u8; 897])]).is_err(), "no Ed25519");
        assert!(KeyBundle::new(vec![(scheme::ED25519, vec![0u8; 31])]).is_err(), "wrong length");
        assert!(KeyBundle::new(vec![(scheme::ED25519, vec![0u8; 32]), (9, vec![0u8; 32])]).is_err(), "unknown scheme");
        assert!(KeyBundle::new(vec![(scheme::ED25519, vec![0u8; 32]), (scheme::ED25519, vec![1u8; 32])]).is_err(), "duplicate");
        let mut bytes = KeyBundle::ed25519_only(&[2u8; 32]).to_bytes();
        bytes.push(0);
        assert!(KeyBundle::from_bytes(&bytes).is_err(), "trailing bytes");
    }

    /// The identity point as a public key, and R = identity with S = 0, satisfy the plain Ed25519 equation for EVERY message; verify_strict refuses the small-order key (security audit VSF-14).
    #[test]
    fn a_small_order_key_signs_nothing() {
        use ed25519_dalek::Verifier;
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
        assert!(vk.verify(b"any message at all", &ed25519_dalek::Signature::from_bytes(&sig)).is_ok(), "plain verify accepts the forgery, which is the point");
        assert!(!verify_egg(scheme::ED25519, &identity, b"any message at all", &sig), "the egg verifier refuses it");
        // An honest signature still passes the strict check.
        let kp = crate::keys::derive_device_keypair(&[3u8; 16]);
        let honest = kp.sign(b"m");
        assert!(verify_egg(scheme::ED25519, &kp.public.to_bytes(), b"m", &honest.to_bytes()));
    }

    #[test]
    fn unknown_scheme_never_verifies() {
        assert!(!verify_egg(200, &[0u8; 32], b"m", &[0u8; 64]));
        assert!(!verify_egg(scheme::FALCON512, &[0u8; 5], b"m", &[0u8; 666]), "short key");
    }

    /// A three-scheme signer signs an envelope at the envelope tier (Ed25519 + Falcon, never SPHINCS+); vsf anchors it, we finish it against the declared bundle, and a short envelope is refused when Falcon is required.
    #[cfg(feature = "client")]
    #[test]
    fn envelope_signs_at_the_tier_and_verifies_against_the_bundle() {
        let a = SigningBundle::derive(b"envelope-machine");
        let ke = vsf::VsfType::ke(a.keypair().public.to_bytes().to_vec());
        let unsigned = vsf::VsfBuilder::new()
            .creation_time_oscillations(vsf::eagle_time_oscillations())
            .signed_only_eggs(ke.clone(), &reserve_eggs(envelope_mask(&a)))
            .add_section("relay", vec![("payload".to_string(), vsf::VsfType::v(b'r', vec![1, 2, 3]))])
            .build()
            .unwrap();
        let signed = sign_envelope(unsigned, &a).unwrap();
        assert!(vsf::verification::read_verified(&signed, Some(a.keypair().public.to_bytes())).is_ok(), "vsf anchors on Ed25519");
        let (_, eggs, _) = vsf::verification::header_eggs(&signed).unwrap();
        assert_eq!(egg_mask(&eggs), scheme::MASK_BASE | (1 << scheme::FALCON512), "Ed25519 + Falcon, and no SPHINCS+ on an envelope");
        assert_eq!(verify_envelope(&signed, &a.public(), ENVELOPE_TIER).unwrap(), a.keypair().public.to_bytes());
        // An Ed25519-only signer's envelope is fine when only Ed25519 is required, and refused when Falcon is.
        let bare = a.keypair();
        let unsigned2 = vsf::VsfBuilder::new()
            .signed_only_eggs(ke, &reserve_eggs(envelope_mask(bare)))
            .add_section("relay", vec![])
            .build()
            .unwrap();
        let short = sign_envelope(unsigned2, bare).unwrap();
        assert!(verify_envelope(&short, &a.public(), scheme::MASK_BASE).is_ok());
        assert!(verify_envelope(&short, &a.public(), ENVELOPE_TIER).is_err());
    }

    /// Scheme 3 verifies with Falcon-512's verifier, a bundle may hold its key only where the caller allows it, and an egg of one lattice scheme never stands in for the other.
    #[cfg(feature = "client")]
    #[test]
    fn the_spirix_lattice_scheme_verifies_and_stays_out_of_the_chain() {
        let a = SigningBundle::derive(b"machine-fingerprint-A");
        let msg = b"a release's file hash";
        let eggs = a.eggs(msg, scheme::MASK_ALL);
        let public = a.public();
        // The verifier is one: a lattice signature over this message under this key is a valid scheme 3 egg once tagged so (the Spirix signer's are checked in its own crate).
        let lattice_key = public.pubkey(scheme::FALCON512).unwrap().to_vec();
        let lattice_sig = eggs.iter().find(|e| e.scheme == scheme::FALCON512).unwrap().sig.clone();
        assert!(verify_egg(scheme::FN_DSA_512_SPIRIX, &lattice_key, msg, &lattice_sig));
        assert!(!verify_egg(scheme::FN_DSA_512_SPIRIX, &lattice_key, b"another message", &lattice_sig));
        assert_eq!(sig_len(scheme::FN_DSA_512_SPIRIX), sig_len(scheme::FALCON512));

        let keys = |lattice: u8| alloc::vec![
            (scheme::ED25519, public.pubkey(scheme::ED25519).unwrap().to_vec()),
            (lattice, lattice_key.clone()),
            (scheme::SPHINCS_PLUS, public.pubkey(scheme::SPHINCS_PLUS).unwrap().to_vec()),
        ];
        // A bundle that names the scheme holds it and round-trips, thru the chain's doors too from the one identity flag day.
        assert!(KeyBundle::new(keys(scheme::FN_DSA_512_SPIRIX)).is_ok());
        let release = KeyBundle::new_within(keys(scheme::FN_DSA_512_SPIRIX), scheme::MASK_SPIRIX).unwrap();
        assert_eq!(release.mask(), scheme::MASK_SPIRIX);
        assert_eq!(KeyBundle::from_bytes(&release.to_bytes()).unwrap(), release);
        assert_eq!(KeyBundle::from_bytes_within(&release.to_bytes(), scheme::MASK_SPIRIX).unwrap(), release);
        assert!(KeyBundle::new_within(keys(scheme::FALCON512), scheme::MASK_SPIRIX).is_err(), "and holds nothing outside what it names");

        // Three eggs, the lattice one tagged scheme 3, satisfy the Spirix mask against that bundle; the same three tagged Falcon do not.
        let spirix: Vec<Egg> = eggs.iter().map(|e| Egg { scheme: if e.scheme == scheme::FALCON512 { scheme::FN_DSA_512_SPIRIX } else { e.scheme }, sig: e.sig.clone() }).collect();
        assert!(verify_eggs(&spirix, &release, msg, scheme::MASK_SPIRIX));
        assert!(!verify_eggs(&eggs, &release, msg, scheme::MASK_SPIRIX));
        assert!(!verify_eggs(&spirix, &public, msg, scheme::MASK_ALL));
        assert_eq!(reserve_eggs(scheme::MASK_SPIRIX).len(), 3);
    }

    /// The move every key makes at the one identity flag day: the same Ed25519 and SLH-DSA halves, a lattice key of its own under the Spirix signer, and no Falcon egg from that signer again.
    #[cfg(feature = "client")]
    #[test]
    fn an_epoch_signer_is_the_one_its_header_names() {
        let key = [0x61u8; 32];
        let (falcon, spirix) = (epoch_bundle_on(&key, false), epoch_bundle_on(&key, true));
        assert_eq!((falcon.lattice_scheme(), spirix.lattice_scheme()), (scheme::FALCON512, scheme::FN_DSA_512_SPIRIX));
        assert_eq!(epoch_bundle(&key).public(), if LATTICE_MOVE { spirix.public() } else { falcon.public() });
        for named in [&falcon, &spirix] {
            let signer = epoch_bundle_named(&key, &named.public()).expect("the key derives the bundle its header names");
            assert_eq!(signer.public(), named.public());
            assert!(verify_eggs(&signer.eggs(b"m", ENVELOPE_TIER), &named.public(), b"m", ENVELOPE_TIER));
        }
        assert!(epoch_bundle_named(&[0x62u8; 32], &falcon.public()).is_none(), "another key's header is one this key cannot reproduce");
    }

    #[cfg(feature = "sign")]
    #[test]
    fn a_developer_bundle_made_on_spirix_is_the_one_the_move_gives() {
        let moved = SigningBundle::developer(&[9u8; 32], "FGTW_TEST_DEVELOPER").on_spirix().unwrap();
        let made = SigningBundle::developer_moved(&[9u8; 32], "FGTW_TEST_DEVELOPER");
        assert_eq!(made.public(), moved.public());
        assert_eq!(made.to_sealable_bytes(), moved.to_sealable_bytes());
    }

    #[cfg(feature = "sign")]
    #[test]
    fn a_signer_moves_to_the_spirix_lattice_scheme_and_signs_falcon_no_more() {
        let falcon = SigningBundle::derive(b"machine-fingerprint-A");
        let spirix = falcon.on_spirix().expect("a derived bundle holds the seed of its successor");
        assert_eq!((falcon.lattice_scheme(), spirix.lattice_scheme()), (scheme::FALCON512, scheme::FN_DSA_512_SPIRIX));
        let (old, new) = (falcon.public(), spirix.public());
        assert_eq!((old.mask(), new.mask()), (scheme::MASK_ALL, scheme::MASK_SPIRIX));
        for kept in [scheme::ED25519, scheme::SPHINCS_PLUS] {
            assert_eq!(old.pubkey(kept), new.pubkey(kept));
        }
        assert_ne!(old.pubkey(scheme::FALCON512), new.pubkey(scheme::FN_DSA_512_SPIRIX), "another domain, another key: no key is signed with by both signers");

        // Whatever lattice name a caller asks under, the one lattice egg is the Spirix one, in scheme order, and it meets a lattice requirement by family.
        let msg = b"the move";
        for asked in [scheme::MASK_ALL, scheme::MASK_SPIRIX, scheme::MASK_KNOWN] {
            let eggs = spirix.eggs(msg, asked);
            assert_eq!(eggs.iter().map(|e| e.scheme).collect::<Vec<_>>(), [scheme::ED25519, scheme::SPHINCS_PLUS, scheme::FN_DSA_512_SPIRIX]);
            assert!(verify_eggs(&eggs, &new, msg, scheme::MASK_ALL));
            assert!(!verify_eggs(&eggs, &old, msg, scheme::MASK_ALL), "the bundle of before the move does not take them");
        }
        assert_eq!(egg_mask(&spirix.eggs(msg, scheme::MASK_BASE)), scheme::MASK_BASE);
        assert!(!verify_eggs(&falcon.eggs(msg, scheme::MASK_ALL), &new, msg, scheme::MASK_ALL), "nor does the new bundle take a Falcon egg");

        // The move is a function of the key: made twice it is one bundle and one egg.
        let again = SigningBundle::derive(b"machine-fingerprint-A").on_spirix().unwrap();
        assert_eq!(again.public(), new);
        assert_eq!(again.eggs(msg, scheme::MASK_ALL), spirix.eggs(msg, scheme::MASK_ALL));
        assert_eq!(spirix.on_spirix().unwrap().public(), new, "a signer that moved stays where it is");

        // An envelope carries Ed25519 and the Spirix egg.
        let signed = signed_frame(vsf::VsfSection::new("probe"), &spirix, 7).unwrap();
        assert_eq!(verify_envelope(&signed, &new, ENVELOPE_TIER).unwrap(), spirix.keypair().public.to_bytes());
        assert!(verify_envelope(&signed, &old, ENVELOPE_TIER).is_err());

        // Sealed, it comes back on the scheme it left on; the seal of before the flag day comes back on Falcon and cannot move, since it holds no seed for the new key.
        let back = SigningBundle::from_sealable_bytes(&spirix.to_sealable_bytes()).unwrap();
        assert_eq!((back.lattice_scheme(), back.public()), (scheme::FN_DSA_512_SPIRIX, new.clone()));
        assert_eq!(back.eggs(msg, scheme::MASK_ALL), spirix.eggs(msg, scheme::MASK_ALL));
        let before = SigningBundle::from_sealable_bytes(&falcon.to_sealable_bytes()).unwrap();
        assert_eq!((before.lattice_scheme(), before.public()), (scheme::FALCON512, old.clone()));
        assert!(before.on_spirix().is_none());

        // One lattice key to a bundle.
        let both = alloc::vec![
            (scheme::ED25519, new.pubkey(scheme::ED25519).unwrap().to_vec()),
            (scheme::FALCON512, old.pubkey(scheme::FALCON512).unwrap().to_vec()),
            (scheme::FN_DSA_512_SPIRIX, new.pubkey(scheme::FN_DSA_512_SPIRIX).unwrap().to_vec()),
        ];
        assert!(KeyBundle::new(both).is_err());
    }

    #[cfg(feature = "client")]
    #[test]
    fn derived_bundle_signs_with_all_three_and_is_deterministic() {
        let a = SigningBundle::derive(b"machine-fingerprint-A");
        let again = SigningBundle::derive(b"machine-fingerprint-A");
        let other = SigningBundle::derive(b"machine-fingerprint-B");
        assert_eq!(a.public(), again.public(), "same hardware, same keys — for every scheme");
        assert_ne!(a.public(), other.public());
        assert_eq!(a.public().mask(), scheme::MASK_ALL);

        let msg = b"fleet op signing bytes";
        let eggs = a.eggs(msg, scheme::MASK_ALL);
        assert_eq!(egg_mask(&eggs), scheme::MASK_ALL);
        // Filtered to what the chain knows: an undeclared device signs with Ed25519 alone.
        assert_eq!(egg_mask(&a.eggs(msg, scheme::MASK_BASE)), scheme::MASK_BASE);
        let pubs = a.public();
        for e in &eggs {
            assert!(verify_egg(e.scheme, pubs.pubkey(e.scheme).unwrap(), msg, &e.sig), "scheme {} verifies", e.scheme);
            assert!(!verify_egg(e.scheme, pubs.pubkey(e.scheme).unwrap(), b"tampered", &e.sig), "scheme {} rejects a tampered message", e.scheme);
            assert!(!verify_egg(e.scheme, other.public().pubkey(e.scheme).unwrap(), msg, &e.sig), "scheme {} rejects the wrong key", e.scheme);
        }
        // Deterministic: re-signing the same message yields byte-identical eggs.
        assert_eq!(a.eggs(msg, scheme::MASK_ALL), eggs);
    }
}

/// Known-answer test for the deterministic PQ keygen and signing (security audit FGTW-09).
/// Every device's Falcon and SLH-DSA keys, and every re-signed egg, are a function of the RNG fed to keygen and sign.
/// The hashes below were recorded from the `rand::StdRng` build before the switch to `rand_chacha::ChaCha12Rng`; any RNG change that alters them would re-key every device in the field.
#[cfg(all(test, feature = "sign"))]
mod keygen_kat {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    #[test]
    fn derived_keys_and_eggs_match_the_recorded_answers() {
        let dev = SigningBundle::derive(&[0x5a; 32]);
        let public = hex(blake3::hash(&dev.public().to_bytes()).as_bytes());
        let eggs = hex(blake3::hash(&eggs_to_bytes(&dev.eggs(b"FGTW-09 known answer", scheme::MASK_ALL))).as_bytes());
        // The epoch bundle of each side of the move's switch, named outright: the first is every fan-out header written before the flag day, the second (recorded 2026-12-22) every one after.
        let epoch = hex(blake3::hash(&epoch_bundle_on(&[0xa5; 32], false).public().to_bytes()).as_bytes());
        let moved = epoch_bundle_on(&[0xa5; 32], true);
        let epoch_moved = hex(blake3::hash(&moved.public().to_bytes()).as_bytes());
        let eggs_moved = hex(blake3::hash(&eggs_to_bytes(&moved.eggs(b"FGTW-09 known answer", scheme::MASK_SPIRIX))).as_bytes());
        assert_eq!(public, "aac436f660830fad323dce0c4c1d91c14ecd34ca8ff7209f640b8e5508503b9f");
        assert_eq!(eggs, "ce0f4d84604358c3da0172351b44c50ae1a1ea770c9e0eff39a258912c678247");
        assert_eq!(epoch, "c37ad6f7d3860a4afa334fd8f163f0e8751e16171636f2fdf6b24cf37d04e130");
        assert_eq!(epoch_moved, "0b4cecf9f630376d29965b5f6b8bd305957558e94e60d20cc81cf3ffe983fd89");
        assert_eq!(eggs_moved, "997d3b1f6b2a2110cddddff8463144ee29c057142f33d703919c2946e4ca0564");
    }

    /// Each scheme's egg on its own, and the release and developer bundles, recorded from the build before the stack budget change (2026-11-14: `SigningKeyStandard` held by value in one frame).
    /// The degree-512 key and generator types and the boxed scratch must sign every byte the same.
    #[test]
    fn each_egg_and_every_constructor_match_the_recorded_answers() {
        const MSG: &[u8] = b"FGTW-09 known answer";
        const FALCON: scheme::Mask = (1 << scheme::ED25519) | (1 << scheme::FALCON512);
        const SPHINCS: scheme::Mask = (1 << scheme::ED25519) | (1 << scheme::SPHINCS_PLUS);
        let answers = |b: &SigningBundle| -> [String; 4] {
            let eggs = |mask| hex(blake3::hash(&eggs_to_bytes(&b.eggs(MSG, mask))).as_bytes());
            [hex(blake3::hash(&b.public().to_bytes()).as_bytes()), eggs(FALCON), eggs(SPHINCS), eggs(scheme::MASK_ALL)]
        };
        assert_eq!(
            answers(&SigningBundle::derive(&[0x5a; 32])),
            [
                "aac436f660830fad323dce0c4c1d91c14ecd34ca8ff7209f640b8e5508503b9f",
                "0de75e15a8b94fa5328cd124ec13ce322c520ddd77026336ba614151ddca8753",
                "7bf58acdf3a989eeeeb6aed8698cd7188c4cf01f376c677cd72e3709bd0e1707",
                "ce0f4d84604358c3da0172351b44c50ae1a1ea770c9e0eff39a258912c678247",
            ]
        );
        assert_eq!(
            answers(&SigningBundle::release(&[0x11; 32])),
            [
                "a59066f5a063452dfb78ce31c2122d950426637e4b36e76061b6facd3e058e07",
                "e9d054c02aec0fbfbbc779e9678f7b544f025ec2788c8731c2f4ea6ff41e3288",
                "5bf8ccec33ae8c1288cd213e89a1050625973e2e110e6456862f9c898689996e",
                "99e967327c322a420e6d593d2d814076b40bb8d7776e057128640c66883cad83",
            ]
        );
        assert_eq!(
            answers(&SigningBundle::developer(&[0x22; 32], "FERROS_DEVELOPER_KAT")),
            [
                "94b5d80afa6ed2446b6483027b94fc8c1c9fab887593c0bd826f68e326ac301d",
                "9b8ef100c75bbec54e7fdb71023f13c022493bd0a36d04b358a02d7f21b29a56",
                "dea7dce1487604fba2095cbb7317e3d93050a17840bf83837057b467e3fde4e0",
                "e739039c2a518e8fe96faed30e75b75d09fb56d2bf7733a3bfa59db5fcfd14e6",
            ]
        );
        assert_eq!(
            answers(&epoch_bundle_on(&[0xa5; 32], false)),
            [
                "c37ad6f7d3860a4afa334fd8f163f0e8751e16171636f2fdf6b24cf37d04e130",
                "8912c15ef75b1402cd4cb185d5d75c9ac65a20d1d5a388e392ca76c47a95b108",
                "a75e4bbbfadaae379c509f8f004cb6b7884602d98e72e9038833ff8568eeba10",
                "d1b77cfbeb8ec23b95ec9ba3804d561dbaa03caa4ded492d14c272256e494632",
            ]
        );
        // The same bundle moved to the Spirix lattice scheme, recorded 2026-12-22 from a debug and a release build that agreed: a lattice request under either name gives its one Spirix egg, and the SLH-DSA egg is the one of before.
        assert_eq!(
            answers(&epoch_bundle_on(&[0xa5; 32], true)),
            [
                "0b4cecf9f630376d29965b5f6b8bd305957558e94e60d20cc81cf3ffe983fd89",
                "80f953d08771b204bb670f0041cdbf473507485f9dc916a8f5938811bbcce6ee",
                "a75e4bbbfadaae379c509f8f004cb6b7884602d98e72e9038833ff8568eeba10",
                "997d3b1f6b2a2110cddddff8463144ee29c057142f33d703919c2946e4ca0564",
            ]
        );
    }
}

/// Every signing and verifying path on a 256 KiB thread (2026-11-14).
/// Signing overflowed one on ferros: `eggs` held a 116 KiB decoded Falcon key by value, moved once out of its `Option`, about 370 KiB with fn-dsa's own decode frame.
/// Measured after the fix on x86_64 (peak depth, debug / release): Falcon egg 119 / 119 KiB, SPHINCS+ egg 156 / 57 KiB, keygen 51 / 5 KiB, verify 74 / 17 KiB.
/// A thread that overflows aborts the whole test run, which is the point: the budget can't creep back quietly.
#[cfg(all(test, feature = "sign", feature = "std"))]
mod stack_budget {
    use super::*;

    const STACK: usize = 256 << 10;

    fn on_small_stack(name: &str, f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new().name(name.into()).stack_size(STACK).spawn(f).unwrap().join().unwrap();
    }

    /// Sign with exactly `mask` and check every egg, the strict list rule and the envelope rule, all inside the small thread.
    fn sign_and_verify(make: fn() -> SigningBundle, mask: scheme::Mask) {
        let b = make();
        let pubs = b.public();
        for msg in [&b""[..], b"stack budget", &[0x77u8; 1 << 12][..]] {
            let eggs = b.eggs(msg, mask);
            assert_eq!(egg_mask(&eggs), mask);
            for e in &eggs {
                assert!(verify_egg(e.scheme, pubs.pubkey(e.scheme).unwrap(), msg, &e.sig), "scheme {} verifies", e.scheme);
            }
            assert!(verify_eggs(&eggs, &pubs, msg, mask));
            assert!(verify_eggs_declared(&eggs, &pubs, msg, mask));
        }
    }

    const MASKS: [scheme::Mask; 4] = [
        scheme::MASK_BASE,
        (1 << scheme::ED25519) | (1 << scheme::FALCON512),
        (1 << scheme::ED25519) | (1 << scheme::SPHINCS_PLUS),
        scheme::MASK_ALL,
    ];

    #[test]
    fn every_egg_signs_and_verifies_on_a_256_kib_thread() {
        for mask in MASKS {
            on_small_stack("derive", move || sign_and_verify(|| SigningBundle::derive(b"small stack"), mask));
        }
    }

    #[test]
    fn every_constructor_keygens_and_signs_on_a_256_kib_thread() {
        // Each side of the move's switch is named outright, so the budget holds for both whichever way the switch stands.
        let makes: [(fn() -> SigningBundle, scheme::Mask); 6] = [
            (|| SigningBundle::release(&[0x11; 32]), scheme::MASK_ALL),
            (|| SigningBundle::developer(&[0x22; 32], "FERROS_DEVELOPER_KAT"), scheme::MASK_ALL),
            (|| epoch_bundle_on(&[0xa5; 32], false), scheme::MASK_ALL),
            (|| epoch_bundle_on(&[0xa5; 32], true), scheme::MASK_SPIRIX),
            (|| SigningBundle::derive(b"small stack").on_spirix().unwrap(), scheme::MASK_SPIRIX),
            (|| SigningBundle::developer_moved(&[0x22; 32], "FERROS_DEVELOPER_KAT"), scheme::MASK_SPIRIX),
        ];
        for (make, mask) in makes {
            on_small_stack("constructor", move || sign_and_verify(make, mask));
        }
    }

    /// The envelope path: reserve, sign thru vsf, verify against the declared bundle.
    #[cfg(feature = "client")]
    #[test]
    fn an_envelope_signs_and_verifies_on_a_256_kib_thread() {
        on_small_stack("envelope", || {
            let a = SigningBundle::derive(b"small stack envelope");
            let ke = vsf::VsfType::ke(a.keypair().public.to_bytes().to_vec());
            let unsigned = vsf::VsfBuilder::new()
                .creation_time_oscillations(vsf::eagle_time_oscillations())
                .signed_only_eggs(ke, &reserve_eggs(envelope_mask(&a)))
                .add_section("relay", vec![("payload".to_string(), vsf::VsfType::v(b'r', vec![1, 2, 3]))])
                .build()
                .unwrap();
            let signed = sign_envelope(unsigned, &a).unwrap();
            assert_eq!(verify_envelope(&signed, &a.public(), ENVELOPE_TIER).unwrap(), a.keypair().public.to_bytes());
        });
    }
}

#[cfg(all(test, feature = "client"))]
mod declared_rule {
    use super::*;
    use crate::fleet::scheme;

    /// A device with a bundle the chain has not seen signs with everything it holds; the verifier checks what it can, ignores what it cannot, and the floor still binds.
    #[test]
    fn undeclared_eggs_are_noise_not_forgery() {
        let dev = SigningBundle::derive(b"fresh-phone");
        let msg = b"hello";
        let eggs = dev.eggs(msg, scheme::MASK_ALL);
        let chain_knows = KeyBundle::ed25519_only(&dev.keypair().public.to_bytes());
        assert!(!verify_eggs(&eggs, &chain_knows, msg, scheme::MASK_BASE), "the strict rule fails closed on the Falcon egg");
        assert!(verify_eggs_declared(&eggs, &chain_knows, msg, scheme::MASK_BASE), "the envelope rule verifies the anchor and skips the rest");
        assert!(!verify_eggs_declared(&eggs, &chain_knows, msg, scheme::MASK_ALL), "but an undeclared egg never counts toward the floor");
        // A verifiable egg that is WRONG is still fatal.
        let mut bad = eggs.clone();
        bad[0].sig[3] ^= 1;
        assert!(!verify_eggs_declared(&bad, &chain_knows, msg, scheme::MASK_BASE));
        // Once declared, the full bundle verifies everything and the full floor is met.
        assert!(verify_eggs_declared(&eggs, &dev.public(), msg, scheme::MASK_ALL));
        assert!(!verify_eggs_declared(&[], &chain_knows, msg, scheme::MASK_BASE), "nothing verified is not coverage");
    }
}
