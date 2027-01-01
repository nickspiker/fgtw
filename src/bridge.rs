//! THE BRIDGE (BRIDGE.md): one device of a fleet working another, the operator's attest the consent for every request.
//! The owner, 2026-12-07: "the bridge is a FGTW thing ... ferros needs to be able to control another ferros device without Photon installed"; "each request will be a 256 bit command that either exists or does not"; "No ad-hoc, I like nice organized lists that have a single source."
//!
//! Three things live here, all pure logic (no socket, no clock, no thread):
//! - **The list** ([`VERBS`]): every verb the fleet's bridge knows, each a line whose identity is the hash of the line.
//! - **The session** ([`hello`], [`welcome`], [`Opening::finish`]): two messages after which both ends hold the same keys, the operator having proved its device AND the fleet's current epoch (so someone is attested on it now and the fleet has not locked it out), the host having proved its device. Taken from the handshake RustDesk has run on since 2026-08 (rustdesk src/fgtw_auth.rs).
//! - **The request** ([`Operator::ask`], [`Host::take`]): 256 bits that name one row of the host's table at one count of one session, or name nothing.
//!
//! The embedding brings the carrier, the chain and fan-out header it holds, and the host's table.

use crate::fleet::MembershipBlob;
use crate::pq::{self, FleetSigner, KeyBundle};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use vsf::file_format::VsfHeader;
use vsf::VsfType;

// ── The list ──

/// What a verb takes with its request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    Nothing,
    /// One argument, carried sealed beside the request and named in it.
    Blob,
}

/// What a verb answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answers {
    Nothing,
    /// 256 bits of the verb's own (a hash, a count, a state).
    Value,
    /// A blob, carried sealed and named by the answer's value.
    Blob,
}

/// One verb: a line of a list. Its identity ([`Verb::id`]) is the hash of the line, so a verb renamed, or given another argument or answer, is another verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verb {
    /// Whose list the verb is in: [`DOMAIN`] for the fleet's own, an app's name for an app's.
    pub domain: &'static str,
    pub name: &'static str,
    pub takes: Takes,
    pub answers: Answers,
    /// Whether a host offers it before anyone has touched its switches (BRIDGE.md law 2: the shell and the landing default off).
    pub default_on: bool,
}

/// The fleet's own list's domain.
pub const DOMAIN: &str = "fgtw";

impl Verb {
    const fn fleet(name: &'static str, takes: Takes, answers: Answers, default_on: bool) -> Self {
        Self { domain: DOMAIN, name, takes, answers, default_on }
    }

    /// The verb's identity: 256 bits, the same on every device for as long as the line reads the same.
    pub fn id(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("fgtw bridge verb v0");
        // Each word goes in as its VSF text value, which carries its own length, so no separator is needed and no two lines can hash alike.
        h.update(&VsfType::x(String::from(self.domain)).flatten());
        h.update(&VsfType::x(String::from(self.name)).flatten());
        h.update(&[self.takes as u8, self.answers as u8]);
        *h.finalize().as_bytes()
    }
}

/// THE LIST: every verb of the fleet's bridge (BRIDGE.md section 3). A verb exists because it is a line here (or of an app's own list under its own domain); nothing is asked for by any other name.
pub const VERBS: [Verb; 14] = [
    // The identities the host offers this operator: what a menu is drawn from.
    Verb::fleet("offers", Takes::Nothing, Answers::Blob, true),
    // The device's own log.
    Verb::fleet("log", Takes::Nothing, Answers::Blob, true),
    Verb::fleet("restart", Takes::Nothing, Answers::Nothing, true),
    // A release, signed by the release key and checked by the host as any update is.
    Verb::fleet("update", Takes::Blob, Answers::Nothing, true),
    // A kist's capsule, checked by the host's stower as any capsule is.
    Verb::fleet("stow", Takes::Blob, Answers::Nothing, true),
    // The shell, the one place exploration goes: off until the host's own switch says otherwise.
    Verb::fleet("shell.run", Takes::Blob, Answers::Blob, false),
    Verb::fleet("shell.signal", Takes::Blob, Answers::Nothing, false),
    Verb::fleet("shell.reset", Takes::Nothing, Answers::Nothing, false),
    // A file with its name, into the directory the host's shell stands in; the answer is the hash of what landed.
    Verb::fleet("land", Takes::Blob, Answers::Value, false),
    // Where a sibling of this fleet can be reached: asked of the attest holder on this computer (Photon on a desktop), answered from what it holds — the sibling's signed address set and the path it has proven now ([`where_ask`], [`where_answer`]). On: it reads nothing a same-user process could not watch Photon do (Nick, 2026-12-14).
    Verb::fleet("where", Takes::Blob, Answers::Blob, true),
    // What a device can say of itself with nobody at it (owner, 2026-12-27: "I'd put the verbs in fgtw"; ferros answered them first, under a domain of its own).
    // The device's console: what it has printed since it started.
    Verb::fleet("console", Takes::Nothing, Answers::Blob, true),
    // What the device's screen shows now, as one VSF picture.
    Verb::fleet("screen", Takes::Nothing, Answers::Blob, true),
    // The device's facts: what it runs, how long it has been up, its battery, its links.
    Verb::fleet("facts", Takes::Nothing, Answers::Blob, true),
    // The device's entropy sources, and the measured worth of each (ferros docs/KOHI.md).
    Verb::fleet("sources", Takes::Nothing, Answers::Blob, true),
];

/// A verb of the fleet's list by its name (for the operator's side, which knows what it wants to ask).
pub fn verb(name: &str) -> Option<&'static Verb> {
    VERBS.iter().find(|v| v.name == name)
}

// ── The session ──

/// The four documents of a session, each named by its one section. Public so a carrier tells them apart with these and never repeats the strings.
pub const HELLO: &str = "bridge_hello";
pub const WELCOME: &str = "bridge_welcome";
pub const ASK: &str = "bridge_ask";
pub const ANSWER: &str = "bridge_answer";

/// Which of the bridge's documents a piece of the wire is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Hello,
    Welcome,
    Ask,
    Answer,
}

/// Which of the bridge's four documents `bytes` is, by its section's name; `None` for anything else. It reads the name only: the document is checked by whichever of `welcome`, `finish`, `take` or `answered` it is handed to.
pub fn kind(bytes: &[u8]) -> Option<Kind> {
    let (header, end) = VsfHeader::decode(bytes).ok()?;
    let s = header.primary_section(bytes, end).ok()?;
    [(HELLO, Kind::Hello), (WELCOME, Kind::Welcome), (ASK, Kind::Ask), (ANSWER, Kind::Answer)].into_iter().find(|(n, _)| s.name == *n).map(|(_, k)| k)
}

/// Why a session did not open, or a document was not one of the bridge's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not a well-formed document of the expected kind.
    BadDocument,
    /// The chain handed in does not fold.
    Chain,
    /// The hello names a fleet this host is not a current member of. A host only ever answers its own fleet.
    ForeignFleet,
    /// The other end is not a current member of the fleet.
    NotMember,
    /// The other end is a member the chain has locked, or an operator that could not prove the current epoch (it holds no wrap under the fleet key: locked out, departed, or nobody attested on it).
    LockedOut,
    BadSignature,
}

/// The bytes the operator signs: the fleet, both device keys and the operator's fresh session key. A hello captured in flight is useless at another host, in another fleet, and to anyone without the session key's secret half.
fn hello_digest(handle_proof: &[u8; 32], operator: &[u8; 32], host: &[u8; 32], operator_x: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw bridge hello v0");
    h.update(handle_proof);
    h.update(operator);
    h.update(host);
    h.update(operator_x);
    *h.finalize().as_bytes()
}

/// The bytes the host signs: the hello it answers and its own fresh session key.
fn welcome_digest(hello: &[u8; 32], host_x: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw bridge welcome v0");
    h.update(hello);
    h.update(host_x);
    *h.finalize().as_bytes()
}

/// A session's three keys, from the two fresh keys' shared secret bound to both digests.
#[derive(Clone)]
struct Keys {
    ask: [u8; 32],
    answer: [u8; 32],
    blob: [u8; 32],
}

/// A session's keys are gone when the session is (BRIDGE.md law 6): overwritten, not merely freed, so a dropped session leaves nothing to ask with.
impl Drop for Keys {
    fn drop(&mut self) {
        for key in [&mut self.ask, &mut self.answer, &mut self.blob] {
            // SAFETY: `key` is a live, exclusively borrowed 32-byte array; the volatile write keeps the overwrite from being optimised away as a dead store.
            unsafe { core::ptr::write_volatile(key, [0u8; 32]) };
        }
    }
}

impl Keys {
    fn derive(shared: &[u8; 32], hello: &[u8; 32], welcome: &[u8; 32]) -> Self {
        let key = |context: &str| {
            let mut h = blake3::Hasher::new_derive_key(context);
            h.update(shared);
            h.update(hello);
            h.update(welcome);
            *h.finalize().as_bytes()
        };
        Self { ask: key("fgtw bridge ask key v0"), answer: key("fgtw bridge answer key v0"), blob: key("fgtw bridge blob key v0") }
    }
}

fn doc(name: &str, fields: Vec<(String, VsfType)>) -> Result<Vec<u8>, Refusal> {
    vsf::VsfBuilder::new().creation_time_oscillations(crate::now_oscillations()).provenance_only().add_section(name, fields).build().map_err(|_| Refusal::BadDocument)
}

fn section(bytes: &[u8], name: &str) -> Result<vsf::VsfSection, Refusal> {
    let (header, end) = VsfHeader::decode(bytes).map_err(|_| Refusal::BadDocument)?;
    let s = header.primary_section(bytes, end).map_err(|_| Refusal::BadDocument)?;
    if s.name == name {
        Ok(s)
    } else {
        Err(Refusal::BadDocument)
    }
}

/// A 32-byte field, whichever of the 32-byte types the document gave it.
fn field32(s: &vsf::VsfSection, name: &str) -> Result<[u8; 32], Refusal> {
    s.get_field(name)
        .and_then(|f| f.values.first())
        .and_then(|v| match v {
            VsfType::hP(b) | VsfType::hb(b) | VsfType::ke(b) | VsfType::kx(b) if b.len() == 32 => b.as_slice().try_into().ok(),
            _ => None,
        })
        .ok_or(Refusal::BadDocument)
}

fn field_eggs(s: &vsf::VsfSection, name: &str) -> Result<Vec<crate::fleet::Egg>, Refusal> {
    match s.get_field(name).and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => pq::eggs_from_bytes(b).map_err(|_| Refusal::BadDocument),
        _ => Err(Refusal::BadDocument),
    }
}

/// A current, unlocked member's recorded bundle, or why it is neither.
fn member_bundle(chain: &MembershipBlob, members: &[[u8; 32]], device: &[u8; 32]) -> Result<KeyBundle, Refusal> {
    if !members.contains(device) {
        return Err(Refusal::NotMember);
    }
    if chain.locked_out().map_err(|_| Refusal::Chain)?.contains(device) {
        return Err(Refusal::LockedOut);
    }
    Ok(chain.declared_bundle(device).unwrap_or_else(|| KeyBundle::ed25519_only(device)))
}

/// The operator's half of an opening session: its fresh secret and what it signed, held until the host's welcome.
pub struct Opening {
    secret: x25519_dalek::StaticSecret,
    digest: [u8; 32],
    host: [u8; 32],
}

/// THE OPERATOR SPEAKS FIRST: a hello for `host`, a current member of the fleet `chain` folds.
/// `signer` is this device; `fleet_key` is the fleet's current key, which only a device someone is attested on, and the fleet has not locked out, holds. With no fleet key there is no hello to make: that is the rule, not a missing feature.
pub fn hello(signer: &impl FleetSigner, fleet_key: &[u8; 32], chain: &MembershipBlob, host: &[u8; 32]) -> Result<(Opening, Vec<u8>), Refusal> {
    hello_with(signer, fleet_key, chain, host, None)
}

/// [`hello`] CARRYING what the host needs to check it: the chain, and the fan-out document as its rotating member signed it.
/// For a host that holds neither and can fetch neither (a ferros device nobody is attested on keeps both sealed and serves only the session; ferros FLEET-SESSION.md). The host reads them with [`carried`], holds them to whatever it kept from its last attest (its anchor), and checks the fan-out against the chain with [`verified_fanout`] before using its bundle.
pub fn hello_carrying(signer: &impl FleetSigner, fleet_key: &[u8; 32], chain: &MembershipBlob, host: &[u8; 32], fanout_doc: &[u8]) -> Result<(Opening, Vec<u8>), Refusal> {
    hello_with(signer, fleet_key, chain, host, Some(fanout_doc))
}

/// What a hello carried for a host that holds nothing: the chain, and the fan-out document. Neither is trusted for being carried: the chain is the host's fleet's only if its genesis is the one the host kept, and the fan-out only once [`verified_fanout`] has passed.
pub struct Carried {
    pub chain: MembershipBlob,
    pub fanout_doc: Vec<u8>,
}

/// The chain and fan-out a hello carries, or `None` for one that carries none (its host has its own).
pub fn carried(hello: &[u8]) -> Result<Option<Carried>, Refusal> {
    let s = section(hello, HELLO)?;
    let bytes_of = |name: &str| match s.get_field(name).and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => Some(b.clone()),
        _ => None,
    };
    match (bytes_of("chain"), bytes_of("fan")) {
        (None, None) => Ok(None),
        (Some(chain), Some(fanout_doc)) => Ok(Some(Carried { chain: MembershipBlob::from_vsf_bytes(&chain).map_err(|_| Refusal::Chain)?, fanout_doc })),
        // One without the other is not a hello this crate makes.
        _ => Err(Refusal::BadDocument),
    }
}

/// A fan-out document checked against `chain`: its envelope signed by its own rotator, and that rotator a current member. Its `epoch_pub` is then what [`welcome`] takes, and its `revision` is the embedding's to hold to the newest it has seen.
pub fn verified_fanout(chain: &MembershipBlob, fanout_doc: &[u8]) -> Result<crate::fanout::Fanout, Refusal> {
    let members = chain.fold().map_err(|_| Refusal::Chain)?;
    crate::client::verify_fanout_doc(fanout_doc, &members).map_err(|_| Refusal::BadSignature)
}

fn hello_with(signer: &impl FleetSigner, fleet_key: &[u8; 32], chain: &MembershipBlob, host: &[u8; 32], fanout_doc: Option<&[u8]>) -> Result<(Opening, Vec<u8>), Refusal> {
    let (half, public) = Half::new();
    let bytes = hello_signed(signer, fleet_key, chain, host, &public, fanout_doc)?;
    Ok((half.opening(&bytes, host)?, bytes))
}

/// The same hello without the chain and the fan-out it carries: for a host that holds its own (every device somebody is attested on), where carrying them is a third of a megabyte sent for nothing.
/// The signatures are over the digest, which names neither, so the one [`Opening`] finishes with a welcome to either form.
pub fn hello_uncarried(hello: &[u8]) -> Result<Vec<u8>, Refusal> {
    let s = section(hello, HELLO)?;
    let fields = s.fields.iter().filter(|f| f.name != "chain" && f.name != "fan").filter_map(|f| f.values.first().map(|v| (f.name.clone(), v.clone()))).collect();
    doc(HELLO, fields)
}

/// The one place a hello is made: `operator_x` is the session's fresh X25519 public half, whoever holds its secret.
fn hello_signed(signer: &impl FleetSigner, fleet_key: &[u8; 32], chain: &MembershipBlob, host: &[u8; 32], operator_x: &[u8; 32], fanout_doc: Option<&[u8]>) -> Result<Vec<u8>, Refusal> {
    let handle_proof = chain.genesis_handle_proof().ok_or(Refusal::Chain)?;
    let me = signer.keypair().public.to_bytes();
    let digest = hello_digest(&handle_proof, &me, host, operator_x);
    let device_eggs = signer.eggs(&digest, chain.declared_mask(&me));
    // The proof is checked against the epoch bundle the published fan-out names, so it is signed with that one (a header written before the lattice move names the Falcon bundle until the fan-out is next written); with no fan-out carried, the bundle a new header would name.
    let named = fanout_doc.and_then(|fan| verified_fanout(chain, fan).ok()).and_then(|f| pq::epoch_bundle_named(fleet_key, &f.epoch_pub));
    let epoch_eggs = named.unwrap_or_else(|| pq::epoch_bundle(fleet_key)).eggs(&digest, pq::ENVELOPE_TIER);
    let mut fields = vec![
        ("hp".to_string(), VsfType::hP(handle_proof.to_vec())),
        ("dk".to_string(), VsfType::ke(me.to_vec())),
        ("xk".to_string(), VsfType::kx(operator_x.to_vec())),
        ("eggs".to_string(), VsfType::ge(pq::eggs_to_bytes(&device_eggs))),
        ("ee".to_string(), VsfType::ge(pq::eggs_to_bytes(&epoch_eggs))),
    ];
    if let Some(fan) = fanout_doc {
        fields.push(("chain".to_string(), VsfType::ge(chain.to_vsf_bytes().map_err(|_| Refusal::Chain)?)));
        fields.push(("fan".to_string(), VsfType::ge(fan.to_vec())));
    }
    doc(HELLO, fields)
}

// ── A hello signed for another process (the bridge riding an attest held elsewhere on the same computer) ──

/// The request a session's holder makes of the attest's holder: sign a hello for this host over this fresh key.
pub const SIGN: &str = "bridge_sign";
/// The attest's holder's answer when it signs nothing; when it signs, the answer is the hello itself.
pub const UNSIGNED: &str = "bridge_unsigned";

/// Why no hello was signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Unsigned {
    /// Nobody is attested on this device.
    NobodyAttested = 0,
    /// The person has not turned the bridge on here.
    BridgeOff = 1,
    /// Attested and on, and the hello could not be made (not a member, locked out, no fleet key, no chain).
    Refused = 2,
}

/// The session's fresh X25519 secret, in the hands of the process that will hold the session and nothing else.
/// That process never holds a handle, a seed, the fleet key or a device key: it asks the attest's holder to sign over this half's public key ([`sign_request`]), and builds its [`Opening`] from the hello that comes back.
pub struct Half {
    secret: x25519_dalek::StaticSecret,
}

impl Half {
    /// A fresh half and its public key.
    pub fn new() -> (Self, [u8; 32]) {
        let secret = x25519_dalek::StaticSecret::from(crate::random32());
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        (Self { secret }, public)
    }

    /// The opening for a hello signed over this half, for `host`.
    /// Refused unless the hello is for this half's own public key: a hello over any other key opens a session this process cannot hold.
    pub fn opening(self, hello: &[u8], host: &[u8; 32]) -> Result<Opening, Refusal> {
        let s = section(hello, HELLO)?;
        let (handle_proof, operator, operator_x) = (field32(&s, "hp")?, field32(&s, "dk")?, field32(&s, "xk")?);
        if operator_x != x25519_dalek::PublicKey::from(&self.secret).to_bytes() {
            return Err(Refusal::BadSignature);
        }
        let digest = hello_digest(&handle_proof, &operator, host, &operator_x);
        Ok(Opening { secret: self.secret, digest, host: *host })
    }
}

/// THE SESSION'S HOLDER ASKS: a hello for `host` over the public key of its [`Half`].
pub fn sign_request(host: &[u8; 32], operator_x: &[u8; 32]) -> Result<Vec<u8>, Refusal> {
    doc(SIGN, vec![("host".to_string(), VsfType::ke(host.to_vec())), ("xk".to_string(), VsfType::kx(operator_x.to_vec()))])
}

/// THE ATTEST'S HOLDER READS the request: the host named and the key to sign over.
pub fn sign_asked(request: &[u8]) -> Result<([u8; 32], [u8; 32]), Refusal> {
    let s = section(request, SIGN)?;
    Ok((field32(&s, "host")?, field32(&s, "xk")?))
}

/// THE ATTEST'S HOLDER SIGNS: a hello for `host` over a key whose secret another process holds, carrying the chain and the fan-out document so that process and the host need fetch nothing.
/// The same hello [`hello_carrying`] makes; only where the session's secret lives differs.
pub fn hello_for(signer: &impl FleetSigner, fleet_key: &[u8; 32], chain: &MembershipBlob, host: &[u8; 32], operator_x: &[u8; 32], fanout_doc: &[u8]) -> Result<Vec<u8>, Refusal> {
    hello_signed(signer, fleet_key, chain, host, operator_x, Some(fanout_doc))
}

/// THE ATTEST'S HOLDER SIGNS NOTHING, and says why.
pub fn unsigned(why: Unsigned) -> Result<Vec<u8>, Refusal> {
    doc(UNSIGNED, vec![("why".to_string(), VsfType::u3(why as u8))])
}

/// Why no hello came back, when the answer is an [`UNSIGNED`] document; `None` when it is anything else.
pub fn unsigned_why(answer: &[u8]) -> Option<Unsigned> {
    let s = section(answer, UNSIGNED).ok()?;
    match s.get_field("why").and_then(|f| f.values.first()) {
        Some(VsfType::u3(0)) => Some(Unsigned::NobodyAttested),
        Some(VsfType::u3(1)) => Some(Unsigned::BridgeOff),
        Some(VsfType::u3(2)) => Some(Unsigned::Refused),
        _ => None,
    }
}

/// WHERE THE ATTEST'S HOLDER LISTENS for a data directory, inside the runtime directory it keeps its process-lifetime files in: the first 8 bytes of BLAKE3 of the data directory's path, in hex, and `.sock`.
/// The one rule for the name: the holder binds here, and a session's holder connects here.
/// Keyed to the data directory so two holders on two data directories never share a socket.
#[cfg(feature = "std")]
pub fn socket_at(runtime: &std::path::Path, data: &std::path::Path) -> std::path::PathBuf {
    let h = blake3::hash(data.to_string_lossy().as_bytes());
    let name: String = h.as_bytes()[..8].iter().map(|b| alloc::format!("{b:02x}")).collect();
    runtime.join(name + ".sock")
}

/// The socket of this user's attest holder where the environment names the usual places: the runtime directory `$XDG_RUNTIME_DIR/photon`, the data directory `photon` under `$XDG_CONFIG_HOME`, or under `$HOME/.config` when that is unset.
/// `None` when the environment names no runtime directory or no home: the holder then listens somewhere only it knows, and it is asked for the path, never guessed at.
#[cfg(feature = "std")]
pub fn socket() -> Option<std::path::PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|d| !d.is_empty()).map(std::path::PathBuf::from);
    let runtime = set("XDG_RUNTIME_DIR")?.join("photon");
    let config = match set("XDG_CONFIG_HOME") {
        Some(c) => c,
        None => set("HOME")?.join(".config"),
    };
    Some(socket_at(&runtime, &config.join("photon")))
}

/// THE HOST ANSWERS a hello, holding nothing but its device key and public data: the fleet's `chain` and the fan-out header's epoch bundle (`epoch_pub`), each fetched or cached by its embedding.
/// Returns its side of the session, the operator's device key (proved), and the welcome to send.
pub fn welcome(signer: &impl FleetSigner, chain: &MembershipBlob, epoch_pub: &KeyBundle, hello: &[u8]) -> Result<(Host, [u8; 32], Vec<u8>), Refusal> {
    let s = section(hello, HELLO)?;
    let (handle_proof, operator, operator_x) = (field32(&s, "hp")?, field32(&s, "dk")?, field32(&s, "xk")?);
    let (device_eggs, epoch_eggs) = (field_eggs(&s, "eggs")?, field_eggs(&s, "ee")?);
    let me = signer.keypair().public.to_bytes();
    // The chain is this host's own fleet's, and the hello must name that fleet.
    if chain.genesis_handle_proof() != Some(handle_proof) {
        return Err(Refusal::ForeignFleet);
    }
    let (members, floor) = chain.fold_full().map_err(|_| Refusal::Chain)?;
    if !members.contains(&me) {
        return Err(Refusal::ForeignFleet);
    }
    let bundle = member_bundle(chain, &members, &operator)?;
    let digest = hello_digest(&handle_proof, &operator, &me, &operator_x);
    if !pq::verify_eggs(&device_eggs, &bundle, &digest, floor) {
        return Err(Refusal::BadSignature);
    }
    // The device is who it says; now the epoch: only a holder of the current fleet key signs under this bundle.
    if !pq::verify_eggs(&epoch_eggs, epoch_pub, &digest, pq::ENVELOPE_TIER) {
        return Err(Refusal::LockedOut);
    }
    let secret = x25519_dalek::StaticSecret::from(crate::random32());
    let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let answer = welcome_digest(&digest, &public);
    let eggs = signer.eggs(&answer, chain.declared_mask(&me));
    let bytes = doc(WELCOME, vec![("xk".to_string(), VsfType::kx(public.to_vec())), ("eggs".to_string(), VsfType::ge(pq::eggs_to_bytes(&eggs)))])?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(operator_x)).to_bytes();
    Ok((Host { keys: Keys::derive(&shared, &digest, &answer), expect: 0, last: None }, operator, bytes))
}

impl Opening {
    /// THE OPERATOR TAKES THE WELCOME: the host is a current, unlocked member of the operator's own chain and signed this session.
    pub fn finish(self, chain: &MembershipBlob, welcome: &[u8]) -> Result<Operator, Refusal> {
        let s = section(welcome, WELCOME)?;
        let (host_x, eggs) = (field32(&s, "xk")?, field_eggs(&s, "eggs")?);
        let (members, floor) = chain.fold_full().map_err(|_| Refusal::Chain)?;
        let bundle = member_bundle(chain, &members, &self.host)?;
        let answer = welcome_digest(&self.digest, &host_x);
        if !pq::verify_eggs(&eggs, &bundle, &answer, floor) {
            return Err(Refusal::BadSignature);
        }
        let shared = self.secret.diffie_hellman(&x25519_dalek::PublicKey::from(host_x)).to_bytes();
        Ok(Operator { keys: Keys::derive(&shared, &self.digest, &answer), next: 0 })
    }
}

// ── The request ──

/// How a request ended, as the answer says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The verb ran.
    Done,
    /// The verb exists here and ran and did not succeed.
    Failed,
    /// No such request: a verb the host does not hold or has switched off, a wrong count, another session's bytes. One answer for every miss.
    Nothing,
}

const VERDICTS: [Verdict; 3] = [Verdict::Done, Verdict::Failed, Verdict::Nothing];

/// Which way a blob goes: part of its name and its nonce, so an argument can never be passed off as an answer.
#[derive(Clone, Copy)]
enum Way {
    Argument,
    Answer,
}

/// The 256 bits of a request: this verb, at this count, with this argument, in this session.
fn ask_bits(key: &[u8; 32], count: u64, verb: &[u8; 32], argument: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&count.to_le_bytes());
    h.update(verb);
    h.update(argument);
    *h.finalize().as_bytes()
}

fn answer_bits(key: &[u8; 32], count: u64, verdict: Verdict, value: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&count.to_le_bytes());
    h.update(&[verdict as u8]);
    h.update(value);
    *h.finalize().as_bytes()
}

/// A blob's name: keyed, so it says nothing of its bytes outside the session (not even that two sessions carried the same command).
fn blob_name(key: &[u8; 32], way: Way, count: u64, bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&[way as u8]);
    h.update(&count.to_le_bytes());
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// One blob's nonce: the way and the count, each used once per session key.
fn blob_nonce(way: Way, count: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[0] = way as u8;
    n[1..9].copy_from_slice(&count.to_le_bytes());
    n
}

fn seal(key: &[u8; 32], way: Way, count: u64, bytes: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    XChaCha20Poly1305::new(key.into()).encrypt((&blob_nonce(way, count)).into(), bytes).ok()
}

/// Open a sealed blob and hold it to the name the request or answer gave it.
fn open(key: &[u8; 32], way: Way, count: u64, name: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
    let bytes = XChaCha20Poly1305::new(key.into()).decrypt((&blob_nonce(way, count)).into(), sealed).ok()?;
    (blob_name(key, way, count, &bytes) == *name).then_some(bytes)
}

fn count_of(s: &vsf::VsfSection) -> Result<u64, Refusal> {
    s.get_field("n").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or(Refusal::BadDocument)
}

/// What the operator sends for one request: the document, and the sealed argument when the verb takes one (carried by whatever the carrier has for large things).
pub struct Asked {
    pub count: u64,
    pub request: Vec<u8>,
    pub argument: Option<Vec<u8>>,
}

/// The operator's side of an open session. One request at a time: the count moves when its answer is `Done` or `Failed`.
pub struct Operator {
    keys: Keys,
    next: u64,
}

impl Operator {
    /// Ask for `verb`. `argument` is given exactly when the verb takes one; anything else is not a request this verb has.
    pub fn ask(&self, verb: &Verb, argument: Option<&[u8]>) -> Option<Asked> {
        let (name, sealed) = match (verb.takes, argument) {
            (Takes::Nothing, None) => ([0u8; 32], None),
            (Takes::Blob, Some(bytes)) => (blob_name(&self.keys.blob, Way::Argument, self.next, bytes), Some(seal(&self.keys.blob, Way::Argument, self.next, bytes)?)),
            _ => return None,
        };
        let bits = ask_bits(&self.keys.ask, self.next, &verb.id(), &name);
        let mut fields = vec![("n".to_string(), VsfType::u(self.next as usize, false)), ("c".to_string(), VsfType::hb(bits.to_vec()))];
        if sealed.is_some() {
            fields.push(("a".to_string(), VsfType::hb(name.to_vec())));
        }
        Some(Asked { count: self.next, request: doc(ASK, fields).ok()?, argument: sealed })
    }

    /// Read the answer to the request in flight: its verdict and its value. `None` is noise (not an answer of this session at this count), and changes nothing.
    pub fn answered(&mut self, answer: &[u8]) -> Option<(Verdict, [u8; 32])> {
        let s = section(answer, ANSWER).ok()?;
        if count_of(&s).ok()? != self.next {
            return None;
        }
        let (bits, value) = (field32(&s, "c").ok()?, field32(&s, "v").ok()?);
        let verdict = VERDICTS.into_iter().find(|v| answer_bits(&self.keys.answer, self.next, *v, &value) == bits)?;
        // A request that named nothing used no count: the host is still waiting at this one.
        if verdict != Verdict::Nothing {
            self.next += 1;
        }
        Some((verdict, value))
    }

    /// Open the blob an answer's value names, for the request just answered at `count`.
    pub fn open_answer(&self, count: u64, value: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
        open(&self.keys.blob, Way::Answer, count, value, sealed)
    }
}

/// A request that named a row of the host's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub count: u64,
    /// The verb's identity, as the table holds it.
    pub verb: [u8; 32],
    /// The argument's name, for a verb that takes one: the host acts once it holds the blob this name fits ([`Host::open_argument`]).
    pub argument: Option<[u8; 32]>,
}

/// The host's side of an open session.
pub struct Host {
    keys: Keys,
    expect: u64,
    /// The count and the 256 bits of the last request taken, so its second copy can be told from a miss ([`Host::repeated`]).
    last: Option<(u64, [u8; 32])>,
}

impl Host {
    /// Whether `request` is the last request taken, arriving again: a carrier that sends one document down two paths delivers it twice.
    /// A host asks this before [`Host::take`] and says nothing to a repeat.
    /// Taken, the repeat is a miss at the count the operator still waits on, and that miss can reach the operator before the real answer: it then reports no such verb, drops the request, never counts the real answer, and asks every later request one count behind (field 2027-01-01, a Photon working a Photon).
    pub fn repeated(&self, request: &[u8]) -> bool {
        let Ok(s) = section(request, ASK) else { return false };
        let (Ok(count), Ok(bits)) = (count_of(&s), field32(&s, "c")) else { return false };
        self.last == Some((count, bits))
    }

    /// TAKE A REQUEST against `table`, the verbs this host offers this operator now. Nothing is parsed out of the 256 bits: each row's request at the expected count is computed and compared, and one matches or none does.
    /// A hit uses the count; `Err` carries the one answer every miss gets, and uses nothing.
    pub fn take(&mut self, table: &[Verb], request: &[u8]) -> Result<Hit, Vec<u8>> {
        let miss = |host: &Host, count: u64| host.answer_at(count, Verdict::Nothing, &[0u8; 32]);
        let Ok(s) = section(request, ASK) else { return Err(miss(self, self.expect)) };
        let Ok(count) = count_of(&s) else { return Err(miss(self, self.expect)) };
        let (Ok(bits), argument) = (field32(&s, "c"), field32(&s, "a").ok()) else { return Err(miss(self, count)) };
        if count != self.expect {
            return Err(miss(self, count));
        }
        let name = argument.unwrap_or([0u8; 32]);
        for verb in table {
            // A row is asked for in its own shape only: with an argument's name exactly when it takes one.
            if (verb.takes == Takes::Blob) != argument.is_some() {
                continue;
            }
            let id = verb.id();
            if ask_bits(&self.keys.ask, count, &id, &name) == bits {
                self.expect += 1;
                self.last = Some((count, bits));
                return Ok(Hit { count, verb: id, argument });
            }
        }
        Err(miss(self, count))
    }

    /// The argument a hit names, out of its sealed bytes; `None` when they are not that blob.
    pub fn open_argument(&self, hit: &Hit, sealed: &[u8]) -> Option<Vec<u8>> {
        open(&self.keys.blob, Way::Argument, hit.count, hit.argument.as_ref()?, sealed)
    }

    /// Answer a hit with a verdict and the verb's own 256 bits (zero when it has none).
    pub fn answer(&self, hit: &Hit, verdict: Verdict, value: &[u8; 32]) -> Vec<u8> {
        self.answer_at(hit.count, verdict, value)
    }

    /// Answer a hit with a blob: the sealed bytes to carry, and the answer naming them.
    pub fn answer_blob(&self, hit: &Hit, bytes: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let sealed = seal(&self.keys.blob, Way::Answer, hit.count, bytes)?;
        let name = blob_name(&self.keys.blob, Way::Answer, hit.count, bytes);
        Some((sealed, self.answer_at(hit.count, Verdict::Done, &name)))
    }

    fn answer_at(&self, count: u64, verdict: Verdict, value: &[u8; 32]) -> Vec<u8> {
        let bits = answer_bits(&self.keys.answer, count, verdict, value);
        // The three fields are fixed shapes: a build failure here is a bug in this file, and the operator sees no answer.
        doc(ANSWER, vec![("n".to_string(), VsfType::u(count as usize, false)), ("c".to_string(), VsfType::hb(bits.to_vec())), ("v".to_string(), VsfType::hb(value.to_vec()))]).unwrap_or_default()
    }
}

/// The identities of a table, as the `offers` verb answers them: 32 bytes a verb, in the table's order.
pub fn offers(table: &[Verb]) -> Vec<u8> {
    table.iter().flat_map(|v| v.id()).collect()
}

// ── The fleet "where": a sibling's address, from the attest holder on this computer ──
//
// A program on this computer (RustDesk, a bridge) asks the attest holder (Photon on a desktop, the identity service on ferros) where a sibling of the fleet can be reached, instead of asking fgtw.org: the holder keeps each sibling's signed address set from its own traffic, and has often just proven a path to it. Owner, 2026-12-14: fgtw.org is the last resort.
// The answer carries the sibling's SIGNED set record verbatim (the asker verifies it with the code it already has and need not trust the holder), and an unsigned hint: the address the holder has a working path to now, if any.
// Membership is NOT proven by the answer: a signature says the device claims these addresses; that the device is a current sibling is the asker's chain to check.

/// The ask's section.
pub const WHERE_ASK: &str = "where";
/// The answer's section.
pub const WHERE_ANSWER: &str = "where_answer";

/// Why a holder refuses a `where`. Typed, never words: the asker branches on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WhereRefusal {
    /// Nobody is attested on this device: it holds no fleet to answer for.
    NotAttested = 0,
    /// The key asked about is not a sibling in the chain the holder holds.
    NotASibling = 1,
    /// A sibling, but the holder holds no address set for it.
    Unknown = 2,
}

impl WhereRefusal {
    fn from_code(c: u64) -> Option<Self> {
        match c {
            0 => Some(Self::NotAttested),
            1 => Some(Self::NotASibling),
            2 => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// A `where` answer, read and verified.
#[cfg(feature = "client")]
pub enum WhereReply {
    /// The sibling's address set, verified under its own key (and asked-for: the record is the asked device's), and the holder's hint.
    Found { set: crate::client::DeviceSet, hint: Option<core::net::SocketAddr> },
    /// Only the path the holder has proven now, unsigned: a holder that keeps no signed set for the sibling (Photon until it keeps one per sibling). Safe to dial: whoever answers there still proves the device in the fleet handshake.
    Hint(core::net::SocketAddr),
    Refused(WhereRefusal),
}

#[cfg(feature = "client")]
fn where_doc(section: vsf::VsfSection) -> Result<Vec<u8>, String> {
    vsf::VsfBuilder::new()
        .creation_time_oscillations(crate::now_oscillations())
        .add_section_direct(section)
        .build()
        .map_err(|e| alloc::format!("where document: {e}"))
}

/// The ask: where is `device`? Names the verb by its identity, the sibling by its key.
#[cfg(feature = "client")]
pub fn where_ask(device: &[u8; 32]) -> Result<Vec<u8>, String> {
    let verb = verb("where").ok_or("the where verb is missing from the list")?;
    let mut s = vsf::VsfSection::new(WHERE_ASK);
    s.add_field("verb", VsfType::hb(verb.id().to_vec()));
    s.add_field("dk", VsfType::ke(device.to_vec()));
    where_doc(s)
}

/// The holder's read of an ask: the device asked about, or `None` for anything that is not a verifying `where` ask.
#[cfg(feature = "client")]
pub fn where_read_ask(bytes: &[u8]) -> Option<[u8; 32]> {
    use vsf::schema::{SectionBuilder, SectionSchema, TypeConstraint};
    let schema = SectionSchema::new(WHERE_ASK).field("verb", TypeConstraint::Any).field("dk", TypeConstraint::Any);
    let s = SectionBuilder::parse_document(schema, bytes, None).ok()?;
    let want = verb("where")?.id();
    match s.get_fields("verb").first().and_then(|f| f.values.first()) {
        Some(VsfType::hb(b)) if b.as_slice() == want.as_slice() => {}
        _ => return None,
    }
    match s.get_fields("dk").first().and_then(|f| f.values.first()) {
        Some(VsfType::ke(b)) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

/// The holder's answer: the sibling's set record, its egg blob and the set blob it points at, verbatim as the holder holds them, and the path it has proven now, if any.
#[cfg(feature = "client")]
pub fn where_answer(rec: &crate::phonebook::Record, eggs: &[u8], set: &[u8], hint: Option<core::net::SocketAddr>) -> Result<Vec<u8>, String> {
    let mut s = vsf::VsfSection::new(WHERE_ANSWER);
    s.add_field("rec", VsfType::v(b'r', rec.0.to_vec()));
    s.add_field("eggs", VsfType::v(b'r', eggs.to_vec()));
    s.add_field("set", VsfType::v(b'r', set.to_vec()));
    if let Some(h) = hint {
        add_hint(&mut s, h);
    }
    where_doc(s)
}

/// The holder's answer when it holds no signed set for the sibling, only the path it has proven to it now.
#[cfg(feature = "client")]
pub fn where_answer_hint(hint: core::net::SocketAddr) -> Result<Vec<u8>, String> {
    let mut s = vsf::VsfSection::new(WHERE_ANSWER);
    add_hint(&mut s, hint);
    where_doc(s)
}

#[cfg(feature = "client")]
fn add_hint(s: &mut vsf::VsfSection, h: core::net::SocketAddr) {
    s.add_field(
        "hint",
        match h.ip() {
            core::net::IpAddr::V4(v4) => VsfType::ni(v4.octets()),
            core::net::IpAddr::V6(v6) => VsfType::nj(v6.octets()),
        },
    );
    s.add_field("hint_port", VsfType::np(h.port()));
}

/// The holder's refusal.
#[cfg(feature = "client")]
pub fn where_refuse(why: WhereRefusal) -> Result<Vec<u8>, String> {
    let mut s = vsf::VsfSection::new(WHERE_ANSWER);
    s.add_field("refused", VsfType::u(why as usize, false));
    where_doc(s)
}

/// The asker's read of an answer about `asked`: the set verified under the record's own key (anchor egg) and held to be the asked device's — without that, a holder could answer any ask with any valid record and send the asker elsewhere. Err for anything that is not a well-formed, verifying answer.
#[cfg(feature = "client")]
pub fn where_read_answer(bytes: &[u8], asked: &[u8; 32]) -> Result<WhereReply, String> {
    use crate::phonebook::{Record, STRIDE};
    use vsf::schema::{SectionBuilder, SectionSchema, TypeConstraint};
    let schema = SectionSchema::new(WHERE_ANSWER)
        .field("refused", TypeConstraint::Any)
        .field("rec", TypeConstraint::Any)
        .field("eggs", TypeConstraint::Any)
        .field("set", TypeConstraint::Any)
        .field("hint", TypeConstraint::Any)
        .field("hint_port", TypeConstraint::Any);
    let s = SectionBuilder::parse_document(schema, bytes, None).map_err(|e| alloc::format!("where answer: {e}"))?;
    let first = |name: &str| s.get_fields(name).first().and_then(|f| f.values.first()).cloned();
    if let Some(v) = first("refused") {
        let code = match v {
            VsfType::u(n, _) => n as u64,
            VsfType::u3(n) => n as u64,
            VsfType::u4(n) => n as u64,
            VsfType::u5(n) => n as u64,
            VsfType::u6(n) => n,
            _ => return Err("where answer: refusal is not a code".into()),
        };
        return WhereRefusal::from_code(code).map(WhereReply::Refused).ok_or_else(|| "where answer: unknown refusal".into());
    }
    let hint = match (first("hint"), first("hint_port")) {
        (Some(VsfType::ni(b)), Some(VsfType::np(p))) => Some(core::net::SocketAddr::new(core::net::IpAddr::from(b), p)),
        (Some(VsfType::nj(b)), Some(VsfType::np(p))) => Some(core::net::SocketAddr::new(core::net::IpAddr::from(b), p)),
        _ => None,
    };
    if first("rec").is_none() {
        return hint.map(WhereReply::Hint).ok_or_else(|| "where answer: neither a set nor a hint".into());
    }
    let bytes_of = |name: &str| match first(name) {
        Some(VsfType::v(_, b)) => Ok(b),
        _ => Err(alloc::format!("where answer: no {name}")),
    };
    let rec_bytes = bytes_of("rec")?;
    // WHY/PROOF: the record is holder-written and copied into a fixed array — a wrong length would panic the copy.
    if rec_bytes.len() != STRIDE {
        return Err("where answer: record is not one slot".into());
    }
    let mut a = [0u8; STRIDE];
    a.copy_from_slice(&rec_bytes);
    let rec = Record(a);
    let (eggs, set) = (bytes_of("eggs")?, bytes_of("set")?);
    if rec.device_pubkey() != *asked {
        return Err("where answer: the record is another device's".into());
    }
    if !rec.verify_address_set(&eggs, &set) {
        return Err("where answer: the set record does not verify".into());
    }
    let addrs = crate::phonebook::address_set_entries(&set).ok_or("where answer: the set does not parse")?;
    Ok(WhereReply::Found { set: crate::client::DeviceSet { device: *asked, published: rec.epoch(), addrs }, hint })
}

// ── Root for one command (the host's root helper) ──

/// An operator's signed word that one command may run as root on one host.
pub const ROOT: &str = "bridge_root";

/// How long a root grant is good for by the host's clock, either side of its stamp: 2^8 seconds, the time one command row has to reach its last `sudo`, and the most two fleet clocks may differ.
pub const ROOT_WINDOW_OSC: i64 = (1 << 8) * vsf::OSCILLATIONS_PER_SECOND as i64;

/// The bytes the operator signs: the fleet's generation, both device keys, the command and the time. A grant is useless at another host, in another fleet, for another command, and once its window has passed.
fn root_digest(generation: &[u8; 32], operator: &[u8; 32], host: &[u8; 32], command: &[u8; 32], time: i64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("fgtw bridge root grant v0");
    h.update(generation);
    h.update(operator);
    h.update(host);
    h.update(command);
    h.update(&time.to_le_bytes());
    *h.finalize().as_bytes()
}

/// The identity of a command's text, as a root grant names it.
pub fn root_command(text: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("fgtw bridge root command v0").update(text).finalize().as_bytes()
}

/// THE OPERATOR GRANTS ROOT for one command at one host: its device's signature, with every egg the chain declares for it, over the fleet, the host, the command and the time.
pub fn root_grant(signer: &impl FleetSigner, chain: &MembershipBlob, host: &[u8; 32], command: &[u8; 32], time: i64) -> Result<Vec<u8>, Refusal> {
    let generation = chain.genesis_hash().ok_or(Refusal::Chain)?;
    let me = signer.keypair().public.to_bytes();
    let eggs = signer.eggs(&root_digest(&generation, &me, host, command, time), chain.declared_mask(&me));
    doc(
        ROOT,
        vec![
            ("gen".to_string(), VsfType::hb(generation.to_vec())),
            ("dk".to_string(), VsfType::ke(me.to_vec())),
            ("host".to_string(), VsfType::ke(host.to_vec())),
            ("cmd".to_string(), VsfType::hb(command.to_vec())),
            ("t".to_string(), VsfType::e(vsf::types::EtType::e6(time))),
            ("eggs".to_string(), VsfType::ge(pq::eggs_to_bytes(&eggs))),
        ],
    )
}

/// A root grant, read and proved against a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootGrant {
    /// The device that signed it: a current, unlocked member of the chain.
    pub operator: [u8; 32],
    /// The command it is for ([`root_command`]).
    pub command: [u8; 32],
    /// When it was signed (eagle oscillations).
    pub time: i64,
}

/// What a host's root helper keeps between grants, in a place only root writes: which fleet it answers, which device it is, the longest chain it has been shown and the newest grant it has taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootHeld {
    /// The fleet's generation (the chain's genesis hash), fixed when the person granted root at this computer.
    pub generation: [u8; 32],
    /// This host's device key, fixed at the same moment.
    pub host: [u8; 32],
    /// The most ops any chain shown so far has had: a shorter one is an older one, from before a lock or a removal.
    pub ops: u64,
    /// The stamp of the newest grant taken: an older one is a replay.
    pub last: i64,
}

/// Why root was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootRefusal {
    /// The grant or the chain is not what it should be, the signer is no unlocked member, or the signature fails.
    Session(Refusal),
    /// The chain is another fleet's, or another claim of the same handle.
    ForeignFleet,
    /// The grant names another host.
    OtherHost,
    /// The chain is shorter than one already shown.
    OldChain,
    /// The grant is older than one already taken.
    Replayed,
    /// The grant's stamp is outside its window of the host's clock.
    Expired,
}

/// THE HOST'S ROOT HELPER TAKES A GRANT: the chain is the pinned fleet's and no shorter than any shown before; the grant names this host, is signed by a current, unlocked member with the eggs the chain asks of it, is inside its window at `now` and no older than the newest taken.
/// Returns the grant and what to keep in place of `held`. The same grant is good again inside its window (one command row may call for root more than once); an older one never is.
pub fn root_take(held: &RootHeld, chain: &MembershipBlob, grant: &[u8], now: i64) -> Result<(RootGrant, RootHeld), RootRefusal> {
    if chain.genesis_hash() != Some(held.generation) {
        return Err(RootRefusal::ForeignFleet);
    }
    let ops = chain.ops.len() as u64;
    if ops < held.ops {
        return Err(RootRefusal::OldChain);
    }
    let s = section(grant, ROOT).map_err(RootRefusal::Session)?;
    let (generation, operator, host, command) = (
        field32(&s, "gen").map_err(RootRefusal::Session)?,
        field32(&s, "dk").map_err(RootRefusal::Session)?,
        field32(&s, "host").map_err(RootRefusal::Session)?,
        field32(&s, "cmd").map_err(RootRefusal::Session)?,
    );
    let time = match s.get_field("t").and_then(|f| f.values.first()) {
        Some(VsfType::e(vsf::types::EtType::e6(t))) => *t,
        _ => return Err(RootRefusal::Session(Refusal::BadDocument)),
    };
    let eggs = field_eggs(&s, "eggs").map_err(RootRefusal::Session)?;
    if generation != held.generation {
        return Err(RootRefusal::ForeignFleet);
    }
    if host != held.host {
        return Err(RootRefusal::OtherHost);
    }
    let (members, floor) = chain.fold_full().map_err(|_| RootRefusal::Session(Refusal::Chain))?;
    if !members.contains(&held.host) {
        return Err(RootRefusal::ForeignFleet);
    }
    let bundle = member_bundle(chain, &members, &operator).map_err(RootRefusal::Session)?;
    if !pq::verify_eggs(&eggs, &bundle, &root_digest(&generation, &operator, &host, &command, time), floor) {
        return Err(RootRefusal::Session(Refusal::BadSignature));
    }
    if time < held.last {
        return Err(RootRefusal::Replayed);
    }
    // WHY the two-sided test in wide arithmetic: both stamps are a signer's and a clock's words, any i64, and their difference in i64 can overflow.
    let apart = (now as i128 - time as i128).abs();
    if apart > ROOT_WINDOW_OSC as i128 {
        return Err(RootRefusal::Expired);
    }
    Ok((RootGrant { operator, command, time }, RootHeld { ops, last: time, ..*held }))
}

/// What the root helper keeps, as the complete VSF document it is stored as.
pub const ROOT_HELD: &str = "bridge_root_held";

impl RootHeld {
    /// What the helper is given the moment the person grants root at this computer: the fleet `chain` is, `host` in it, as long as it is now, and no grant older than `now`.
    /// `None` when the chain has no first link or `host` is not one of its members.
    pub fn pin(chain: &MembershipBlob, host: &[u8; 32], now: i64) -> Option<RootHeld> {
        let generation = chain.genesis_hash()?;
        chain.fold().ok().filter(|m| m.contains(host))?;
        Some(RootHeld { generation, host: *host, ops: chain.ops.len() as u64, last: now })
    }

    pub fn to_vsf_bytes(&self) -> Result<Vec<u8>, Refusal> {
        doc(
            ROOT_HELD,
            vec![
                ("gen".to_string(), VsfType::hb(self.generation.to_vec())),
                ("host".to_string(), VsfType::ke(self.host.to_vec())),
                ("ops".to_string(), VsfType::u6(self.ops)),
                ("last".to_string(), VsfType::e(vsf::types::EtType::e6(self.last))),
            ],
        )
    }

    pub fn from_vsf_bytes(bytes: &[u8]) -> Result<Self, Refusal> {
        let s = section(bytes, ROOT_HELD)?;
        let ops = match s.get_field("ops").and_then(|f| f.values.first()) {
            Some(VsfType::u(n, _)) => *n as u64,
            Some(VsfType::u3(n)) => *n as u64,
            Some(VsfType::u4(n)) => *n as u64,
            Some(VsfType::u5(n)) => *n as u64,
            Some(VsfType::u6(n)) => *n,
            _ => return Err(Refusal::BadDocument),
        };
        let last = match s.get_field("last").and_then(|f| f.values.first()) {
            Some(VsfType::e(vsf::types::EtType::e6(t))) => *t,
            _ => return Err(Refusal::BadDocument),
        };
        Ok(Self { generation: field32(&s, "gen")?, host: field32(&s, "host")?, ops, last })
    }
}

/// The root helper's question to the attest's holder on the same computer: which grants stand now, and under which chain.
pub const ROOT_ASK: &str = "bridge_root_ask";
/// The holder's answer: the chain it holds and the grant of every command row running now. No grants is an answer too.
pub const ROOT_ANSWER: &str = "bridge_root_answer";

pub fn root_ask() -> Result<Vec<u8>, Refusal> {
    doc(ROOT_ASK, vec![])
}

/// Is `bytes` the root helper's question?
pub fn root_asked(bytes: &[u8]) -> bool {
    section(bytes, ROOT_ASK).is_ok()
}

pub fn root_answer(chain: &MembershipBlob, grants: &[Vec<u8>]) -> Result<Vec<u8>, Refusal> {
    let mut s = vsf::VsfSection::new(ROOT_ANSWER);
    s.add_field("chain", VsfType::ge(chain.to_vsf_bytes().map_err(|_| Refusal::Chain)?));
    for g in grants {
        s.add_field("grant", VsfType::ge(g.clone()));
    }
    vsf::VsfBuilder::new().creation_time_oscillations(crate::now_oscillations()).provenance_only().add_section_direct(s).build().map_err(|_| Refusal::BadDocument)
}

/// The chain and the grants an answer carries. Neither is trusted for being carried: [`root_take`] holds both to what the helper kept.
pub fn root_answered(bytes: &[u8]) -> Result<(MembershipBlob, Vec<Vec<u8>>), Refusal> {
    let s = section(bytes, ROOT_ANSWER)?;
    let chain = match s.get_field("chain").and_then(|f| f.values.first()) {
        Some(VsfType::ge(b)) => MembershipBlob::from_vsf_bytes(b).map_err(|_| Refusal::Chain)?,
        _ => return Err(Refusal::BadDocument),
    };
    let grants = s.get_fields("grant").into_iter().filter_map(|f| match f.values.first() {
        Some(VsfType::ge(b)) => Some(b.clone()),
        _ => None,
    }).collect();
    Ok((chain, grants))
}

// ── The carrier's documents (BRIDGE.md section 6, the binding) ──
//
// A session's four documents travel as they are. A blob (an argument or an answer) travels beside them, sealed, cut into pieces; and a host that opens no session says why.
// The names and the fields are the ones ferros's fleet session put on the wire first (ferros crates/session wire.rs), so one reader serves both.

/// One piece of a sealed blob.
pub const BLOB: &str = "session_blob";
/// The host's word when it opens no session or takes no request.
pub const REFUSED: &str = "session_refused";

/// The most sealed bytes one piece carries.
pub const PIECE_MOST: usize = 1 << 16;

/// Every document a carrier moves for the bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carries {
    Hello,
    Welcome,
    Ask,
    Answer,
    Blob,
    Refused,
}

/// Which of the carrier's documents `bytes` is, by its section's name; `None` for anything else.
pub fn carries(bytes: &[u8]) -> Option<Carries> {
    let (header, end) = VsfHeader::decode(bytes).ok()?;
    let s = header.primary_section(bytes, end).ok()?;
    [(HELLO, Carries::Hello), (WELCOME, Carries::Welcome), (ASK, Carries::Ask), (ANSWER, Carries::Answer), (BLOB, Carries::Blob), (REFUSED, Carries::Refused)].into_iter().find(|(n, _)| s.name == *n).map(|(_, k)| k)
}

/// Which way a carried blob goes: an argument from the operator, an answer from the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BlobWay {
    Argument = 0,
    Answer = 1,
}

/// Cut a sealed blob into its pieces, each a whole document. A piece names its blob by the request's count and the way; an empty blob is still one piece.
pub fn blob_pieces(count: u64, way: BlobWay, sealed: &[u8]) -> Result<Vec<Vec<u8>>, Refusal> {
    let piece = |at: usize, bytes: &[u8]| {
        doc(
            BLOB,
            vec![
                ("n".to_string(), VsfType::u(count as usize, false)),
                ("w".to_string(), VsfType::u(way as usize, false)),
                ("o".to_string(), VsfType::u(at, false)),
                ("t".to_string(), VsfType::u(sealed.len(), false)),
                ("b".to_string(), VsfType::v(b'e', bytes.to_vec())),
            ],
        )
    };
    if sealed.is_empty() {
        return Ok(vec![piece(0, &[])?]);
    }
    sealed.chunks(PIECE_MOST).enumerate().map(|(i, bytes)| piece(i * PIECE_MOST, bytes)).collect()
}

/// One piece, read off the wire and not yet believed.
pub struct Piece {
    pub count: u64,
    pub way: BlobWay,
    at: usize,
    total: usize,
    bytes: Vec<u8>,
}

/// Read one piece; `None` for anything that is not one.
pub fn blob_piece(bytes: &[u8]) -> Option<Piece> {
    let s = section(bytes, BLOB).ok()?;
    let num = |name: &str| s.get_field(name).and_then(|f| f.values.first()).and_then(|v| v.as_u64());
    let way = match num("w")? {
        0 => BlobWay::Argument,
        1 => BlobWay::Answer,
        _ => return None,
    };
    let body = match s.get_field("b").and_then(|f| f.values.first()) {
        Some(VsfType::v(b'e', b)) => b.clone(),
        _ => return None,
    };
    Some(Piece { count: num("n")?, way, at: num("o")? as usize, total: num("t")? as usize, bytes: body })
}

/// One blob being put back together from its pieces, in whatever order they arrive.
pub struct Incoming {
    count: u64,
    way: BlobWay,
    most: usize,
    total: Option<usize>,
    have: usize,
    held: Vec<(usize, Vec<u8>)>,
}

impl Incoming {
    /// The blob of the request at `count`, going `way`, of at most `most` sealed bytes.
    pub fn new(count: u64, way: BlobWay, most: usize) -> Self {
        Self { count, way, most, total: None, have: 0, held: Vec::new() }
    }

    /// Take one piece. False for a piece of another blob, or one that does not fit the blob the first piece described.
    /// WHY every check: a piece is the other end's claim. Its total sizes nothing until bytes arrive, the bytes held never pass the total the first piece gave, and the total never passes `most`, so a peer cannot make this end hold more than the embedding allowed.
    pub fn take(&mut self, piece: Piece) -> bool {
        if piece.count != self.count || piece.way != self.way {
            return false;
        }
        let total = *self.total.get_or_insert(piece.total);
        if piece.total != total || total > self.most {
            return false;
        }
        // An offset near the top of the range would wrap the sum and pass the test below.
        let Some(end) = piece.at.checked_add(piece.bytes.len()) else {
            return false;
        };
        if end > total || self.have + piece.bytes.len() > total || self.held.iter().any(|(at, _)| *at == piece.at) {
            return false;
        }
        self.have += piece.bytes.len();
        self.held.push((piece.at, piece.bytes));
        true
    }

    /// The whole sealed blob, once the pieces held run back to back from zero and add up to the total.
    pub fn whole(&self) -> Option<Vec<u8>> {
        let total = self.total?;
        if self.have != total {
            return None;
        }
        let mut order: Vec<&(usize, Vec<u8>)> = self.held.iter().collect();
        order.sort_by_key(|p| p.0);
        let mut out = Vec::new();
        for (at, bytes) in order {
            if *at != out.len() {
                return None;
            }
            out.extend_from_slice(bytes);
        }
        Some(out)
    }
}

/// Why a host opened no session or took no request. Advice for the person at the operator: nothing is decided on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Why {
    /// Nobody is attested on the host.
    NobodyHere = 0,
    BadDocument = 1,
    Chain = 2,
    ForeignFleet = 3,
    NotMember = 4,
    LockedOut = 5,
    BadSignature = 6,
    /// A request arrived and no session is open with its sender.
    NoSession = 7,
    /// Device remote control is off on the host.
    RemoteOff = 8,
}

const WHYS: [Why; 9] = [Why::NobodyHere, Why::BadDocument, Why::Chain, Why::ForeignFleet, Why::NotMember, Why::LockedOut, Why::BadSignature, Why::NoSession, Why::RemoteOff];

impl Why {
    /// The carrier's word for a session's refusal.
    pub fn of(r: Refusal) -> Self {
        match r {
            Refusal::BadDocument => Why::BadDocument,
            Refusal::Chain => Why::Chain,
            Refusal::ForeignFleet => Why::ForeignFleet,
            Refusal::NotMember => Why::NotMember,
            Refusal::LockedOut => Why::LockedOut,
            Refusal::BadSignature => Why::BadSignature,
        }
    }

    /// The words a person reads.
    pub fn words(self) -> &'static str {
        match self {
            Why::NobodyHere => "nobody is attested on that device",
            Why::BadDocument => "that device did not read the hello",
            Why::Chain => "that device's copy of the fleet's chain does not fold",
            Why::ForeignFleet => "that device is not in this fleet",
            Why::NotMember => "that device does not know this one as a member of the fleet",
            Why::LockedOut => "that device holds this one locked out, or behind the fleet's current key",
            Why::BadSignature => "that device did not accept this one's signature",
            Why::NoSession => "that device holds no session with this one",
            Why::RemoteOff => "device remote control is off on that device",
        }
    }
}

/// THE HOST REFUSES, and says why.
pub fn refused(why: Why) -> Result<Vec<u8>, Refusal> {
    doc(REFUSED, vec![("why".to_string(), VsfType::u(why as usize, false))])
}

/// Why a host refused, when `bytes` is its refusal.
pub fn refused_why(bytes: &[u8]) -> Option<Why> {
    let s = section(bytes, REFUSED).ok()?;
    let code = s.get_field("why").and_then(|f| f.values.first()).and_then(|v| v.as_u64())?;
    WHYS.into_iter().find(|w| *w as u64 == code)
}

// ── The local door: a program on this computer asks the attest's holder to work a sibling ──
//
// The holder (Photon on a desktop) is the operator: it holds the attest, the session and the carriers. The program holds nothing: it names a device and a verb, hands over the argument, and gets the verdict and the answer.
// The socket is the one [`socket_at`] names, which answers its own user only, and the holder answers these only while someone is attested and device remote control is on.

/// Work a sibling: the host's device key, the verb's identity, and the argument when the verb takes one.
pub const DO: &str = "bridge_do";
/// How it went.
pub const DID: &str = "bridge_did";
/// Which devices the fleet has.
pub const DEVICES: &str = "bridge_devices";
/// The head of the answer to [`DEVICES`], followed by one [`DEVICE`] section a device.
pub const DEVICES_ARE: &str = "bridge_devices_are";
pub const DEVICE: &str = "bridge_device";

/// How a local request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    /// The host's own verdict.
    Host(Verdict),
    /// The host opened no session, and said why.
    Refused(Why),
    /// Nobody is attested on this computer.
    NobodyAttested,
    /// Device remote control is off on this computer.
    RemoteOff,
    /// The device named is not a device of this fleet that this computer knows.
    NotADevice,
    /// The verb named is not in the list, or was asked for in the wrong shape.
    NoSuchVerb,
    /// The session broke: an answer did not open, or another request for the same device replaced this one.
    Broken,
    /// This computer does not hold what a hello is made from: the fleet's key, its chain, or a place for this device in it.
    Unheld,
}

impl Did {
    fn code(self) -> (u64, u64) {
        match self {
            Did::Host(Verdict::Done) => (0, 0),
            Did::Host(Verdict::Failed) => (1, 0),
            Did::Host(Verdict::Nothing) => (2, 0),
            Did::Refused(why) => (3, why as u64),
            Did::NobodyAttested => (4, 0),
            Did::RemoteOff => (5, 0),
            Did::NotADevice => (6, 0),
            Did::NoSuchVerb => (7, 0),
            Did::Broken => (8, 0),
            Did::Unheld => (9, 0),
        }
    }

    fn from_code(how: u64, why: u64) -> Option<Self> {
        Some(match how {
            0 => Did::Host(Verdict::Done),
            1 => Did::Host(Verdict::Failed),
            2 => Did::Host(Verdict::Nothing),
            3 => Did::Refused(WHYS.into_iter().find(|w| *w as u64 == why)?),
            4 => Did::NobodyAttested,
            5 => Did::RemoteOff,
            6 => Did::NotADevice,
            7 => Did::NoSuchVerb,
            8 => Did::Broken,
            9 => Did::Unheld,
            _ => return None,
        })
    }

    /// The words a person reads.
    pub fn words(self) -> &'static str {
        match self {
            Did::Host(Verdict::Done) => "done",
            Did::Host(Verdict::Failed) => "that device ran it and it failed",
            Did::Host(Verdict::Nothing) => "that device offers no such verb",
            Did::Refused(why) => why.words(),
            Did::NobodyAttested => "nobody is attested in Photon on this computer",
            Did::RemoteOff => "device remote control is off on this computer: turn it on in Photon, on the Security page",
            Did::NotADevice => "no device of this fleet goes by that name or key here",
            Did::NoSuchVerb => "no such verb, or not in that shape",
            Did::Broken => "the session broke before the answer arrived",
            Did::Unheld => "Photon on this computer does not hold the fleet's key and chain right now",
        }
    }
}

/// THE PROGRAM ASKS: this verb, of this host, with this argument.
/// `fresh` drops the session the holder has with that host, and whatever it was waiting on there, and opens another: the one way out of a request whose answer never came, since a session is never repaired.
pub fn do_ask(host: &[u8; 32], verb: &[u8; 32], argument: Option<&[u8]>, fresh: bool) -> Result<Vec<u8>, Refusal> {
    let mut fields = vec![("host".to_string(), VsfType::ke(host.to_vec())), ("verb".to_string(), VsfType::hb(verb.to_vec())), ("fresh".to_string(), VsfType::u(fresh as usize, false))];
    if let Some(a) = argument {
        fields.push(("arg".to_string(), VsfType::v(b'r', a.to_vec())));
    }
    doc(DO, fields)
}

/// What a program asked of the holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoAsked {
    pub host: [u8; 32],
    pub verb: [u8; 32],
    pub argument: Option<Vec<u8>>,
    pub fresh: bool,
}

/// THE HOLDER READS the ask.
pub fn do_asked(bytes: &[u8]) -> Result<DoAsked, Refusal> {
    let s = section(bytes, DO)?;
    let argument = match s.get_field("arg").and_then(|f| f.values.first()) {
        Some(VsfType::v(b'r', b)) => Some(b.clone()),
        Some(_) => return Err(Refusal::BadDocument),
        None => None,
    };
    let fresh = s.get_field("fresh").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or(Refusal::BadDocument)? != 0;
    Ok(DoAsked { host: field32(&s, "host")?, verb: field32(&s, "verb")?, argument, fresh })
}

/// THE HOLDER ANSWERS: how it went, the verb's own 256 bits, and the answer blob when the verb answers one.
pub fn did(how: Did, value: &[u8; 32], blob: Option<&[u8]>) -> Result<Vec<u8>, Refusal> {
    let (code, why) = how.code();
    let mut fields = vec![("how".to_string(), VsfType::u(code as usize, false)), ("why".to_string(), VsfType::u(why as usize, false)), ("value".to_string(), VsfType::hb(value.to_vec()))];
    if let Some(b) = blob {
        fields.push(("blob".to_string(), VsfType::v(b'r', b.to_vec())));
    }
    doc(DID, fields)
}

/// THE PROGRAM READS the answer.
pub fn did_read(bytes: &[u8]) -> Result<(Did, [u8; 32], Option<Vec<u8>>), Refusal> {
    let s = section(bytes, DID)?;
    let num = |name: &str| s.get_field(name).and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or(Refusal::BadDocument);
    let how = Did::from_code(num("how")?, num("why")?).ok_or(Refusal::BadDocument)?;
    let blob = match s.get_field("blob").and_then(|f| f.values.first()) {
        Some(VsfType::v(b'r', b)) => Some(b.clone()),
        Some(_) => return Err(Refusal::BadDocument),
        None => None,
    };
    Ok((how, field32(&s, "value")?, blob))
}

/// One device of the fleet, as the holder knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub key: [u8; 32],
    /// The name its person gave it; empty when it has none here.
    pub name: String,
    /// This is the computer the holder runs on.
    pub here: bool,
    /// The holder has heard from it and holds it reachable now.
    pub up: bool,
}

/// THE PROGRAM ASKS which devices the fleet has.
pub fn devices_ask() -> Result<Vec<u8>, Refusal> {
    doc(DEVICES, vec![("v".to_string(), VsfType::u(0, false))])
}

/// True when `bytes` is that ask.
pub fn devices_asked(bytes: &[u8]) -> bool {
    section(bytes, DEVICES).is_ok()
}

/// THE HOLDER ANSWERS: `how` is [`Did::Host`]`(Done)` with the devices, or why there are none to give.
pub fn devices_answer(how: Did, devices: &[Device]) -> Result<Vec<u8>, Refusal> {
    let (code, _) = how.code();
    let mut b = vsf::VsfBuilder::new().creation_time_oscillations(crate::now_oscillations()).provenance_only().add_section(DEVICES_ARE, vec![("how".to_string(), VsfType::u(code as usize, false))]);
    for d in devices {
        b = b.add_section(DEVICE, vec![("dk".to_string(), VsfType::ke(d.key.to_vec())), ("name".to_string(), VsfType::x(d.name.clone())), ("here".to_string(), VsfType::u(d.here as usize, false)), ("up".to_string(), VsfType::u(d.up as usize, false))]);
    }
    b.build().map_err(|_| Refusal::BadDocument)
}

/// THE PROGRAM READS the devices, or why there are none.
pub fn devices_read(bytes: &[u8]) -> Result<Result<Vec<Device>, Did>, Refusal> {
    let (header, end) = VsfHeader::decode(bytes).map_err(|_| Refusal::BadDocument)?;
    let sections = header.sections(bytes, end).map_err(|_| Refusal::BadDocument)?;
    let head = sections.iter().find(|s| s.name == DEVICES_ARE).ok_or(Refusal::BadDocument)?;
    let how = head.get_field("how").and_then(|f| f.values.first()).and_then(|v| v.as_u64()).and_then(|c| Did::from_code(c, 0)).ok_or(Refusal::BadDocument)?;
    if how != Did::Host(Verdict::Done) {
        return Ok(Err(how));
    }
    let mut out = Vec::new();
    for s in sections.iter().filter(|s| s.name == DEVICE) {
        let num = |name: &str| s.get_field(name).and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or(Refusal::BadDocument);
        let name = match s.get_field("name").and_then(|f| f.values.first()) {
            Some(VsfType::x(n)) => n.clone(),
            _ => return Err(Refusal::BadDocument),
        };
        out.push(Device { key: field32(s, "dk")?, name, here: num("here")? != 0, up: num("up")? != 0 });
    }
    Ok(Ok(out))
}

// ── What the shell verb carries ──

/// The answer blob of `shell.run`: how the command ended, where the shell stands after it, and everything it wrote.
pub const SHELL_RAN: &str = "shell_ran";

/// What a command did on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellRan {
    /// The shell's own status for the command.
    pub exit: u8,
    /// Where the shell stands after it.
    pub cwd: String,
    /// What it wrote, standard output and standard error as one stream.
    pub out: Vec<u8>,
    /// The host kept only the first part of the output: the command wrote more than the host carries.
    pub cut: bool,
}

/// THE HOST WRITES what a command did.
pub fn shell_ran(ran: &ShellRan) -> Result<Vec<u8>, Refusal> {
    doc(SHELL_RAN, vec![("exit".to_string(), VsfType::u(ran.exit as usize, false)), ("cwd".to_string(), VsfType::x(ran.cwd.clone())), ("cut".to_string(), VsfType::u(ran.cut as usize, false)), ("out".to_string(), VsfType::v(b'r', ran.out.clone()))])
}

/// THE OPERATOR READS it.
pub fn shell_ran_read(bytes: &[u8]) -> Result<ShellRan, Refusal> {
    let s = section(bytes, SHELL_RAN)?;
    let num = |name: &str| s.get_field(name).and_then(|f| f.values.first()).and_then(|v| v.as_u64()).ok_or(Refusal::BadDocument);
    let (exit, cut) = (num("exit")?, num("cut")? != 0);
    let cwd = match s.get_field("cwd").and_then(|f| f.values.first()) {
        Some(VsfType::x(c)) => c.clone(),
        _ => return Err(Refusal::BadDocument),
    };
    let out = match s.get_field("out").and_then(|f| f.values.first()) {
        Some(VsfType::v(b'r', b)) => b.clone(),
        _ => return Err(Refusal::BadDocument),
    };
    Ok(ShellRan { exit: exit as u8, cwd, out, cut })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::{bindreq_signing_bytes, scheme};
    use crate::keys::Keypair;

    const HP: [u8; 32] = [0xab; 32];
    const SEED: [u8; 32] = [0xcd; 32];
    const FLEET_KEY: [u8; 32] = [0x5a; 32];

    fn key(seed: u8) -> Keypair {
        Keypair::from_seed(&[seed; 32])
    }
    fn pk(k: &Keypair) -> [u8; 32] {
        k.public.to_bytes()
    }
    /// A fleet of `a` (the founder) and `b`, `b` joined by its own consent.
    fn fleet(a: &Keypair, b: &Keypair) -> MembershipBlob {
        let mut chain = MembershipBlob::genesis(a, HP, &SEED, 100);
        let consent = b.eggs(&bindreq_signing_bytes(&HP, &pk(b), 190), scheme::MASK_BASE);
        chain.add(a, pk(b), 200, 190, consent);
        chain
    }
    fn epoch_pub() -> KeyBundle {
        pq::epoch_bundle(&FLEET_KEY).public()
    }
    /// An open session between operator `a` and host `b`.
    fn open_session() -> (Operator, Host) {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let (opening, hello_doc) = hello(&a, &FLEET_KEY, &chain, &pk(&b)).unwrap();
        let (host, operator, welcome_doc) = welcome(&b, &chain, &epoch_pub(), &hello_doc).unwrap();
        assert_eq!(operator, pk(&a), "the host learns which device asked");
        (opening.finish(&chain, &welcome_doc).unwrap(), host)
    }
    fn on() -> Vec<Verb> {
        VERBS.iter().copied().filter(|v| v.default_on).collect()
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_socket_is_named_by_the_data_directory_and_lives_in_the_runtime_directory() {
        use std::path::Path;
        let a = socket_at(Path::new("/run/user/x/photon"), Path::new("/home/x/.config/photon"));
        assert_eq!(a.parent(), Some(Path::new("/run/user/x/photon")));
        let name = a.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), (8 << 1) + ".sock".len());
        assert!(name.ends_with(".sock"));
        assert_eq!(&name[..2], &alloc::format!("{:02x}", blake3::hash(b"/home/x/.config/photon").as_bytes()[0]));
        assert_ne!(a, socket_at(Path::new("/run/user/x/photon"), Path::new("/home/x/other")));
    }

    #[test]
    fn every_verb_has_its_own_identity_and_the_identity_is_the_whole_line() {
        for (i, a) in VERBS.iter().enumerate() {
            for b in &VERBS[i + 1..] {
                assert_ne!(a.id(), b.id(), "{} and {}", a.name, b.name);
            }
        }
        let log = *verb("log").unwrap();
        assert_ne!(log.id(), Verb { name: "logs", ..log }.id(), "a renamed verb is another verb");
        assert_ne!(log.id(), Verb { takes: Takes::Blob, ..log }.id(), "a verb given an argument is another verb");
        assert_ne!(log.id(), Verb { answers: Answers::Value, ..log }.id(), "a verb given another answer is another verb");
        assert_ne!(log.id(), Verb { domain: "photon", ..log }.id(), "the same name in an app's list is the app's verb");
        assert_eq!(log.id(), Verb { default_on: false, ..log }.id(), "a host's switch is not part of what the verb is");
    }

    #[test]
    fn a_blob_crosses_in_pieces_in_any_order_and_opens_to_its_name() {
        let (mut op, mut host) = open_session();
        let table = on();
        let asked = op.ask(verb("log").unwrap(), None).unwrap();
        let hit = host.take(&table, &asked.request).unwrap();
        let log: Vec<u8> = (0..(PIECE_MOST * 2 + 77)).map(|i| (i % 251) as u8).collect();
        let (sealed, answer) = host.answer_blob(&hit, &log).unwrap();
        let pieces = blob_pieces(hit.count, BlobWay::Answer, &sealed).unwrap();
        assert_eq!(pieces.len(), 3);
        assert!(pieces.iter().all(|p| carries(p) == Some(Carries::Blob)));
        let mut incoming = Incoming::new(asked.count, BlobWay::Answer, 1 << 22);
        for i in [2usize, 0] {
            assert!(incoming.take(blob_piece(&pieces[i]).unwrap()));
        }
        assert!(incoming.whole().is_none(), "the middle piece is missing");
        assert!(!incoming.take(blob_piece(&pieces[0]).unwrap()), "a piece already held is not taken twice");
        assert!(incoming.take(blob_piece(&pieces[1]).unwrap()));
        let whole = incoming.whole().unwrap();
        let (verdict, value) = op.answered(&answer).unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(op.open_answer(asked.count, &value, &whole).unwrap(), log);
    }

    #[test]
    fn a_hello_without_what_it_carries_opens_the_same_session() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let (opening, hello) = hello(&a, &FLEET_KEY, &chain, &pk(&b)).unwrap();
        let alone = hello_uncarried(&hello).unwrap();
        assert!(carried(&alone).unwrap().is_none());
        let (mut host, operator, welcome_doc) = welcome(&b, &chain, &epoch_pub(), &alone).unwrap();
        assert_eq!(operator, pk(&a));
        let op = opening.finish(&chain, &welcome_doc).unwrap();
        let asked = op.ask(verb("restart").unwrap(), None).unwrap();
        assert!(host.take(&on(), &asked.request).is_ok());
    }

    #[test]
    fn a_piece_that_does_not_fit_its_blob_is_refused() {
        let sealed = vec![7u8; PIECE_MOST + 5];
        let pieces = blob_pieces(4, BlobWay::Argument, &sealed).unwrap();
        // Another request's piece, the other way's piece, and a blob past what the embedding allows.
        assert!(!Incoming::new(5, BlobWay::Argument, 1 << 22).take(blob_piece(&pieces[0]).unwrap()));
        assert!(!Incoming::new(4, BlobWay::Answer, 1 << 22).take(blob_piece(&pieces[0]).unwrap()));
        assert!(!Incoming::new(4, BlobWay::Argument, PIECE_MOST).take(blob_piece(&pieces[0]).unwrap()));
        // A piece whose total differs from the first piece's.
        let mut incoming = Incoming::new(4, BlobWay::Argument, 1 << 22);
        assert!(incoming.take(blob_piece(&pieces[0]).unwrap()));
        let other = blob_pieces(4, BlobWay::Argument, &vec![7u8; PIECE_MOST * 2]).unwrap();
        assert!(!incoming.take(blob_piece(&other[1]).unwrap()));
        // An empty blob is one piece and is whole at once.
        let empty = blob_pieces(0, BlobWay::Answer, &[]).unwrap();
        assert_eq!(empty.len(), 1);
        let mut incoming = Incoming::new(0, BlobWay::Answer, 1 << 22);
        assert!(incoming.take(blob_piece(&empty[0]).unwrap()));
        assert_eq!(incoming.whole(), Some(Vec::new()));
    }

    #[test]
    fn a_refusal_says_why_and_the_local_door_reads_back_what_it_wrote() {
        for why in WHYS {
            assert_eq!(refused_why(&refused(why).unwrap()), Some(why));
        }
        assert_eq!(carries(&refused(Why::RemoteOff).unwrap()), Some(Carries::Refused));
        let (host, id) = ([3u8; 32], verb("shell.run").unwrap().id());
        assert_eq!(do_asked(&do_ask(&host, &id, Some(b"ls"), true).unwrap()).unwrap(), DoAsked { host, verb: id, argument: Some(b"ls".to_vec()), fresh: true });
        assert_eq!(do_asked(&do_ask(&host, &id, None, false).unwrap()).unwrap(), DoAsked { host, verb: id, argument: None, fresh: false });
        for how in [Did::Host(Verdict::Done), Did::Host(Verdict::Failed), Did::Host(Verdict::Nothing), Did::Refused(Why::RemoteOff), Did::NobodyAttested, Did::RemoteOff, Did::NotADevice, Did::NoSuchVerb, Did::Broken, Did::Unheld] {
            assert_eq!(did_read(&did(how, &[9; 32], Some(b"x")).unwrap()).unwrap(), (how, [9; 32], Some(b"x".to_vec())));
        }
        let devices = vec![Device { key: [1; 32], name: "desk".into(), here: true, up: true }, Device { key: [2; 32], name: String::new(), here: false, up: false }];
        assert_eq!(devices_read(&devices_answer(Did::Host(Verdict::Done), &devices).unwrap()).unwrap(), Ok(devices));
        assert_eq!(devices_read(&devices_answer(Did::RemoteOff, &[]).unwrap()).unwrap(), Err(Did::RemoteOff));
        assert!(devices_asked(&devices_ask().unwrap()));
        let ran = ShellRan { exit: 3, cwd: "/tmp".into(), out: b"out".to_vec(), cut: true };
        assert_eq!(shell_ran_read(&shell_ran(&ran).unwrap()).unwrap(), ran);
    }

    #[test]
    fn a_document_is_told_by_its_section() {
        for (name, k) in [(HELLO, Kind::Hello), (WELCOME, Kind::Welcome), (ASK, Kind::Ask), (ANSWER, Kind::Answer)] {
            assert_eq!(kind(&doc(name, vec![("n".to_string(), VsfType::u(0, false))]).unwrap()), Some(k));
        }
        assert_eq!(kind(&doc("session_blob", vec![("n".to_string(), VsfType::u(0, false))]).unwrap()), None, "a carrier's own document is not the bridge's");
        assert_eq!(kind(b"not a document"), None);
    }

    #[test]
    fn a_request_for_an_offered_verb_is_found_and_answered() {
        let (mut operator, mut host) = open_session();
        let asked = operator.ask(verb("restart").unwrap(), None).unwrap();
        let hit = host.take(&on(), &asked.request).expect("restart is offered");
        assert_eq!((hit.count, hit.verb, hit.argument), (0, verb("restart").unwrap().id(), None));
        let (verdict, value) = operator.answered(&host.answer(&hit, Verdict::Done, &[0u8; 32])).unwrap();
        assert_eq!((verdict, value), (Verdict::Done, [0u8; 32]));
        // The next request is at the next count, and is found there.
        let asked = operator.ask(verb("log").unwrap(), None).unwrap();
        assert_eq!(asked.count, 1);
        assert_eq!(host.take(&on(), &asked.request).unwrap().count, 1);
    }

    #[test]
    fn a_verb_the_host_does_not_offer_does_not_exist() {
        let (mut operator, mut host) = open_session();
        // The shell is in the list and off by default: asked for, it is the same nothing as a verb that was never written.
        let asked = operator.ask(verb("shell.reset").unwrap(), None).unwrap();
        let miss = host.take(&on(), &asked.request).expect_err("the shell is not offered");
        let unwritten = Verb { domain: DOMAIN, name: "format disk", takes: Takes::Nothing, answers: Answers::Nothing, default_on: true };
        let miss_unwritten = host.take(&on(), &operator.ask(&unwritten, None).unwrap().request).expect_err("no such verb");
        // The two documents differ only in their stamps: what they say (the 256 bits and the value) is one answer.
        let said = |d: &[u8]| {
            let s = section(d, ANSWER).unwrap();
            (field32(&s, "c").unwrap(), field32(&s, "v").unwrap())
        };
        assert_eq!(said(&miss), said(&miss_unwritten), "every miss is one answer");
        assert_eq!(operator.answered(&miss), Some((Verdict::Nothing, [0u8; 32])));
        // Nothing used a count: the next request is still at zero, and the host still expects zero.
        let asked = operator.ask(verb("restart").unwrap(), None).unwrap();
        assert_eq!(asked.count, 0);
        assert!(host.take(&on(), &asked.request).is_ok());
    }

    #[test]
    fn a_request_is_good_once_at_one_count_in_one_session() {
        let (operator, mut host) = open_session();
        let asked = operator.ask(verb("restart").unwrap(), None).unwrap();
        assert!(!host.repeated(&asked.request), "not yet taken, it is no repeat");
        assert!(host.take(&on(), &asked.request).is_ok());
        assert!(host.repeated(&asked.request), "the request just taken, arriving again, is a repeat the host stays silent on");
        assert!(host.take(&on(), &asked.request).is_err(), "sent again, it names nothing");
        // Another session between the same two devices has other keys: the same bytes name nothing there.
        let (_, mut other_host) = open_session();
        assert!(other_host.take(&on(), &asked.request).is_err());
    }

    #[test]
    fn an_argument_travels_sealed_and_is_held_to_its_name() {
        let (mut operator, mut host) = open_session();
        let table: Vec<Verb> = VERBS.to_vec();
        let asked = operator.ask(verb("shell.run").unwrap(), Some(b"uname -a")).unwrap();
        let sealed = asked.argument.clone().expect("the verb takes an argument");
        assert!(!sealed.windows(5).any(|w| w == b"uname"), "the argument is not on the wire in the clear");
        let hit = host.take(&table, &asked.request).unwrap();
        assert_eq!(host.open_argument(&hit, &sealed).as_deref(), Some(&b"uname -a"[..]));
        let mut bent = sealed.clone();
        bent[0] ^= 1;
        assert!(host.open_argument(&hit, &bent).is_none(), "a changed blob is not the argument");
        // The answer comes back the same way.
        let (out, answer) = host.answer_blob(&hit, b"Linux").unwrap();
        let (verdict, value) = operator.answered(&answer).unwrap();
        assert_eq!(verdict, Verdict::Done);
        assert_eq!(operator.open_answer(hit.count, &value, &out).as_deref(), Some(&b"Linux"[..]));
        // An argument cannot be handed back as an answer: the way is part of the name and the nonce.
        assert!(operator.open_answer(hit.count, &hit.argument.unwrap(), &sealed).is_none());
    }

    #[test]
    fn a_verb_is_asked_for_in_its_own_shape_only() {
        let (operator, mut host) = open_session();
        assert!(operator.ask(verb("restart").unwrap(), Some(b"now")).is_none(), "restart takes nothing");
        assert!(operator.ask(verb("update").unwrap(), None).is_none(), "an update takes a release");
        // A request for a verb that takes nothing, with an argument's name bolted on, names nothing.
        let asked = operator.ask(verb("restart").unwrap(), None).unwrap();
        let s = section(&asked.request, ASK).unwrap();
        let bits = field32(&s, "c").unwrap();
        let forged = doc(ASK, vec![("n".to_string(), VsfType::u(0, false)), ("c".to_string(), VsfType::hb(bits.to_vec())), ("a".to_string(), VsfType::hb(vec![7u8; 32]))]).unwrap();
        assert!(host.take(&VERBS, &forged).is_err());
    }

    #[test]
    fn noise_is_neither_a_request_nor_an_answer() {
        let (mut operator, mut host) = open_session();
        assert!(host.take(&on(), b"restart").is_err());
        assert!(host.take(&on(), &[]).is_err());
        assert!(operator.answered(b"done").is_none());
        // An answer of another session is noise in this one, and moves no count.
        let (mut other_operator, mut other_host) = open_session();
        let hit = other_host.take(&on(), &other_operator.ask(verb("restart").unwrap(), None).unwrap().request).unwrap();
        let foreign = other_host.answer(&hit, Verdict::Done, &[0u8; 32]);
        assert!(operator.answered(&foreign).is_none());
        assert!(other_operator.answered(&foreign).is_some());
        assert_eq!(operator.ask(verb("log").unwrap(), None).unwrap().count, 0);
    }

    #[test]
    fn an_operator_without_the_current_fleet_key_opens_nothing() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        // A member whose fleet key is an old epoch's (locked out, or nobody attested on it since the rotation).
        let (_, stale) = hello(&a, &[0x11; 32], &chain, &pk(&b)).unwrap();
        assert_eq!(welcome(&b, &chain, &epoch_pub(), &stale).err(), Some(Refusal::LockedOut));
    }

    #[test]
    fn only_members_of_this_fleet_are_on_either_end() {
        let (a, b, stranger) = (key(1), key(2), key(9));
        let chain = fleet(&a, &b);
        // A stranger holding the fleet key (it leaked) is still not a member.
        let (_, doc) = hello(&stranger, &FLEET_KEY, &chain, &pk(&b)).unwrap();
        assert_eq!(welcome(&b, &chain, &epoch_pub(), &doc).err(), Some(Refusal::NotMember));
        // A host that is not in the chain it is handed answers nobody.
        let (_, doc) = hello(&a, &FLEET_KEY, &chain, &pk(&stranger)).unwrap();
        assert_eq!(welcome(&stranger, &chain, &epoch_pub(), &doc).err(), Some(Refusal::ForeignFleet));
        // A member the chain has locked is refused whatever key it still holds.
        let mut locked = chain.clone();
        locked.lock(&b, pk(&a), 300);
        let (_, doc) = hello(&a, &FLEET_KEY, &locked, &pk(&b)).unwrap();
        assert_eq!(welcome(&b, &locked, &epoch_pub(), &doc).err(), Some(Refusal::LockedOut));
    }

    #[test]
    fn a_hello_is_good_at_the_host_it_names_only() {
        let (a, b, c) = (key(1), key(2), key(3));
        let mut chain = fleet(&a, &b);
        let consent = c.eggs(&bindreq_signing_bytes(&HP, &pk(&c), 290), scheme::MASK_BASE);
        chain.add(&a, pk(&c), 300, 290, consent);
        // Made for b, carried to c: c is a member too, and the signature still does not fit.
        let (_, doc) = hello(&a, &FLEET_KEY, &chain, &pk(&b)).unwrap();
        assert_eq!(welcome(&c, &chain, &epoch_pub(), &doc).err(), Some(Refusal::BadSignature));
    }

    #[test]
    fn a_welcome_from_anyone_but_the_named_host_is_refused() {
        let (a, b, c) = (key(1), key(2), key(3));
        let mut chain = fleet(&a, &b);
        let consent = c.eggs(&bindreq_signing_bytes(&HP, &pk(&c), 290), scheme::MASK_BASE);
        chain.add(&a, pk(&c), 300, 290, consent);
        let (opening, hello_doc) = hello(&a, &FLEET_KEY, &chain, &pk(&b)).unwrap();
        // c sits in the path and answers a hello it re-addressed to itself.
        let (_, to_c) = hello(&a, &FLEET_KEY, &chain, &pk(&c)).unwrap();
        let (_, _, from_c) = welcome(&c, &chain, &epoch_pub(), &to_c).unwrap();
        assert_eq!(opening.finish(&chain, &from_c).err(), Some(Refusal::BadSignature));
        let _ = hello_doc;
    }

    #[test]
    fn a_hello_can_carry_the_chain_and_the_fan_out_for_a_host_that_holds_neither() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let (_, plain) = hello(&a, &FLEET_KEY, &chain, &pk(&b)).unwrap();
        assert!(carried(&plain).unwrap().is_none(), "a plain hello carries nothing");
        let (opening, doc) = hello_carrying(&a, &FLEET_KEY, &chain, &pk(&b), b"the fan-out document").unwrap();
        let c = carried(&doc).unwrap().expect("carried");
        assert_eq!(c.chain.genesis_hash(), chain.genesis_hash());
        assert_eq!(c.fanout_doc, b"the fan-out document");
        // What is carried is checked, not trusted: bytes that are no signed fan-out of this chain are refused.
        assert_eq!(verified_fanout(&c.chain, &c.fanout_doc).err(), Some(Refusal::BadSignature));
        // The session itself opens as any other, on the carried chain and an epoch bundle the host has verified.
        let (_, _, welcome_doc) = welcome(&b, &c.chain, &epoch_pub(), &doc).unwrap();
        assert!(opening.finish(&chain, &welcome_doc).is_ok());
    }

    #[test]
    fn the_offers_answer_is_the_table() {
        let table = on();
        let bytes = offers(&table);
        assert_eq!(bytes.len(), table.len() * 32);
        assert_eq!(&bytes[..32], &table[0].id());
    }
    #[test]
    fn a_hello_signed_for_another_process_opens_that_process_s_session() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        // The session's holder makes its half and asks; the attest's holder reads the request and signs.
        let (half, public) = Half::new();
        let request = sign_request(&pk(&b), &public).unwrap();
        let (host_named, x) = sign_asked(&request).unwrap();
        assert_eq!((host_named, x), (pk(&b), public));
        let hello_doc = hello_for(&a, &FLEET_KEY, &chain, &host_named, &x, b"fan").unwrap();
        assert_eq!(unsigned_why(&hello_doc), None, "a hello is not a refusal");
        // The holder builds its opening from the hello and the chain the hello carries, and the host answers as it answers any hello.
        let carried = carried(&hello_doc).unwrap().expect("the hello carries the chain");
        let opening = half.opening(&hello_doc, &pk(&b)).unwrap();
        let (mut host, operator_key, welcome_doc) = welcome(&b, &chain, &epoch_pub(), &hello_doc).unwrap();
        assert_eq!(operator_key, pk(&a), "the host sees the attested device, not the process that asked");
        let mut operator = opening.finish(&carried.chain, &welcome_doc).unwrap();
        let asked = operator.ask(verb("offers").unwrap(), None).unwrap();
        let hit = host.take(&on(), &asked.request).unwrap();
        let answer = host.answer(&hit, Verdict::Done, &[7; 32]);
        assert!(operator.answered(&answer).is_some());
    }

    #[test]
    fn a_hello_over_someone_else_s_key_gives_no_opening() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let (half, _) = Half::new();
        let (_, other) = Half::new();
        let hello_doc = hello_for(&a, &FLEET_KEY, &chain, &pk(&b), &other, b"fan").unwrap();
        assert!(matches!(half.opening(&hello_doc, &pk(&b)), Err(Refusal::BadSignature)));
    }

    #[test]
    fn a_refusal_to_sign_says_why_and_is_not_a_hello() {
        for why in [Unsigned::NobodyAttested, Unsigned::BridgeOff, Unsigned::Refused] {
            let answer = unsigned(why).unwrap();
            assert_eq!(unsigned_why(&answer), Some(why));
            assert_eq!(kind(&answer), None);
            let (half, _) = Half::new();
            assert!(half.opening(&answer, &[2; 32]).is_err());
        }
    }
}

#[cfg(all(test, feature = "client"))]
mod where_tests {
    use super::*;
    use crate::keys::derive_device_keypair;
    use crate::phonebook::{AddrKind, Record, SetAddr};

    fn sa(s: &str) -> core::net::SocketAddr {
        s.parse().unwrap()
    }

    /// The ask names the device and reads back only as a `where` ask; the answer carries the signed set verbatim and the hint, and reads back verified for the device asked about.
    #[test]
    fn a_where_round_trips_and_is_held_to_the_device_asked() {
        let dev = derive_device_keypair(&[5u8; 16]);
        let me = dev.public.to_bytes();
        let ask = where_ask(&me).unwrap();
        assert_eq!(where_read_ask(&ask), Some(me));
        assert_eq!(where_read_ask(&where_refuse(WhereRefusal::Unknown).unwrap()), None, "an answer is not an ask");

        let entries = [SetAddr { addr: sa("192.168.1.100:4383"), kind: AddrKind::Interface, seen: 7 }, SetAddr { addr: sa("[2600:100f::1]:4383"), kind: AddrKind::Interface, seen: 7 }];
        let (rec, eggs, set) = Record::sign_device_address_set(&dev, crate::fleet::scheme::MASK_BASE, &[6u8; 32], &entries, 7);
        let hint = sa("97.46.103.153:4383");
        let answer = where_answer(&rec, &eggs, &set, Some(hint)).unwrap();
        match where_read_answer(&answer, &me).unwrap() {
            WhereReply::Found { set, hint: h } => {
                assert_eq!(set.device, me);
                assert_eq!(set.addrs.len(), 2);
                assert_eq!(h, Some(hint));
            }
            other => panic!("not found: {}", matches!(other, WhereReply::Hint(_))),
        }
        // The same answer about another device is refused: a holder cannot redirect the asker with someone else's valid record.
        assert!(where_read_answer(&answer, &[9u8; 32]).is_err());
        // A tampered set no longer verifies under the record's signature.
        let mut bent = set.clone();
        let last = bent.len() - 1;
        bent[last] ^= 1;
        assert!(where_read_answer(&where_answer(&rec, &eggs, &bent, None).unwrap(), &me).is_err());
    }

    /// A holder with only a proven path answers with the hint alone, and it reads back as that.
    #[test]
    fn a_hint_only_answer_reads_back() {
        let hint = sa("97.46.103.153:4383");
        match where_read_answer(&where_answer_hint(hint).unwrap(), &[1u8; 32]).unwrap() {
            WhereReply::Hint(h) => assert_eq!(h, hint),
            _ => panic!("not a hint"),
        }
    }

    /// A refusal reads back as its typed reason.
    #[test]
    fn a_refusal_reads_back_typed() {
        for r in [WhereRefusal::NotAttested, WhereRefusal::NotASibling, WhereRefusal::Unknown] {
            match where_read_answer(&where_refuse(r).unwrap(), &[1u8; 32]).unwrap() {
                WhereReply::Refused(got) => assert_eq!(got, r),
                _ => panic!("not a refusal"),
            }
        }
    }
}

#[cfg(test)]
mod root_tests {
    use super::*;
    use crate::fleet::{bindreq_signing_bytes, scheme};
    use crate::keys::Keypair;

    const HP: [u8; 32] = [0xab; 32];
    const SEED: [u8; 32] = [0xcd; 32];
    const NOW: i64 = 1 << 50;

    fn key(seed: u8) -> Keypair {
        Keypair::from_seed(&[seed; 32])
    }
    fn pk(k: &Keypair) -> [u8; 32] {
        k.public.to_bytes()
    }
    /// A fleet of `a` (the founder) and `b`.
    fn fleet(a: &Keypair, b: &Keypair) -> MembershipBlob {
        let mut chain = MembershipBlob::genesis(a, HP, &SEED, 100);
        let consent = b.eggs(&bindreq_signing_bytes(&HP, &pk(b), 190), scheme::MASK_BASE);
        chain.add(a, pk(b), 200, 190, consent);
        chain
    }
    fn held(chain: &MembershipBlob, host: &Keypair) -> RootHeld {
        RootHeld { generation: chain.genesis_hash().unwrap(), host: pk(host), ops: 0, last: 0 }
    }

    /// A member's grant for this host is taken, again inside its window, and what is kept moves forward.
    #[test]
    fn a_member_s_grant_for_this_host_is_taken() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let cmd = root_command(b"sudo dnf upgrade");
        let grant = root_grant(&a, &chain, &pk(&b), &cmd, NOW).unwrap();
        let (got, kept) = root_take(&held(&chain, &b), &chain, &grant, NOW + 5).unwrap();
        assert_eq!(got, RootGrant { operator: pk(&a), command: cmd, time: NOW });
        assert_eq!((kept.ops, kept.last), (2, NOW));
        assert!(root_take(&kept, &chain, &grant, NOW + 9).is_ok(), "one row may call for root twice");
        assert_ne!(root_command(b"sudo dnf upgrade"), root_command(b"sudo dnf upgrade "));
    }

    /// Another host, another fleet, a stranger's signature and a bent grant are each refused.
    #[test]
    fn a_grant_is_held_to_its_fleet_its_host_and_its_signer() {
        let (a, b, c) = (key(1), key(2), key(3));
        let chain = fleet(&a, &b);
        let cmd = root_command(b"id");
        let grant = root_grant(&a, &chain, &pk(&b), &cmd, NOW).unwrap();
        assert_eq!(root_take(&held(&chain, &a), &chain, &grant, NOW).err(), Some(RootRefusal::OtherHost));
        let other = fleet(&c, &b);
        assert_eq!(root_take(&held(&chain, &b), &other, &grant, NOW).err(), Some(RootRefusal::ForeignFleet));
        // A device outside the fleet signs under the fleet's own chain: not a member.
        let strangers = root_grant(&c, &chain, &pk(&b), &cmd, NOW).unwrap();
        assert_eq!(root_take(&held(&chain, &b), &chain, &strangers, NOW).err(), Some(RootRefusal::Session(Refusal::NotMember)));
        // A grant for one command does not verify as a grant for another.
        let mut bent = grant.clone();
        let at = bent.windows(32).position(|w| w == cmd).unwrap();
        bent[at] ^= 1;
        assert!(root_take(&held(&chain, &b), &chain, &bent, NOW).is_err());
    }

    /// An old grant, a stale one and a chain from before the newest shown are each refused.
    #[test]
    fn a_grant_is_held_to_its_time_and_the_chain_to_its_length() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let cmd = root_command(b"id");
        let first = root_grant(&a, &chain, &pk(&b), &cmd, NOW).unwrap();
        let second = root_grant(&a, &chain, &pk(&b), &cmd, NOW + 7).unwrap();
        let (_, kept) = root_take(&held(&chain, &b), &chain, &second, NOW + 7).unwrap();
        assert_eq!(root_take(&kept, &chain, &first, NOW + 8).err(), Some(RootRefusal::Replayed));
        assert_eq!(root_take(&held(&chain, &b), &chain, &first, NOW + ROOT_WINDOW_OSC + 1).err(), Some(RootRefusal::Expired));
        assert_eq!(root_take(&held(&chain, &b), &chain, &first, NOW - ROOT_WINDOW_OSC - 1).err(), Some(RootRefusal::Expired));
        let longer = RootHeld { ops: 3, ..held(&chain, &b) };
        assert_eq!(root_take(&longer, &chain, &first, NOW).err(), Some(RootRefusal::OldChain));
    }

    /// What the helper keeps and what it is answered both read back as written.
    #[test]
    fn the_held_state_and_the_answer_round_trip() {
        let (a, b) = (key(1), key(2));
        let chain = fleet(&a, &b);
        let h = RootHeld { ops: 2, last: NOW, ..held(&chain, &b) };
        assert_eq!(RootHeld::from_vsf_bytes(&h.to_vsf_bytes().unwrap()), Ok(h));
        assert!(root_asked(&root_ask().unwrap()));
        assert!(!root_asked(&h.to_vsf_bytes().unwrap()));
        let grant = root_grant(&a, &chain, &pk(&b), &root_command(b"id"), NOW).unwrap();
        let (c, grants) = root_answered(&root_answer(&chain, &[grant.clone(), grant.clone()]).unwrap()).unwrap();
        assert_eq!(c, chain);
        assert_eq!(grants, vec![grant.clone(), grant]);
        assert_eq!(root_answered(&root_answer(&chain, &[]).unwrap()).unwrap().1.len(), 0);
    }

    /// A member the chain has locked signs nothing that is taken.
    #[test]
    fn a_locked_member_is_refused() {
        let (a, b) = (key(1), key(2));
        let mut chain = fleet(&a, &b);
        let grant = root_grant(&a, &chain, &pk(&b), &root_command(b"id"), NOW).unwrap();
        chain.lock(&b, pk(&a), 300);
        assert_eq!(root_take(&held(&chain, &b), &chain, &grant, NOW).err(), Some(RootRefusal::Session(Refusal::LockedOut)));
    }
}
