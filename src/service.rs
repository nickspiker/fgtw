//! The services a device KEEPS (ferros docs/SERVICES.md section 2; owner, 2026-12-29: "We should store that in the vault so it gets fetched once").
//!
//! A service's address record ([`crate::phonebook::RecordKind::ServiceAddressSet`]) is fetched once and kept: the record, its eggs and its set, as one complete VSF document in the embedding's vault, with which of its addresses answered last.
//! A kept copy answers every later ask with no network at all. It is read again on three events only, each of them a call the embedding makes: every address failed ([`reread`]), a peer or a release handed over a record ([`offer`]), the consumer starts after the network changed ([`reread`]).
//! Nothing here runs on a timer, and a working service is never asked whether it is still there.
//!
//! A device never goes back in time: a record no later than the kept one changes nothing, whoever hands it over, so an old record replayed by a peer or a seed cannot move a device back to a dead or captured address.
//!
//! Where the kept copy lives is the embedding's ([`ServiceHold`]): Photon's vault, a ferros service's. The rule that picks between two copies, the document, and the order of tries are written once, here.
//! Nothing here trusts storage or the network: a kept document is verified against the caller's hold on the service key every time it is read, exactly as a fetched one is.

use crate::client::{self, FgtwTransport, PbError};
use crate::phonebook::{key_service, service_set_entries, EggPolicy, Key, Record, ServiceAddr, STRIDE};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use vsf::VsfType;

/// The section a kept service rides in.
const KEPT_SECTION: &str = "service_kept";

/// Which service is meant, and the caller's hold on its key.
/// `policy` is where the three eggs are asked for: an embedding that ships the service key's bundle answers that key with the bundle and [`crate::phonebook::SERVICE_EGGS`].
pub struct Wanted<'a> {
    pub service: &'a [u8; 32],
    /// [`crate::phonebook::service_label`] of the phrase.
    pub label: &'a [u8; 32],
    pub of: Option<u64>,
    pub policy: &'a EggPolicy<'a>,
}

impl Wanted<'_> {
    /// The phonebook key this service's record lives at, and the name its kept copy goes by in the embedding's store.
    pub fn key(&self) -> Key {
        key_service(self.service, self.label, self.of)
    }
    /// Whether these three parts are this service's record, signed as the policy asks.
    fn verifies(&self, rec: &Record, eggs: &[u8], set: &[u8]) -> bool {
        rec.key() == Some(self.key()) && rec.verify_service_set_with(eggs, set, self.policy)
    }
}

/// The embedding's kept services: read one document, write one. `&self` so a process-wide lock (Photon) and a single-threaded cell (a ferros service) both implement it.
pub trait ServiceHold {
    /// The document kept under `key`, as it was given to [`keep`](Self::keep).
    fn kept(&self, key: &Key) -> Option<Vec<u8>>;
    /// Keep `doc` under `key`, replacing what was there. On disk before this returns: a kept record is what stops a device going back in time, and one lost to a crash is a floor lost.
    fn keep(&self, key: &Key, doc: Vec<u8>);
}

/// One service as a device keeps it: its verified record, and which address answered last.
/// Built only by this module, from parts that verified, so its set always reads.
pub struct KeptService {
    rec: Record,
    eggs: Vec<u8>,
    set: Vec<u8>,
    entries: Vec<ServiceAddr>,
    /// Which of `entries` answered last, where one has.
    answered: Option<usize>,
}

impl KeptService {
    /// The record's own time (Eagle oscillations): the floor nothing earlier gets under.
    pub fn published(&self) -> i64 {
        self.rec.epoch()
    }
    /// The three parts as they were signed, for handing the record on to a peer.
    pub fn parts(&self) -> (&Record, &[u8], &[u8]) {
        (&self.rec, &self.eggs, &self.set)
    }
    /// The address that answered last, where one has.
    pub fn answered(&self) -> Option<&ServiceAddr> {
        self.answered.map(|n| &self.entries[n])
    }
    /// The order of tries: the address that answered last first, then every other in the order the signer wrote them.
    pub fn addrs(&self) -> Vec<ServiceAddr> {
        let mut v = self.entries.clone();
        if let Some(n) = self.answered {
            let first = v.remove(n);
            v.insert(0, first);
        }
        v
    }

    fn document(&self) -> Vec<u8> {
        let mut fields = vec![
            (String::from("rec"), VsfType::v(b'r', self.rec.0.to_vec())),
            (String::from("eggs"), VsfType::v(b'r', self.eggs.clone())),
            (String::from("set"), VsfType::v(b'r', self.set.clone())),
        ];
        if let Some(n) = self.answered {
            fields.push((String::from("answered"), VsfType::u(n, false)));
        }
        // Stamped with the record's own time, so the same kept state is the same bytes on every device and no clock is asked.
        vsf::VsfBuilder::new().creation_time_oscillations(self.rec.epoch()).provenance_only().add_section(KEPT_SECTION, fields).build().expect("a kept service of typed fields always encodes")
    }

    /// Read a kept document back for `want`. `None` when the document does not read, or its record is not this service's or does not verify: a kept copy that fails is absence, never data.
    fn read(doc: &[u8], want: &Wanted<'_>) -> Option<Self> {
        let schema = vsf::schema::SectionSchema::new(KEPT_SECTION)
            .field("rec", vsf::schema::TypeConstraint::Any)
            .field("eggs", vsf::schema::TypeConstraint::Any)
            .field("set", vsf::schema::TypeConstraint::Any)
            .field("answered", vsf::schema::TypeConstraint::AnyUnsigned);
        let section = vsf::schema::SectionBuilder::parse_document(schema, doc, None).ok()?;
        let blob = |name: &str| match section.get_fields(name).first().and_then(|f| f.values.first()) {
            Some(VsfType::v(_, b)) => Some(b.clone()),
            _ => None,
        };
        let raw = blob("rec")?;
        // WHY/PROOF: the document comes from storage, and `copy_from_slice` panics on any other length.
        if raw.len() != STRIDE {
            return None;
        }
        let mut a = [0u8; STRIDE];
        a.copy_from_slice(&raw);
        let answered = section.get_fields("answered").first().and_then(|f| f.values.first()).and_then(|v| v.as_u64());
        Self::of_parts(want, &Record(a), &blob("eggs")?, &blob("set")?, answered)
    }

    /// The kept form of three parts, when they are this service's and verify.
    fn of_parts(want: &Wanted<'_>, rec: &Record, eggs: &[u8], set: &[u8], answered: Option<u64>) -> Option<Self> {
        if !want.verifies(rec, eggs, set) {
            return None;
        }
        let entries = service_set_entries(set)?;
        // WHY/PROOF: `answered` is read from storage and indexes `entries` in `addrs` and `answered`; one past the set (a document edited or damaged at rest) would panic there, so it reads as "none answered yet" and the tries start from the signer's first.
        let answered = answered.map(|n| n as usize).filter(|n| *n < entries.len());
        Some(KeptService { rec: *rec, eggs: eggs.to_vec(), set: set.to_vec(), entries, answered })
    }
}

/// The service as this device keeps it, with no network: `None` when it never took a record for it, or the kept one no longer verifies.
pub fn kept<H: ServiceHold>(hold: &H, want: &Wanted<'_>) -> Option<KeptService> {
    KeptService::read(&hold.kept(&want.key())?, want)
}

/// Offer a record from anywhere (a seed's answer, a peer, the release's first copy): kept when it is this service's, verifies, and is LATER than the kept one. Whether the kept copy changed.
/// A record no later than the kept one changes nothing, so the address that answered last stands; a later one starts its tries from the signer's first address.
pub fn offer<H: ServiceHold>(hold: &H, want: &Wanted<'_>, rec: &Record, eggs: &[u8], set: &[u8]) -> bool {
    let Some(new) = KeptService::of_parts(want, rec, eggs, set, None) else { return false };
    if kept(hold, want).is_some_and(|old| old.published() >= new.published()) {
        return false;
    }
    hold.keep(&want.key(), new.document());
    true
}

/// Note that `addr` answered, so the next tries start there. Whether the kept copy changed: `false` when it was already the one, when the service is not kept, or when `addr` is not in its set.
pub fn answered<H: ServiceHold>(hold: &H, want: &Wanted<'_>, addr: &ServiceAddr) -> bool {
    let Some(mut k) = kept(hold, want) else { return false };
    let Some(n) = k.entries.iter().position(|e| e == addr) else { return false };
    if k.answered == Some(n) {
        return false;
    }
    k.answered = Some(n);
    hold.keep(&want.key(), k.document());
    true
}

/// Read the record again over `t` (a seed, or a peer that answers the same ask) and offer it. `Ok(true)` when a later record was kept, `Ok(false)` when the answer was no later than the kept one.
/// The embedding calls this on the events and never otherwise: every address failed, or the consumer starts after the network changed.
pub fn reread<H: ServiceHold, T: FgtwTransport>(hold: &H, t: &T, want: &Wanted<'_>) -> Result<bool, PbError> {
    let (rec, eggs, set) = client::pb_service_fetch(t, want.service, want.label, want.of)?;
    if !want.verifies(&rec, &eggs, &set) {
        return Err(PbError::Unverified(String::from("the service record answered does not verify for the service asked")));
    }
    Ok(offer(hold, want, &rec, &eggs, &set))
}

/// The service, fetched ONCE: the kept copy when there is one, with no network; otherwise one read over `t`, kept before it is returned.
pub fn resolve<H: ServiceHold, T: FgtwTransport>(hold: &H, t: &T, want: &Wanted<'_>) -> Result<KeptService, PbError> {
    if let Some(k) = kept(hold, want) {
        return Ok(k);
    }
    reread(hold, t, want)?;
    kept(hold, want).ok_or(PbError::NotFound)
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use crate::client::FgtwResponse;
    use crate::phonebook::{service_label, ServiceAt, ServiceWay, SERVICE_EGGS};
    use crate::pq::{FleetSigner, KeyBundle, SigningBundle};
    use core::cell::{Cell, RefCell};

    /// A vault of one shelf.
    #[derive(Default)]
    struct Shelf(RefCell<Vec<(Key, Vec<u8>)>>);
    impl ServiceHold for Shelf {
        fn kept(&self, key: &Key) -> Option<Vec<u8>> {
            self.0.borrow().iter().find(|(k, _)| k == key).map(|(_, d)| d.clone())
        }
        fn keep(&self, key: &Key, doc: Vec<u8>) {
            let mut s = self.0.borrow_mut();
            s.retain(|(k, _)| k != key);
            s.push((*key, doc));
        }
    }

    /// A seed that answers every ask with one `pb_rec` document and counts the asks.
    struct Seed {
        answer: RefCell<Vec<u8>>,
        asked: Cell<u32>,
    }
    impl FgtwTransport for Seed {
        fn post(&self, _body: Vec<u8>) -> Result<FgtwResponse, String> {
            self.asked.set(self.asked.get() + 1);
            Ok(FgtwResponse { status: 200, body: self.answer.borrow().clone() })
        }
    }

    fn answer(rec: &Record, eggs: &[u8], set: &[u8]) -> Vec<u8> {
        vsf::VsfBuilder::new()
            .creation_time_oscillations(1)
            .provenance_only()
            .add_section("pb_rec", vec![(String::from("rec"), VsfType::v(b'r', rec.0.to_vec())), (String::from("eggs"), VsfType::v(b'r', eggs.to_vec())), (String::from("set"), VsfType::v(b'r', set.to_vec()))])
            .build()
            .unwrap()
    }

    fn entries() -> Vec<ServiceAddr> {
        vec![
            ServiceAddr { at: ServiceAt::Name { host: "one.example.org".into(), port: 443 }, way: ServiceWay::Https as u64, path: None },
            ServiceAddr { at: ServiceAt::Number("203.0.113.5:80".parse().unwrap()), way: ServiceWay::Http as u64, path: None },
            ServiceAddr { at: ServiceAt::Number("203.0.113.6:80".parse().unwrap()), way: ServiceWay::Http as u64, path: None },
        ]
    }

    fn signed(svc: &SigningBundle, label: &[u8; 32], set: &[ServiceAddr], at: i64) -> (Record, Vec<u8>, Vec<u8>) {
        Record::sign_service_address_set(&svc.public().ed25519(), label, None, set, at, |m| svc.eggs(m, SERVICE_EGGS))
    }

    /// FETCHED ONCE: the first ask reads the seed and keeps the record; every ask after it is answered from the vault with no network, by a fresh reader of the same vault too.
    #[test]
    fn a_service_is_fetched_once_and_answered_from_the_vault_after() {
        let svc = SigningBundle::derive(b"a kept service");
        let (full, key, label): (KeyBundle, _, _) = (svc.public(), svc.public().ed25519(), service_label("satellite images"));
        let for_signer = |who: &[u8; 32]| (who == &key).then(|| (full.clone(), SERVICE_EGGS));
        let policy = EggPolicy { for_signer: &for_signer };
        let want = Wanted { service: &key, label: &label, of: None, policy: &policy };
        let (rec, eggs, set) = signed(&svc, &label, &entries(), 10);
        let (shelf, seed) = (Shelf::default(), Seed { answer: RefCell::new(answer(&rec, &eggs, &set)), asked: Cell::new(0) });

        assert!(kept(&shelf, &want).is_none());
        let first = resolve(&shelf, &seed, &want).expect("the seed's record is taken");
        assert_eq!((seed.asked.get(), first.published(), first.addrs()), (1, 10, entries()));
        for _ in 0..4 {
            assert_eq!(resolve(&shelf, &seed, &want).expect("kept").addrs(), entries());
        }
        assert_eq!(seed.asked.get(), 1, "the vault answered every later ask");
        assert_eq!(shelf.0.borrow().len(), 1);
        assert_eq!(shelf.0.borrow()[0].0, want.key(), "kept under the service's own phonebook key");
    }

    /// The address that answered last is tried first from then on, across a restart; a later record starts again from the signer's first address.
    #[test]
    fn the_address_that_answered_is_tried_first_until_a_later_record() {
        let svc = SigningBundle::derive(b"a kept service that moves");
        let (full, key, label) = (svc.public(), svc.public().ed25519(), service_label("the gateway"));
        let for_signer = |who: &[u8; 32]| (who == &key).then(|| (full.clone(), SERVICE_EGGS));
        let policy = EggPolicy { for_signer: &for_signer };
        let want = Wanted { service: &key, label: &label, of: None, policy: &policy };
        let shelf = Shelf::default();
        let e = entries();
        let (rec, eggs, set) = signed(&svc, &label, &e, 10);
        assert!(offer(&shelf, &want, &rec, &eggs, &set));
        assert!(kept(&shelf, &want).unwrap().answered().is_none());

        assert!(answered(&shelf, &want, &e[2]));
        assert!(!answered(&shelf, &want, &e[2]), "already the one: nothing is written");
        let k = kept(&shelf, &want).unwrap();
        assert_eq!(k.answered(), Some(&e[2]));
        assert_eq!(k.addrs(), vec![e[2].clone(), e[0].clone(), e[1].clone()], "the one that answered, then the rest as written");
        let stranger = ServiceAddr { at: ServiceAt::Number("203.0.113.99:80".parse().unwrap()), way: 0, path: None };
        assert!(!answered(&shelf, &want, &stranger), "an address the set does not hold is not noted");

        let moved = vec![e[1].clone(), e[0].clone()];
        let (rec2, eggs2, set2) = signed(&svc, &label, &moved, 11);
        assert!(offer(&shelf, &want, &rec2, &eggs2, &set2));
        let k = kept(&shelf, &want).unwrap();
        assert_eq!((k.published(), k.answered(), k.addrs()), (11, None, moved));
    }

    /// NEVER BACK IN TIME: an earlier record, or the same one again, changes nothing, whether a peer offers it or a seed answers with it; nor does a record of another label, or one short of the three eggs.
    #[test]
    fn a_kept_service_never_goes_back_in_time() {
        let svc = SigningBundle::derive(b"a kept service under replay");
        let (full, key, label) = (svc.public(), svc.public().ed25519(), service_label("bootstrap"));
        let for_signer = |who: &[u8; 32]| (who == &key).then(|| (full.clone(), SERVICE_EGGS));
        let policy = EggPolicy { for_signer: &for_signer };
        let want = Wanted { service: &key, label: &label, of: None, policy: &policy };
        let shelf = Shelf::default();
        let e = entries();
        let (old, old_eggs, old_set) = signed(&svc, &label, &e[1..], 10);
        let (new, new_eggs, new_set) = signed(&svc, &label, &e[..1], 20);
        assert!(offer(&shelf, &want, &new, &new_eggs, &new_set));
        assert!(answered(&shelf, &want, &e[0]));
        let before = shelf.0.borrow()[0].1.clone();

        assert!(!offer(&shelf, &want, &old, &old_eggs, &old_set), "an earlier record from a peer");
        assert!(!offer(&shelf, &want, &new, &new_eggs, &new_set), "the same record again");
        let seed = Seed { answer: RefCell::new(answer(&old, &old_eggs, &old_set)), asked: Cell::new(0) };
        assert!(matches!(reread(&shelf, &seed, &want), Ok(false)), "an earlier record from a seed");

        let other_label = service_label("the gateway");
        let (stray, stray_eggs, stray_set) = signed(&svc, &other_label, &e, 30);
        assert!(!offer(&shelf, &want, &stray, &stray_eggs, &stray_set), "another service's record, however late");
        *seed.answer.borrow_mut() = answer(&stray, &stray_eggs, &stray_set);
        assert!(matches!(reread(&shelf, &seed, &want), Err(PbError::Unverified(_))));

        let (short, short_eggs, short_set) = Record::sign_service_address_set(&key, &label, None, &e, 40, |m| svc.keypair().eggs(m, SERVICE_EGGS));
        assert!(!offer(&shelf, &want, &short, &short_eggs, &short_set), "one egg where three are asked");

        assert_eq!(shelf.0.borrow()[0].1, before, "the vault was never written");
        assert_eq!(kept(&shelf, &want).unwrap().addrs(), e[..1].to_vec());
    }

    /// A kept document that was damaged or edited at rest is absence, and a note of an address past the set reads as none.
    #[test]
    fn a_damaged_kept_copy_is_absence() {
        let svc = SigningBundle::derive(b"a kept service at rest");
        let (full, key, label) = (svc.public(), svc.public().ed25519(), service_label("carrier icon"));
        let for_signer = |who: &[u8; 32]| (who == &key).then(|| (full.clone(), SERVICE_EGGS));
        let policy = EggPolicy { for_signer: &for_signer };
        let want = Wanted { service: &key, label: &label, of: Some(310410), policy: &policy };
        let shelf = Shelf::default();
        let e = entries();
        let (rec, eggs, set) = Record::sign_service_address_set(&key, &label, Some(310410), &e, 10, |m| svc.eggs(m, SERVICE_EGGS));
        assert!(offer(&shelf, &want, &rec, &eggs, &set));

        let elsewhere = Wanted { service: &key, label: &label, of: Some(311480), policy: &policy };
        assert!(kept(&shelf, &elsewhere).is_none(), "another number of the label is another service");
        shelf.keep(&elsewhere.key(), shelf.kept(&want.key()).unwrap());
        assert!(kept(&shelf, &elsewhere).is_none(), "a document moved to another service's place does not answer for it");

        let past = KeptService { rec, eggs: eggs.clone(), set: set.clone(), entries: e.clone(), answered: Some(7) }.document();
        shelf.keep(&want.key(), past);
        let k = kept(&shelf, &want).expect("the record itself still verifies");
        assert_eq!((k.answered(), k.addrs()), (None, e));

        let mut doc = shelf.kept(&want.key()).unwrap();
        let last = doc.len() - 1;
        doc[last] ^= 1;
        shelf.keep(&want.key(), doc);
        assert!(kept(&shelf, &want).is_none());
    }
}
