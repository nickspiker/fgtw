//! The one dated conversion from the version 0 space to version 1 (owner, 2026-12-01: "Go!"), carrying the person key across and nothing else.
//!
//! Version 1 refuses a version 0 document ([`super::Space::from_doc`]), and every setting in one is left behind (owner, 2026-12-01: no backwards compatibility for settings).
//! One fact in it is not a setting: the person key (version 0's kind 255, written by `person::put`), which signs a fleet's device bindings and roots every kist alias.
//! A fleet that joins version 1 without it mints a new one, and every alias changes; so each device converts its version 0 copy once, carrying that one fact across, never re-minting it.
//!
//! This is the conversion's reader and its write path, and nothing more: it reads the one number 255 and no other kind of version 0, keeps no table of the old codes, and is removed once every fleet has converted.

use super::{kinds, KindKey, Space};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use vsf::file_format::VsfHeader;
use vsf::VsfType;

/// The person key's kind in a version 0 document, its one-byte code; the only version 0 code this reader knows.
const PERSON_KEY_V0: u64 = 255;

/// The person key's fact as a version 0 document held it: its id and value as written (the key's id; the mint stamp, the fleet key's fingerprint and the wrap), when it was written and which device wrote it.
#[derive(Clone, Debug, PartialEq)]
pub struct PersonKeyFact {
    /// The fact's id as written: the person key's id (`person::id`), one `hb`.
    pub id: Vec<VsfType>,
    /// The fact's value as written: the mint stamp (`e6`), the fleet key's fingerprint the key is sealed under (`hb`), the wrap (`v'X'`).
    pub value: Vec<VsfType>,
    /// When it was written, Eagle oscillations: the version 0 entry's own stamp.
    pub updated: i64,
    /// The device that wrote it: the version 0 entry's own writer.
    pub by: [u8; 32],
}

/// The person key's fact from a version 0 space document (opened, as `space::open` gives it), and nothing else of it.
///
/// - Ok(Some): the live person key fact, with its original stamp and writer; should the document hold two (two devices minted at once, neither having heard the other), the one `person::find` opens, the earliest mint stamp and then the smaller id, as the other never would be.
/// - Ok(None): the document holds no live person key fact (none, only a removed one, or none of the person key's shape).
/// - Err: the document does not parse, is not a version 0 space (a version 1 one among them), or its person key entry lacks its stamp or its writer.
///
/// Entries of every other kind are not read at all.
pub fn person_key_of_v0(doc: &[u8]) -> Result<Option<PersonKeyFact>, String> {
    let (header, end) = VsfHeader::decode(doc).map_err(|e| alloc::format!("space v0: {e}"))?;
    let sections = header.sections(doc, end).map_err(|e| alloc::format!("space v0 sections: {e}"))?;
    if sections.iter().find(|s| s.name == "space").and_then(|s| s.uint("version")) != Some(0) {
        return Err("space v0: not a version 0 space".to_string());
    }
    // Each person key fact once, as version 0's merge kept it: per id, the greatest by (written, device, gone, value bytes).
    // A handful at most, so a plain list searched linearly.
    let mut facts: Vec<(PersonKeyFact, bool)> = Vec::new();
    for s in sections.iter().filter(|s| s.name == "entry") {
        // A version 0 kind is an unsigned; a version 1 kind (an `hb`) reads as none here, and such a document never got this far.
        if s.uint("kind") != Some(PERSON_KEY_V0) {
            continue;
        }
        let id = s.get_field("id").map(|f| f.values.clone()).unwrap_or_default();
        let value = s.get_field("value").map(|f| f.values.clone()).unwrap_or_default();
        let updated = s.eagle("updated").ok_or("space v0: the person key without its stamp")?;
        let by = s.bytes32("by").ok_or("space v0: the person key without its writer")?;
        let gone = s.flag("gone");
        let next = (PersonKeyFact { id, value, updated, by }, gone);
        let order = |f: &(PersonKeyFact, bool)| (f.0.updated, f.0.by, f.1, super::bytes_of(&f.0.value));
        match facts.iter_mut().find(|f| super::bytes_of(&f.0.id) == super::bytes_of(&next.0.id)) {
            Some(held) if order(&next) > order(held) => *held = next,
            Some(_) => {}
            None => facts.push(next),
        }
    }
    let first = facts.into_iter().filter(|f| !f.1).filter_map(|(f, _)| crate::person::fields_of(&f.id, &f.value).map(|(id, minted, _, _)| (minted, id)).map(|k| (k, f))).min_by(|a, b| a.0.cmp(&b.0));
    Ok(first.map(|(_, f)| f))
}

/// The conversion: a version 1 space from a version 0 document (opened, as `space::open` gives it under the fleet key, or one a rotation left on the device), holding the person key's fact and nothing else, ready for the caller to seal and push.
///
/// `kk` is the kind key of the fleet key the caller holds now (`space::kind_key(fleet_key)`): the fact goes in under the registry's person key kind hashed under it.
/// The fleet key itself is not needed: the fact's value is carried byte for byte, its wrap sealed under whichever fleet key it was sealed under (its fingerprint says which), and the wrap's associated data (the handle proof, that fingerprint, the key's id) names no kind, so `person::find` opens it in version 1 exactly as it did in version 0, and `person::settle` re-seals it under the current key when it was sealed under an earlier one.
///
/// The caller writes nothing else from the old document: every other fact of version 0 is a setting, and settings do not cross (owner, 2026-12-01).
/// A version 0 document with no person key yields an empty space.
///
/// It writes the fact with its own stamp, writer and value, never thru `person::put`, which seals afresh and stamps the write now.
/// What that means for the merge:
/// - Every device that converts the same version 0 copy writes a byte-identical entry, so their copies merge without a change and nothing goes round the fleet but the one conversion.
/// - Two copies of the same person key (one id, so one fact) merge as in version 0, the greatest by (written, device, gone, value bytes): a copy re-sealed under the current fleet key after a shrink was written later than the copy sealed under the key before it, and still wins over it.
/// - A fresh stamp would instead outrank every sibling's copy of the same key, whatever key that copy was sealed under, so the last device to convert would decide the fact.
/// - A person key minted elsewhere meanwhile (a device that joined version 1 with none) has another id, so it is another fact and is never merged against the carried one: both are kept, and `person::find` opens the one with the earliest mint stamp (the value's `minted`, never the write stamp `updated`), then the smaller id.
/// - So the carried key wins over a re-minted one exactly when its mint stamp is earlier (or equal, with the smaller id), and the device that minted drops its own at its next settle (`person::Settled::Opened`); the write stamp this conversion keeps plays no part in that choice.
///
/// Err as [`person_key_of_v0`].
pub fn convert_v0(doc: &[u8], kk: &KindKey) -> Result<Space, String> {
    let mut space = Space::new();
    if let Some(f) = person_key_of_v0(doc)? {
        space.put(kinds::PERSON_KEY.entry(kk, f.id, f.value, f.updated, f.by, false));
    }
    Ok(space)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::person;
    use alloc::vec;
    use vsf::file_format::VsfSection;
    use vsf::types::EtType;
    use vsf::VsfBuilder;

    const HP: [u8; 32] = [0x11; 32];
    const FK: [u8; 32] = [0x22; 32];
    const ME: [u8; 32] = [0x44; 32];
    const SIB: [u8; 32] = [0x55; 32];

    /// One version 0 entry as version 0's `Space::to_doc` wrote it (copied from `git show ef55ea0^:src/space.rs` for this test only).
    struct V0 {
        kind: u8,
        id: Vec<VsfType>,
        value: Vec<VsfType>,
        updated: i64,
        by: [u8; 32],
        gone: bool,
    }

    /// A version 0 document: a `space` section with `version` 0, then an `entry` section per entry, its kind a one-byte unsigned.
    fn v0_doc(entries: &[V0]) -> Vec<u8> {
        let mut head = VsfSection::new("space");
        head.add_field("version", VsfType::u(0, false));
        let mut b = VsfBuilder::new().creation_time_oscillations(1 << 20).provenance_only().add_section_direct(head);
        for e in entries {
            let mut s = VsfSection::new("entry");
            s.add_field("kind", VsfType::u(e.kind as usize, false));
            s.add_field_multi("id", e.id.clone());
            if !e.value.is_empty() {
                s.add_field_multi("value", e.value.clone());
            }
            s.add_field("updated", VsfType::e(EtType::e6(e.updated)));
            s.add_field("by", VsfType::ke(e.by.to_vec()));
            if e.gone {
                s.add_field("gone", VsfType::u(1, false));
            }
            b = b.add_section_direct(s);
        }
        b.build().unwrap()
    }

    /// A person key fact as `person::put` seals it (the wrap is the same in both versions: the seal's context and associated data name no kind), its id and value taken out to be written as version 0 did.
    fn sealed_fact(key: &[u8; 32], minted: i64) -> (Vec<VsfType>, Vec<VsfType>) {
        let mut s = Space::new();
        person::put(&mut s, key, minted, &HP, &FK, &ME, minted).unwrap();
        let e = s.entries()[0].clone();
        (e.id, e.value)
    }

    /// The language (8) and number base (14) of version 0, two settings that do not cross.
    fn two_settings() -> [V0; 2] {
        [
            V0 { kind: 8, id: vec![VsfType::ke(vec![0; 32])], value: vec![VsfType::wl(vsf::Language::new(*b"mri"))], updated: 30, by: SIB, gone: false },
            V0 { kind: 14, id: vec![VsfType::ke(vec![0; 32])], value: vec![VsfType::u(12, false)], updated: 31, by: SIB, gone: false },
        ]
    }

    #[test]
    fn reads_the_person_key_and_nothing_else() {
        let key = person::mint(&[&[7u8; 32], &[8u8; 32]]).unwrap();
        let (id, value) = sealed_fact(&key, 100);
        let [a, b] = two_settings();
        let doc = v0_doc(&[a, V0 { kind: 255, id: id.clone(), value: value.clone(), updated: 150, by: SIB, gone: false }, b]);
        let f = person_key_of_v0(&doc).unwrap().unwrap();
        assert_eq!((f.updated, f.by), (150, SIB));
        assert_eq!(super::super::bytes_of(&f.id), super::super::bytes_of(&id));
        assert_eq!(super::super::bytes_of(&f.value), super::super::bytes_of(&value));
    }

    #[test]
    fn the_conversion_carries_the_key_with_its_old_stamp() {
        let key = person::mint(&[&[7u8; 32], &[8u8; 32]]).unwrap();
        let (id, value) = sealed_fact(&key, 100);
        let [a, b] = two_settings();
        let doc = v0_doc(&[a, V0 { kind: 255, id, value, updated: 150, by: SIB, gone: false }, b]);
        let kk = crate::space::kind_key(&FK);
        let s = convert_v0(&doc, &kk).unwrap();
        // The person key's fact alone, under the registry's kind, its stamp and writer the version 0 entry's.
        assert_eq!(s.entries().len(), 1);
        let e = &s.entries()[0];
        assert_eq!((e.kind, e.what.as_str(), e.updated, e.by), (kinds::PERSON_KEY.id(&kk), kinds::PERSON_KEY.what, 150, SIB));
        assert_eq!(person::find(&s, &HP, &FK), person::Found::Key { key, id: person::id(&key), minted: 100 });
        // As sealed, pushed and read back by a sibling: still the key, still the old stamp.
        let back = Space::from_doc(&s.to_doc(200).unwrap()).unwrap();
        assert_eq!(back, s);
        assert_eq!(person::find(&back, &HP, &FK), person::Found::Key { key, id: person::id(&key), minted: 100 });
    }

    #[test]
    fn a_version_one_document_is_refused() {
        let key = person::mint(&[&[7u8; 32], &[8u8; 32]]).unwrap();
        let mut s = Space::new();
        person::put(&mut s, &key, 100, &HP, &FK, &ME, 100).unwrap();
        let doc = s.to_doc(101).unwrap();
        assert_eq!(person_key_of_v0(&doc), Err("space v0: not a version 0 space".to_string()));
        assert!(convert_v0(&doc, &crate::space::kind_key(&FK)).is_err());
        assert!(person_key_of_v0(b"not a document").is_err());
    }

    #[test]
    fn no_person_key_yields_an_empty_space() {
        let key = person::mint(&[&[7u8; 32], &[8u8; 32]]).unwrap();
        let (id, _) = sealed_fact(&key, 100);
        let [a, b] = two_settings();
        let kk = crate::space::kind_key(&FK);
        let doc = v0_doc(&[a, b]);
        assert_eq!(person_key_of_v0(&doc), Ok(None));
        assert_eq!(convert_v0(&doc, &kk), Ok(Space::new()));
        // A removed one is none either.
        let doc = v0_doc(&[V0 { kind: 255, id, value: vec![], updated: 150, by: SIB, gone: true }]);
        assert_eq!(person_key_of_v0(&doc), Ok(None));
        assert_eq!(convert_v0(&doc, &kk), Ok(Space::new()));
    }

    /// The merge consequence as `convert_v0` documents it: two devices converting one copy agree byte for byte, and a key minted meanwhile elsewhere loses to the carried one by its later mint stamp, though written later.
    #[test]
    fn conversions_agree_and_a_later_mint_loses() {
        let key = person::mint(&[&[7u8; 32], &[8u8; 32]]).unwrap();
        let (id, value) = sealed_fact(&key, 100);
        let doc = v0_doc(&[V0 { kind: 255, id, value, updated: 150, by: SIB, gone: false }]);
        let kk = crate::space::kind_key(&FK);
        let (mut a, b) = (convert_v0(&doc, &kk).unwrap(), convert_v0(&doc, &kk).unwrap());
        assert_eq!(a.digest(), b.digest());
        assert!(!a.merge(b));
        // A device that joined version 1 with none minted its own, written long after.
        let other = person::mint(&[&[9u8; 32], &[10u8; 32]]).unwrap();
        let mut c = Space::new();
        person::put(&mut c, &other, 1 << 30, &HP, &FK, &ME, 1 << 30).unwrap();
        a.merge(c);
        assert_eq!(a.entries().len(), 2);
        assert_eq!(person::find(&a, &HP, &FK), person::Found::Key { key, id: person::id(&key), minted: 100 });
    }
}
