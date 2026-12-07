//! Every kind of fact the person's space holds, in one registry (owner, 2026-12-01: "Needs fixed, go for it"; no numbered kinds, no backwards compatibility).
//!
//! - **A kind is a keyed hash**: BLAKE3 keyed with the person's kind key over the kind's description, its English words ([`kind_id`]).
//! - **The kind key** is derived one way from the fleet key the space is sealed under ([`kind_key`]), so every device of the fleet and Photon derive it with nothing stored, and the codes of one person's kinds say nothing about another's.
//! - **The words ride with every fact** as a VSF `a` (the entry's `what`), so a human reading the document sees what each fact is, and a device that holds a later fleet key derives every kind again from them ([`super::Space::rekey`]): no device keeps a fleet key once it is replaced.
//! - **English** is the language of every description, and the hash is over the English phrasing alone.
//!
//! A crate adds a kind here, a [`Kind`] with its words and its typed shape, appended to [`ALL`], and reads and writes it as `space.get(&KIND.id(&kind_key), &id)` and `space.put(KIND.entry(&kind_key, id, value, updated, by, gone))`.
//! A reader never sees a number: it resolves a kind by its registry entry and the kind key.

use super::Entry;
use alloc::string::String;
use alloc::vec::Vec;
use vsf::VsfType;

/// The context the kind key is derived under, from the fleet key.
pub const KIND_KEY_CONTEXT: &str = "fgtw space kind 2026-12-01";

/// The key one person's kinds are hashed under: one way from their fleet key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KindKey([u8; 32]);

impl KindKey {
    /// The kind key of the fleet whose key is `fleet_key` ([`kind_key`]).
    pub fn of(fleet_key: &[u8; 32]) -> KindKey {
        kind_key(fleet_key)
    }
}

impl core::fmt::Debug for KindKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KindKey(..)")
    }
}

/// The kind key from the fleet key: `blake3::derive_key("fgtw space kind 2026-12-01", fleet_key)`.
pub fn kind_key(fleet_key: &[u8; 32]) -> KindKey {
    KindKey(blake3::derive_key(KIND_KEY_CONTEXT, fleet_key))
}

/// A kind's id in one person's space: `blake3::keyed_hash(kind_key, what)`, over the description's English words.
pub fn kind_id(kind_key: &KindKey, what: &str) -> [u8; 32] {
    *blake3::keyed_hash(&kind_key.0, what.as_bytes()).as_bytes()
}

/// One part of a fact's id or value: what it is, in words, and the VSF type it is written as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub what: &'static str,
    pub vsf: &'static str,
}

const fn p(what: &'static str, vsf: &'static str) -> Part {
    Part { what, vsf }
}

/// A kind of fact: its description (what its id is hashed from), the VSF fields that make its id and its value, and the Rust type a reader of it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// The kind's description, short English words: the one thing its id is hashed from.
    pub what: &'static str,
    /// The typed values that name which fact of the kind it is, in order.
    pub id_parts: &'static [Part],
    /// The typed values of the fact itself, in order (a part that repeats says so in its words).
    pub value_parts: &'static [Part],
    /// The Rust type its reader hands back.
    pub reads: &'static str,
}

impl Kind {
    /// This kind's id in the space of the person whose kind key is `key`.
    pub fn id(&self, key: &KindKey) -> [u8; 32] {
        kind_id(key, self.what)
    }

    /// A fact of this kind, its id hashed under `key` and its words carried with it.
    pub fn entry(&self, key: &KindKey, id: Vec<VsfType>, value: Vec<VsfType>, updated: i64, by: [u8; 32], gone: bool) -> Entry {
        Entry { kind: self.id(key), what: String::from(self.what), id, value, updated, by, gone }
    }
}

/// The fleet's scope as an id part: one choice for the whole person (32 zero bytes).
const FLEET: Part = p("the fleet's scope", "ke");

/// A kist the person stowed.
pub const KIST: Kind = Kind {
    what: "kist",
    id_parts: &[p("developer", "ke"), p("option", "hp")],
    value_parts: &[p("capsule", "hb"), p("name", "a"), p("each want's right", "u"), p("each want's reason", "a"), p("where the capsule was fetched from", "nu"), p("each part of its version", "z")],
    reads: "([u8; 32], String, Vec<(u8, String)>): capsule, name, wants",
};

/// The person's answer to a right a kist wants.
pub const KIST_ANSWER: Kind = Kind {
    what: "kist answer",
    id_parts: &[p("developer", "ke"), p("option", "hp"), p("right", "u")],
    value_parts: &[p("granted, 1 or 0", "u")],
    reads: "(bool, i64): granted, and the entry's stamp as when",
};

/// The person's default for a right.
pub const RIGHT_DEFAULT: Kind = Kind {
    what: "right default",
    id_parts: &[p("right", "u")],
    value_parts: &[p("on, 1 or 0", "u")],
    reads: "bool",
};

/// A circle's place on the deck.
pub const DECK_PLACE: Kind = Kind {
    what: "deck place",
    id_parts: &[p("scope, the fleet's or a device's", "ke"), p("settings, or the kist's developer", "d or ke"), p("the kist's option", "hp")],
    value_parts: &[p("x, y, radius, turn cos, turn sin", "i")],
    reads: "[i64; 5]",
};

/// The deck's view.
pub const DECK_VIEW: Kind = Kind {
    what: "deck view",
    id_parts: &[p("scope, the fleet's or a device's", "ke")],
    value_parts: &[p("x, y, cos, sin", "i")],
    reads: "[i64; 4]",
};

/// Whether a device's deck follows the fleet's.
pub const DECK_SYNC: Kind = Kind {
    what: "deck sync",
    id_parts: &[p("device", "ke")],
    value_parts: &[p("on, 1 or 0", "u")],
    reads: "bool, on while unset",
};

/// A member leaving the fleet: its signed departure request, or once denied the signed deny.
pub const FLEET_DEPARTURE: Kind = Kind {
    what: "fleet departure",
    id_parts: &[p("the leaving device", "ke")],
    value_parts: &[p("the signed request or deny", "v")],
    reads: "Vec<u8>: the frame",
};

/// The person's time zone.
pub const TIME_ZONE: Kind = Kind {
    what: "time zone",
    id_parts: &[FLEET],
    value_parts: &[p("automatic, 1 or 0", "u"), p("the IANA id by hand, when there is one", "a")],
    reads: "(bool, String): automatic, the zone by hand",
};

/// The person's language.
pub const LANGUAGE: Kind = Kind {
    what: "language",
    id_parts: &[FLEET],
    value_parts: &[p("the ISO 639-3 code", "wl")],
    reads: "[u8; 3]",
};

/// A developer the person trusted on first stow.
pub const DEVELOPER_PIN: Kind = Kind {
    what: "developer pin",
    id_parts: &[p("developer", "ke")],
    value_parts: &[p("the bundle's commitment", "hp"), p("the developer's name, when given", "a")],
    reads: "([u8; 32], Option<String>): commitment, name",
};

/// Do not disturb.
pub const DO_NOT_DISTURB: Kind = Kind {
    what: "do not disturb",
    id_parts: &[FLEET],
    value_parts: &[p("on, 1 or 0", "u")],
    reads: "bool",
};

/// One of the person's people.
pub const PERSON: Kind = Kind {
    what: "person",
    id_parts: &[p("the handle proof", "hP")],
    value_parts: &[p("the person, fgtw::people::Person", "v")],
    reads: "fgtw::people::Person",
};

/// A kist's people: all of them, or the chosen ones.
pub const KIST_PEOPLE: Kind = Kind {
    what: "kist people",
    id_parts: &[p("developer", "ke"), p("option", "hp")],
    value_parts: &[p("all 1, or chosen 0", "u")],
    reads: "bool, all while unset",
};

/// A person the person picked for a kist whose people are the chosen ones.
pub const CHOSEN_PERSON: Kind = Kind {
    what: "chosen person",
    id_parts: &[p("developer", "ke"), p("option", "hp"), p("the person's handle proof", "hP")],
    value_parts: &[p("1 while picked, a tombstone once unpicked", "u")],
    reads: "[u8; 32]: the handle proof",
};

/// The person's number base.
pub const NUMBER_BASE: Kind = Kind {
    what: "number base",
    id_parts: &[FLEET],
    value_parts: &[p("tatau's code: 10 arabic, 12 DMS, 16 hexadecimal, G#8C DLS", "u")],
    reads: "u8",
};

/// The person's own preferred name and avatar pin, one fact per field.
pub const SELF: Kind = Kind {
    what: "self",
    id_parts: &[FLEET, p("the field's label", "a")],
    value_parts: &[p("the name", "x"), p("the avatar pin, key and lookup", "ge")],
    reads: "(Vec<u8>, i64): the value, the stamp as its revision",
};

/// The person key, sealed under the fleet key (crate::person).
pub const PERSON_KEY: Kind = Kind {
    what: "person key",
    id_parts: &[p("the key's id", "hb")],
    value_parts: &[p("when it was minted", "e"), p("the fleet key's fingerprint", "hb"), p("the key sealed under the fleet key", "v")],
    reads: "crate::person::Found",
};

/// Opsin's image viewer: whether HDR highlights roll off (owner, 2026-12-01).
pub const IMAGE_VIEWER_HDR_ROLLOFF: Kind = Kind {
    what: "image viewer HDR highlight rolloff",
    id_parts: &[FLEET],
    value_parts: &[p("on or off", "u0")],
    reads: "bool, off while unset",
};

/// Opsin's image viewer: whether the frame info panel shows (owner, 2026-12-01).
pub const IMAGE_VIEWER_FRAME_INFO: Kind = Kind {
    what: "image viewer frame info panel",
    id_parts: &[FLEET],
    value_parts: &[p("on or off", "u0")],
    reads: "bool, on while unset",
};

/// An NFC tag the person keeps to attest with (ferros, docs/AUTH.md "A tag is the person's"; owner, 2026-12-06: "my glasses should likely unlock my phone unless I re-register").
/// The tag is the person's, not a device's: each device of theirs makes its own wrap for it, and none of that wrap is here. Forgotten, a tombstone, so every device lets its wrap go.
pub const KEPT_NFC_TAG: Kind = Kind {
    what: "kept NFC tag",
    id_parts: &[p("the tag's UID, 4, 7 or 10 bytes", "vb")],
    value_parts: &[p("when it was kept", "e")],
    reads: "(Vec<u8>, i64): the UID, when it was kept",
};

/// Every kind, in the order they were added.
pub const ALL: &[&Kind] = &[&KIST, &KIST_ANSWER, &RIGHT_DEFAULT, &DECK_PLACE, &DECK_VIEW, &DECK_SYNC, &FLEET_DEPARTURE, &TIME_ZONE, &LANGUAGE, &DEVELOPER_PIN, &DO_NOT_DISTURB, &PERSON, &KIST_PEOPLE, &CHOSEN_PERSON, &NUMBER_BASE, &SELF, &PERSON_KEY, &IMAGE_VIEWER_HDR_ROLLOFF, &IMAGE_VIEWER_FRAME_INFO, &KEPT_NFC_TAG];

/// The registry's kind whose id under `key` is `kind`; None for a kind this build does not know (a later build's, kept as it is).
pub fn find(key: &KindKey, kind: &[u8; 32]) -> Option<&'static Kind> {
    ALL.iter().copied().find(|k| k.id(key) == *kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_description_is_its_own_and_ascii() {
        for (i, a) in ALL.iter().enumerate() {
            assert!(a.what.is_ascii() && !a.what.is_empty(), "{}", a.what);
            for b in &ALL[i + 1..] {
                assert_ne!(a.what, b.what);
            }
        }
    }

    #[test]
    fn a_kind_is_the_keyed_hash_of_its_words_under_the_fleets_key() {
        let (one, two) = (kind_key(&[1; 32]), kind_key(&[2; 32]));
        assert_eq!(one, KindKey(blake3::derive_key("fgtw space kind 2026-12-01", &[1; 32])));
        assert_eq!(LANGUAGE.id(&one), *blake3::keyed_hash(&blake3::derive_key("fgtw space kind 2026-12-01", &[1; 32]), b"language").as_bytes());
        for k in ALL {
            assert_ne!(k.id(&one), k.id(&two), "{}: another person's kinds are other ids", k.what);
            assert_eq!(find(&one, &k.id(&one)), Some(*k));
            assert_eq!(find(&two, &k.id(&one)), None, "{}: one person's id names nothing under another's key", k.what);
        }
        let ids: Vec<[u8; 32]> = ALL.iter().map(|k| k.id(&one)).collect();
        for (i, a) in ids.iter().enumerate() {
            assert!(!ids[i + 1..].contains(a));
        }
    }
}
