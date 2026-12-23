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
/// Its icon's content identity (since 2026-12-12, ferros's icons ahead of capsules) lets a device that has the list and not yet the capsule ask the person's other devices for the icon alone and check it; a reader from before takes no `hp` in the value and skips it.
pub const KIST: Kind = Kind {
    what: "kist",
    id_parts: &[p("developer", "ke"), p("option", "hp")],
    value_parts: &[p("capsule", "hb"), p("name", "a"), p("each want's right", "u"), p("each want's reason", "a"), p("where the capsule was fetched from", "nu"), p("each part of its version", "z"), p("its icon's content identity, the BLAKE3 of the capsule's icon section, once a device holding the capsule has read it", "hp")],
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
    value_parts: &[p("tatau's code: 10 arabic, 12 DMS, 16 hexadecimal", "u")],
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

// ── ferros's device settings that follow the person (ferros docs/SETTINGS.md "What follows the person"; owner, 2026-12-11: a person's choice belongs to the identity and follows them to every device). ──
// Each is the person's one choice, written by the settings page of a device that follows them and applied by the identity service of every device that does; a device's own document is never read up into one.

/// A "require attest" guard (ferros docs/AUTH.md "Require attest"): on, its setting changes only by an approve on the attest screen.
/// A device takes an on from here at its next join; an off here turns no device's guard off (that takes an approve on that device).
pub const REQUIRE_ATTEST: Kind = Kind {
    what: "require attest guard",
    id_parts: &[p("the guard: 0 the charge cap, 1 what the device starts into, 2 developer mode", "u")],
    value_parts: &[p("on, 1 or 0", "u")],
    reads: "bool, off while unset",
};

/// The person's keyboard layout on ferros's honeycomb keyboard.
pub const KEYBOARD_LAYOUT: Kind = Kind {
    what: "keyboard layout",
    id_parts: &[FLEET],
    value_parts: &[p("0 Dvorak, 1 QWERTY with Q on the bottom row", "u")],
    reads: "u8",
};

/// How the display's white is set.
pub const DISPLAY_WHITE: Kind = Kind {
    what: "display white",
    id_parts: &[FLEET],
    value_parts: &[p("0 absolute, 1 ambient (the room's white point), 2 paper (its white point and level)", "u")],
    reads: "u8",
};

/// The person's theme.
pub const THEME: Kind = Kind {
    what: "theme",
    id_parts: &[FLEET],
    value_parts: &[p("the theme's place in ferros's list of themes, 0 grey", "u")],
    reads: "u8",
};

/// The scale every app lays its page out by.
pub const APP_SCALE: Kind = Kind {
    what: "app scale",
    id_parts: &[FLEET],
    value_parts: &[p("64ths of an octave either side of one, from -64 (a half) to 64 (twice)", "i")],
    reads: "i8",
};

/// The display's dither.
pub const DISPLAY_DITHER: Kind = Kind {
    what: "display dither",
    id_parts: &[FLEET],
    value_parts: &[p("0 spatial and temporal, 1 spatial only", "u")],
    reads: "u8",
};

/// The light scope's channel.
pub const LIGHT_SCOPE: Kind = Kind {
    what: "light scope",
    id_parts: &[FLEET],
    value_parts: &[p("0 off, 1 to 6 the light sensor's channel the trace follows", "u")],
    reads: "u8",
};

/// The sound mode.
pub const SOUND_MODE: Kind = Kind {
    what: "sound mode",
    id_parts: &[FLEET],
    value_parts: &[p("0 sound, 1 vibrate, 2 silent", "u")],
    reads: "u8",
};

/// A sound class's level under the volume.
pub const SOUND_CLASS_LEVEL: Kind = Kind {
    what: "sound class level",
    id_parts: &[p("the class: 0 media, 1 alert, 2 voice, 3 alarm", "u")],
    value_parts: &[p("sixteenths of an octave under the volume, 0 to 255", "u")],
    reads: "u8",
};

/// The sound classes that play in silent.
pub const SOUND_IN_SILENT: Kind = Kind {
    what: "sound classes that play in silent",
    id_parts: &[FLEET],
    value_parts: &[p("a bit a class: 0 media, 1 alert, 2 voice, 3 alarm", "u")],
    reads: "u8",
};

/// The sound classes that play while do not disturb is on.
pub const SOUND_IN_DO_NOT_DISTURB: Kind = Kind {
    what: "sound classes that play in do not disturb",
    id_parts: &[FLEET],
    value_parts: &[p("a bit a class: 0 media, 1 alert, 2 voice, 3 alarm", "u")],
    reads: "u8",
};

/// Whether an alert's level follows the media's loudness.
pub const SOUND_ALERTS_FOLLOW_MEDIA: Kind = Kind {
    what: "sound alerts follow the media loudness",
    id_parts: &[FLEET],
    value_parts: &[p("0 off, 1 on", "u")],
    reads: "u8",
};

/// A kist's own level under its class, and its mute.
pub const KIST_SOUND: Kind = Kind {
    what: "kist sound",
    id_parts: &[p("the kist's thing, the same across its versions", "ht")],
    value_parts: &[p("sixteenths of an octave under its class, 0 to 255", "u"), p("muted, 1 or 0", "u")],
    reads: "(u8, bool): level, muted",
};

/// What the helm's buttons do.
pub const HELM_BUTTONS: Kind = Kind {
    what: "helm buttons",
    id_parts: &[FLEET],
    value_parts: &[p("a bit a choice, ferros_sys::helm's five, 0 each default", "u")],
    reads: "u8",
};

/// Whether the screen lights only when nothing is near the proximity sensor.
pub const PROXIMITY_WAKE: Kind = Kind {
    what: "proximity wake",
    id_parts: &[FLEET],
    value_parts: &[p("on, 1 or 0", "u")],
    reads: "bool",
};

/// The level the torch lights at.
pub const TORCH_LEVEL: Kind = Kind {
    what: "torch level",
    id_parts: &[FLEET],
    value_parts: &[p("1 to 255 on its perceptual dimmer, 0 the whole dimmer", "u")],
    reads: "u8",
};

/// The torch's strobe.
pub const TORCH_STROBE: Kind = Kind {
    what: "torch strobe",
    id_parts: &[FLEET],
    value_parts: &[p("0 steady, 1 to 193 32nds of an octave up from a flash every 4 s", "u")],
    reads: "u8",
};

/// The lit share of each strobe flash.
pub const TORCH_DUTY: Kind = Kind {
    what: "torch duty",
    id_parts: &[FLEET],
    value_parts: &[p("256ths either side of a half, within 120", "i")],
    reads: "i8",
};

/// When the torch turns itself off.
pub const TORCH_TIMEOUT: Kind = Kind {
    what: "torch timeout",
    id_parts: &[FLEET],
    value_parts: &[p("0 never, 1 to 161 16ths of an octave up from 16 s", "u")],
    reads: "u8",
};

/// A WiFi network the person joined on a ferros device, sealed inside its fact as the person key is (owner, 2026-12-07: "Obviously that stays with our identiy once connected").
/// The name is sealed with the passphrase, so the space names no place the person has been: the id is the name's keyed hash under a key of the fleet key.
pub const WIFI_NETWORK: Kind = Kind {
    what: "WiFi network",
    id_parts: &[p("the network's name hashed under a key of the fleet key", "hb")],
    value_parts: &[p("the fleet key's fingerprint", "hb"), p("the name, the passphrase when it has one and whether it is joined only when asked, sealed under the fleet key", "v")],
    reads: "ferros_space::wifi::Net",
};

/// Whether a kist may ask again for a right the person refused, on ferros (owner, 2026-12-11: "requesting permissions repeatedly, no limit. Do put an option in to disable permission requests").
/// On while unset: a refused right may be asked for again at the person's next action in that kist that needs it; off, a refused right stays refused with nothing asked, until the person changes it in settings.
pub const KIST_MAY_ASK_AGAIN: Kind = Kind {
    what: "kist may ask again",
    id_parts: &[p("developer", "ke"), p("option", "hp")],
    value_parts: &[p("on, 1 or 0", "u")],
    reads: "(bool, i64): on, and the entry's stamp as when; on while unset",
};

/// How coarse the place is that ferros's place-bound pucks (tide, sun, moon, compass, weather) keep and ask a forecast by (owner, 2026-12-13: "let's use morton, pick a default and let the user adjust").
/// The depth of vsf's Morton-coded Dymaxion cell the place is cut to: 6 (a cell some 110 km across) to 14 (some 430 m); 0 or unset the default, depth 10 (some 6.9 km).
/// The place itself is never a fact of the space: only how coarse it is kept.
pub const PLACE_DEPTH: Kind = Kind {
    what: "place depth",
    id_parts: &[FLEET],
    value_parts: &[p("the Dymaxion cell's depth, 6 to 14, 0 the default", "u")],
    reads: "u8",
};

/// The person's answer to a right a kist wants while the kist is not in front (ferros docs/KISTS.md, "Asking at use"; the owner, 2026-12-22).
/// A kind of its own and never a third value of [`KIST_ANSWER`], whose readers take granted as exactly 1: that yes covers the front only, and this one says whether it holds behind.
pub const KIST_ANSWER_BEHIND: Kind = Kind {
    what: "kist answer behind",
    id_parts: &[p("developer", "ke"), p("option", "hp"), p("right", "u")],
    value_parts: &[p("granted behind, 1 or 0", "u")],
    reads: "(bool, i64): granted while the kist is not in front, and the entry's stamp as when; a no while unset",
};

/// One field of the person's contact card (crate::card; owner, 2026-12-22): its text, as the You page shows it.
/// The label is the field's slug, ASCII; a field the person named themselves keeps its shown name as a field of its own beside it.
pub const CARD_FIELD: Kind = Kind {
    what: "card field",
    id_parts: &[p("the field's label", "a")],
    value_parts: &[p("the field's text", "x")],
    reads: "(String, String, i64): label, text, the stamp it was set at",
};

/// The key one card field is sealed under in the document the person's contacts carry (crate::card): minted on first use, replaced when the field is un-shared with anyone.
pub const CARD_FIELD_KEY: Kind = Kind {
    what: "card field key",
    id_parts: &[p("the field's label", "a")],
    value_parts: &[p("the field's key", "kc")],
    reads: "[u8; 32]",
};

/// Whether the person shares one card field with one contact (crate::card).
pub const CARD_SHARE: Kind = Kind {
    what: "card share",
    id_parts: &[p("the contact's handle proof", "hP"), p("the field's label", "a")],
    value_parts: &[p("shared, 1 or 0", "u")],
    reads: "Option<bool>: none while the person never chose for that contact",
};

/// Whether a contact the person newly meets is handed one card field (crate::card).
pub const CARD_SHARE_DEFAULT: Kind = Kind {
    what: "card share default",
    id_parts: &[p("the field's label", "a")],
    value_parts: &[p("handed to new contacts, 1 or 0", "u")],
    reads: "Option<bool>: none while the person never chose",
};

/// Every kind, in the order they were added.
pub const ALL: &[&Kind] = &[&KIST, &KIST_ANSWER, &RIGHT_DEFAULT, &DECK_PLACE, &DECK_VIEW, &DECK_SYNC, &FLEET_DEPARTURE, &TIME_ZONE, &LANGUAGE, &DEVELOPER_PIN, &DO_NOT_DISTURB, &PERSON, &KIST_PEOPLE, &CHOSEN_PERSON, &NUMBER_BASE, &SELF, &PERSON_KEY, &IMAGE_VIEWER_HDR_ROLLOFF, &IMAGE_VIEWER_FRAME_INFO, &KEPT_NFC_TAG, &REQUIRE_ATTEST, &KEYBOARD_LAYOUT, &DISPLAY_WHITE, &THEME, &APP_SCALE, &DISPLAY_DITHER, &LIGHT_SCOPE, &SOUND_MODE, &SOUND_CLASS_LEVEL, &SOUND_IN_SILENT, &SOUND_IN_DO_NOT_DISTURB, &KIST_SOUND, &HELM_BUTTONS, &PROXIMITY_WAKE, &TORCH_LEVEL, &TORCH_STROBE, &TORCH_DUTY, &TORCH_TIMEOUT, &SOUND_ALERTS_FOLLOW_MEDIA, &WIFI_NETWORK, &KIST_MAY_ASK_AGAIN, &PLACE_DEPTH, &KIST_ANSWER_BEHIND, &CARD_FIELD, &CARD_FIELD_KEY, &CARD_SHARE, &CARD_SHARE_DEFAULT];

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
