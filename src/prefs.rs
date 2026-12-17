//! The person's number base, language and image viewer choices as facts of their identity space ([`crate::space`]): one reader and one writer for each, so every device of the person's (ferros's identity service, Photon's FGTW part on desktop and Android, the Opsin crate) reads exactly what another wrote (2026-11-22; owner: "That's an identity preference, not Photon. Same with language.").
//!
//! - **Whose:** the person's, the same on every device of theirs that follows them. Settings flow identity to device only: a device follows these, and nothing reads a device's own setting back into them.
//! - **The kinds** are the registry's ([`crate::space::kinds`]): "language", "number base", "image viewer HDR highlight rolloff", "image viewer frame info panel", each resolved under the person's kind key, which every reader and writer here takes ([`crate::space::kind_key`] of the fleet key).
//! - **The number base**: tatau's code as a VSF `u` (10 arabic, 12 DMS, 16 hexadecimal; [`BASES`]), read width-agnostic. G#8C was DLS, the dozenal linear base, until 2026-12-16 (owner: "that should go so we then have DMS, Arabic and hex"): it is no base now, and a space still holding it reads as none.
//! - **The language**: its ISO 639-3 code as a VSF `wl`, no script or region.
//! - **The image viewer's two switches** (owner, 2026-12-01, for the Opsin crate): HDR highlight rolloff, off while unset, and the frame info panel, on while unset, each a VSF `u0`.
//! - **The id** of every one is the fleet's scope ([`FLEET`]): one choice for the person.
//! - **A write** is stamped past the fact's last write, so the later choice wins the merge whatever the clocks say.

use alloc::vec;
use alloc::vec::Vec;
use vsf::VsfType;

use crate::space::kinds::{self, Kind, KindKey};
use crate::space::Space;

/// The fleet's scope: the id of a fact that is one choice for the whole person (32 zero bytes, as ferros_space's).
pub const FLEET: [u8; 32] = [0; 32];
/// The number bases a person may choose, tatau's codes (Code/tatau `Base`): arabic, DMS, hexadecimal.
pub const BASES: [u8; 3] = [10, 12, 16];

/// The id every fact here is kept under.
pub fn fleet_id() -> Vec<VsfType> {
    vec![VsfType::ke(FLEET.to_vec())]
}

/// The stamp a write of `kind` takes: `now`, or past the fact's last write.
/// WHY: a device whose clock runs behind the one that last wrote would stamp its later choice older, and the merge (greatest stamp wins) would throw the person's newest choice away.
fn stamp(space: &Space, key: &KindKey, kind: &Kind, now: i64) -> i64 {
    space.get(&kind.id(key), &fleet_id()).map_or(now, |e| now.max(e.updated + 1))
}

/// The person's language, its ISO 639-3 code; None until they have chosen one. `key` is the person's kind key.
pub fn language(space: &Space, key: &KindKey) -> Option<[u8; 3]> {
    let e = space.get(&kinds::LANGUAGE.id(key), &fleet_id()).filter(|e| !e.gone)?;
    e.value.iter().find_map(|v| match v {
        VsfType::wl(l) => Some(l.code()),
        _ => None,
    })
}

/// The person chose their language on `by`, one of their devices: written into the space as a VSF `wl`, stamped past its last write. `code` is three lowercase letters (ISO 639-3); anything else is refused (false). True when the space changed.
pub fn set_language(space: &mut Space, key: &KindKey, by: &[u8; 32], code: [u8; 3], now: i64) -> bool {
    // WHY: vsf::Language::new panics on anything but a-z, and the code reaches here from a person's device.
    if !code.iter().all(u8::is_ascii_lowercase) || language(space, key) == Some(code) {
        return false;
    }
    let updated = stamp(space, key, &kinds::LANGUAGE, now);
    space.put(kinds::LANGUAGE.entry(key, fleet_id(), vec![VsfType::wl(vsf::Language::new(code))], updated, *by, false))
}

/// The person's number base, tatau's code; None until they have chosen one, or for one this build does not know. `key` is the person's kind key.
pub fn base(space: &Space, key: &KindKey) -> Option<u8> {
    let e = space.get(&kinds::NUMBER_BASE.id(key), &fleet_id()).filter(|e| !e.gone)?;
    let code = e.value.iter().find_map(|v| v.as_u64())?;
    // WHY: the value came from another device; a code not among BASES (a later build's base) reads as none rather than reaching a screen.
    u8::try_from(code).ok().filter(|c| BASES.contains(c))
}

/// The person chose their number base on `by`, one of their devices: written into the space as a VSF `u`, stamped past its last write. `code` is one of [`BASES`]; anything else is refused (false). True when the space changed.
pub fn set_base(space: &mut Space, key: &KindKey, by: &[u8; 32], code: u8, now: i64) -> bool {
    if !BASES.contains(&code) || base(space, key) == Some(code) {
        return false;
    }
    let updated = stamp(space, key, &kinds::NUMBER_BASE, now);
    space.put(kinds::NUMBER_BASE.entry(key, fleet_id(), vec![VsfType::u(code as usize, false)], updated, *by, false))
}

/// A switch of the person's, as written; None until they have ever set it.
fn switch(space: &Space, key: &KindKey, kind: &Kind) -> Option<bool> {
    let e = space.get(&kind.id(key), &fleet_id()).filter(|e| !e.gone)?;
    e.value.iter().find_map(|v| v.as_u64()).map(|v| v == 1)
}

/// A switch set on `by`: a VSF `u0`, stamped past its last write. True when the space changed; false when the person's choice was already this one.
fn set_switch(space: &mut Space, key: &KindKey, kind: &Kind, by: &[u8; 32], on: bool, now: i64) -> bool {
    if switch(space, key, kind) == Some(on) {
        return false;
    }
    let updated = stamp(space, key, kind, now);
    space.put(kind.entry(key, fleet_id(), vec![VsfType::u0(on)], updated, *by, false))
}

/// Whether the image viewer rolls HDR highlights off (Opsin); off until the person turns it on. `key` is the person's kind key.
pub fn hdr_rolloff(space: &Space, key: &KindKey) -> bool {
    switch(space, key, &kinds::IMAGE_VIEWER_HDR_ROLLOFF).unwrap_or(false)
}

/// The person turned the image viewer's HDR highlight rolloff on or off on `by`, one of their devices. True when the space changed.
pub fn set_hdr_rolloff(space: &mut Space, key: &KindKey, by: &[u8; 32], on: bool, now: i64) -> bool {
    set_switch(space, key, &kinds::IMAGE_VIEWER_HDR_ROLLOFF, by, on, now)
}

/// Whether the image viewer shows its frame info panel (Opsin); on until the person turns it off. `key` is the person's kind key.
pub fn frame_info(space: &Space, key: &KindKey) -> bool {
    switch(space, key, &kinds::IMAGE_VIEWER_FRAME_INFO).unwrap_or(true)
}

/// The person turned the image viewer's frame info panel on or off on `by`, one of their devices. True when the space changed.
pub fn set_frame_info(space: &mut Space, key: &KindKey, by: &[u8; 32], on: bool, now: i64) -> bool {
    set_switch(space, key, &kinds::IMAGE_VIEWER_FRAME_INFO, by, on, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::kind_key;

    const PRO: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];

    fn kk() -> KindKey {
        kind_key(&[0x46; 32])
    }

    /// A space as another device holds it after a hand-over: thru its document, as the fleet carries it.
    fn hand_over(s: &Space) -> Space {
        Space::from_doc(&s.to_doc(0).unwrap()).unwrap()
    }

    #[test]
    fn the_language_crosses_the_fleet_and_the_later_choice_wins() {
        let k = kk();
        let mut a = Space::new();
        assert_eq!(language(&a, &k), None);
        assert!(set_language(&mut a, &k, &PRO, *b"mri", 2000));
        assert!(!set_language(&mut a, &k, &PRO, *b"mri", 2001), "the same choice changes nothing");
        assert!(!set_language(&mut a, &k, &PRO, *b"MRI", 2002), "not a code");
        let mut b = hand_over(&a);
        assert_eq!(language(&b, &k), Some(*b"mri"));
        assert_eq!(language(&b, &kind_key(&[0x47; 32])), None, "another fleet key names another kind");
        // A device whose clock runs behind still writes the later choice.
        assert!(set_language(&mut b, &k, &OTHER, *b"spa", 1500));
        a.merge(hand_over(&b));
        assert_eq!(language(&a, &k), Some(*b"spa"));
        assert_eq!(a.entries()[0].what, "language");
    }

    #[test]
    fn the_base_crosses_the_fleet_and_the_later_choice_wins() {
        let k = kk();
        let mut a = Space::new();
        assert_eq!(base(&a, &k), None);
        assert!(set_base(&mut a, &k, &PRO, 10, 2000));
        assert!(!set_base(&mut a, &k, &PRO, 10, 2001), "the same choice changes nothing");
        assert!(!set_base(&mut a, &k, &PRO, 8, 2002), "not a base");
        assert!(!set_base(&mut a, &k, &PRO, 0x8C, 2003), "DLS is no base since 2026-12-16");
        let mut b = hand_over(&a);
        assert_eq!(base(&b, &k), Some(10));
        assert!(set_base(&mut b, &k, &OTHER, 16, 1500));
        a.merge(hand_over(&b));
        assert_eq!(base(&a, &k), Some(16));
    }

    #[test]
    fn a_base_this_build_does_not_know_reads_as_none() {
        let k = kk();
        let mut a = Space::new();
        a.put(kinds::NUMBER_BASE.entry(&k, fleet_id(), vec![VsfType::u(8, false)], 1, PRO, false));
        assert_eq!(base(&a, &k), None);
        // Written by a wider unsigned, still read.
        a.put(kinds::NUMBER_BASE.entry(&k, fleet_id(), vec![VsfType::u5(10)], 2, PRO, false));
        assert_eq!(base(&a, &k), Some(10));
    }

    #[test]
    fn the_image_viewer_switches_default_then_cross_the_fleet() {
        let k = kk();
        let mut a = Space::new();
        assert!(!hdr_rolloff(&a, &k), "rolloff off while unset");
        assert!(frame_info(&a, &k), "the panel on while unset");
        assert!(set_hdr_rolloff(&mut a, &k, &PRO, true, 3000));
        assert!(!set_hdr_rolloff(&mut a, &k, &PRO, true, 3001), "the same choice changes nothing");
        assert!(set_frame_info(&mut a, &k, &PRO, false, 3000));
        let mut b = hand_over(&a);
        assert!(hdr_rolloff(&b, &k));
        assert!(!frame_info(&b, &k));
        assert_eq!(b.get(&kinds::IMAGE_VIEWER_FRAME_INFO.id(&k), &fleet_id()).unwrap().value, vec![VsfType::u0(false)]);
        // The later choice wins though its device's clock runs behind.
        assert!(set_frame_info(&mut b, &k, &OTHER, true, 100));
        a.merge(hand_over(&b));
        assert!(frame_info(&a, &k));
        assert!(hdr_rolloff(&a, &k));
    }
}
