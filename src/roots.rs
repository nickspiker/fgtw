//! The identity's roots from a typed handle: the ONE place in the stack where a handle becomes the identity seed and the handle proof.
//!
//! Today both are derived from the handle's text (ihi): the seed is `handle_to_hash`, the proof is the memory-hard `handle_proof` over it.
//! The owner's identity sketch (IDENTITY.md) replaces this: the handle becomes a key in a lookup table that returns an identity key which never changes, and a typed handle yields no secret.
//! Every embedding (Photon, ferros's identity service, ferros-bridge's attest) takes `Roots` from here and never derives them itself, so that change lands in this file and nowhere else.

/// The identity's two roots. The seed is a secret (the identity's signing keys derive from it) and is overwritten when this is dropped; the proof is public, the fleet's name on the wire.
pub struct Roots {
    pub identity_seed: [u8; 32],
    pub handle_proof: [u8; 32],
}

impl Drop for Roots {
    fn drop(&mut self) {
        // SAFETY: the field is a live, exclusively borrowed 32-byte array; the volatile write keeps the overwrite from being optimised away as a dead store.
        unsafe { core::ptr::write_volatile(&mut self.identity_seed, [0u8; 32]) };
    }
}

impl Roots {
    /// From the identity seed, for a caller that hashed the handle itself (ferros's attest screen, whose keyboard carries only the codes of the characters it can type). Runs the memory-hard proof: about 24 MB and a noticeable fraction of a second.
    pub fn from_seed(identity_seed: [u8; 32]) -> Self {
        let handle_proof = *ihi::handle_proof(&blake3::Hash::from_bytes(identity_seed)).as_bytes();
        Self { identity_seed, handle_proof }
    }

    /// From the handle exactly as typed: no trim, no case fold, no normalisation beyond the NFC that vsf's `x` text encoding is defined over. A mistyped handle names someone else.
    #[cfg(feature = "roots-handle")]
    pub fn from_handle(handle: &str) -> Self {
        Self::from_seed(*ihi::handle_to_hash(handle).as_bytes())
    }
}

#[cfg(all(test, feature = "roots-handle"))]
mod tests {
    use super::*;

    #[test]
    fn a_handle_gives_the_roots_ihi_gives() {
        let handle = "a handle nobody holds";
        let roots = Roots::from_handle(handle);
        assert_eq!(roots.identity_seed, *ihi::handle_to_hash(handle).as_bytes());
        assert_eq!(roots.handle_proof, *ihi::handle_to_proof(handle).as_bytes());
        assert_eq!(Roots::from_seed(roots.identity_seed).handle_proof, roots.handle_proof, "the seed alone gives the same proof");
    }

    #[test]
    fn a_handle_is_taken_as_typed() {
        assert_ne!(Roots::from_handle("Handle").identity_seed, Roots::from_handle("handle").identity_seed);
        assert_ne!(Roots::from_handle("handle ").identity_seed, Roots::from_handle("handle").identity_seed);
    }
}
