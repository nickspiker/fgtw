//! The punch wire format — the two messages traversal puts on the socket.
//!
//! This is the single encoder for every consumer. Photon's `FgtwMessage::PunchProbe` / `PunchProbeAck` arms delegate here rather than carrying their own copy, so the format cannot drift between implementations.
//!
//! # Shape (the one identity flag day, 2026-12-22; security audit NET-04)
//!
//! Both messages are device-signed envelopes ([`crate::pq::signed_frame`]): the signature covers the whole file, the stamp included, and a reader takes one only thru [`crate::pq::open_frame`].
//! Before the flag day the signature covered a 32-byte header hash alone, so a captured probe was a credential for ever; that form is not read any more.
//! `ask` is the probe's correlator, chosen fresh by the prober and echoed by the ack, so the prober can tell which candidate round-tripped.
//! The ack adds `obs`, the address the responder saw the probe arrive from, which is what makes an ack double as a reflexive-address echo.
//! Freshness is the receiver's to judge from `timestamp`, which the signature now covers.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use vsf::file_format::VsfHeader;
use vsf::types::VsfType;

use super::DevicePubkey;

/// Section name for a probe.
const SECTION_PROBE: &str = "punch";
/// Section name for an ack.
const SECTION_ACK: &str = "punch_ack";
/// Field name carrying the correlator in both.
const FIELD_ASK: &str = "ask";
/// Field name carrying the observed address in an ack.
const FIELD_OBSERVED: &str = "obs";

/// A punch message on the wire. The device named is the one whose signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PunchMessage {
    /// A hole-punch probe fired at one candidate address.
    Probe {
        timestamp: i64,
        sender_pubkey: DevicePubkey,
        ask: [u8; 32],
    },
    /// The reply to a [`PunchMessage::Probe`]. Echoes the probe's `ask` so the prober can match which candidate round-tripped, and carries `observed_addr` so the ack doubles as a reflexive echo.
    ProbeAck {
        timestamp: i64,
        responder_pubkey: DevicePubkey,
        ask: [u8; 32],
        observed_addr: SocketAddr,
    },
}

impl PunchMessage {
    /// Encode to a full VSF file signed by `signer`, whose device key is the one the reader will see; the variant's own key field is not consulted.
    pub fn to_vsf_bytes(&self, signer: &(impl crate::pq::FleetSigner + ?Sized)) -> Result<Vec<u8>, String> {
        let (name, timestamp, ask, observed) = match self {
            PunchMessage::Probe { timestamp, ask, .. } => (SECTION_PROBE, *timestamp, ask, None),
            PunchMessage::ProbeAck { timestamp, ask, observed_addr, .. } => (SECTION_ACK, *timestamp, ask, Some(observed_addr)),
        };
        let mut section = vsf::VsfSection::new(name);
        section.add_field(FIELD_ASK, VsfType::hb(ask.to_vec()));
        if let Some(addr) = observed {
            section.add_field(FIELD_OBSERVED, VsfType::hb(socketaddr_to_bytes(addr)));
        }
        // One egg, the Ed25519 anchor (owner, 2026-12-22): a probe and its ack are path chatter sent to every candidate address, a forged one buys a wrong address for traffic that is sealed anyway, and the lattice egg is 700 bytes on each.
        crate::pq::signed_frame(section, signer.keypair(), timestamp)
    }

    /// Decode and VERIFY a punch message. `Ok(None)` means "a valid VSF file, but not one of ours" — the caller should pass it to its own dispatch rather than treating it as an error, which is what lets photon try this decoder first on a shared socket.
    pub fn from_vsf_bytes(bytes: &[u8]) -> Result<Option<Self>, String> {
        // WHY/PROOF: datagrams arrive from any sender on the shared socket — a short one would panic the magic slice.
        if bytes.len() < 4 || &bytes[0..3] != "RÅ".as_bytes() || bytes[3] != b'<' {
            return Err("not a VSF file (invalid magic)".to_string());
        }
        let (header, header_end) = VsfHeader::decode(bytes).map_err(|e| format!("failed to parse VSF header: {e}"))?;
        let name = header.primary_section(bytes, header_end).map_err(|e| format!("failed to parse section: {e}"))?.name;
        if name != SECTION_PROBE && name != SECTION_ACK {
            return Ok(None);
        }
        let (section, signer) = crate::pq::open_frame(bytes)?;
        let timestamp = header_timestamp(&header)?;
        let field = |want: &str| section.fields.iter().find(|f| f.name == want).and_then(|f| f.values.first());
        // WHY try_from: the field is a stranger's bytes, and a correlator of another length is not one.
        let ask = match field(FIELD_ASK) {
            Some(VsfType::hb(b)) => <[u8; 32]>::try_from(b.as_slice()).map_err(|_| format!("{name}: ask is not 32 bytes"))?,
            _ => return Err(format!("{name} missing ask")),
        };
        if name == SECTION_PROBE {
            return Ok(Some(PunchMessage::Probe { timestamp, sender_pubkey: signer, ask }));
        }
        let observed_addr = match field(FIELD_OBSERVED) {
            Some(VsfType::hb(b)) => bytes_to_socketaddr(b),
            _ => None,
        }
        .ok_or_else(|| format!("{SECTION_ACK} missing observed_addr"))?;
        Ok(Some(PunchMessage::ProbeAck { timestamp, responder_pubkey: signer, ask, observed_addr }))
    }
}

/// A socket address as bytes: IPv4 → 4 + 2 (port, big-endian) = 6; IPv6 → 16 + 2 = 18.
pub fn socketaddr_to_bytes(addr: &SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::new();
    match addr.ip() {
        IpAddr::V4(v4) => bytes.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => bytes.extend_from_slice(&v6.octets()),
    }
    bytes.extend_from_slice(&addr.port().to_be_bytes());
    bytes
}

/// Inverse of [`socketaddr_to_bytes`]; `None` on any length other than 6 or 18.
pub fn bytes_to_socketaddr(bytes: &[u8]) -> Option<SocketAddr> {
    match bytes.len() {
        6 => {
            let ip = IpAddr::V4(core::net::Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            ));
            Some(SocketAddr::new(
                ip,
                u16::from_be_bytes([bytes[4], bytes[5]]),
            ))
        }
        18 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[0..16]);
            let ip = IpAddr::V6(core::net::Ipv6Addr::from(octets));
            Some(SocketAddr::new(
                ip,
                u16::from_be_bytes([bytes[16], bytes[17]]),
            ))
        }
        _ => None,
    }
}

fn header_timestamp(header: &VsfHeader) -> Result<i64, String> {
    use vsf::types::EtType;
    match &header.creation_time {
        Some(VsfType::e(EtType::e6(v))) => Ok(*v),
        _ => Err("invalid header timestamp".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use vsf::VsfBuilder;

    fn key() -> Keypair {
        Keypair::from_seed(&[7u8; 32])
    }

    fn probe() -> PunchMessage {
        PunchMessage::Probe { timestamp: 12345, sender_pubkey: key().public.to_bytes(), ask: [9u8; 32] }
    }

    fn ack(addr: &str) -> PunchMessage {
        PunchMessage::ProbeAck { timestamp: 12345, responder_pubkey: key().public.to_bytes(), ask: [9u8; 32], observed_addr: addr.parse().unwrap() }
    }

    #[test]
    fn every_message_round_trips() {
        for m in [probe(), ack("203.0.113.9:4383"), ack("[2001:db8::1]:4383")] {
            let bytes = m.to_vsf_bytes(&key()).unwrap();
            assert_eq!(PunchMessage::from_vsf_bytes(&bytes).unwrap(), Some(m));
        }
    }

    /// The device a reader sees is the one that signed, whatever the variant's own key field said.
    #[test]
    fn the_signer_is_the_sender() {
        let lying = PunchMessage::Probe { timestamp: 1, sender_pubkey: [1u8; 32], ask: [2u8; 32] };
        let Some(PunchMessage::Probe { sender_pubkey, .. }) = PunchMessage::from_vsf_bytes(&lying.to_vsf_bytes(&key()).unwrap()).unwrap() else { panic!("not a probe") };
        assert_eq!(sender_pubkey, key().public.to_bytes());
    }

    /// NET-04: the signature covers the whole file, so no byte of a captured message can be changed, its stamp included.
    #[test]
    fn a_changed_byte_anywhere_is_refused() {
        for m in [probe(), ack("203.0.113.9:4383")] {
            let good = m.to_vsf_bytes(&key()).unwrap();
            for at in 4..good.len() {
                let mut bad = good.clone();
                bad[at] ^= 1;
                assert!(!matches!(PunchMessage::from_vsf_bytes(&bad), Ok(Some(_))), "byte {at} changed and the message was still taken");
            }
        }
    }

    #[test]
    fn a_probe_is_a_full_vsf_file() {
        assert!(probe().to_vsf_bytes(&key()).unwrap().starts_with(b"R\xC3\x85"));
    }

    /// A valid VSF file that isn't a punch message is not an error — photon shares one socket across several message families and must pass non-punch traffic to its own decoder.
    #[test]
    fn a_foreign_section_decodes_to_none_rather_than_erroring() {
        let other = VsfBuilder::new().creation_time_oscillations(1).add_section("pong", vec![]).build().unwrap();
        assert_eq!(PunchMessage::from_vsf_bytes(&other).unwrap(), None);
    }

    /// The form of before the flag day (the signature over a header hash alone) is not read.
    #[test]
    fn the_header_signed_form_is_refused() {
        let old = VsfBuilder::new().creation_time_oscillations(1).provenance_hash([9u8; 32]).signature_ed25519(key().public.to_bytes(), key().sign(&[9u8; 32]).to_bytes()).add_section("punch", vec![]).build().unwrap();
        assert!(PunchMessage::from_vsf_bytes(&old).is_err());
    }

    #[test]
    fn non_vsf_input_is_rejected() {
        assert!(PunchMessage::from_vsf_bytes(b"nope").is_err());
        assert!(PunchMessage::from_vsf_bytes(&[]).is_err());
    }

    #[test]
    fn socketaddr_bytes_round_trip_both_families() {
        for s in ["203.0.113.9:4383", "[2001:db8::1]:4383", "0.0.0.0:0"] {
            let a: SocketAddr = s.parse().unwrap();
            assert_eq!(bytes_to_socketaddr(&socketaddr_to_bytes(&a)), Some(a));
        }
        assert_eq!(socketaddr_to_bytes(&"1.2.3.4:80".parse().unwrap()).len(), 6);
        assert_eq!(socketaddr_to_bytes(&"[::1]:80".parse().unwrap()).len(), 18);
        assert_eq!(bytes_to_socketaddr(&[0u8; 7]), None);
    }
}
