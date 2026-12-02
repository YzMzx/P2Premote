use p2p_proto::crypto::{
    compute_relay_auth_tag, verify_relay_auth_tag, CertFingerprint, SessionId, SessionKey,
};
use p2p_proto::demux::{classify_packet, DemuxKind};
use p2p_proto::priority::{classify_local_ip, NatMappingKind, PathPriority};
use p2p_proto::probe::AddressProbePacket;
use p2p_proto::punch::{PathControlKind, PathControlPacket, PATH_CTRL_LEN};
use p2p_proto::relay::{
    append_tcp_relay_frame, decode_observed_addr, decode_udp_relay_packet, encode_observed_addr,
    encode_udp_relay_into, encode_udp_relay_packet, read_tcp_relay_frame, write_tcp_relay_frame,
    RelayHeader, RelayKind, RelayRole, RELAY_HEADER_LEN,
};
use p2p_proto::MAX_DATAGRAM_PAYLOAD;
use p2p_proto::tls::SelfSignedIdentity;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[test]
fn demux_never_collides_with_quic() {
    assert_eq!(classify_packet(&[0x10, 1]), DemuxKind::AddressProbe);
    assert_eq!(classify_packet(&[0x11, 1]), DemuxKind::PathControl);
    assert_eq!(classify_packet(&[0x12, 1]), DemuxKind::UdpRelay);
    // QUIC short header (bit 6 set) and long header (bit 7 & 6 set)
    assert_eq!(classify_packet(&[0x40, 0xaa]), DemuxKind::Quic);
    assert_eq!(classify_packet(&[0x7f, 0xaa]), DemuxKind::Quic);
    assert_eq!(classify_packet(&[0xc0, 0x00, 0x00, 0x00, 0x01]), DemuxKind::Quic);
    assert_eq!(classify_packet(&[0x00]), DemuxKind::Unknown(0x00));
}

#[test]
fn priority_ordering_p0_to_p5() {
    assert!(PathPriority::LanDirect.is_higher_than(PathPriority::PublicIpv6Direct));
    assert!(PathPriority::PublicIpv6Direct.is_higher_than(PathPriority::PublicIpv4Direct));
    assert!(PathPriority::PublicIpv4Direct.is_higher_than(PathPriority::UdpNatPunch));
    assert!(PathPriority::UdpNatPunch.is_higher_than(PathPriority::UdpRelay));
    assert!(PathPriority::UdpRelay.is_higher_than(PathPriority::TcpTlsRelay));

    assert_eq!(
        classify_local_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        Some(PathPriority::LanDirect)
    );
    assert_eq!(
        classify_local_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))),
        Some(PathPriority::LanDirect)
    );
    assert_eq!(
        classify_local_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        Some(PathPriority::PublicIpv4Direct)
    );
    assert_eq!(
        classify_local_ip(IpAddr::V6("240e:1234::1".parse::<Ipv6Addr>().unwrap())),
        Some(PathPriority::PublicIpv6Direct)
    );
    assert_eq!(
        classify_local_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        None
    );
    assert_eq!(
        classify_local_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))),
        None
    );
}

#[test]
fn address_probe_roundtrip_v4_and_v6() {
    let req = AddressProbePacket::Request { tx_id: 0xdeadbeef };
    let decoded = AddressProbePacket::decode(&req.encode()).unwrap();
    assert_eq!(decoded, req);

    let resp_v4 = AddressProbePacket::Response {
        tx_id: 42,
        observed: "203.0.113.9:51820".parse::<SocketAddr>().unwrap(),
    };
    assert_eq!(AddressProbePacket::decode(&resp_v4.encode()).unwrap(), resp_v4);

    let resp_v6 = AddressProbePacket::Response {
        tx_id: 99,
        observed: "[2001:db8::1]:4433".parse::<SocketAddr>().unwrap(),
    };
    assert_eq!(AddressProbePacket::decode(&resp_v6.encode()).unwrap(), resp_v6);
}

#[test]
fn punch_packet_hmac_roundtrip_and_tamper_rejection() {
    let key = SessionKey::random();
    let pkt = PathControlPacket {
        kind: PathControlKind::PunchPing,
        priority: PathPriority::UdpNatPunch,
        session_id: SessionId::random(),
        path_id: 7,
        nonce: 0x1122334455667788,
        timestamp_ms: 123456,
    };
    let mut encoded = pkt.encode_signed(&key);
    assert_eq!(encoded.len(), PATH_CTRL_LEN);
    assert_eq!(classify_packet(&encoded), DemuxKind::PathControl);

    let decoded = PathControlPacket::decode_and_verify(&encoded, &key).unwrap();
    assert_eq!(decoded, pkt);

    // Tamper 1 bit -> rejected
    encoded[25] ^= 0x01;
    assert!(PathControlPacket::decode_and_verify(&encoded, &key).is_err());

    // Wrong key -> rejected
    let other_key = SessionKey::random();
    let encoded2 = pkt.encode_signed(&key);
    assert!(PathControlPacket::decode_and_verify(&encoded2, &other_key).is_err());
}

#[test]
fn udp_relay_packet_roundtrip_and_auth() {
    let secret = b"super-secret-relay-key";
    let sid = SessionId::random();
    let exp = 1_999_999_999;
    let tag = compute_relay_auth_tag(secret, &sid, RelayRole::Initiator, exp);
    assert!(verify_relay_auth_tag(secret, &sid, RelayRole::Initiator, exp, &tag));
    assert!(!verify_relay_auth_tag(secret, &sid, RelayRole::Responder, exp, &tag));

    let hdr = RelayHeader {
        kind: RelayKind::Data,
        flags: 0,
        session_id: sid,
        role: RelayRole::Initiator,
        auth_tag: tag,
        expires_unix_sec: exp,
    };
    let payload = b"encrypted-quic-payload-bytes";
    let raw = encode_udp_relay_packet(&hdr, payload).unwrap();
    assert_eq!(classify_packet(&raw), DemuxKind::UdpRelay);

    let (dec_hdr, dec_payload) = decode_udp_relay_packet(&raw).unwrap();
    assert_eq!(dec_hdr, hdr);
    assert_eq!(dec_payload, payload);
}

#[test]
fn self_signed_identity_generates_deterministic_fingerprint() {
    let id = SelfSignedIdentity::generate("peer-alpha").unwrap();
    assert_eq!(id.fingerprint, CertFingerprint::from_der(id.cert_der.as_ref()));
}

#[test]
fn nat_mapping_dual_probe_inference_and_bind_ack_observed_addr() {
    let a: SocketAddr = "203.0.113.10:41000".parse().unwrap();
    assert_eq!(
        NatMappingKind::infer_from_dual_probe(a, a),
        NatMappingKind::EndpointIndependent
    );
    let b: SocketAddr = "203.0.113.10:41002".parse().unwrap();
    assert_eq!(
        NatMappingKind::infer_from_dual_probe(a, b),
        NatMappingKind::SymmetricSequential {
            stride: 2,
            last_port: 41002
        }
    );
    let c: SocketAddr = "203.0.113.10:53120".parse().unwrap();
    assert_eq!(
        NatMappingKind::infer_from_dual_probe(a, c),
        NatMappingKind::SymmetricRandom {
            range_min: 32768,
            range_max: 60999
        }
    );

    assert_eq!(decode_observed_addr(&[]), None);
    assert_eq!(decode_observed_addr(&encode_observed_addr(b)), Some(b));
    let v6: SocketAddr = "[2001:db8::5]:54321".parse().unwrap();
    assert_eq!(decode_observed_addr(&encode_observed_addr(v6)), Some(v6));
}

#[test]
fn udp_relay_zero_alloc_stack_encode_matches_vec_encode() {
    let secret = b"stack-encode-secret";
    let sid = SessionId::random();
    let exp = 1_900_000_000;
    let tag = compute_relay_auth_tag(secret, &sid, RelayRole::Initiator, exp);
    let hdr = RelayHeader {
        kind: RelayKind::Data,
        flags: 0,
        session_id: sid,
        role: RelayRole::Initiator,
        auth_tag: tag,
        expires_unix_sec: exp,
    };
    let payload = b"zero-alloc-quic-datagram-bytes";
    let mut stack = [0u8; RELAY_HEADER_LEN + MAX_DATAGRAM_PAYLOAD];
    let n = encode_udp_relay_into(&hdr, payload, &mut stack).unwrap();
    let vec_raw = encode_udp_relay_packet(&hdr, payload).unwrap();
    assert_eq!(&stack[..n], vec_raw.as_slice());

    // Buffer too short must fail cleanly without panic
    let mut tiny = [0u8; 16];
    assert!(encode_udp_relay_into(&hdr, payload, &mut tiny).is_err());
}

#[tokio::test]
async fn tcp_relay_frame_coalesces_header_and_payload_into_single_write() {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    struct CountingWriter {
        buf: Vec<u8>,
        write_calls: usize,
        flush_calls: usize,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            src: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_calls += 1;
            self.buf.extend_from_slice(src);
            Poll::Ready(Ok(src.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let mut w = CountingWriter {
        buf: Vec::new(),
        write_calls: 0,
        flush_calls: 0,
    };
    write_tcp_relay_frame(&mut w, b"single-tls-record-frame")
        .await
        .unwrap();
    assert_eq!(w.write_calls, 1, "4B header + payload must coalesce into ONE write_all");
    assert_eq!(w.flush_calls, 1);

    let mut cursor = io::Cursor::new(w.buf);
    assert_eq!(
        read_tcp_relay_frame(&mut cursor).await.unwrap(),
        b"single-tls-record-frame"
    );

    // Multi-frame batch roundtrip
    let mut batch = Vec::new();
    append_tcp_relay_frame(&mut batch, b"frame-1").unwrap();
    append_tcp_relay_frame(&mut batch, b"frame-2-longer").unwrap();
    append_tcp_relay_frame(&mut batch, b"frame-3").unwrap();
    let mut cur = io::Cursor::new(batch);
    assert_eq!(read_tcp_relay_frame(&mut cur).await.unwrap(), b"frame-1");
    assert_eq!(read_tcp_relay_frame(&mut cur).await.unwrap(), b"frame-2-longer");
    assert_eq!(read_tcp_relay_frame(&mut cur).await.unwrap(), b"frame-3");
}
