//! 线格式测试向量（api.md 第 9 节）。

use opendesk_server::protocol::{
    Frame, IdRequest, IdResponse, MAX_FRAME_LEN, ProtocolError, RelayReply, RelayRequest,
};

/// 把规范里的 payload 十六进制补上长度前缀，得到完整帧。
fn framed(payload_hex: &str) -> String {
    let len = payload_hex.len() / 2;
    format!(
        "{:02x}{:02x}{:02x}{:02x}{payload_hex}",
        len & 0xff,
        (len >> 8) & 0xff,
        0,
        0
    )
}

fn frame_hex(kind: u8, payload: &[u8]) -> String {
    hex::encode(
        Frame {
            kind,
            payload: payload.to_vec(),
        }
        .to_bytes(),
    )
}

#[test]
fn lookup_and_found_vectors() {
    let (kind, payload) = IdRequest::Lookup {
        id: "123456789".into(),
    }
    .encode()
    .unwrap();
    assert_eq!(
        frame_hex(kind, &payload),
        "0c000000020900313233343536373839"
    );

    let (kind, payload) = IdResponse::Found {
        addr: "127.0.0.1:47820".into(),
    }
    .encode()
    .unwrap();
    assert_eq!(
        frame_hex(kind, &payload),
        "12000000020f003132372e302e302e313a3437383230"
    );
}

#[test]
fn id_request_vectors() {
    let secret = "0".repeat(64);
    let cases: Vec<(IdRequest, &str)> = vec![
        (
            IdRequest::Register {
                id: "123456789".into(),
                port: 47820,
                secret: secret.clone(),
            },
            "010900313233343536373839ccba400030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
        ),
        (
            IdRequest::Lookup {
                id: "123456789".into(),
            },
            "020900313233343536373839",
        ),
        (
            IdRequest::SetRelaySession {
                id: "123456789".into(),
                secret: secret.clone(),
                session_id: 42,
            },
            "0309003132333435363738394000303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030302a00000000000000",
        ),
        (
            IdRequest::HostTicket {
                id: "123456789".into(),
                secret: secret.clone(),
            },
            "040900313233343536373839400030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
        ),
        (
            IdRequest::LookupRelay {
                id: "123456789".into(),
            },
            "050900313233343536373839",
        ),
        (
            IdRequest::Control {
                id: "123456789".into(),
                secret: secret.clone(),
                port: 47820,
            },
            "060900313233343536373839400030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030ccba",
        ),
        (
            IdRequest::LookupPunch {
                id: "123456789".into(),
            },
            "070900313233343536373839",
        ),
        (
            IdRequest::Punch {
                id: "123456789".into(),
            },
            "080900313233343536373839",
        ),
    ];

    for (request, payload_hex) in cases {
        let (kind, payload) = request.encode().unwrap();
        let full = format!("{:02x}{}", kind, hex::encode(&payload));
        assert_eq!(full, payload_hex, "编码不一致: {request:?}");
        assert_eq!(
            frame_hex(kind, &payload),
            framed(payload_hex),
            "帧头不一致: {request:?}"
        );

        // 解码回同一请求。
        let expected = hex::decode(payload_hex).unwrap();
        assert_eq!(expected[0], kind);
        let decoded = IdRequest::decode(kind, &expected[1..]).unwrap();
        assert_eq!(decoded, request);
    }
}

#[test]
fn id_response_vectors() {
    let cases: Vec<(IdResponse, &str)> = vec![
        (IdResponse::Ok, "01"),
        (
            IdResponse::Found {
                addr: "127.0.0.1:47820".into(),
            },
            "020f003132372e302e302e313a3437383230",
        ),
        (IdResponse::NotFound, "03"),
        (IdResponse::Conflict, "04"),
        (
            IdResponse::HostTicket {
                ticket: "aa.bb".into(),
            },
            "05050061612e6262",
        ),
        (
            IdResponse::FoundRelay {
                addr: "127.0.0.1:47820".into(),
                relay_addr: "203.0.113.1:47822".into(),
                relay_tcp_addr: "203.0.113.1:443".into(),
                session_id: 42,
                ticket: "aa.bb".into(),
            },
            "060f003132372e302e302e313a343738323011003230332e302e3131332e313a34373832320f003230332e302e3131332e313a3434332a00000000000000050061612e6262",
        ),
        (
            IdResponse::ControlOk {
                public_addr: "127.0.0.1:47820".into(),
            },
            "070f003132372e302e302e313a3437383230",
        ),
        (
            IdResponse::FoundPunch {
                candidates: vec!["127.0.0.1:47820".into(), "10.0.0.2:47820".into()],
                relay_addr: "203.0.113.1:47822".into(),
                relay_tcp_addr: "203.0.113.1:443".into(),
                session_id: 42,
                ticket: "aa.bb".into(),
            },
            "0802000f003132372e302e302e313a34373832300e0031302e302e302e323a343738323011003230332e302e3131332e313a34373832320f003230332e302e3131332e313a3434332a00000000000000050061612e6262",
        ),
        (IdResponse::PunchAccepted, "09"),
        (IdResponse::PunchUnavailable, "0a"),
        (
            IdResponse::PunchNotify {
                client_addr: "198.51.100.7:50000".into(),
            },
            "0b12003139382e35312e3130302e373a3530303030",
        ),
    ];

    for (response, payload_hex) in cases {
        let (kind, payload) = response.encode().unwrap();
        assert_eq!(
            format!("{:02x}{}", kind, hex::encode(&payload)),
            payload_hex,
            "编码不一致: {response:?}"
        );
        assert_eq!(frame_hex(kind, &payload), framed(payload_hex));

        let expected = hex::decode(payload_hex).unwrap();
        let decoded = IdResponse::decode(kind, &expected[1..]).unwrap();
        assert_eq!(decoded, response);
    }
}

#[test]
fn relay_vectors() {
    let requests: Vec<(RelayRequest, &str)> = vec![
        (
            RelayRequest::AllocateHost {
                id: "123456789".into(),
                ticket: "aa.bb".into(),
            },
            "010900313233343536373839050061612e6262",
        ),
        (
            RelayRequest::ConnectClient {
                session_id: 42,
                ticket: "aa.bb".into(),
            },
            "022a00000000000000050061612e6262",
        ),
    ];
    for (request, payload_hex) in requests {
        let (kind, payload) = request.encode().unwrap();
        assert_eq!(
            format!("{:02x}{}", kind, hex::encode(&payload)),
            payload_hex
        );
        let bytes = hex::decode(payload_hex).unwrap();
        assert_eq!(RelayRequest::decode(kind, &bytes[1..]).unwrap(), request);
    }

    let replies: Vec<(RelayReply, &str)> = vec![
        (
            RelayReply::Allocated { session_id: 42 },
            "0a2a00000000000000",
        ),
        (RelayReply::Paired, "0b"),
        (
            RelayReply::Error {
                message: "relay full".into(),
            },
            "0c0a0072656c61792066756c6c",
        ),
    ];
    for (reply, payload_hex) in replies {
        let (kind, payload) = reply.encode().unwrap();
        assert_eq!(
            format!("{:02x}{}", kind, hex::encode(&payload)),
            payload_hex
        );
        let bytes = hex::decode(payload_hex).unwrap();
        assert_eq!(RelayReply::decode(kind, &bytes[1..]).unwrap(), reply);
    }
}

#[test]
fn ticket_vector_matches_spec() {
    use opendesk_server::ticket::{ROLE_HOST, Ticket};

    let ticket = Ticket {
        id: "123456789".into(),
        role: ROLE_HOST,
        session_id: None,
        expires_unix: 2_000_000_000,
        nonce: 0x1112_1314_1516_1718,
    };
    let secret = "11".repeat(32);
    assert_eq!(
        ticket.sign(&secret).unwrap(),
        "010900313233343536373839010000943577000000001817161514131211.\
         84f6e652e741958ac802ad45c9fd35e39a898160d8235220e44a0639ee35edbc"
    );
}

#[tokio::test]
async fn malformed_frames_are_rejected() {
    // length == 0
    let mut input: &[u8] = &[0, 0, 0, 0];
    assert_eq!(
        opendesk_server::protocol::read_frame(&mut input)
            .await
            .unwrap_err(),
        ProtocolError::ZeroLength
    );

    // length > 4 MiB
    let mut bytes = ((MAX_FRAME_LEN + 1) as u32).to_le_bytes().to_vec();
    bytes.push(0x01);
    let mut input: &[u8] = &bytes;
    assert!(matches!(
        opendesk_server::protocol::read_frame(&mut input)
            .await
            .unwrap_err(),
        ProtocolError::FrameTooLarge(_)
    ));

    // 只有长度没有类型字节
    let mut input: &[u8] = &[1, 0, 0, 0];
    assert!(matches!(
        opendesk_server::protocol::read_frame(&mut input)
            .await
            .unwrap_err(),
        ProtocolError::Truncated(_)
    ));

    // 未知类型
    let mut input: &[u8] = &[2, 0, 0, 0, 0xff, 0x00];
    let frame = opendesk_server::protocol::read_frame(&mut input)
        .await
        .unwrap();
    assert_eq!(
        IdRequest::decode(frame.kind, &frame.payload).unwrap_err(),
        ProtocolError::UnknownType(0xff)
    );

    // 字符串长度超过字段上限（也覆盖「长度超过剩余字节」的拒绝路径）
    let mut input: &[u8] = &[4, 0, 0, 0, 0x02, 0xff, 0xff, 0x00];
    let frame = opendesk_server::protocol::read_frame(&mut input)
        .await
        .unwrap();
    assert!(matches!(
        IdRequest::decode(frame.kind, &frame.payload).unwrap_err(),
        ProtocolError::StringTooLong { field: "id", .. }
    ));

    // 字符串长度未超字段上限但超过剩余字节 → 截断
    let payload = [0x20u8, 0x00, b'1'];
    assert!(matches!(
        IdRequest::decode(IdRequest::LOOKUP, &payload).unwrap_err(),
        ProtocolError::Truncated("id")
    ));

    // 非法 UTF-8
    let payload = vec![0x02, 0x00, 0xff, 0xff];
    let err = IdRequest::decode(IdRequest::LOOKUP, &payload).unwrap_err();
    assert_eq!(err, ProtocolError::InvalidUtf8("id"));

    // bool 不是 0/1（票据 has_session 字段）
    use opendesk_server::ticket::{Ticket, TicketError};
    let payload = vec![1, 0x02, 0x00, b'1', b'2', 0x01, 0x02];
    assert_eq!(
        Ticket::decode(&payload),
        Err(TicketError::Protocol(ProtocolError::InvalidBool(2)))
    );

    // 读取到流中途 EOF
    let mut input: &[u8] = &[8, 0, 0, 0, 0x02, 0x00];
    assert!(matches!(
        opendesk_server::protocol::read_frame(&mut input)
            .await
            .unwrap_err(),
        ProtocolError::Truncated(_)
    ));
}
