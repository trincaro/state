use super::tls::{Credentials, Deadline, Endpoint, Handshake, Validity};
use super::*;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

pub(super) fn registration() -> Registration {
    Registration {
        version: 1,
        group: "000102030405060708090a0b0c0d0e0f".into(),
        domain: "peer.test".into(),
        root: [0xa5; 32],
        initializer: 2,
        voters: [
            (1, "alpha", "127.0.0.1:101"),
            (2, "beta", "127.0.0.1:102"),
            (3, "gamma", "[::1]:103"),
        ]
        .map(|(node, peer, endpoint)| Voter {
            node,
            peer: peer.into(),
            endpoint: endpoint.into(),
        }),
        compatibility: [0x3c; 32],
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::new();
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

#[test]
fn canonical_descriptor_independent_vector() {
    let r = registration();
    let config = PeerTrustV1::new(r.clone()).unwrap();
    assert_eq!(
        hex(&config.canonical()),
        include_str!("descriptor-v1.hex").trim_end()
    );
    assert_eq!(
        hex(&config.digest()),
        "f11762100d2cee3957961a13217acc8dedaa607f895f7acc7b2d00074d5ba0f5"
    );
    let mut bytes = config.canonical();
    assert_eq!(PeerTrustV1::from_canonical(&bytes), Ok(config.clone()));
    bytes.push(0);
    assert_eq!(
        PeerTrustV1::from_canonical(&bytes),
        Err(Admission::Encoding)
    );
    assert_eq!(
        PeerTrustV1::from_canonical(&bytes[..100]),
        Err(Admission::Encoding)
    );
    let mut permuted = r.clone();
    permuted.voters.rotate_left(1);
    assert_eq!(PeerTrustV1::new(permuted.clone()).unwrap(), config);
    assert!(PeerTrustV1::from_json(&serde_json::to_vec(&permuted).unwrap()).is_err());
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(PeerTrustV1::from_json(json.as_bytes()), Ok(config.clone()));
    for invalid in [
        format!("{json}x"),
        json.replacen('{', "{\"extra\":1,", 1),
        json.replacen('{', "{\"version\":1,", 1),
        json.replace("\"initializer\":2,", ""),
    ] {
        assert_eq!(
            PeerTrustV1::from_json(invalid.as_bytes()),
            Err(Admission::Encoding)
        );
    }
    let invalid: [fn(&mut Registration); 11] = [
        |r| r.voters[1].node = 1,
        |r| r.voters[1].peer = "alpha".into(),
        |r| r.voters[1].endpoint = "127.0.0.1:101".into(),
        |r| r.initializer = 4,
        |r| r.group = "0".repeat(32),
        |r| r.domain = "Peer.test".into(),
        |r| r.voters[0].peer = "-alpha".into(),
        |r| r.voters[2].endpoint = "[0:0:0:0:0:0:0:1]:103".into(),
        |r| r.voters[0].endpoint = "127.0.0.1:0".into(),
        |r| r.version = 2,
        |r| {
            r.domain = [
                "x".repeat(63),
                "x".repeat(63),
                "x".repeat(63),
                "x".repeat(63),
            ]
            .join(".")
        },
    ];
    for change in invalid {
        let mut bad = r.clone();
        change(&mut bad);
        assert!(PeerTrustV1::new(bad).is_err());
    }
    let changed: [fn(&mut Registration); 5] = [
        |r| r.root[0] ^= 1,
        |r| r.group.replace_range(0..1, "1"),
        |r| r.voters[0].peer = "different".into(),
        |r| r.compatibility[0] ^= 1,
        |r| r.initializer = 3,
    ];
    for change in changed {
        let mut modified = r.clone();
        change(&mut modified);
        assert_ne!(
            PeerTrustV1::new(modified).unwrap().canonical(),
            config.canonical()
        );
    }
}

fn ca() -> Certificate {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    Certificate::from_params(params).unwrap()
}

fn leaf_params(names: Vec<SanType>) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.subject_alt_names = names;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params
}

fn leaf(root: &Certificate, params: CertificateParams) -> Credentials {
    let cert = Certificate::from_params(params).unwrap();
    Credentials {
        chain: vec![cert.serialize_der_with_signer(root).unwrap().into()],
        key: PrivatePkcs8KeyDer::from(cert.serialize_private_key_der()).into(),
    }
}

pub(crate) fn consumer_peer_fixture() -> (String, String, String) {
    let root = ca();
    let peer = Certificate::from_params(leaf_params(vec![SanType::DnsName(ALPHA.into())])).unwrap();
    let der = CertificateDer::from(peer.serialize_der_with_signer(&root).unwrap());
    let root_der = CertificateDer::from(root.serialize_der().unwrap());
    let mut registration = registration();
    registration.root = Sha256::digest(root_der.as_ref()).into();
    let trust = PeerTrustV1::new(registration).unwrap();
    let credentials = Credentials {
        chain: vec![der],
        key: PrivatePkcs8KeyDer::from(peer.serialize_private_key_der()).into(),
    };
    Endpoint::new(Arc::new(trust), 1, root_der, credentials, &[]).unwrap();
    (
        root.serialize_pem().unwrap(),
        peer.serialize_pem_with_signer(&root).unwrap(),
        peer.serialize_private_key_pem(),
    )
}

const ALPHA: &str = "alpha.000102030405060708090a0b0c0d0e0f.peer.test";
const BETA: &str = "beta.000102030405060708090a0b0c0d0e0f.peer.test";
const ALPN: &[u8] = b"trincaro-raft/1";

fn named(root: &Certificate, name: &str) -> Credentials {
    leaf(root, leaf_params(vec![SanType::DnsName(name.into())]))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::raft_authority) struct ProcessProvision {
    pub(in crate::raft_authority) stable_identity: String,
    descriptor: Vec<u8>,
    root: Vec<u8>,
    chain: Vec<Vec<u8>>,
    key: Vec<u8>,
}

impl ProcessProvision {
    pub(in crate::raft_authority) fn into_provision(self) -> SecureProvision {
        SecureProvision {
            backend: None,
            descriptor: self.descriptor,
            root: self.root.into(),
            chain: self.chain.into_iter().map(Into::into).collect(),
            key: PrivatePkcs8KeyDer::from(self.key).into(),
            consumer_roots: vec![],
        }
    }
}

/// Test-only provisioner shared by in-process and child-process fixtures.
pub(in crate::raft_authority) struct SecureFixture {
    trust: PeerTrustV1,
    root: Certificate,
    der: CertificateDer<'static>,
}

impl SecureFixture {
    pub(in crate::raft_authority) async fn reserve(
        compatibility: [u8; 32],
    ) -> (Self, Vec<TcpListener>) {
        let root = ca();
        let der = CertificateDer::from(root.serialize_der().unwrap());
        let mut config = registration();
        config.initializer = 1;
        config.root = Sha256::digest(der.as_ref()).into();
        config.compatibility = compatibility;
        let mut reservations = Vec::new();
        for voter in &mut config.voters {
            let socket = listener().await;
            voter.endpoint = socket.local_addr().unwrap().to_string();
            reservations.push(socket);
        }
        let trust = PeerTrustV1::new(config).unwrap();
        (Self { trust, root, der }, reservations)
    }

    pub(in crate::raft_authority) fn identity(&self, id: u64) -> RaftNodeIdentity {
        RaftNodeIdentity {
            stable_node_identity: self.trust.voter(id).unwrap().peer.clone(),
            raft_node_id: id,
            node_incarnation: "secure-conformance".into(),
        }
    }

    pub(in crate::raft_authority) fn provision(&self, id: u64) -> SecureProvision {
        let Credentials { chain, key } =
            named(&self.root, &self.trust.san(self.trust.voter(id).unwrap()));
        SecureProvision {
            backend: None,
            descriptor: serde_json::to_vec(&self.trust).unwrap(),
            root: self.der.clone(),
            chain,
            key,
            consumer_roots: vec![],
        }
    }

    pub(in crate::raft_authority) fn route(&self, id: u64) -> &str {
        &self.trust.voter(id).unwrap().endpoint
    }

    pub(in crate::raft_authority) fn write_process_provision(&self, id: u64, path: &Path) {
        use std::os::unix::fs::OpenOptionsExt;
        let provision = self.provision(id);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        serde_json::to_writer(
            file,
            &ProcessProvision {
                stable_identity: self.identity(id).stable_node_identity,
                descriptor: provision.descriptor,
                root: provision.root.as_ref().to_vec(),
                chain: provision
                    .chain
                    .iter()
                    .map(|cert| cert.as_ref().to_vec())
                    .collect(),
                key: provision.key.secret_der().to_vec(),
            },
        )
        .unwrap();
    }

    pub(in crate::raft_authority) async fn start(
        &self,
        id: u64,
        path: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        election: bool,
    ) -> AuthorityNode {
        let node = AuthorityNode::start_secure(
            self.identity(id),
            path,
            bootstrap,
            registration,
            self.provision(id),
        )
        .await
        .unwrap();
        node.raft.runtime_config().elect(election);
        node
    }
}

fn vote_request(trust: &PeerTrustV1) -> Request {
    Request {
        version: 1,
        digest: trust.digest(),
        destination: 2,
        rpc: WireRequest::Vote(VoteRequest::new(
            Vote::new(4, 1),
            Some(LogId::new(openraft::LeaderId::new(3, 3), 9)),
        )),
    }
}

fn reply(req: Request) -> Response {
    let rpc = match req.rpc {
        WireRequest::Vote(_) => WireResponse::Vote(VoteResponse::new(Vote::new(5, 3), None, false)),
        WireRequest::Append(_) => WireResponse::Append(AppendEntriesResponse::Success),
        WireRequest::Snapshot(_) => WireResponse::Snapshot(InstallSnapshotResponse {
            vote: Vote::new_committed(5, 3),
        }),
    };
    Response {
        version: req.version,
        digest: req.digest,
        rpc,
    }
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn fixture(root: &CertificateDer<'static>, server: &TcpListener) -> Arc<PeerTrustV1> {
    let mut r = registration();
    r.root = Sha256::digest(root.as_ref()).into();
    r.voters[1].endpoint = server.local_addr().unwrap().to_string();
    Arc::new(PeerTrustV1::new(r).unwrap())
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

async fn serve_once(
    server: &TcpListener,
    endpoint: &Endpoint,
    seen: &AtomicU64,
) -> Result<(), Admission> {
    let (socket, _) = server.accept().await.unwrap();
    let permit = endpoint.handshake_permit()?;
    endpoint
        .serve(socket, permit, deadline(), async |request| {
            seen.fetch_add(1, Ordering::Relaxed);
            reply(request)
        })
        .await
}

#[tokio::test]
async fn actual_mutual_tls_and_pinned_rpc_shapes() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let alpha = Endpoint::new(trust.clone(), 1, der.clone(), named(&root, ALPHA), &[]).unwrap();
    let beta = Endpoint::new(trust.clone(), 2, der, named(&root, BETA), &[]).unwrap();
    let route = &trust.voter(2).unwrap().endpoint;
    let historical = LogId::new(openraft::LeaderId::new(3, 3), 9);
    let requests = [
        vote_request(&trust).rpc,
        WireRequest::Append(AppendEntriesRequest {
            vote: Vote::new_committed(4, 1),
            prev_log_id: Some(historical),
            entries: vec![],
            leader_commit: Some(historical),
        }),
        WireRequest::Append(AppendEntriesRequest {
            vote: Vote::new_committed(4, 1),
            prev_log_id: None,
            entries: vec![Entry {
                log_id: historical,
                payload: EntryPayload::Blank,
            }],
            leader_commit: Some(historical),
        }),
        WireRequest::Snapshot(InstallSnapshotRequest {
            vote: Vote::new_committed(4, 1),
            meta: SnapshotMeta {
                last_log_id: Some(historical),
                last_membership: StoredMembership::default(),
                snapshot_id: "fixture".into(),
            },
            offset: 0,
            data: vec![255; D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize],
            done: true,
        }),
    ];
    let seen = AtomicU64::default();
    for rpc in requests {
        let req = Request {
            rpc,
            ..vote_request(&trust)
        };
        let (client, accept) = tokio::join!(
            alpha.call(2, route, req, deadline()),
            serve_once(&server, &beta, &seen)
        );
        client.unwrap();
        accept.unwrap();
    }
    assert_eq!(seen.load(Ordering::Relaxed), 4);
    assert!(matches!(
        alpha
            .call(2, "127.0.0.1:1", vote_request(&trust), deadline())
            .await,
        Err(Admission::Target)
    ));
    assert!(matches!(
        alpha.call(3, route, vote_request(&trust), deadline()).await,
        Err(Admission::Target)
    ));
    assert_eq!(
        sender(
            &WireRequest::Vote(VoteRequest::new(Vote::new_committed(4, 1), None)),
            1
        ),
        Err(Admission::Sender)
    );
}

async fn offered(
    server: &TcpListener,
    trust: &PeerTrustV1,
    config: rustls::ClientConfig,
    expected: &str,
    request: &Request,
) -> Result<Response, Admission> {
    let socket = TcpStream::connect(&trust.voter(2).unwrap().endpoint)
        .await
        .unwrap();
    let name = ServerName::try_from(expected.to_owned()).unwrap();
    let mut channel = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(|_| Admission::Transport)?;
    assert_eq!(
        channel.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    tls::write(&mut channel, request, deadline()).await?;
    // Confirm test harness uses the actual registered server listener.
    assert_eq!(
        server.local_addr().unwrap().to_string(),
        trust.voter(2).unwrap().endpoint
    );
    tls::read(&mut channel, deadline()).await
}

#[tokio::test]
async fn independently_expected_tls_rejections_before_dispatch() {
    let root = ca();
    let other = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let beta = Endpoint::new(trust.clone(), 2, der.clone(), named(&root, BETA), &[]).unwrap();
    let seen = AtomicU64::default();
    let base = || leaf_params(vec![SanType::DnsName(ALPHA.into())]);
    let cases = [
        (
            "outsider",
            named(&root, "outsider.000102030405060708090a0b0c0d0e0f.peer.test"),
            Admission::Registry,
        ),
        (
            "group",
            named(&root, "alpha.100102030405060708090a0b0c0d0e0f.peer.test"),
            Admission::Registry,
        ),
        (
            "domain",
            named(&root, "alpha.000102030405060708090a0b0c0d0e0f.other.test"),
            Admission::Registry,
        ),
        ("consumer root", named(&other, ALPHA), Admission::Handshake),
        (
            "missing SAN",
            leaf(&root, leaf_params(vec![])),
            Admission::Profile,
        ),
        (
            "multiple SAN",
            leaf(
                &root,
                leaf_params(vec![
                    SanType::DnsName(ALPHA.into()),
                    SanType::DnsName(BETA.into()),
                ]),
            ),
            Admission::Profile,
        ),
        (
            "wildcard",
            named(&root, "*.000102030405060708090a0b0c0d0e0f.peer.test"),
            Admission::Profile,
        ),
        (
            "uppercase",
            named(&root, &ALPHA.to_ascii_uppercase()),
            Admission::Profile,
        ),
        (
            "purpose",
            {
                let mut p = base();
                p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                leaf(&root, p)
            },
            Admission::Profile,
        ),
        (
            "key usage",
            {
                let mut p = base();
                p.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
                leaf(&root, p)
            },
            Admission::Profile,
        ),
        (
            "expired",
            {
                let mut p = base();
                p.not_after = rcgen::date_time_ymd(2020, 1, 1);
                leaf(&root, p)
            },
            Admission::Handshake,
        ),
        (
            "future",
            {
                let mut p = base();
                p.not_before = rcgen::date_time_ymd(2070, 1, 1);
                leaf(&root, p)
            },
            Admission::Handshake,
        ),
    ];
    for (name, cred, expected) in cases {
        let (config, _) = tls::configs(&der, &cred, ALPN).unwrap();
        let req = vote_request(&trust);
        let (client, result) = tokio::join!(
            offered(&server, &trust, config, BETA, &req),
            serve_once(&server, &beta, &seen)
        );
        assert!(client.is_err(), "{name}");
        assert_eq!(result, Err(expected), "{name}");
    }
    for (expected_name, alpn) in [(ALPHA, ALPN), (BETA, b"wrong/1".as_slice())] {
        let req = vote_request(&trust);
        let (config, _) = tls::configs(&der, &named(&root, ALPHA), alpn).unwrap();
        let (client, result) = tokio::join!(
            offered(&server, &trust, config, expected_name, &req),
            serve_once(&server, &beta, &seen)
        );
        assert!(client.is_err());
        assert_eq!(result, Err(Admission::Handshake));
    }
    for case in 0..4 {
        let mut req = vote_request(&trust);
        let expected = match case {
            0 => {
                req.version = 2;
                Admission::Compatibility
            }
            1 => {
                req.digest[0] ^= 1;
                Admission::Compatibility
            }
            2 => {
                req.destination = 3;
                Admission::Target
            }
            _ => {
                req.rpc = WireRequest::Vote(VoteRequest::new(Vote::new(4, 3), None));
                Admission::Sender
            }
        };
        let (config, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
        let (client, result) = tokio::join!(
            offered(&server, &trust, config, BETA, &req),
            serve_once(&server, &beta, &seen)
        );
        assert!(client.is_err());
        assert_eq!(result, Err(expected));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut no_cert = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    no_cert.alpn_protocols = vec![ALPN.to_vec()];
    let req = vote_request(&trust);
    let (out, result) = tokio::join!(
        offered(&server, &trust, no_cert, BETA, &req),
        serve_once(&server, &beta, &seen)
    );
    assert!(out.is_err());
    assert_eq!(result, Err(Admission::Handshake));
    let unsupported_plaintext = async {
        let mut socket = TcpStream::connect(&trust.voter(2).unwrap().endpoint)
            .await
            .unwrap();
        socket.write_all(b"plaintext frame").await.unwrap();
    };
    let (_, result) = tokio::join!(unsupported_plaintext, serve_once(&server, &beta, &seen));
    assert_eq!(result, Err(Admission::Handshake));
    let mut wrong = named(&root, ALPHA);
    wrong.key = named(&root, ALPHA).key;
    assert!(Endpoint::new(trust.clone(), 1, der.clone(), wrong, &[]).is_err());
    assert!(
        Endpoint::new(
            trust.clone(),
            1,
            der.clone(),
            named(&root, ALPHA),
            &[trust.0.root]
        )
        .is_err()
    );
    assert_eq!(seen.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn bounded_handshake_and_deadline() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let beta = Endpoint::new(trust.clone(), 2, der, named(&root, BETA), &[]).unwrap();
    let permits: Vec<_> = (0..8).map(|_| beta.handshake_permit().unwrap()).collect();
    assert_eq!(beta.handshake_permit().unwrap_err(), Admission::Busy);
    drop(permits);
    let seen = AtomicU64::default();
    let client = TcpStream::connect(&trust.voter(2).unwrap().endpoint)
        .await
        .unwrap();
    let (socket, _) = server.accept().await.unwrap();
    let end = Instant::now() + Duration::from_millis(50);
    let stalled = beta.serve(socket, beta.handshake_permit().unwrap(), end, async |r| {
        seen.fetch_add(1, Ordering::Relaxed);
        reply(r)
    });
    assert_eq!(stalled.await, Err(Admission::Deadline));
    drop(client);
    let permits: Vec<_> = (0..8).map(|_| beta.handshake_permit().unwrap()).collect();
    drop(permits);
    assert_eq!(seen.load(Ordering::Relaxed), 0);
    let input = vec![9; 64 * 1024 + 1];
    let mut raw = Handshake::new(input.as_slice());
    let mut out = vec![0; 64 * 1024];
    raw.read_exact(&mut out).await.unwrap();
    assert!(raw.read_u8().await.is_err());
    raw.complete();
    assert_eq!(raw.read_u8().await.unwrap(), 9);
    let now = Instant::now();
    let validity = Validity {
        before: 10,
        expires: 20,
    };
    assert!(Deadline::new(now, now, Duration::from_secs(20), validity).is_err());
    let mut window = Deadline::new(
        now + Duration::from_secs(5),
        now,
        Duration::from_millis(19_500),
        validity,
    )
    .unwrap();
    assert_eq!(
        window.check(now + Duration::from_millis(499), Duration::from_secs(20)),
        Err(Admission::Credential)
    );
    assert_eq!(
        window.check(now + Duration::from_millis(500), Duration::from_secs(18)),
        Err(Admission::Deadline)
    );
    assert_eq!(
        window.check(now, Duration::from_secs(9)),
        Err(Admission::Credential)
    );
    let wall = UnixTime::now();
    assert!(wall.as_secs() > 0);
}

#[test]
fn secure_format_five_encoding_headroom() {
    // Maximal field widths, and an intentionally conservative per-entry
    // envelope bound derived from the runtime's actual encoded entry limit.
    let mut r = registration();
    r.group = "f".repeat(32);
    r.domain = ["x".repeat(63), "x".repeat(63), "x".repeat(57)].join(".");
    r.root = [255; 32];
    r.compatibility = [255; 32];
    for (i, v) in r.voters.iter_mut().enumerate() {
        v.node = u64::MAX - i as u64;
        v.peer = format!("{}{}", "p".repeat(31), i);
        v.endpoint = format!("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff{i}]:65535");
    }
    r.initializer = u64::MAX;
    let trust = PeerTrustV1::new(r).unwrap();
    let members = openraft::Membership::new(
        vec![
            trust
                .0
                .voters
                .iter()
                .map(|v| v.node)
                .collect::<BTreeSet<_>>(),
        ],
        trust
            .0
            .voters
            .iter()
            .map(|v| (v.node, BasicNode::new(v.endpoint.clone())))
            .collect::<BTreeMap<_, _>>(),
    );
    let log = LogId::new(openraft::LeaderId::new(u64::MAX, u64::MAX), u64::MAX);
    let meta = SnapshotMeta {
        last_log_id: Some(log),
        last_membership: StoredMembership::new(Some(log), members),
        snapshot_id: "\"".repeat(128),
    };
    let frame = |rpc| Request {
        version: 1,
        digest: [255; 32],
        destination: u64::MAX,
        rpc,
    };
    let append = frame(WireRequest::Append(AppendEntriesRequest {
        vote: Vote::new_committed(u64::MAX, u64::MAX),
        prev_log_id: Some(log),
        entries: vec![],
        leader_commit: Some(log),
    }));
    let append_base = lifecycle::encode_json(&append).unwrap().len();
    let ordinary = append_base + lifecycle::MAX_BATCH * (lifecycle::MAX_ENTRY + 1);
    let retry = append_base + 4 * (lifecycle::MAX_ENTRY + 1);
    assert!(ordinary < D1D1_MAX_WIRE_BYTES && retry < D1D1_MAX_WIRE_BYTES);
    let snapshot = frame(WireRequest::Snapshot(InstallSnapshotRequest {
        vote: Vote::new_committed(u64::MAX, u64::MAX),
        meta: meta.clone(),
        offset: u64::MAX,
        data: vec![255; D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize],
        done: false,
    }));
    let chunk = lifecycle::encode_json(&snapshot).unwrap().len();
    let response = lifecycle::encode_json(&reply(snapshot)).unwrap().len();
    assert!(chunk < D1D1_MAX_WIRE_BYTES && response < D1D1_MAX_WIRE_BYTES);
    let overhead = secure_snapshot_size(&PersistedSnapshot {
        format_version: 4,
        meta,
        machine: PersistedAuthorityMachine::default(),
    });
    assert!(overhead < 16 * 1024);
    eprintln!(
        "secure JSON ordinary_bound={ordinary} retry_bound={retry} chunk={chunk} response={response} empty_image={overhead}"
    );
}

pub(in crate::raft_authority) fn secure_snapshot_size(snapshot: &PersistedSnapshot) -> usize {
    let mut r = registration();
    r.group = "f".repeat(32);
    r.domain = ["x".repeat(63), "x".repeat(63), "x".repeat(57)].join(".");
    r.root = [255; 32];
    r.compatibility = [255; 32];
    for (i, v) in r.voters.iter_mut().enumerate() {
        v.node = u64::MAX - i as u64;
        v.peer = format!("{}{}", "p".repeat(31), i);
        v.endpoint = format!("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff{i}]:65535");
    }
    r.initializer = u64::MAX;
    let trust = PeerTrustV1::new(r).unwrap();
    let mut secure = snapshot.clone();
    secure.format_version = IMAGE_VERSION;
    secure.machine.peer_trust = Some(trust);
    serde_json::to_vec(&secure).unwrap().len()
}

fn workload(
    trust: &PeerTrustV1,
    workload: &str,
    replication: &[Entry<AuthorityRaftTypes>],
) -> Request {
    let rpc = if workload == "snapshot" {
        WireRequest::Snapshot(InstallSnapshotRequest {
            vote: Vote::new_committed(3, 1),
            meta: SnapshotMeta::default(),
            offset: 0,
            data: vec![255; D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize],
            done: true,
        })
    } else {
        WireRequest::Append(AppendEntriesRequest {
            vote: Vote::new_committed(3, 1),
            prev_log_id: None,
            entries: if workload == "append" {
                replication.to_vec()
            } else {
                vec![]
            },
            leader_commit: None,
        })
    };
    Request {
        rpc,
        ..vote_request(trust)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn measured_fresh_connections() {
    let Some(samples) = std::env::var("TRINCARO_PEER_TLS_SAMPLES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    else {
        return;
    };
    assert!((20..=1000).contains(&samples));
    let hard = std::env::var_os("TRINCARO_PEER_TLS_HARD_DEADLINES").is_some();
    let replication = Arc::new(maximal_replication_entries());
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    println!(
        "stage medians in us: connect, handshake (including TLS validation), authorize, request encode/write, response read/decode, server request read/decode, server response encode/write"
    );
    for workload_name in ["heartbeat", "append", "snapshot"] {
        for concurrency in [1, 4] {
            for secure in [false, true] {
                let listener = Arc::new(listener().await);
                let trust = fixture(&der, &listener);
                let alpha = Arc::new(
                    Endpoint::new(trust.clone(), 1, der.clone(), named(&root, ALPHA), &[]).unwrap(),
                );
                let beta = Arc::new(
                    Endpoint::new(trust.clone(), 2, der.clone(), named(&root, BETA), &[]).unwrap(),
                );
                let mut latencies = Vec::new();
                let mut stages: [Vec<u128>; 11] = std::array::from_fn(|_| Vec::new());
                let mut deadline_errors = 0;
                let mut misses = 0;
                let mut failures = 0;
                let mut server_failures = 0;
                let budget = if workload_name == "snapshot" { 200 } else { 50 };
                for start in (0..samples).step_by(concurrency) {
                    let count = concurrency.min(samples - start);
                    let mut clients = JoinSet::new();
                    let mut servers = JoinSet::new();
                    for _ in 0..count {
                        let alpha = alpha.clone();
                        let reg = trust.clone();
                        let replication = replication.clone();
                        clients.spawn(async move {
                            let req = workload(&reg, workload_name, &replication);
                            let start = Instant::now();
                            let deadline =
                                start + Duration::from_millis(if hard { budget } else { 2000 });
                            let route = &reg.voter(2).unwrap().endpoint;
                            let mut timing = tls::RpcTiming::default();
                            let result = async {
                                if secure {
                                    alpha.sample(2, route, req, deadline, &mut timing).await?;
                                } else {
                                    let mut socket = tokio::time::timeout_at(
                                        deadline,
                                        TcpStream::connect(route),
                                    )
                                    .await
                                    .map_err(|_| Admission::Deadline)?
                                    .map_err(|_| Admission::Transport)?;
                                    timing.connect = start.elapsed();
                                    socket.set_nodelay(true).map_err(|_| Admission::Transport)?;
                                    tls::write_measured(
                                        &mut socket,
                                        &req,
                                        deadline,
                                        &mut timing.send,
                                    )
                                    .await?;
                                    let response = tls::read_measured(
                                        &mut socket,
                                        deadline,
                                        &mut timing.receive,
                                    )
                                    .await?;
                                    req.verify_response(&response)?;
                                }
                                Ok::<(), Admission>(())
                            }
                            .await;
                            (start.elapsed(), timing, result)
                        });
                    }
                    for _ in 0..count {
                        let (mut socket, _) = listener.accept().await.unwrap();
                        let beta = beta.clone();
                        let permit = secure.then(|| beta.handshake_permit().unwrap());
                        servers.spawn(async move {
                            let end = Instant::now()
                                + Duration::from_millis(if hard { budget } else { 3000 });
                            let mut timing = tls::RpcTiming::default();
                            let result = async {
                                if let Some(permit) = permit {
                                    beta.serve_measured(
                                        socket,
                                        permit,
                                        end,
                                        async |r| reply(r),
                                        &mut timing,
                                    )
                                    .await
                                } else {
                                    socket.set_nodelay(true).map_err(|_| Admission::Transport)?;
                                    let req =
                                        tls::read_measured(&mut socket, end, &mut timing.receive)
                                            .await?;
                                    tls::write_measured(
                                        &mut socket,
                                        &reply(req),
                                        end,
                                        &mut timing.send,
                                    )
                                    .await
                                }
                            }
                            .await;
                            (timing, result)
                        });
                    }
                    while let Some(result) = clients.join_next().await {
                        let (elapsed, timing, outcome) = result.unwrap();
                        if let Err(error) = outcome {
                            failures += 1;
                            deadline_errors += usize::from(error == Admission::Deadline);
                            misses += 1;
                            println!("peer-timing client_error={error:?} workload={workload_name}");
                            continue;
                        }
                        misses += usize::from(elapsed >= Duration::from_millis(budget));
                        latencies.push(elapsed.as_micros());
                        for (series, sample) in stages[..7].iter_mut().zip([
                            timing.connect,
                            timing.handshake,
                            timing.authorize,
                            timing.send.codec,
                            timing.send.io,
                            timing.receive.io,
                            timing.receive.codec,
                        ]) {
                            series.push(sample.as_micros());
                        }
                    }
                    while let Some(result) = servers.join_next().await {
                        let (timing, outcome) = result.unwrap();
                        if let Err(error) = outcome {
                            server_failures += 1;
                            println!("peer-timing server_error={error:?} workload={workload_name}");
                        } else {
                            for (series, sample) in stages[7..].iter_mut().zip([
                                timing.receive.io,
                                timing.receive.codec,
                                timing.send.codec,
                                timing.send.io,
                            ]) {
                                series.push(sample.as_micros());
                            }
                        }
                    }
                }
                let completed = latencies.len();
                latencies.sort_unstable();
                let percentile = |p: usize| {
                    latencies
                        .get((completed * p).div_ceil(100).saturating_sub(1))
                        .copied()
                        .unwrap_or(0)
                };
                let medians = stages.map(|mut times| {
                    times.sort_unstable();
                    times.get(times.len() / 2).copied().unwrap_or(0)
                });
                println!(
                    "peer-timing hard={hard} secure={secure} workload={workload_name} concurrency={concurrency} n={samples} completed={completed} client_errors={failures} deadline_errors={deadline_errors} server_errors={server_failures} median_us={} p95_us={} p99_us={} max_us={} budget_ms={budget} misses={misses} stage_medians_us={medians:?}",
                    percentile(50),
                    percentile(95),
                    percentile(99),
                    percentile(100)
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_full_membership_initialization_and_reopen() {
    // This producer-path exercise uses the existing plaintext fixture
    // transport. The secure codec tests above exercise the same RPC types.
    let directory = scratch("peer-bootstrap");
    let identity = |id| RaftNodeIdentity {
        stable_node_identity: format!("peer-{id}"),
        node_incarnation: format!("run-{id}"),
        raft_node_id: id,
    };
    let mut nodes = Vec::new();
    for id in 1..=3 {
        nodes.push(
            AuthorityNode::start_inner(
                identity(id),
                "127.0.0.1:0".into(),
                directory.join(format!("voter-{id}")),
                None,
                id == 1,
            )
            .await
            .unwrap(),
        );
    }
    let members = nodes
        .iter()
        .map(|n| (n.identity.raft_node_id, BasicNode::new(&n.endpoint)))
        .collect::<BTreeMap<_, _>>();
    let initializer = 1;
    let initialize = |node: &AuthorityNode| {
        (node.identity.raft_node_id == initializer).then_some(node.raft.clone())
    };
    assert!(initialize(&nodes[1]).is_none());
    assert!(!nodes[1].raft.is_initialized().await.unwrap());
    initialize(&nodes[0])
        .unwrap()
        .initialize(members.clone())
        .await
        .unwrap();
    let membership = BTreeSet::from([1, 2, 3]);
    for node in &nodes {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut metrics = node.raft.metrics();
            loop {
                let ready = {
                    let m = metrics.borrow_and_update();
                    m.last_applied.is_some_and(|id| id.index >= 1)
                        && m.membership_config
                            .membership()
                            .voter_ids()
                            .collect::<BTreeSet<_>>()
                            == membership
                };
                if ready {
                    break;
                }
                metrics.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        let image = node.store.state.lock().unwrap();
        let initial = &image.logs[&0];
        assert_eq!(initial.log_id, LogId::default());
        let EntryPayload::Membership(registry) = &initial.payload else {
            panic!("initial membership");
        };
        assert_eq!(
            registry
                .nodes()
                .map(|(id, node)| (*id, node.clone()))
                .collect::<BTreeMap<_, _>>(),
            members
        );
    }
    let initial = nodes.remove(0);
    let route = initial.endpoint.clone();
    initial.shutdown().await;
    nodes[0].raft.runtime_config().elect(true);
    wait_for_leader(&nodes[0].raft, 2).await.unwrap();
    let committed = submit_grant(
        &nodes[0].raft,
        AuthorityCommand {
            resource_group: D1B_RESOURCE_GROUP.into(),
            configuration: D1B_CONFIGURATION.into(),
            resource: "resource-1".into(),
            holder: "bootstrap-witness".into(),
            expected_epoch: 0,
            guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        committed,
        AuthorityApplyResult::Granted { epoch: 1, .. }
    ));
    let reopened =
        AuthorityNode::start_inner(identity(1), route, directory.join("voter-1"), None, false)
            .await
            .unwrap();
    assert!(reopened.raft.initialize(members).await.is_err());
    tokio::time::timeout(Duration::from_secs(5), async {
        while reopened
            .store
            .authority("resource-1")
            .is_none_or(|a| a.epoch != 1 || a.holder != "bootstrap-witness")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        reopened
            .raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .voter_ids()
            .collect::<BTreeSet<_>>(),
        membership
    );
    reopened.shutdown().await;
    for node in nodes {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn authenticated_handlers_release_on_abort_and_refuse_excess() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let beta =
        Arc::new(Endpoint::new(trust.clone(), 2, der.clone(), named(&root, BETA), &[]).unwrap());
    let (client, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let connector = TlsConnector::from(Arc::new(client));
    let route = trust.voter(2).unwrap().endpoint.clone();
    let (notify, mut entered) = tokio::sync::mpsc::channel(6);
    let mut connections = Vec::new();
    let mut handlers = JoinSet::new();
    for _ in 0..6 {
        let endpoint = beta.clone();
        let notify = notify.clone();
        let socket = TcpStream::connect(&route).await.unwrap();
        let (accepted, _) = server.accept().await.unwrap();
        let permit = endpoint.handshake_permit().unwrap();
        handlers.spawn(async move {
            endpoint
                .serve(accepted, permit, deadline(), async |request| {
                    notify.send(()).await.unwrap();
                    std::future::pending::<()>().await;
                    reply(request)
                })
                .await
        });
        let mut channel = connector
            .connect(ServerName::try_from(BETA).unwrap(), socket)
            .await
            .unwrap();
        tls::write(&mut channel, &vote_request(&trust), deadline())
            .await
            .unwrap();
        connections.push(channel);
    }
    for _ in 0..6 {
        assert_eq!(
            tokio::time::timeout_at(deadline(), entered.recv())
                .await
                .unwrap(),
            Some(())
        );
    }
    let (config, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let seen = AtomicU64::default();
    let req = vote_request(&trust);
    let (client, accept) = tokio::join!(
        offered(&server, &trust, config, BETA, &req),
        serve_once(&server, &beta, &seen)
    );
    assert!(client.is_err());
    assert_eq!(accept, Err(Admission::Busy));
    handlers.shutdown().await;
    drop(connections);
    let alpha = Endpoint::new(trust.clone(), 1, der, named(&root, ALPHA), &[]).unwrap();
    let (client, accept) = tokio::join!(
        alpha.call(2, &route, req, deadline()),
        serve_once(&server, &beta, &seen)
    );
    client.unwrap();
    accept.unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 1);
}

#[test]
fn independent_registry_and_dispatch_matrix() {
    use oracle::{Observation, Result as Expected};
    let trust = PeerTrustV1::new(registration()).unwrap();
    let valid = Observation {
        verified_by_tls: true,
        offered_identity: ALPHA,
        intended: None,
        group: 1,
        version: 1,
        receiver: 2,
        destination: 2,
        declared: 1,
    };
    for (input, expected) in [
        (valid, Expected::Dispatch),
        (
            Observation {
                offered_identity: BETA,
                intended: Some(1),
                ..valid
            },
            Expected::WrongTarget,
        ),
        (
            Observation {
                verified_by_tls: false,
                ..valid
            },
            Expected::FailedProof,
        ),
        (
            Observation {
                offered_identity: "unknown",
                ..valid
            },
            Expected::UnknownIdentity,
        ),
        (Observation { group: 2, ..valid }, Expected::Incompatible),
        (
            Observation {
                version: 2,
                ..valid
            },
            Expected::Incompatible,
        ),
        (
            Observation {
                destination: 3,
                ..valid
            },
            Expected::RefuseDispatch,
        ),
        (
            Observation {
                declared: 3,
                ..valid
            },
            Expected::RefuseDispatch,
        ),
    ] {
        assert_eq!(oracle::observe(input), expected);
        if !input.verified_by_tls {
            continue;
        }
        let peer = trust.authorize_san(input.offered_identity);
        let actual = match peer {
            Err(Admission::Registry) => Expected::UnknownIdentity,
            Err(error) => panic!("unexpected lookup error {error:?}"),
            Ok(peer) if input.intended.is_some_and(|wanted| wanted != peer) => {
                Expected::WrongTarget
            }
            Ok(peer) => {
                let mut req = vote_request(&trust);
                req.version = u32::from(input.version);
                if input.group != 1 {
                    req.digest[0] ^= 1;
                }
                req.destination = input.destination;
                req.rpc = WireRequest::Vote(VoteRequest::new(Vote::new(4, input.declared), None));
                match req.verify(&trust, input.receiver, peer) {
                    Ok(()) => Expected::Dispatch,
                    Err(Admission::Compatibility) => Expected::Incompatible,
                    Err(Admission::Target | Admission::Sender) => Expected::RefuseDispatch,
                    Err(error) => panic!("unexpected frame error {error:?}"),
                }
            }
        };
        assert_eq!(actual, expected);
    }
}

#[test]
fn expiry_is_derived_from_the_validated_path() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let mut intermediate = CertificateParams::default();
    intermediate.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    intermediate.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    intermediate.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let intermediate = Certificate::from_params(intermediate).unwrap();
    let mut creds = named(&intermediate, ALPHA);
    creds.chain.push(
        intermediate
            .serialize_der_with_signer(&root)
            .unwrap()
            .into(),
    );
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
    let correct =
        tls::validated_path(&der, &creds.chain, now, webpki::KeyUsage::client_auth()).unwrap();
    assert_eq!(
        correct.expires,
        u64::try_from(rcgen::date_time_ymd(2035, 1, 1).unix_timestamp()).unwrap()
    );
    // An unused presented certificate cannot shorten the verified path.
    let mut unrelated = CertificateParams::default();
    unrelated.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    unrelated.not_after = rcgen::date_time_ymd(2020, 1, 1);
    creds.chain.insert(
        1,
        Certificate::from_params(unrelated)
            .unwrap()
            .serialize_der_with_signer(&root)
            .unwrap()
            .into(),
    );
    let with_extra =
        tls::validated_path(&der, &creds.chain, now, webpki::KeyUsage::client_auth()).unwrap();
    assert_eq!(with_extra.expires, correct.expires);
}

fn maximal_replication_entries() -> Vec<Entry<AuthorityRaftTypes>> {
    super::super::lifecycle::runtime_tests::secure_maximal_replication_fixture()
}

#[tokio::test]
async fn real_tls_rechecks_validated_expiry_at_frame_and_reply_boundaries() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let expired = Duration::from_secs(rcgen::date_time_ymd(4096, 1, 1).unix_timestamp() as u64);
    let clock = |switch: Arc<std::sync::atomic::AtomicBool>| {
        Arc::new(move || {
            Ok(if switch.load(Ordering::SeqCst) {
                expired
            } else {
                Duration::from_secs(UnixTime::now().as_secs())
            })
        })
    };
    let server_jump = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let client_jump = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut beta = Endpoint::new(trust.clone(), 2, der.clone(), named(&root, BETA), &[]).unwrap();
    beta.clock = clock(server_jump.clone());
    let mut alpha = Endpoint::new(trust.clone(), 1, der.clone(), named(&root, ALPHA), &[]).unwrap();
    alpha.clock = clock(client_jump.clone());
    let route = &trust.voter(2).unwrap().endpoint;

    // Hold the first request until the server has transferred its handshake
    // permit, which witnesses authentication before the clock discontinuity.
    let server_limits = (0..7)
        .map(|_| beta.handshake_permit().unwrap())
        .collect::<Vec<_>>();
    let handshake = beta.handshake_permit().unwrap();
    let (config, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let request = vote_request(&trust);
    let pre_dispatch_client = async {
        let socket = TcpStream::connect(route).await.unwrap();
        let mut channel = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(BETA).unwrap(), socket)
            .await
            .unwrap();
        let transferred = tokio::time::timeout_at(deadline(), async {
            loop {
                if let Ok(permit) = beta.handshake_permit() {
                    break permit;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server_jump.store(true, Ordering::SeqCst);
        drop(transferred);
        tls::write(&mut channel, &request, deadline())
            .await
            .unwrap();
        assert!(
            tls::read::<Response>(&mut channel, deadline())
                .await
                .is_err()
        );
    };
    let pre_dispatch_server = async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve(socket, handshake, deadline(), async |_| {
            panic!("expired session must not dispatch")
        })
        .await
    };
    let (_, verdict) = tokio::join!(pre_dispatch_client, pre_dispatch_server);
    assert_eq!(verdict, Err(Admission::Credential));
    drop(server_limits);
    server_jump.store(false, Ordering::SeqCst);

    // The listener's command validation can run after frame admission. Its
    // final boundary check must observe expiry before it calls Raft.
    let during_validation = async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve_checked(
            socket,
            beta.handshake_permit().unwrap(),
            deadline(),
            async |request, limit| {
                server_jump.store(true, Ordering::SeqCst);
                beta.check_deadline(limit)?;
                Ok(reply(request))
            },
            &mut tls::RpcTiming::default(),
        )
        .await
    };
    let (caller, verdict) = tokio::join!(
        alpha.call(2, route, vote_request(&trust), deadline()),
        during_validation
    );
    assert!(caller.is_err());
    assert_eq!(verdict, Err(Admission::Credential));
    server_jump.store(false, Ordering::SeqCst);

    // Advance the server clock in the actor after an actual dispatch.
    let during_dispatch = async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve(
            socket,
            beta.handshake_permit().unwrap(),
            deadline(),
            async |r| {
                server_jump.store(true, Ordering::SeqCst);
                reply(r)
            },
        )
        .await
    };
    let (caller, verdict) = tokio::join!(
        alpha.call(2, route, vote_request(&trust), deadline()),
        during_dispatch
    );
    assert!(caller.is_err());
    assert_eq!(verdict, Err(Admission::Credential));
    server_jump.store(false, Ordering::SeqCst);

    // The server can return a valid response while the caller independently
    // reaches its credential-validity limit.
    let before_acceptance = async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve(
            socket,
            beta.handshake_permit().unwrap(),
            deadline(),
            async |r| {
                client_jump.store(true, Ordering::SeqCst);
                reply(r)
            },
        )
        .await
    };
    let (caller, verdict) = tokio::join!(
        alpha.call(2, route, vote_request(&trust), deadline()),
        before_acceptance
    );
    assert!(matches!(caller, Err(Admission::Credential)));
    assert_eq!(verdict, Ok(()));
}

#[tokio::test]
async fn outbound_quota_tracks_live_calls_and_releases_cancelled_slots() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let alpha =
        Arc::new(Endpoint::new(trust.clone(), 1, der.clone(), named(&root, ALPHA), &[]).unwrap());
    let beta = Arc::new(Endpoint::new(trust.clone(), 2, der, named(&root, BETA), &[]).unwrap());
    let route = trust.voter(2).unwrap().endpoint.clone();
    let (notify, mut entered) = tokio::sync::mpsc::channel(6);
    let mut callers = JoinSet::new();
    let mut handlers = JoinSet::new();
    for _ in 0..6 {
        let endpoint = alpha.clone();
        let route = route.clone();
        let request = vote_request(&trust);
        callers.spawn(async move { endpoint.call(2, &route, request, deadline()).await });
        let (socket, _) = tokio::time::timeout_at(deadline(), server.accept())
            .await
            .unwrap()
            .unwrap();
        let permit = beta.handshake_permit().unwrap();
        let endpoint = beta.clone();
        let notify = notify.clone();
        handlers.spawn(async move {
            endpoint
                .serve(socket, permit, deadline(), async |request| {
                    notify.send(()).await.unwrap();
                    std::future::pending::<()>().await;
                    reply(request)
                })
                .await
        });
    }
    for _ in 0..6 {
        assert_eq!(
            tokio::time::timeout_at(deadline(), entered.recv())
                .await
                .unwrap(),
            Some(())
        );
    }
    assert!(matches!(
        alpha
            .call(2, &route, vote_request(&trust), deadline())
            .await,
        Err(Admission::Busy)
    ));
    callers.shutdown().await;
    handlers.shutdown().await;
    let seen = AtomicU64::default();
    let (caller, served) = tokio::join!(
        alpha.call(2, &route, vote_request(&trust), deadline()),
        serve_once(&server, &beta, &seen),
    );
    caller.unwrap();
    served.unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 1);
}

pub(super) fn scratch(purpose: &str) -> std::path::PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "trincaro-{purpose}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&directory).unwrap();
    directory
}

#[tokio::test]
async fn live_handshakes_and_both_remote_peers_exhaust_admission() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let beta =
        Arc::new(Endpoint::new(trust.clone(), 2, der.clone(), named(&root, BETA), &[]).unwrap());
    let route = &trust.voter(2).unwrap().endpoint;
    let mut tasks = JoinSet::new();
    let mut clients = Vec::new();
    for _ in 0..8 {
        clients.push(TcpStream::connect(route).await.unwrap());
        let (socket, _) = server.accept().await.unwrap();
        let permit = beta.handshake_permit().unwrap();
        let beta = beta.clone();
        tasks.spawn(async move {
            beta.serve(socket, permit, deadline(), async |_| {
                panic!("plaintext dispatched")
            })
            .await
        });
    }
    let excess = TcpStream::connect(route).await.unwrap();
    let (refused, _) = server.accept().await.unwrap();
    assert_eq!(beta.handshake_permit().unwrap_err(), Admission::Busy);
    drop((excess, refused));
    tasks.shutdown().await;
    drop(clients);

    let (entered, mut events) = tokio::sync::mpsc::channel(12);
    let mut channels = Vec::new();
    for voter in [1, 3] {
        let san = trust.san(trust.voter(voter).unwrap());
        let (config, _) = tls::configs(&der, &named(&root, &san), ALPN).unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        for _ in 0..6 {
            let client = TcpStream::connect(route).await.unwrap();
            let (socket, _) = server.accept().await.unwrap();
            let permit = beta.handshake_permit().unwrap();
            let beta = beta.clone();
            let entered = entered.clone();
            tasks.spawn(async move {
                beta.serve(socket, permit, deadline(), async |req| {
                    entered.send(voter).await.unwrap();
                    std::future::pending::<()>().await;
                    reply(req)
                })
                .await
            });
            let mut channel = connector
                .connect(ServerName::try_from(BETA).unwrap(), client)
                .await
                .unwrap();
            let req = Request {
                rpc: WireRequest::Vote(VoteRequest::new(Vote::new(3, voter), None)),
                ..vote_request(&trust)
            };
            tls::write(&mut channel, &req, deadline()).await.unwrap();
            assert_eq!(
                tokio::time::timeout_at(deadline(), events.recv())
                    .await
                    .unwrap(),
                Some(voter)
            );
            channels.push(channel);
        }
    }
    let (config, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let seen = AtomicU64::default();
    let req = vote_request(&trust);
    let (client, accept) = tokio::join!(
        offered(&server, &trust, config, BETA, &req),
        serve_once(&server, &beta, &seen)
    );
    assert!(client.is_err());
    assert_eq!(accept, Err(Admission::Busy));
    assert_eq!(seen.load(Ordering::Relaxed), 0);
    tasks.shutdown().await;
    drop(channels);
    let (config, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let invalid = async {
        let mut channel = connector
            .connect(
                ServerName::try_from(BETA).unwrap(),
                TcpStream::connect(route).await.unwrap(),
            )
            .await
            .unwrap();
        channel
            .write_u32(D1D1_MAX_WIRE_BYTES as u32 + 1)
            .await
            .unwrap();
        let mut byte = [0];
        assert!(!matches!(channel.read(&mut byte).await, Ok(1)));
    };
    let (_, rejected) = tokio::join!(invalid, serve_once(&server, &beta, &seen));
    assert_eq!(rejected, Err(Admission::Encoding));
    assert_eq!(seen.load(Ordering::Relaxed), 0);
    let (config, _) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let (client, accept) = tokio::join!(
        offered(&server, &trust, config, BETA, &req),
        serve_once(&server, &beta, &seen)
    );
    client.unwrap();
    accept.unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn hard_deadline_drops_response_waiter_and_releases_admission() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let alpha = Endpoint::new(trust.clone(), 1, der.clone(), named(&root, ALPHA), &[]).unwrap();
    let beta = Endpoint::new(trust.clone(), 2, der, named(&root, BETA), &[]).unwrap();
    let route = &trust.voter(2).unwrap().endpoint;
    struct DropWitness<'a>(&'a AtomicU64);
    impl Drop for DropWitness<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let dispatched = AtomicU64::default();
    let dropped = AtomicU64::default();
    let budget = Instant::now() + Duration::from_secs(1);
    let caller = alpha.call(2, route, vote_request(&trust), budget);
    let server_work = async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve(
            socket,
            beta.handshake_permit().unwrap(),
            budget,
            async |request| {
                let _witness = DropWitness(&dropped);
                dispatched.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
                reply(request)
            },
        )
        .await
    };
    let (outcome, server_result) = tokio::join!(caller, server_work);
    assert_eq!(dispatched.load(Ordering::SeqCst), 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(matches!(outcome, Err(Admission::Deadline)));
    assert_eq!(server_result, Err(Admission::Deadline));
    let seen = AtomicU64::default();
    let (caller, served) = tokio::join!(
        alpha.call(2, route, vote_request(&trust), deadline()),
        serve_once(&server, &beta, &seen),
    );
    caller.unwrap();
    served.unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn network_adapter_reports_failure_and_releases_cancelled_calls() {
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let route = trust.voter(2).unwrap().endpoint.clone();
    let alpha =
        Arc::new(Endpoint::new(trust.clone(), 1, der.clone(), named(&root, ALPHA), &[]).unwrap());
    let beta = Endpoint::new(trust.clone(), 2, der.clone(), named(&root, BETA), &[]).unwrap();
    let mut factory = NetworkFactory {
        local: 1,
        secure: Some(alpha),
        compatibility: Some(trust.digest()),
    };
    let mut adapter = factory.new_client(2, &BasicNode::new(&route)).await;
    let vote = || VoteRequest::new(Vote::new(4, 1), None);
    let options = || RPCOption::new(Duration::from_secs(3));

    // Hold TCP open without allowing a TLS handshake to complete.
    let mut pending = Box::pin(adapter.vote(vote(), options()));
    let (silent, _) = tokio::select! {
        socket = server.accept() => socket.unwrap(),
        result = &mut pending => panic!("unexpected completed handshake: {result:?}"),
    };
    drop(pending);
    drop(silent);

    let (expired, _) = tokio::join!(
        adapter.vote(vote(), RPCOption::new(Duration::from_millis(100))),
        async {
            let (socket, _) = server.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(socket);
        },
    );
    assert!(expired.unwrap_err().to_string().contains("Deadline"));
    // A plaintext listener cannot complete a secure RPC.
    let (legacy, _) = tokio::join!(adapter.vote(vote(), options()), async {
        let (mut socket, _) = server.accept().await.unwrap();
        socket.write_all(b"plaintext reply").await.unwrap();
    });
    assert!(legacy.unwrap_err().to_string().contains("Handshake"));
    // Registry-valid certificate for a different voter at the registered route.
    let (_, wrong) = tls::configs(&der, &named(&root, ALPHA), ALPN).unwrap();
    let (substituted, rejected) = tokio::join!(adapter.vote(vote(), options()), async {
        let (socket, _) = server.accept().await.unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(wrong))
            .accept(socket)
            .await
    });
    assert!(substituted.unwrap_err().to_string().contains("Handshake"));
    assert!(rejected.is_err());

    let (misassociated, handled) = tokio::join!(adapter.vote(vote(), options()), async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve(
            socket,
            beta.handshake_permit().unwrap(),
            deadline(),
            async |request| {
                let mut response = reply(request);
                response.rpc = WireResponse::Append(AppendEntriesResponse::Success);
                response
            },
        )
        .await
    });
    assert!(misassociated.unwrap_err().to_string().contains("Response"));
    handled.unwrap();

    let (entered, dispatch) = oneshot::channel();
    let mut peer = Box::pin(async {
        let (socket, _) = server.accept().await.unwrap();
        beta.serve(
            socket,
            beta.handshake_permit().unwrap(),
            deadline(),
            async |_| {
                entered.send(()).unwrap();
                std::future::pending::<Response>().await
            },
        )
        .await
    });
    let mut pending = Box::pin(adapter.vote(vote(), options()));
    tokio::select! {
        observed = dispatch => observed.unwrap(),
        result = &mut pending => panic!("response before cancellation: {result:?}"),
        result = &mut peer => panic!("dispatch ended before cancellation: {result:?}"),
    }
    drop(pending);
    // Simulate listener shutdown while the dispatched request has no response.
    drop(peer);
    let seen = AtomicU64::default();
    let (answer, served) = tokio::join!(
        adapter.vote(vote(), options()),
        serve_once(&server, &beta, &seen),
    );
    assert_eq!(answer.unwrap().vote.leader_id.node_id, 3);
    served.unwrap();
    assert_eq!(seen.load(Ordering::Acquire), 1);

    {
        let mut stalled = JoinSet::new();
        let mut sockets = Vec::new();
        for _ in 0..6 {
            let mut peer = factory.new_client(2, &BasicNode::new(&route)).await;
            let request = vote();
            let option = options();
            stalled.spawn(async move { peer.vote(request, option).await });
            sockets.push(server.accept().await.unwrap().0);
        }
        let busy = adapter.vote(vote(), options()).await.unwrap_err();
        assert!(busy.to_string().contains("Busy"));
        stalled.shutdown().await;
        drop(sockets);
    }
    let (answer, served) = tokio::join!(
        adapter.vote(vote(), options()),
        serve_once(&server, &beta, &seen),
    );
    answer.unwrap();
    served.unwrap();
    assert_eq!(seen.load(Ordering::Acquire), 2);

    drop(server);
    let refused = adapter.vote(vote(), options()).await.unwrap_err();
    assert!(refused.to_string().contains("Transport"));
    super::accounting::report();
}

#[tokio::test]
async fn authenticated_snapshot_payload_still_requires_exact_persisted_mode_and_descriptor() {
    use crate::authority_decision::tests::qualify_fixture;
    let directory = scratch("secure-snapshot-rejection");
    let bootstrap = qualify_fixture(&directory.join("evidence.redb"), "holder-b");
    let registration = lifecycle::runtime_tests::registration(&bootstrap);
    let (fixture, reservations) =
        SecureFixture::reserve(registration.peer_identity(bootstrap.record().fingerprint())).await;
    drop(reservations);
    for legacy in [true, false] {
        let path = directory.join(if legacy {
            "legacy-image.json"
        } else {
            "foreign-image.json"
        });
        let node = fixture
            .start(1, path, Some(&bootstrap), Some(&registration), false)
            .await;
        let remote = fixture.provision(2);
        let (config, _) = tls::configs(
            &remote.root,
            &Credentials {
                chain: remote.chain,
                key: remote.key,
            },
            ALPN,
        )
        .unwrap();
        let log = LogId::new(openraft::CommittedLeaderId::new(1, 2), 1);
        let membership = openraft::StoredMembership::new(
            Some(LogId::default()),
            openraft::Membership::new(vec![BTreeSet::from([1, 2, 3])], fixture.trust.membership()),
        );
        let meta = SnapshotMeta {
            last_log_id: Some(log),
            last_membership: membership.clone(),
            snapshot_id: "incompatible".into(),
        };
        let mut machine = node.store.state.lock().unwrap().machine.clone();
        machine.last_applied = Some(log);
        machine.membership = membership;
        if legacy {
            machine.peer_trust = None;
        } else {
            let mut foreign = fixture.trust.clone();
            foreign.0.group = "111102030405060708090a0b0c0d0e0f".into();
            machine.peer_trust = Some(foreign);
        }
        let image = PersistedSnapshot {
            meta: meta.clone(),
            machine,
            format_version: if legacy {
                lifecycle::IMAGE_VERSION
            } else {
                IMAGE_VERSION
            },
        };
        let request = Request {
            version: VERSION,
            digest: fixture.trust.digest(),
            destination: 1,
            rpc: WireRequest::Snapshot(InstallSnapshotRequest {
                vote: Vote::new_committed(1, 2),
                meta,
                data: serde_json::to_vec(&image).unwrap(),
                offset: 0,
                done: true,
            }),
        };
        let before = node.peer_rejections.count(Admission::Transport);
        assert!(
            offered_to_runtime(&node.endpoint, config, &fixture.trust, &request)
                .await
                .is_err()
        );
        observed_rejection(&node, Admission::Transport, before).await;
        assert_eq!(node.store.snapshot_installation_count(), 0);
        assert_eq!(node.store.applied_log_id(), None);
        assert!(!node.store.snapshot_present());
        node.shutdown().await;
    }
    std::fs::remove_dir_all(directory).unwrap();
}

async fn observed_rejection(node: &AuthorityNode, stage: Admission, before: u64) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while node.peer_rejections.count(stage) == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing listener rejection at {stage:?}"));
}

async fn offered_to_runtime(
    route: &str,
    config: rustls::ClientConfig,
    trust: &PeerTrustV1,
    request: &Request,
) -> Result<Response, Admission> {
    let name = ServerName::try_from(trust.san(trust.voter(1).unwrap())).unwrap();
    let socket = TcpStream::connect(route)
        .await
        .map_err(|_| Admission::Transport)?;
    let mut channel = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(|_| Admission::Handshake)?;
    tls::write(&mut channel, request, deadline()).await?;
    tls::read(&mut channel, deadline()).await
}

struct SecureHistory {
    recorder: std::cell::RefCell<crate::history_conformance::lifecycle::live::Recorder>,
    clock: AtomicU64,
}

impl SecureHistory {
    fn new() -> Self {
        Self {
            recorder: std::cell::RefCell::new(
                crate::history_conformance::lifecycle::live::Recorder::new(),
            ),
            clock: AtomicU64::new(0),
        }
    }

    fn observe(&self, event: crate::history_conformance::lifecycle::live::Event) {
        let mut recorder = self.recorder.borrow_mut();
        recorder.observe(event);
    }

    fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed)
    }

    async fn order(
        &self,
        node: &AuthorityNode,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        action: lifecycle::Action,
    ) -> Result<lifecycle::ResultKind, AuthorityRuntimeError> {
        use crate::history_conformance::lifecycle::live::Event;
        use lifecycle::runtime_tests as fixture;
        let input = fixture::history_input(&action);
        let invoke = self.tick();
        let result = node.order_lifecycle_observed(policy, caller, action).await;
        if let Ok((Some(log), output)) = &result {
            self.observe(Event {
                id: invoke,
                invoke,
                end: Some(self.tick()),
                applied_by: None,
                position: Some(fixture::position(*log)),
                barrier: false,
                input,
                output: fixture::capture(output.clone()),
            });
        }
        result.map(|(_, output)| output)
    }

    async fn read(
        &self,
        node: &AuthorityNode,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        request: Option<(&lifecycle::RequestKey, &lifecycle::Intent)>,
    ) -> lifecycle::ResultKind {
        use crate::history_conformance::lifecycle::live::{Event, Input};
        use lifecycle::runtime_tests as fixture;
        let input = request.map_or(Input::Status, |(key, intent)| {
            Input::Reconcile(Box::new(fixture::history_input(
                &lifecycle::Action::Submit {
                    key: key.clone(),
                    intent: intent.clone(),
                },
            )))
        });
        let invoke = self.tick();
        let (barrier, output) = node.lifecycle_read_observed(policy, caller, request).await;
        self.observe(Event {
            id: invoke,
            invoke,
            end: Some(self.tick()),
            applied_by: None,
            position: None,
            barrier,
            input,
            output: fixture::capture(output.clone()),
        });
        output
    }

    async fn seam(
        &self,
        node: &AuthorityNode,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
    ) {
        assert!(matches!(
            self.read(node, policy, caller, None).await,
            lifecycle::ResultKind::Status(_)
        ));
        self.recorder.borrow_mut().seal_segment();
    }
}

async fn ready_secure_survivor(nodes: &[AuthorityNode], previous_term: u64) -> &AuthorityNode {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            for voter in nodes {
                let metrics = voter.raft.metrics().borrow().clone();
                if metrics.current_term > previous_term
                    && metrics.current_leader == Some(metrics.id)
                    && nodes.iter().all(|member| {
                        member.store.applied_log_id().is_some_and(|log| {
                            log.leader_id.term == metrics.current_term
                                && log.leader_id.node_id == metrics.id
                        })
                    })
                {
                    return voter;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        for voter in nodes {
            eprintln!(
                "secure applied-quorum readiness timed out: {}",
                *voter.raft.metrics().borrow()
            );
        }
        panic!("no surviving voter applied a new-term entry on the secure quorum");
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_runtime_group_reclaims_recovers_and_renews() {
    use crate::authority_decision::tests::qualify_fixture;
    use lifecycle::{Action, Intent, ResultKind, Status, runtime_tests as fixture};
    struct FlushTrace;
    impl Drop for FlushTrace {
        fn drop(&mut self) {
            read_barrier_trace::flush("secure-runtime-conformance");
        }
    }
    let _trace = FlushTrace;
    let directory = scratch("secure-runtime");
    let evidence = directory.join("evidence.redb");
    let bootstrap = qualify_fixture(&evidence, "holder-b");
    let lifecycle = fixture::registration(&bootstrap);
    let (policy, caller) = fixture::auth(&lifecycle);
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let mut registration = registration();
    registration.initializer = 1;
    registration.root = Sha256::digest(der.as_ref()).into();
    registration.compatibility = lifecycle.peer_identity(bootstrap.record().fingerprint());
    let mut reservations = Vec::new();
    for voter in &mut registration.voters {
        let reservation = listener().await;
        voter.endpoint = reservation.local_addr().unwrap().to_string();
        reservations.push(reservation);
    }
    let trust = PeerTrustV1::new(registration).unwrap();
    let provision = |id| {
        let Credentials { chain, key } = named(&root, &trust.san(trust.voter(id).unwrap()));
        SecureProvision {
            backend: None,
            descriptor: serde_json::to_vec(&trust).unwrap(),
            root: der.clone(),
            chain,
            key,
            consumer_roots: vec![],
        }
    };
    let identity = |id| RaftNodeIdentity {
        stable_node_identity: trust.voter(id).unwrap().peer.clone(),
        raft_node_id: id,
        node_incarnation: "secure-fixture".into(),
    };
    let path = |id| directory.join(format!("voter-{id}.json"));
    let mut nodes = Vec::new();
    for (index, reservation) in reservations.into_iter().enumerate() {
        let id = (index + 1) as u64;
        drop(reservation);
        let mut node = AuthorityNode::start_secure(
            identity(id),
            path(id),
            Some(&bootstrap),
            Some(&lifecycle),
            provision(id),
        )
        .await
        .unwrap();
        if id == 1 {
            node.initialize_secure().await.unwrap();
            let durable: PersistedRaftStore =
                serde_json::from_slice(&std::fs::read(path(id)).unwrap()).unwrap();
            let initial = durable.logs.get(&0).expect("durable initial membership");
            assert_eq!(initial.log_id, LogId::default());
            assert!(
                matches!(&initial.payload, EntryPayload::Membership(m) if trust.accepts_membership(m))
            );
            assert_eq!(durable.machine.peer_trust.as_ref(), Some(&trust));
            assert!(durable.committed.is_none());
            assert!(durable.machine.last_applied.is_none());
            node.shutdown().await;
            node = AuthorityNode::start_secure(identity(id), path(id), None, None, provision(id))
                .await
                .unwrap();
            assert!(node.initialize_secure().await.is_err());
        } else {
            node.raft.runtime_config().elect(false);
        }
        nodes.push(node);
    }
    assert!(nodes[1].initialize_secure().await.is_err());
    assert!(bootstrap_static_group(&nodes).await.is_err());
    let node = &nodes[0];
    node.raft.trigger().elect().await.unwrap();
    wait_for_leader(&node.raft, 1).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        while node.store.applied_log_id().is_none_or(|id| id.index < 1)
            || nodes[1..]
                .iter()
                .all(|n| n.store.applied_log_id().is_none_or(|id| id.index < 1))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let ready = node.raft.ensure_linearizable().await.unwrap();
    assert!(ready.is_some_and(|id| id.index >= 1));
    let state: PersistedRaftStore =
        serde_json::from_slice(&std::fs::read(path(1)).unwrap()).unwrap();
    assert_eq!(state.format_version, 5);
    assert_eq!(state.machine.peer_trust.as_ref(), Some(&trust));
    assert!(matches!(
        state.logs.get(&0),
        Some(Entry {
            payload: EntryPayload::Membership(_),
            ..
        })
    ));
    assert!(AuthorityStore::open(path(1)).is_err());
    let corrupt_path = directory.join("unprovisioned.json");
    assert!(
        AuthorityNode::start_secure(identity(1), corrupt_path.clone(), None, None, provision(2))
            .await
            .is_err()
    );
    assert!(!corrupt_path.exists());
    let current = state.vote.unwrap();
    let client = Endpoint::new(
        Arc::new(trust.clone()),
        2,
        der.clone(),
        named(&root, &trust.san(trust.voter(2).unwrap())),
        &[],
    )
    .unwrap();
    // Wrong group/destination/sender requests have valid TLS credentials.
    // A much newer candidate would change the persisted vote if dispatched.
    let mut rejected = vote_request(&trust);
    rejected.destination = 1;
    rejected.rpc = WireRequest::Vote(VoteRequest::new(
        Vote::new(current.leader_id.term + 100, 2),
        None,
    ));
    let route = &node.endpoint;
    let (config, _) = tls::configs(
        &der,
        &named(&root, &trust.san(trust.voter(2).unwrap())),
        ALPN,
    )
    .unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let stages = [
        Admission::Compatibility,
        Admission::Compatibility,
        Admission::Target,
        Admission::Sender,
    ];
    for (case, expected) in stages.into_iter().enumerate() {
        let before = node.peer_rejections.count(expected);
        let mut frame = Request {
            version: VERSION,
            digest: trust.digest(),
            destination: 1,
            rpc: rejected.rpc.clone(),
        };
        match case {
            0 => frame.version += 1,
            1 => frame.digest = [0; 32],
            2 => frame.destination = 2,
            _ => {
                frame.rpc = WireRequest::Vote(VoteRequest::new(
                    Vote::new(current.leader_id.term + 100, 3),
                    None,
                ))
            }
        }
        let target = ServerName::try_from(trust.san(trust.voter(1).unwrap())).unwrap();
        let mut channel = connector
            .connect(target, TcpStream::connect(route).await.unwrap())
            .await
            .unwrap();
        tls::write(&mut channel, &frame, deadline()).await.unwrap();
        assert!(
            tls::read::<Response>(&mut channel, deadline())
                .await
                .is_err()
        );
        observed_rejection(node, expected, before).await;
    }
    for declared in [1, D1D1_MAX_WIRE_BYTES as u32 + 1] {
        let before = node.peer_rejections.count(Admission::Encoding);
        let target = ServerName::try_from(trust.san(trust.voter(1).unwrap())).unwrap();
        let mut channel = connector
            .connect(target, TcpStream::connect(route).await.unwrap())
            .await
            .unwrap();
        channel.write_u32(declared).await.unwrap();
        if declared == 1 {
            channel.write_all(b"{").await.unwrap();
        }
        assert!(
            tls::read::<Response>(&mut channel, deadline())
                .await
                .is_err()
        );
        observed_rejection(node, Admission::Encoding, before).await;
    }
    let before = node.peer_rejections.count(Admission::Encoding);
    let incompatible = Request {
        rpc: WireRequest::Snapshot(openraft::raft::InstallSnapshotRequest {
            vote: Vote::new_committed(current.leader_id.term + 100, 2),
            meta: openraft::SnapshotMeta {
                last_log_id: Some(LogId::default()),
                last_membership: Default::default(),
                snapshot_id: "legacy-membership".into(),
            },
            offset: 0,
            data: Vec::new(),
            done: true,
        }),
        version: VERSION,
        digest: trust.digest(),
        destination: 1,
    };
    let target = ServerName::try_from(trust.san(trust.voter(1).unwrap())).unwrap();
    let mut channel = connector
        .connect(target, TcpStream::connect(route).await.unwrap())
        .await
        .unwrap();
    tls::write(&mut channel, &incompatible, deadline())
        .await
        .unwrap();
    assert!(
        tls::read::<Response>(&mut channel, deadline())
            .await
            .is_err()
    );
    observed_rejection(node, Admission::Encoding, before).await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut no_cert = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    no_cert.alpn_protocols = vec![ALPN.to_vec()];
    let before = node.peer_rejections.count(Admission::Handshake);
    assert!(
        offered_to_runtime(route, no_cert, &trust, &rejected)
            .await
            .is_err()
    );
    observed_rejection(node, Admission::Handshake, before).await;
    let mut bad_credentials = vec![
        named(&ca(), &trust.san(trust.voter(2).unwrap())),
        named(&root, "outsider.000102030405060708090a0b0c0d0e0f.peer.test"),
    ];
    let mut expired = leaf_params(vec![SanType::DnsName(trust.san(trust.voter(2).unwrap()))]);
    expired.not_after = rcgen::date_time_ymd(2000, 1, 1);
    bad_credentials.push(leaf(&root, expired));
    let mut offers = bad_credentials
        .into_iter()
        .zip([
            Admission::Handshake,
            Admission::Registry,
            Admission::Handshake,
        ])
        .map(|(cert, stage)| (cert, ALPN, stage))
        .collect::<Vec<_>>();
    offers.push((
        named(&root, &trust.san(trust.voter(2).unwrap())),
        b"other/1",
        Admission::Handshake,
    ));
    let consumer_root = ca();
    offers.push((
        named(&consumer_root, "consumer.peer.test"),
        ALPN,
        Admission::Handshake,
    ));
    let peer = trust.voter(2).unwrap();
    let foreign_group = trust.san(peer).replacen(
        "000102030405060708090a0b0c0d0e0f",
        "111102030405060708090a0b0c0d0e0f",
        1,
    );
    offers.push((named(&root, &foreign_group), ALPN, Admission::Registry));
    let mut future = leaf_params(vec![SanType::DnsName(trust.san(peer))]);
    future.not_before = rcgen::date_time_ymd(4090, 1, 1);
    offers.push((leaf(&root, future), ALPN, Admission::Handshake));
    let ambiguous = leaf_params(vec![
        SanType::DnsName(trust.san(peer)),
        SanType::DnsName(trust.san(trust.voter(3).unwrap())),
    ]);
    offers.push((leaf(&root, ambiguous), ALPN, Admission::Profile));
    for (credentials, alpn, stage) in offers {
        let before = node.peer_rejections.count(stage);
        let (config, _) = tls::configs(&der, &credentials, alpn).unwrap();
        assert!(
            offered_to_runtime(route, config, &trust, &rejected)
                .await
                .is_err()
        );
        observed_rejection(node, stage, before).await;
    }
    let before = node.peer_rejections.count(Admission::Handshake);
    let mut plaintext = TcpStream::connect(route).await.unwrap();
    let bare = serde_json::to_vec(&rejected.rpc).unwrap();
    plaintext.write_u32(bare.len() as u32).await.unwrap();
    plaintext.write_all(&bare).await.unwrap();
    assert!(
        tls::read::<Response>(&mut plaintext, deadline())
            .await
            .is_err()
    );
    observed_rejection(node, Admission::Handshake, before).await;
    assert_eq!(node.store.state.lock().unwrap().vote, Some(current));
    assert!(matches!(
        client
            .call(1, &trust.voter(3).unwrap().endpoint, rejected, deadline())
            .await,
        Err(Admission::Target)
    ));

    assert_eq!(caller.caller().0, "reference-proposer");
    let history = SecureHistory::new();
    let order = |action| history.order(node, &policy, &caller, action);
    let mut oracle = crate::history_conformance::lifecycle::runtime_fixture::Model::new();
    let mut retained = Vec::new();
    for sequence in 1..=8 {
        let key = fixture::key(&lifecycle, 1, sequence);
        let intent = if sequence == 1 {
            fixture::transfer(&bootstrap, &caller, &key, 0)
        } else {
            fixture::effect(&lifecycle, &key, 1)
        };
        let ResultKind::Committed(receipt) = order(Action::Submit {
            key: key.clone(),
            intent: intent.clone(),
        })
        .await
        .unwrap() else {
            panic!("secure ordered submission failed: {sequence}")
        };
        oracle.submit(sequence == 1, &fixture::observe_receipt(&receipt));
        retained.push((key, intent, receipt));
    }
    history.seam(node, &policy, &caller).await;
    let ninth = fixture::key(&lifecycle, 1, 9);
    let ninth_intent = fixture::effect(&lifecycle, &ninth, 1);
    assert_eq!(
        order(Action::Submit {
            key: ninth.clone(),
            intent: ninth_intent.clone()
        })
        .await
        .unwrap(),
        ResultKind::OutsideWindow
    );
    let cross_operation = fixture::effect(&lifecycle, &retained[0].0, 1);
    assert_eq!(
        history
            .read(
                node,
                &policy,
                &caller,
                Some((&retained[0].0, &cross_operation))
            )
            .await,
        ResultKind::Conflict,
    );
    oracle.reconcile_effect(1, 1, 1, "conflict");
    let (key, intent, receipt) = &retained[0];
    assert_eq!(
        order(Action::Submit {
            key: key.clone(),
            intent: intent.clone()
        })
        .await
        .unwrap(),
        ResultKind::Historical(receipt.clone())
    );
    assert_eq!(
        history
            .read(node, &policy, &caller, Some((key, intent)))
            .await,
        ResultKind::Historical(receipt.clone())
    );
    history.seam(node, &policy, &caller).await;
    assert_eq!(
        order(Action::Seal {
            generation: 1,
            through: 8
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 8,
            retired: 0
        })
    );
    let mut drain = vec![fixture::position(node.store.applied_log_id().unwrap())];
    for (_, _, receipt) in &retained {
        assert_eq!(
            order(receipt.ack().unwrap()).await.unwrap(),
            ResultKind::Acknowledged
        );
        drain.push(fixture::position(node.store.applied_log_id().unwrap()));
    }
    assert_eq!(
        order(Action::Retire {
            generation: 1,
            through: 8
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 8,
            retired: 8
        })
    );
    drain.push(fixture::position(node.store.applied_log_id().unwrap()));
    oracle.drain(1, 8, &drain);
    history.seam(node, &policy, &caller).await;
    let ResultKind::Committed(ninth_receipt) = order(Action::Submit {
        key: ninth.clone(),
        intent: ninth_intent.clone(),
    })
    .await
    .unwrap() else {
        panic!("reclaimed slot")
    };
    oracle.submit(false, &fixture::observe_receipt(&ninth_receipt));
    assert_eq!(
        node.store
            .protected_value(&bootstrap.record().configuration().resource),
        Some(8)
    );
    let before_stop = node.store.applied_log_id().unwrap();
    for follower in &nodes[1..] {
        tokio::time::timeout(Duration::from_secs(8), async {
            while follower
                .store
                .applied_log_id()
                .is_none_or(|pos| pos.index < before_stop.index)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    let original = nodes.remove(0);
    original.shutdown().await;
    std::fs::remove_file(evidence).unwrap();
    for node in &nodes {
        node.raft.runtime_config().elect(true);
    }
    let leader = ready_secure_survivor(&nodes, before_stop.leader_id.term).await;
    assert_eq!(
        history
            .read(leader, &policy, &caller, Some((&ninth, &ninth_intent)))
            .await,
        ResultKind::Historical(ninth_receipt.clone())
    );
    oracle.reconcile_effect(1, 9, 1, "historical");
    let order = |action| {
        let nodes = &nodes;
        let history = &history;
        let policy = &policy;
        let caller = &caller;
        async move {
            let result = history.order(leader, policy, caller, action).await;
            if let Err(error) = &result {
                for voter in nodes {
                    eprintln!(
                        "secure order failure: {error}; voter={} metrics={} quarantined={}",
                        voter.identity.raft_node_id,
                        *voter.raft.metrics().borrow(),
                        voter.store.is_quarantined()
                    );
                }
            }
            result
        }
    };
    assert_eq!(
        order(Action::Seal {
            generation: 1,
            through: 9
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 9,
            retired: 8
        })
    );
    let mut drain = vec![fixture::position(leader.store.applied_log_id().unwrap())];
    order(ninth_receipt.ack().unwrap()).await.unwrap();
    drain.push(fixture::position(leader.store.applied_log_id().unwrap()));
    order(Action::Retire {
        generation: 1,
        through: 9,
    })
    .await
    .unwrap();
    drain.push(fixture::position(leader.store.applied_log_id().unwrap()));
    oracle.drain(1, 9, &drain);
    assert_eq!(
        order(Action::Advance { generation: 1 }).await.unwrap(),
        ResultKind::Status(Status {
            generation: 2,
            sealed: 0,
            retired: 0
        })
    );
    oracle.advance(1, fixture::position(leader.store.applied_log_id().unwrap()));
    assert_eq!(
        order(Action::Submit {
            key: ninth.clone(),
            intent: ninth_intent.clone()
        })
        .await
        .unwrap(),
        ResultKind::ClosedGeneration
    );

    let new_key = fixture::key(&lifecycle, 2, 1);
    let mut binding = fixture::effect(&lifecycle, &new_key, 1);
    if let Intent::Effect(command) = &mut binding {
        command.binding.resize(7500, 255);
    }
    let mut invalid = provision(1);
    let mut expired = leaf_params(vec![SanType::DnsName(trust.san(trust.voter(1).unwrap()))]);
    expired.not_after = rcgen::date_time_ymd(2000, 1, 1);
    let Credentials { chain, key } = leaf(&root, expired);
    invalid.chain = chain;
    invalid.key = key;
    let result = AuthorityNode::start_secure(identity(1), path(1), None, None, invalid).await;
    assert!(
        matches!(result, Err(AuthorityRuntimeError::IdentityConflict(reason)) if reason.contains("credential"))
    );
    let ResultKind::Committed(new_receipt) = order(Action::Submit {
        key: new_key.clone(),
        intent: binding.clone(),
    })
    .await
    .unwrap() else {
        panic!("new generation")
    };
    oracle.submit(false, &fixture::observe_receipt(&new_receipt));
    history.seam(leader, &policy, &caller).await;
    for _ in 0..8 {
        assert_eq!(
            order(Action::Submit {
                key: new_key.clone(),
                intent: binding.clone()
            })
            .await
            .unwrap(),
            ResultKind::Historical(new_receipt.clone())
        );
    }
    let catchup = leader.store.applied_log_id().unwrap().index;
    assert_eq!(
        history
            .read(leader, &policy, &caller, Some((&new_key, &binding)))
            .await,
        ResultKind::Historical(new_receipt.clone())
    );
    assert_eq!(
        leader
            .raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .voter_ids()
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    history.seam(leader, &policy, &caller).await;
    let mut wrong_registry = trust.clone();
    wrong_registry.0.initializer = 2;
    let mut wrong_provision = provision(1);
    wrong_provision.descriptor = serde_json::to_vec(&wrong_registry).unwrap();
    assert!(
        AuthorityNode::start_secure(identity(1), path(1), None, None, wrong_provision)
            .await
            .is_err()
    );
    let renewed = provision(1);
    // Only the restarted listener can present this newly issued credential.
    // The following live TLS catch-up observes that listener under the unchanged SAN.
    let replacement_leaf: [u8; 32] = Sha256::digest(renewed.chain[0].as_ref()).into();
    let follower = AuthorityNode::start_secure(identity(1), path(1), None, None, renewed)
        .await
        .unwrap();
    assert!(follower.initialize_secure().await.is_err());
    let (probe, _) = tls::configs(
        &der,
        &named(&root, &trust.san(trust.voter(2).unwrap())),
        ALPN,
    )
    .unwrap();
    let name = ServerName::try_from(trust.san(trust.voter(1).unwrap())).unwrap();
    let socket = TcpStream::connect(&follower.endpoint).await.unwrap();
    let channel = TlsConnector::from(Arc::new(probe))
        .connect(name, socket)
        .await
        .unwrap();
    let peer_leaf = &channel.get_ref().1.peer_certificates().unwrap()[0];
    assert_eq!(
        replacement_leaf,
        <[u8; 32]>::from(Sha256::digest(peer_leaf.as_ref()))
    );
    drop(channel);

    tokio::time::timeout(Duration::from_secs(12), async {
        while follower
            .store
            .applied_log_id()
            .is_none_or(|pos| pos.index < catchup)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        follower
            .store
            .snapshot_installations
            .load(Ordering::Acquire),
        0
    );
    follower.shutdown().await;

    order(Action::Seal {
        generation: 2,
        through: 2,
    })
    .await
    .unwrap();
    let seal_position = leader.store.applied_log_id().unwrap();
    let target = seal_position.index;
    leader.raft.trigger().snapshot().await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        while leader
            .raft
            .metrics()
            .borrow()
            .snapshot
            .is_none_or(|pos| pos.index < target)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    leader.raft.trigger().purge_log(target).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        while leader
            .store
            .purged_log_id()
            .is_none_or(|pos| pos.index < target)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    order(new_receipt.ack().unwrap()).await.unwrap();
    let ack_position = leader.store.applied_log_id().unwrap();
    oracle.seal_and_acknowledge(
        2,
        1,
        2,
        fixture::position(seal_position),
        fixture::position(ack_position),
    );
    let suffix = ack_position.index;
    let follower = AuthorityNode::start_secure(identity(1), path(1), None, None, provision(1))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(12), async {
        while follower
            .store
            .snapshot_installations
            .load(Ordering::Acquire)
            == 0
            || follower
                .store
                .applied_log_id()
                .is_none_or(|pos| pos.index < suffix)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    {
        let image = follower.store.state.lock().unwrap();
        fixture::assert_model_image(&image.machine, &lifecycle, &oracle);
        assert_eq!(
            serde_json::to_value(&image.machine.lifecycle_pairs[0]).unwrap()["acknowledged"],
            true
        );
        assert_eq!(image.machine.peer_trust.as_ref(), Some(&trust));
    }
    history.seam(leader, &policy, &caller).await;
    follower.shutdown().await;
    let malformed = br#"{"format_version":5,"incomplete":"#;
    std::fs::write(path(1), malformed).unwrap();
    for _ in 0..2 {
        assert!(
            AuthorityNode::start_secure(identity(1), path(1), None, None, provision(1))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(path(1)).unwrap(), malformed);
    }
    // Restart the healthy pair with the failed former leader's image still
    // malformed. An existing leader would only demonstrate quorum continuity.
    let prior = leader.store.applied_log_id().unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        while nodes.iter().any(|voter| {
            voter
                .store
                .applied_log_id()
                .is_none_or(|log| log.index < prior.index)
        }) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replicated suffix applied by both healthy voters before restart");
    for voter in std::mem::take(&mut nodes) {
        voter.shutdown().await;
    }
    for id in [2, 3] {
        let survivor =
            AuthorityNode::start_secure(identity(id), path(id), None, None, provision(id))
                .await
                .unwrap();
        nodes.push(survivor);
    }
    // OpenRaft restores the persisted leader immediately on reopen. Mute
    // that voter's heartbeats after the restart so the equally current
    // surviving follower must win a fresh election with the malformed
    // original leader still offline.
    let restored = nodes
        .iter()
        .find(|voter| voter.identity.raft_node_id == prior.leader_id.node_id)
        .unwrap();
    let candidate = nodes
        .iter()
        .find(|voter| voter.identity.raft_node_id != prior.leader_id.node_id)
        .unwrap();
    restored.raft.runtime_config().heartbeat(false);
    assert_eq!(candidate.store.applied_log_id(), Some(prior));
    let leader = ready_secure_survivor(&nodes, prior.leader_id.term).await;
    let id = leader.identity.raft_node_id;
    assert_eq!(id, candidate.identity.raft_node_id);
    let order = |action| history.order(leader, &policy, &caller, action);
    eprintln!(
        "secure malformed former leader: live voters=[2,3] elected={id} term={} previous_applied={prior}",
        leader.raft.metrics().borrow().current_term
    );
    assert_eq!(
        history
            .read(leader, &policy, &caller, Some((&new_key, &binding)))
            .await,
        ResultKind::Historical(new_receipt)
    );
    assert_eq!(
        order(Action::Seal {
            generation: 2,
            through: 3
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 2,
            sealed: 3,
            retired: 0
        })
    );
    let after_key = fixture::key(&lifecycle, 2, 4);
    let after_intent = fixture::effect(&lifecycle, &after_key, 1);
    let ResultKind::Committed(after_receipt) = order(Action::Submit {
        key: after_key.clone(),
        intent: after_intent.clone(),
    })
    .await
    .unwrap() else {
        panic!("secure majority must commit with malformed former leader")
    };
    assert_eq!(fixture::observe_receipt(&after_receipt).lifetime, 11);
    order(Action::Retire {
        generation: 2,
        through: 3,
    })
    .await
    .unwrap();
    assert_eq!(
        history
            .read(leader, &policy, &caller, Some((&new_key, &binding)))
            .await,
        ResultKind::Retired
    );
    assert_eq!(
        history
            .read(leader, &policy, &caller, Some((&after_key, &after_intent)))
            .await,
        ResultKind::Historical(after_receipt)
    );
    assert_eq!(std::fs::read(path(1)).unwrap(), malformed);
    history.seam(leader, &policy, &caller).await;
    let linked = fixture::assert_linked(history.recorder.into_inner(), leader);
    eprintln!(
        "secure_history verdict={} segments={} branches={} events={}",
        linked["verdict"],
        linked["segments"],
        linked["branches"],
        linked["events"].as_array().unwrap().len()
    );
    if let Some(output) = std::env::var_os("TRINCARO_TEST_SECURE_HISTORY_OUT") {
        std::fs::write(output, serde_json::to_vec_pretty(&linked).unwrap()).unwrap();
    }
    let other = nodes
        .iter()
        .position(|n| n.identity.raft_node_id != id)
        .unwrap();
    nodes.remove(other).shutdown().await;
    let leader = nodes.pop().unwrap();
    assert_eq!(
        leader.lifecycle_status(&policy, &caller).await,
        ResultKind::Unavailable
    );
    leader.shutdown().await;
    super::accounting::report();
    std::fs::remove_dir_all(directory).unwrap();
}

/// Dedicated, opt-in measurement. Run one mode per test process so all
/// accounting rows belong to one fresh, independently drained cluster.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn matched_peer_runtime_measurement() {
    let Some(mode) = std::env::var("TRINCARO_TEST_MATCHED_PEERS").ok() else {
        return;
    };
    assert!(matches!(mode.as_str(), "legacy" | "tls"));
    assert!(read_barrier_trace::enabled());
    use crate::authority_decision::tests::qualify_fixture;
    use lifecycle::{Action, Intent, ResultKind, runtime_tests as fixture};
    struct CaptureOnPanic;
    impl Drop for CaptureOnPanic {
        fn drop(&mut self) {
            if std::thread::panicking() {
                super::accounting::report_incomplete();
                read_barrier_trace::flush("matched-peer-runtime-interrupted");
            }
        }
    }
    let _capture = CaptureOnPanic;
    let directory = scratch("matched-peer-runtime");
    let bootstrap = qualify_fixture(&directory.join("evidence.redb"), "holder-b");
    let reg = fixture::registration(&bootstrap);
    let (policy, caller) = fixture::auth(&reg);
    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let mut registration = registration();
    registration.initializer = 1;
    registration.root = Sha256::digest(der.as_ref()).into();
    registration.compatibility = reg.peer_identity(bootstrap.record().fingerprint());
    let mut reservations = Vec::new();
    for voter in &mut registration.voters {
        let reservation = listener().await;
        voter.endpoint = reservation.local_addr().unwrap().to_string();
        reservations.push(reservation);
    }
    let trust = PeerTrustV1::new(registration).unwrap();
    let open = |id: u64, fresh: bool| {
        let voter = trust.voter(id).unwrap();
        let identity = RaftNodeIdentity {
            stable_node_identity: voter.peer.clone(),
            node_incarnation: "matched".into(),
            raft_node_id: id,
        };
        let path = directory.join(format!("voter-{id}.json"));
        let bootstrap = fresh.then_some(&bootstrap);
        let reg = fresh.then_some(&reg);
        let route = voter.endpoint.clone();
        let provision = (mode == "tls").then(|| {
            let Credentials { chain, key } = named(&root, &trust.san(voter));
            SecureProvision {
                backend: None,
                descriptor: serde_json::to_vec(&trust).unwrap(),
                root: der.clone(),
                chain,
                key,
                consumer_roots: vec![],
            }
        });
        async move {
            if let Some(provision) = provision {
                AuthorityNode::start_secure(identity, path, bootstrap, reg, provision).await
            } else {
                AuthorityNode::start_versioned(identity, route, path, bootstrap, reg, id == 1).await
            }
        }
    };
    let mut nodes = Vec::new();
    for (index, reservation) in reservations.into_iter().enumerate() {
        drop(reservation);
        let id = (index + 1) as u64;
        let node = open(id, true).await.unwrap();
        node.raft.runtime_config().elect(id == 1);
        nodes.push(node);
    }
    let leader = &nodes[0];
    let workload = async {
        if mode == "tls" {
            leader.initialize_secure().await.unwrap();
        } else {
            // Match format 5 formation and its single full-membership entry.
            leader.raft.initialize(trust.membership()).await.unwrap();
        }
        wait_for_leader(&leader.raft, 1).await.unwrap();
        until_position(&nodes[1], 1).await;
        super::accounting::campaign_phase(1);
        let order = |action| leader.order_lifecycle(&policy, &caller, action);
        let key = fixture::key(&reg, 1, 1);
        let intent = fixture::effect(&reg, &key, 1);
        let submit = |key: &lifecycle::RequestKey, intent: &Intent| Action::Submit {
            key: key.clone(),
            intent: intent.clone(),
        };
        assert!(matches!(
            order(submit(&key, &intent)).await.unwrap(),
            ResultKind::Committed(_)
        ));
        for _ in 0..24 {
            assert!(matches!(
                order(submit(&key, &intent)).await.unwrap(),
                ResultKind::Historical(_)
            ));
            assert!(matches!(
                leader
                    .reconcile_lifecycle(&policy, &caller, &key, &intent)
                    .await,
                ResultKind::Historical(_)
            ));
        }
        let first = fixture::key(&reg, 1, 2);
        let second = fixture::key(&reg, 1, 3);
        let mut a = fixture::effect(&reg, &first, 1);
        let mut b = fixture::effect(&reg, &second, 1);
        for intent in [&mut a, &mut b] {
            let Intent::Effect(command) = intent else {
                unreachable!()
            };
            command.binding.resize(7500, 255);
        }
        let (one, two) = tokio::join!(order(submit(&first, &a)), order(submit(&second, &b)));
        assert!(matches!(one.unwrap(), ResultKind::Committed(_)));
        assert!(matches!(two.unwrap(), ResultKind::Committed(_)));
        (first, a)
    };
    let steady = tokio::time::timeout(Duration::from_secs(30), workload).await;
    let (key, intent) = steady.expect("matched steady-state workload");
    eprintln!("matched_phase mode={mode} steady_completed=24");
    super::accounting::campaign_phase(2);
    let follower = nodes.pop().unwrap();
    follower.shutdown().await;
    let leader = &nodes[0];
    let recovery = async {
        for _ in 0..12 {
            assert!(matches!(
                leader
                    .order_lifecycle(
                        &policy,
                        &caller,
                        Action::Submit {
                            key: key.clone(),
                            intent: intent.clone()
                        }
                    )
                    .await
                    .unwrap(),
                ResultKind::Historical(_)
            ));
        }
        let target = leader.store.applied_log_id().unwrap().index;
        let follower = open(3, false).await.unwrap();
        follower.raft.runtime_config().elect(false);
        until_position(&follower, target).await;
        assert_eq!(follower.store.snapshot_installation_count(), 0);
        follower.shutdown().await;

        super::accounting::campaign_phase(3);
        for _ in 0..3 {
            leader
                .order_lifecycle(
                    &policy,
                    &caller,
                    Action::Seal {
                        generation: 1,
                        through: 3,
                    },
                )
                .await
                .unwrap();
            let index = leader.store.applied_log_id().unwrap().index;
            leader.raft.trigger().snapshot().await.unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                while leader
                    .raft
                    .metrics()
                    .borrow()
                    .snapshot
                    .is_none_or(|log| log.index < index)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            leader.raft.trigger().purge_log(index).await.unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                while leader
                    .store
                    .purged_log_id()
                    .is_none_or(|log| log.index < index)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let follower = open(3, false).await.unwrap();
            follower.raft.runtime_config().elect(false);
            until_position(&follower, index).await;
            assert_eq!(follower.store.snapshot_installation_count(), 1);
            follower.shutdown().await;
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(45), recovery).await;
    super::accounting::campaign_phase(4);
    for node in nodes {
        node.shutdown().await;
    }
    super::accounting::report();
    read_barrier_trace::flush("matched-peer-runtime");
    result.expect("matched recovery workload");
    std::fs::remove_dir_all(directory).unwrap();
}

async fn until_position(node: &AuthorityNode, index: u64) {
    tokio::time::timeout(Duration::from_secs(8), async {
        while node
            .store
            .applied_log_id()
            .is_none_or(|log| log.index < index)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d2_negative_hello_rejects_before_raft_dispatch() {
    use crate::authority_decision::tests::qualify_fixture;
    use lifecycle::runtime_tests as fixture;
    let dir = scratch("d2-negative-hello");
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let registration = fixture::registration(&bootstrap);
    let (fixture, reservations) =
        SecureFixture::reserve(registration.peer_identity(bootstrap.record().fingerprint())).await;
    drop(reservations);
    let (node, _) = AuthorityNode::start_d2(
        fixture.identity(1),
        dir.join("node.json"),
        Some(&bootstrap),
        Some(&registration),
        fixture.provision(1),
        std::num::NonZeroU64::MIN,
    )
    .await
    .unwrap();
    let trust = &fixture.trust;
    let route = fixture.route(1);
    let peer = trust.voter(2).unwrap();
    let san = trust.san(peer);
    let client = named(&fixture.root, &san);
    let target = ServerName::try_from(trust.san(trust.voter(1).unwrap())).unwrap();
    let before = std::fs::read(dir.join("node.json")).unwrap();
    let valid = serde_json::json!({
        "profile": 1, "digest": trust.digest(), "destination": 1,
        "challenge": ([1; 16].to_vec()), "kind": "Request",
        "context": {"peer": peer.peer, "node": 2, "nonce": ([2; 16].to_vec()),
            "expected": null, "admitted": null, "basis": null}
    });
    let config = |credential: &Credentials| tls::configs(&fixture.der, credential, ALPN).unwrap().0;
    let connect = async |credential: &Credentials, class| {
        let mut socket = TcpStream::connect(route).await.unwrap();
        socket.write_u8(class).await.unwrap();
        TlsConnector::from(Arc::new(config(credential)))
            .connect(target.clone(), socket)
            .await
    };

    let mut previous_reply = None;
    for challenge in [9, 3, 9] {
        let mut request = valid.clone();
        request["challenge"] = serde_json::json!(([challenge; 16].to_vec()));
        let mut connection = connect(&client, 2).await.unwrap();
        tls::write(&mut connection, &request, deadline())
            .await
            .unwrap();
        let reply = tls::read::<serde_json::Value>(&mut connection, deadline())
            .await
            .unwrap();
        assert_eq!(reply["challenge"], request["challenge"]);
        assert_eq!(reply["destination"], 2);
        assert_eq!(reply["kind"], "Response");
        assert_eq!(reply["context"]["admitted"], serde_json::Value::Null);
        if let Some(previous) = &previous_reply {
            assert_eq!(previous, &reply["context"]["nonce"]);
        }
        previous_reply = Some(reply["context"]["nonce"].clone());
    }

    for (field, invalid, stage) in [
        ("/profile", 2.into(), Admission::Sender),
        (
            "/digest",
            serde_json::json!(([0; 32].to_vec())),
            Admission::Sender,
        ),
        ("/destination", 3.into(), Admission::Sender),
        ("/kind", "Response".into(), Admission::Sender),
        (
            "/context/peer",
            "not-the-tls-peer".into(),
            Admission::Sender,
        ),
        ("/context/node", 3.into(), Admission::Sender),
        (
            "/context/nonce",
            serde_json::json!(([0; 16].to_vec())),
            Admission::Sender,
        ),
        ("/context/expected", 2.into(), Admission::Sender),
        ("/context/admitted", 1.into(), Admission::Sender),
        (
            "/challenge",
            serde_json::json!(([0; 16].to_vec())),
            Admission::Sender,
        ),
    ] {
        let mut request = valid.clone();
        *request.pointer_mut(field).unwrap() = invalid;
        let before = node.peer_rejections.count(stage);
        let mut connection = connect(&client, 2).await.unwrap();
        tls::write(&mut connection, &request, deadline())
            .await
            .unwrap();
        assert!(
            tls::read::<serde_json::Value>(&mut connection, deadline())
                .await
                .is_err(),
            "{field}"
        );
        observed_rejection(&node, stage, before).await;
    }

    let stage = Admission::Encoding;
    for class in [1, 2] {
        let before = node.peer_rejections.count(stage);
        let mut connection = connect(&client, class).await.unwrap();
        if class == 1 {
            tls::write(&mut connection, &valid, deadline())
                .await
                .unwrap();
        } else {
            connection.write_u32(4097).await.unwrap();
            connection.flush().await.unwrap();
        }
        assert!(
            tls::read::<serde_json::Value>(&mut connection, deadline())
                .await
                .is_err()
        );
        observed_rejection(&node, stage, before).await;
    }
    for declared in [1, 32] {
        let before = node.peer_rejections.count(stage);
        let mut connection = connect(&client, 2).await.unwrap();
        connection.write_u32(declared).await.unwrap();
        connection
            .write_all(&vec![b'{'; declared as usize])
            .await
            .unwrap();
        connection.flush().await.unwrap();
        assert!(
            tls::read::<serde_json::Value>(&mut connection, deadline())
                .await
                .is_err()
        );
        observed_rejection(&node, stage, before).await;
    }

    let mut expired = leaf_params(vec![SanType::DnsName(san.clone())]);
    expired.not_after = rcgen::date_time_ymd(2000, 1, 1);
    let mut premature = leaf_params(vec![SanType::DnsName(san.clone())]);
    premature.not_before = rcgen::date_time_ymd(4090, 1, 1);
    for (credential, stage) in [
        (named(&ca(), &san), Admission::Handshake),
        (
            named(
                &fixture.root,
                "outsider.000102030405060708090a0b0c0d0e0f.peer.test",
            ),
            Admission::Registry,
        ),
        (leaf(&fixture.root, expired), Admission::Handshake),
        (leaf(&fixture.root, premature), Admission::Handshake),
    ] {
        let count = node.peer_rejections.count(stage);
        if let Ok(mut connection) = connect(&credential, 2).await {
            let _ = tls::write(&mut connection, &valid, deadline()).await;
            assert!(
                tls::read::<serde_json::Value>(&mut connection, deadline())
                    .await
                    .is_err()
            );
        }
        observed_rejection(&node, stage, count).await;
    }
    assert_eq!(std::fs::read(dir.join("node.json")).unwrap(), before);
    node.shutdown().await;
    let plain = AuthorityNode::start_secure(
        fixture.identity(1),
        dir.join("format5.json"),
        Some(&bootstrap),
        Some(&registration),
        fixture.provision(1),
    )
    .await
    .unwrap();
    let rejected = plain.peer_rejections.count(Admission::Handshake);
    assert!(connect(&client, 2).await.is_err());
    observed_rejection(&plain, Admission::Handshake, rejected).await;
    plain.shutdown().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d2_hello_rejects_bad_response_association_and_pre_dispatch_expiry() {
    use crate::authority_decision::tests::qualify_fixture;
    use lifecycle::runtime_tests as fixture;

    let dir = scratch("d2-hello-boundaries");
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let registration = fixture::registration(&bootstrap);
    let (fixture, reservations) =
        SecureFixture::reserve(registration.peer_identity(bootstrap.record().fingerprint())).await;
    let mut reservations = reservations.into_iter();
    let (one, two) = (reservations.next().unwrap(), reservations.next().unwrap());
    let start = async |id, listener| {
        let (node, operator) = AuthorityNode::start_secure_profile(
            fixture.identity(id),
            dir.join(format!("voter-{id}.json")),
            Some(&bootstrap),
            Some(&registration),
            fixture.provision(id),
            Some(std::num::NonZeroU64::MIN),
            Some(listener),
            PeerHeartbeatGate::default(),
        )
        .await
        .unwrap();
        (node, operator.unwrap())
    };
    let (caller, _) = start(1, one).await;
    let (peer, operator) = start(2, two).await;
    assert!(peer.d2_bind_offer(&operator, 0));
    let before = std::fs::read(dir.join("voter-1.json")).unwrap();

    // The production responder produces a valid response over actual TLS.
    // Only its echo is altered before writing the authenticated frame.
    peer.secure_control_bad_challenge
        .store(true, Ordering::Release);
    assert!(caller.d2_remote_hello(2).await.is_none());
    assert_eq!(peer.secure_control_dispatches.load(Ordering::Acquire), 1);
    assert!(!peer.secure_control_bad_challenge.load(Ordering::Acquire));
    assert_eq!(std::fs::read(dir.join("voter-1.json")).unwrap(), before);

    let endpoint = &peer.d2.as_ref().unwrap().endpoint;
    tokio::time::timeout_at(deadline(), async {
        while endpoint.d2_occupancy() != Some((0, 0, 0)) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first Hello released its inbound handler");
    let gate = peer.secure_control_before_dispatch.hold();
    let expired = async {
        tokio::time::timeout_at(deadline(), async {
            while gate.entered.load(Ordering::Acquire) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "control dispatch gate missed, occupancy {:?}, busy {}, handshake {}",
                endpoint.d2_occupancy(),
                peer.peer_rejections.count(Admission::Busy),
                peer.peer_rejections.count(Admission::Handshake)
            )
        });
        // This checkpoint follows enrollment, permit transfer and a decoded
        // frame. The next production deadline check sees the expired clock.
        assert_eq!(endpoint.d2_occupancy(), Some((0, 1, 0)));
        endpoint.test_expired_clock.store(true, Ordering::Release);
        peer.secure_control_before_dispatch.release();
    };
    let rejected = peer.peer_rejections.count(Admission::Credential);
    let (reply, ()) = tokio::join!(caller.d2_remote_hello(2), expired);
    assert!(reply.is_none());
    observed_rejection(&peer, Admission::Credential, rejected).await;
    assert_eq!(peer.secure_control_dispatches.load(Ordering::Acquire), 1);
    assert_eq!(endpoint.d2_occupancy(), Some((0, 0, 0)));

    endpoint.test_expired_clock.store(false, Ordering::Release);
    assert!(caller.d2_remote_hello(2).await.is_some());
    assert_eq!(peer.secure_control_dispatches.load(Ordering::Acquire), 2);
    caller.shutdown().await;
    peer.shutdown().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn d2_private_approval_is_bound_to_the_original_process() {
    use crate::peer_lifecycle::runtime::Process;
    use std::num::NonZeroU64;

    let root = ca();
    let der = CertificateDer::from(root.serialize_der().unwrap());
    let server = listener().await;
    let trust = fixture(&der, &server);
    let (original, operator) = Process::new(&trust, 2, NonZeroU64::MIN).unwrap();
    let (replacement, new_operator) = Process::new(&trust, 2, NonZeroU64::MIN).unwrap();
    let (different_policy, other_operator) =
        Process::new(&trust, 2, NonZeroU64::new(2).unwrap()).unwrap();
    assert!(original.bind(&operator, 0));
    let approved = original.approve(&operator, None).unwrap();
    assert!(original.authorizes_retry(&operator, &approved));
    assert!(!original.authorizes_retry(&new_operator, &approved));
    assert!(!replacement.authorizes_retry(&new_operator, &approved));
    assert!(!different_policy.authorizes_retry(&other_operator, &approved));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_noncommit_barrier_allows_late_application_of_an_inflight_command() {
    use crate::authority_decision::tests::qualify_fixture;
    use lifecycle::runtime_tests as fixture;

    let dir = scratch("d2-late-application");
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let registration = fixture::registration(&bootstrap);
    let (fixture, reservations) =
        SecureFixture::reserve(registration.peer_identity(bootstrap.record().fingerprint())).await;
    let mut nodes = Vec::new();
    for (index, listener) in reservations.into_iter().enumerate() {
        let id = (index + 1) as u64;
        let (node, operator) = AuthorityNode::start_secure_profile(
            fixture.identity(id),
            dir.join(format!("voter-{id}.json")),
            Some(&bootstrap),
            Some(&registration),
            fixture.provision(id),
            Some(std::num::NonZeroU64::MIN),
            Some(listener),
            PeerHeartbeatGate::default(),
        )
        .await
        .unwrap();
        node.raft.runtime_config().elect(false);
        nodes.push((node, operator.unwrap()));
    }
    let (leader, operator) = &nodes[0];
    leader.initialize_secure().await.unwrap();
    leader.raft.runtime_config().elect(true);
    wait_for_leader(&leader.raft, 1).await.unwrap();
    for (node, _) in &nodes {
        until_position(node, 1).await;
    }
    assert!(leader.d2_local_bootstrap_offer(operator).await);

    let runtime = leader.d2.as_ref().unwrap();
    let approval = runtime.process.approve(operator, None).unwrap();
    let gates = [
        nodes[1].0.secure_append_response_gate.hold(),
        nodes[2].0.secure_append_response_gate.hold(),
    ];
    let witness = async {
        tokio::time::timeout_at(deadline(), async {
            while gates
                .iter()
                .any(|gate| gate.entered.load(Ordering::Acquire) == 0)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both authenticated follower appends reached their response gates");
        let read = leader
            .d2_reconcile(operator, approval.command(), None)
            .await;
        for (follower, _) in &nodes[1..] {
            follower.secure_append_response_gate.release();
        }
        let d2::ReadResult::NonCommitThrough(boundary) = read else {
            panic!(
                "ordered proposal must remain uncommitted at the observed applied boundary: {read:?}"
            );
        };
        boundary
    };
    let (result, boundary) = tokio::join!(leader.d2_retry(operator, &approval), witness);
    let Some(d2::ApplyResult::Admitted(at)) = result else {
        panic!("same already-submitted command must finish through normal consensus: {result:?}");
    };
    assert!(at.index > boundary.index);
    assert_eq!(
        leader
            .d2_reconcile(operator, approval.command(), None)
            .await,
        d2::ReadResult::ExactCurrent(at)
    );
    for (node, _) in nodes {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn d2_hello_maximum_width_fits_the_control_envelope() {
    let hello = crate::peer_lifecycle::runtime::Process::max_width_fixture();
    let mut encoded = serde_json::to_value(&hello).unwrap();
    assert!(serde_json::to_vec(&hello).unwrap().len() <= 4096);
    encoded["future_field"] = true.into();
    assert!(serde_json::from_value::<crate::peer_lifecycle::runtime::Hello>(encoded).is_err());
    let mut bytes = serde_json::to_vec(&hello).unwrap();
    bytes.extend(b"{}");
    assert!(serde_json::from_slice::<crate::peer_lifecycle::runtime::Hello>(&bytes).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_control_occupancy_leaves_authenticated_raft_progress() {
    use crate::authority_decision::tests::qualify_fixture;
    use lifecycle::{Action, ResultKind, runtime_tests as fixture};
    let measured = std::env::var_os("TRINCARO_TEST_D2_PRESSURE_MEASURE").is_some();
    const MEASURED_PAIRS: usize = 12;
    struct ObservationsOnFailure(bool);
    impl Drop for ObservationsOnFailure {
        fn drop(&mut self) {
            if self.0 && std::thread::panicking() {
                super::permit_trace::report(false);
                super::accounting::report_incomplete();
                read_barrier_trace::flush("d2-resource-isolation-interrupted");
            }
        }
    }
    let _observations = ObservationsOnFailure(measured);
    if measured {
        super::permit_trace::enable();
    }
    let pairs = if measured { MEASURED_PAIRS } else { 1 };
    for (trial, enabled) in
        (0..pairs).flat_map(|trial| [false, true].map(|enabled| (trial, enabled)))
    {
        if measured {
            super::accounting::campaign_phase(1 + 2 * trial as u64 + u64::from(enabled));
        }
        let dir = scratch("d2-resource");
        let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
        let registration = fixture::registration(&bootstrap);
        let (policy, caller) = fixture::auth(&registration);
        let (fixture, reservations) =
            SecureFixture::reserve(registration.peer_identity(bootstrap.record().fingerprint()))
                .await;
        let start = async |id: u64, fresh: bool, reserved, gate| {
            let path = dir.join(format!("voter-{id}.json"));
            AuthorityNode::start_secure_profile(
                fixture.identity(id),
                path,
                fresh.then_some(&bootstrap),
                fresh.then_some(&registration),
                fixture.provision(id),
                enabled.then_some(std::num::NonZeroU64::MIN),
                reserved,
                gate,
            )
            .await
            .unwrap()
            .0
        };
        let mut nodes = Vec::new();
        for (i, listener) in reservations.into_iter().enumerate() {
            let node = start(
                (i + 1) as u64,
                true,
                Some(listener),
                PeerHeartbeatGate::default(),
            )
            .await;
            node.raft.runtime_config().elect(false);
            nodes.push(node);
        }
        let lagging = nodes.pop().unwrap();
        let held_identity = lagging.d2.as_ref().map(|runtime| runtime.endpoint.clone());
        let leader = &nodes[0];
        leader.initialize_secure().await.unwrap();
        leader.raft.runtime_config().elect(true);
        wait_for_leader(&leader.raft, 1).await.unwrap();
        let initialized = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Some(at) = leader.store.applied_log_id()
                    && at.index >= 1
                    && at.leader_id.node_id == 1
                    && nodes[1]
                        .store
                        .applied_log_id()
                        .is_some_and(|last| last.index >= at.index)
                    && lagging
                        .store
                        .applied_log_id()
                        .is_some_and(|last| last.index >= at.index)
                {
                    break at;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("current-term quorum application");
        lagging.shutdown().await;

        let seal = |through| Action::Seal {
            generation: 1,
            through,
        };
        assert!(
            leader
                .order_lifecycle_observed(&policy, &caller, seal(1))
                .await
                .is_ok()
        );
        let snapshot = leader.store.applied_log_id().unwrap();
        assert!(snapshot.index > initialized.index);
        leader.raft.trigger().snapshot().await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while leader.raft.metrics().borrow().snapshot != Some(snapshot) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        leader
            .raft
            .trigger()
            .purge_log(snapshot.index)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while leader.store.purged_log_id() != Some(snapshot) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let target_endpoint = leader.d2.as_ref().map(|runtime| &runtime.endpoint);
        let measure = tokio::time::Instant::now();
        let receive_snapshot = PeerHeartbeatGate::default();
        let held_snapshot = enabled.then(|| receive_snapshot.hold());
        let lagging = start(3, false, None, receive_snapshot.clone()).await;
        lagging.raft.runtime_config().elect(false);
        let mut held_handlers = Vec::new();
        let mut held_handshakes = Vec::new();
        let (snapshot_gate, outbound_gate) = if target_endpoint.is_some() {
            let snap = held_snapshot.unwrap();
            tokio::time::timeout(Duration::from_secs(4), async {
                while snap.entered.load(Ordering::Acquire) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("authenticated snapshot reached its pre-dispatch boundary");
            let target = fixture.route(1);
            let peer = &nodes[1].d2.as_ref().unwrap().endpoint;
            for origin in [peer, held_identity.as_ref().unwrap()] {
                held_handlers.push(origin.stalled_control_connection(1, target).await.unwrap());
            }
            wait_for_authenticated_control_handlers(target_endpoint.unwrap()).await;
            (
                Some(snap),
                Some(nodes[1].secure_control_before_dispatch.hold()),
            )
        } else {
            (None, None)
        };

        let (latencies, ()) = tokio::join!(
            async {
                if let Some(gate) = &outbound_gate {
                    tokio::time::timeout(Duration::from_millis(100), async {
                        while gate.entered.load(Ordering::Acquire) == 0 {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .expect("actual outbound control reached its authenticated peer");
                    let endpoint = target_endpoint.unwrap();
                    // Open the deadline-limited handshakes once the outbound
                    // call is known to be waiting at its authenticated peer.
                    for _ in 0..2 {
                        let mut connection = TcpStream::connect(fixture.route(1)).await.unwrap();
                        connection.write_u8(2).await.unwrap();
                        held_handshakes.push(connection);
                    }
                    tokio::time::timeout(Duration::from_millis(100), async {
                        while endpoint.d2_occupancy() != Some((2, 2, 1)) {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .expect("overlap of actual D2 inbound and outbound admission");
                    super::permit_trace::mark(trial, 0, "begin");
                    assert!(snapshot_gate.is_some());
                    assert!(nodes[1].d2_remote_hello(1).await.is_none());
                    receive_snapshot.release();
                }
                let results = tokio::join!(
                    async {
                        let start = tokio::time::Instant::now();
                        let (at, result) = leader
                            .order_lifecycle_observed(&policy, &caller, seal(2))
                            .await
                            .unwrap();
                        assert!(matches!(result, ResultKind::Status(_)), "{result:?}");
                        assert!(at.is_some_and(|at| at.index > snapshot.index));
                        start.elapsed().as_micros()
                    },
                    async {
                        let start = tokio::time::Instant::now();
                        let result = leader.lifecycle_status(&policy, &caller).await;
                        assert!(matches!(result, ResultKind::Status(_)), "{result:?}");
                        start.elapsed().as_micros()
                    },
                    async {
                        tokio::time::timeout(Duration::from_secs(4), async {
                            while lagging.store.snapshot_installations.load(Ordering::Acquire) == 0
                            {
                                tokio::task::yield_now().await;
                            }
                        })
                        .await
                        .expect("actual authenticated remote installation");
                        measure.elapsed().as_micros()
                    }
                );
                if let Some(endpoint) = target_endpoint {
                    // These exact connections remain held throughout the D1
                    // operations. None can be replenished between samples.
                    assert_eq!(endpoint.d2_occupancy(), Some((2, 2, 1)));
                    super::permit_trace::mark(trial, 0, "end");
                    nodes[1].secure_control_before_dispatch.release();
                }
                results
            },
            async {
                if enabled {
                    assert!(leader.d2_remote_hello(2).await.is_none());
                }
            }
        );
        let (action_us, barrier_us, catch_up_us) = latencies;
        let overlapping = enabled.then_some((2, 2, 1));
        drop(held_handshakes);
        drop(held_handlers);
        if let Some(endpoint) = target_endpoint {
            tokio::time::timeout(Duration::from_secs(2), async {
                while endpoint.d2_occupancy() != Some((0, 0, 0)) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        assert!(matches!(
            leader.lifecycle_status(&policy, &caller).await,
            ResultKind::Status(_)
        ));
        // A matched sustained phase follows the last fresh pair. Each
        // wave opens new real connections and performs new ordered work.
        if measured && trial + 1 == MEASURED_PAIRS {
            const WAVES: usize = 8;
            let started = tokio::time::Instant::now();
            let campaign = async {
                for wave in 1..=WAVES {
                    let before = tokio::time::Instant::now();
                    let handler = enabled.then(|| nodes[1].secure_control_before_dispatch.hold());
                    let ((), ()) = tokio::join!(
                        async {
                            let mut handlers = Vec::new();
                            let mut handshakes = Vec::new();
                            if let Some(gate) = &handler {
                                tokio::time::timeout(Duration::from_millis(100), async {
                                    while gate.entered.load(Ordering::Acquire) == 0 {
                                        tokio::task::yield_now().await;
                                    }
                                })
                                .await
                                .expect("sustained outbound call reached its enrolled target");
                                let route = fixture.route(1);
                                for origin in [
                                    &nodes[1].d2.as_ref().unwrap().endpoint,
                                    &lagging.d2.as_ref().unwrap().endpoint,
                                ] {
                                    handlers.push(
                                        origin.stalled_control_connection(1, route).await.unwrap(),
                                    );
                                }
                                wait_for_authenticated_control_handlers(target_endpoint.unwrap())
                                    .await;
                                for _ in 0..2 {
                                    let mut socket = TcpStream::connect(route).await.unwrap();
                                    socket.write_u8(2).await.unwrap();
                                    handshakes.push(socket);
                                }
                                tokio::time::timeout(Duration::from_millis(100), async {
                                    while target_endpoint.unwrap().d2_occupancy() != Some((2, 2, 1))
                                    {
                                        tokio::task::yield_now().await;
                                    }
                                })
                                .await
                                .expect("saturated sustained wave");
                            }
                            if enabled {
                                super::permit_trace::mark(trial, wave, "begin");
                            }
                            let (at, result) = leader
                                .order_lifecycle_observed(&policy, &caller, seal(2 + wave as u64))
                                .await
                                .unwrap();
                            assert!(matches!(result, ResultKind::Status(_)));
                            let at = at.expect("applied lifecycle wave");
                            assert!(at.index > snapshot.index);
                            let barrier = tokio::time::Instant::now();
                            assert!(matches!(
                                leader.lifecycle_status(&policy, &caller).await,
                                ResultKind::Status(_)
                            ));
                            if enabled {
                                assert_eq!(
                                    target_endpoint.unwrap().d2_occupancy(),
                                    Some((2, 2, 1))
                                );
                                super::permit_trace::mark(trial, wave, "end");
                                nodes[1].secure_control_before_dispatch.release();
                            }
                            eprintln!(
                                "d2_sustained_wave enabled={enabled} wave={wave} at={} wave_us={} barrier_us={}",
                                at.index,
                                before.elapsed().as_micros(),
                                barrier.elapsed().as_micros()
                            );
                            drop(handshakes);
                            drop(handlers);
                        },
                        async {
                            if enabled {
                                assert!(leader.d2_remote_hello(2).await.is_none());
                            }
                        },
                    );
                    if let Some(endpoint) = target_endpoint {
                        tokio::time::timeout(Duration::from_secs(2), async {
                            while endpoint.d2_occupancy() != Some((0, 0, 0)) {
                                tokio::task::yield_now().await;
                            }
                        })
                        .await
                        .expect("wave cleanup");
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(8), campaign)
                .await
                .expect("eight bounded waves");
            assert!(matches!(
                leader.lifecycle_status(&policy, &caller).await,
                ResultKind::Status(_)
            ));
            eprintln!(
                "d2_sustained_end enabled={enabled} waves={WAVES} elapsed_us={}",
                started.elapsed().as_micros()
            );
        }
        eprintln!(
            "d2_resource_probe trial={trial} enabled={enabled} action_us={action_us} barrier_us={barrier_us} catch_up_us={catch_up_us} control={overlapping:?}"
        );
        lagging.shutdown().await;
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    if measured {
        super::permit_trace::report(true);
        super::accounting::report();
        read_barrier_trace::flush("d2-resource-isolation");
    }
}

async fn wait_for_authenticated_control_handlers(endpoint: &Endpoint) {
    tokio::time::timeout(Duration::from_millis(100), async {
        while endpoint
            .d2_occupancy()
            .is_none_or(|(handshakes, handlers, _)| handshakes != 0 || handlers != 2)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both authenticated handlers transferred their handshake permits");
}
