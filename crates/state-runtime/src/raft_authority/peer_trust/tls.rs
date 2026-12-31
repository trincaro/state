use super::*;
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::io;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

const ALPN: &[u8] = b"trincaro-raft/1";
const HANDSHAKE_BYTES: usize = 64 * 1024;
const HANDSHAKE_TIME: Duration = Duration::from_millis(250);
const CERTIFICATE_BYTES: usize = 16 * 1024;

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, Admission> {
    let (tail, cert) = X509Certificate::from_der(der).map_err(|_| Admission::Profile)?;
    if !tail.is_empty() || cert.extensions_map().is_err() {
        return Err(Admission::Profile);
    }
    Ok(cert)
}

pub(super) fn profile(der: &[u8]) -> Result<&str, Admission> {
    let cert = parse(der)?;
    let basic = cert.basic_constraints().map_err(|_| Admission::Profile)?;
    let usage = cert.key_usage().map_err(|_| Admission::Profile)?;
    let purpose = cert.extended_key_usage().map_err(|_| Admission::Profile)?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| Admission::Profile)?;
    if !basic.is_some_and(|v| !v.value.ca)
        || !usage.is_some_and(|v| v.value.digital_signature())
        || !purpose.is_some_and(|v| v.value.client_auth && v.value.server_auth)
    {
        return Err(Admission::Profile);
    }
    match san.map(|v| v.value.general_names.as_slice()) {
        Some([GeneralName::DNSName(name)])
            if name.len() <= 253 && name.split('.').all(|part| label(part, 63)) =>
        {
            Ok(name)
        }
        _ => Err(Admission::Profile),
    }
}

fn bounded(chain: &[CertificateDer<'_>]) -> Result<(), Admission> {
    if chain.is_empty()
        || chain.len() > 3
        || chain.iter().map(|cert| cert.len()).sum::<usize>() > CERTIFICATE_BYTES
    {
        return Err(Admission::Credential);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Validity {
    pub(in crate::raft_authority) before: u64,
    pub(in crate::raft_authority) expires: u64,
}

impl Validity {
    fn include(&mut self, cert: &[u8]) -> Result<(), Admission> {
        let cert = parse(cert)?;
        let before = cert
            .validity()
            .not_before
            .timestamp()
            .try_into()
            .map_err(|_| Admission::Credential)?;
        let expires = cert
            .validity()
            .not_after
            .timestamp()
            .try_into()
            .map_err(|_| Admission::Credential)?;
        self.before = self.before.max(before);
        self.expires = self.expires.min(expires);
        Ok(())
    }

    pub(in crate::raft_authority) fn check(self, wall: u64) -> Result<(), Admission> {
        (self.before <= wall && wall < self.expires)
            .then_some(())
            .ok_or(Admission::Credential)
    }
}

pub(super) struct Deadline {
    end: Instant,
    validity: Validity,
}

impl Deadline {
    pub(in crate::raft_authority) fn new(
        outer: Instant,
        monotonic: Instant,
        wall: Duration,
        validity: Validity,
    ) -> Result<Self, Admission> {
        validity.check(wall.as_secs())?;
        let remaining = Duration::from_secs(validity.expires)
            .checked_sub(wall)
            .ok_or(Admission::Credential)?;
        let end = monotonic
            .checked_add(remaining)
            .map_or(outer, |at| outer.min(at));
        Ok(Self { end, validity })
    }

    pub(in crate::raft_authority) fn check(
        &mut self,
        monotonic: Instant,
        wall: Duration,
    ) -> Result<(), Admission> {
        if monotonic >= self.end {
            return Err(Admission::Deadline);
        }
        self.validity.check(wall.as_secs())?;
        let remaining = Duration::from_secs(self.validity.expires)
            .checked_sub(wall)
            .ok_or(Admission::Credential)?;
        if let Some(end) = monotonic.checked_add(remaining) {
            self.end = self.end.min(end);
        }
        Ok(())
    }
}

fn wall() -> Result<Duration, Admission> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Admission::Credential)
}

// TLS verifiers do not return the path. Revalidate under the same single root,
// provider and applicable EKU and take expiry from the selected path.
pub(super) fn validated_path(
    root: &CertificateDer<'_>,
    chain: &[CertificateDer<'_>],
    now: UnixTime,
    usage: webpki::KeyUsage,
) -> Result<Validity, Admission> {
    bounded(chain)?;
    let issuer = webpki::anchor_from_trusted_cert(root).map_err(|_| Admission::Credential)?;
    let anchor = [issuer];
    let leaf = webpki::EndEntityCert::try_from(&chain[0]).map_err(|_| Admission::Credential)?;
    let provider = rustls::crypto::ring::default_provider();
    let path = leaf
        .verify_for_usage(
            provider.signature_verification_algorithms.all,
            &anchor,
            &chain[1..],
            now,
            usage,
            None,
            None,
        )
        .map_err(|_| Admission::Credential)?;
    let mut validity = Validity {
        before: 0,
        expires: u64::MAX,
    };
    validity.include(root)?;
    validity.include(&chain[0])?;
    for intermediate in path.intermediate_certificates() {
        validity.include(intermediate.der().as_ref())?;
    }
    validity.check(now.as_secs())?;
    Ok(validity)
}

pub(in crate::raft_authority) struct Credentials {
    pub(in crate::raft_authority) chain: Vec<CertificateDer<'static>>,
    pub(in crate::raft_authority) key: PrivateKeyDer<'static>,
}

#[derive(Default)]
pub(in crate::raft_authority) struct RpcTiming {
    connect_error: Option<io::ErrorKind>,
    pub(in crate::raft_authority) phase: &'static str,
    pub(in crate::raft_authority) connect: Duration,
    pub(in crate::raft_authority) handshake: Duration,
    pub(in crate::raft_authority) authorize: Duration,
    pub(in crate::raft_authority) send: FrameTiming,
    pub(in crate::raft_authority) receive: FrameTiming,
}

#[derive(Default)]
pub(in crate::raft_authority) struct FrameTiming {
    pub(in crate::raft_authority) bytes: usize,
    pub(in crate::raft_authority) codec: Duration,
    pub(in crate::raft_authority) io: Duration,
}

const CONTROL_BYTES: usize = 4096;
const PREFACE_TIME: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Traffic {
    Raft = 1,
    Control = 2,
}

struct ControlQuotas {
    handshakes: Arc<Semaphore>,
    handlers: Arc<Semaphore>,
    outbound: Arc<Semaphore>,
    inbound_peer: BTreeMap<u64, Arc<Semaphore>>,
    outbound_peer: BTreeMap<u64, Arc<Semaphore>>,
}

pub(crate) struct AuthenticatedHello {
    reply: crate::peer_lifecycle::runtime::Hello,
    observed: Instant,
}

impl AuthenticatedHello {
    pub(crate) fn into_reply(self) -> (crate::peer_lifecycle::runtime::Hello, Instant) {
        (self.reply, self.observed)
    }
}

pub(in crate::raft_authority) struct Endpoint {
    trust: Arc<PeerTrustV1>,
    digest: [u8; 32],
    local: u64,
    root: CertificateDer<'static>,
    local_validity: Validity,
    pub(in crate::raft_authority) clock: Arc<dyn Fn() -> Result<Duration, Admission> + Send + Sync>,
    #[cfg(test)]
    pub(super) test_expired_clock: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(in crate::raft_authority) control_connect_fault: std::sync::atomic::AtomicU8,
    client: TlsConnector,
    server: TlsAcceptor,
    control: Option<ControlQuotas>,
    handshakes: Arc<Semaphore>,
    handlers: Arc<Semaphore>,
    per_peer: BTreeMap<u64, Arc<Semaphore>>,
    outbound: BTreeMap<u64, Arc<Semaphore>>,
}

fn quota(count: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(count))
}

pub(super) fn configs(
    root: &CertificateDer<'static>,
    credentials: &Credentials,
    alpn: &[u8],
) -> Result<(ClientConfig, ServerConfig), Admission> {
    bounded(&credentials.chain)?;
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).map_err(|_| Admission::Credential)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
            .build()
            .map_err(|_| Admission::Credential)?;
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Admission::Credential)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(credentials.chain.clone(), credentials.key.clone_key())
        .map_err(|_| Admission::Credential)?;
    server.alpn_protocols = vec![alpn.to_vec()];
    server.send_tls13_tickets = 0;
    server.max_early_data_size = 0;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Admission::Credential)?
        .with_root_certificates(roots)
        .with_client_auth_cert(credentials.chain.clone(), credentials.key.clone_key())
        .map_err(|_| Admission::Credential)?;
    client.alpn_protocols = vec![alpn.to_vec()];
    client.resumption = Resumption::disabled();
    client.enable_early_data = false;
    Ok((client, server))
}

impl Endpoint {
    pub(in crate::raft_authority) fn new(
        trust: Arc<PeerTrustV1>,
        local: u64,
        root: CertificateDer<'static>,
        credentials: Credentials,
        consumer_roots: &[[u8; 32]],
    ) -> Result<Self, Admission> {
        let root_hash: [u8; 32] = Sha256::digest(root.as_ref()).into();
        if root_hash != trust.0.root
            || consumer_roots.contains(&root_hash)
            || root.len() > CERTIFICATE_BYTES
        {
            return Err(Admission::Credential);
        }
        bounded(&credentials.chain)?;
        if trust.authorize_san(profile(&credentials.chain[0])?)? != local {
            return Err(Admission::Target);
        }
        let now = UnixTime::since_unix_epoch(wall()?);
        let mut local_validity = validated_path(
            &root,
            &credentials.chain,
            now,
            webpki::KeyUsage::server_auth(),
        )?;
        let client_path = validated_path(
            &root,
            &credentials.chain,
            now,
            webpki::KeyUsage::client_auth(),
        )?;
        local_validity.before = local_validity.before.max(client_path.before);
        local_validity.expires = local_validity.expires.min(client_path.expires);
        let (client, server) = configs(&root, &credentials, ALPN)?;
        let allocate = || {
            trust
                .0
                .voters
                .iter()
                .filter(|v| v.node != local)
                .map(|v| (v.node, quota(6)))
                .collect()
        };
        let per_peer = allocate();
        let outbound = allocate();
        Ok(Self {
            digest: trust.digest(),
            trust,
            local,
            root,
            local_validity,
            clock: Arc::new(wall),
            #[cfg(test)]
            test_expired_clock: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            control_connect_fault: std::sync::atomic::AtomicU8::new(0),
            client: Arc::new(client).into(),
            server: Arc::new(server).into(),
            control: None,
            handshakes: quota(8),
            handlers: quota(12),
            per_peer,
            outbound,
        })
    }

    pub(in crate::raft_authority) fn enable_d2(&mut self) {
        let single = || self.per_peer.keys().map(|id| (*id, quota(1))).collect();
        self.control = Some(ControlQuotas {
            handshakes: quota(2),
            handlers: quota(2),
            outbound: quota(2),
            inbound_peer: single(),
            outbound_peer: single(),
        });
    }

    #[cfg(test)]
    pub(in crate::raft_authority) fn d2_occupancy(&self) -> Option<(usize, usize, usize)> {
        let control = self.control.as_ref()?;
        Some((
            2 - control.handshakes.available_permits(),
            2 - control.handlers.available_permits(),
            2 - control.outbound.available_permits(),
        ))
    }

    #[cfg(test)]
    pub(super) async fn stalled_control_connection(
        &self,
        target: u64,
        route: &str,
    ) -> Result<tokio_rustls::client::TlsStream<Handshake<TcpStream>>, Admission> {
        let outer = Instant::now() + HANDSHAKE_TIME;
        let voter = self.trust.target(target, route)?;
        let mut socket = within(outer, TcpStream::connect(route)).await?;
        socket.set_nodelay(true).map_err(|_| Admission::Transport)?;
        self.preface(&mut socket, outer, Traffic::Control).await?;
        let name = ServerName::try_from(self.trust.san(voter)).map_err(|_| Admission::Target)?;
        handshake_result(within(outer, self.client.connect(name, Handshake::new(socket))).await)
    }

    pub(in crate::raft_authority) fn check_local_validity(&self) -> Result<(), Admission> {
        self.local_validity.check((self.clock)()?.as_secs())
    }

    pub(super) async fn classify(
        &self,
        socket: &mut TcpStream,
        outer: Instant,
    ) -> Result<Traffic, Admission> {
        if self.control.is_none() {
            return Ok(Traffic::Raft);
        }
        let end = outer.min(Instant::now() + PREFACE_TIME);
        match within(end, socket.read_u8()).await? {
            1 => Ok(Traffic::Raft),
            2 => Ok(Traffic::Control),
            _ => Err(Admission::Compatibility),
        }
    }

    async fn preface(
        &self,
        socket: &mut TcpStream,
        outer: Instant,
        class: Traffic,
    ) -> Result<(), Admission> {
        if self.control.is_some() {
            within(
                outer.min(Instant::now() + PREFACE_TIME),
                socket.write_u8(class as u8),
            )
            .await?;
        }
        Ok(())
    }

    pub(in crate::raft_authority) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub(in crate::raft_authority) fn handshake_permit(&self) -> Result<Permit, Admission> {
        permit(&self.handshakes, self.local, 0, "pre_auth")
    }

    fn authenticate(
        &self,
        chain: Option<&[CertificateDer<'_>]>,
        alpn: Option<&[u8]>,
        expected: Option<u64>,
        outer: Instant,
    ) -> Result<(u64, Deadline), Admission> {
        if alpn != Some(ALPN) {
            return Err(Admission::Compatibility);
        }
        let chain = chain.ok_or(Admission::Credential)?;
        let now = (self.clock)()?;
        let usage = if expected.is_some() {
            webpki::KeyUsage::server_auth()
        } else {
            webpki::KeyUsage::client_auth()
        };
        let remote_validity =
            validated_path(&self.root, chain, UnixTime::since_unix_epoch(now), usage)?;
        let node = self.trust.authorize_san(profile(&chain[0])?)?;
        if expected.is_some_and(|id| id != node) {
            return Err(Admission::Target);
        }
        let mut limit = Deadline::new(
            outer,
            Instant::now(),
            now,
            Validity {
                before: self.local_validity.before.max(remote_validity.before),
                expires: self.local_validity.expires.min(remote_validity.expires),
            },
        )?;
        limit.check(Instant::now(), (self.clock)()?)?;
        Ok((node, limit))
    }

    #[cfg(test)]
    pub(super) async fn serve(
        &self,
        socket: TcpStream,
        handshake: Permit,
        outer: Instant,
        dispatch: impl AsyncFnOnce(Request) -> Response,
    ) -> Result<(), Admission> {
        self.serve_measured(
            socket,
            handshake,
            outer,
            dispatch,
            &mut RpcTiming::default(),
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn serve_measured(
        &self,
        socket: TcpStream,
        handshake: Permit,
        outer: Instant,
        dispatch: impl AsyncFnOnce(Request) -> Response,
        timing: &mut RpcTiming,
    ) -> Result<(), Admission> {
        self.serve_checked(
            socket,
            handshake,
            outer,
            async |req, _| Ok(dispatch(req).await),
            timing,
        )
        .await
    }

    pub(super) async fn serve_checked(
        &self,
        socket: TcpStream,
        handshake: Permit,
        outer: Instant,
        dispatch: impl AsyncFnOnce(Request, &mut Deadline) -> Result<Response, Admission>,
        timing: &mut RpcTiming,
    ) -> Result<(), Admission> {
        self.serve_class(
            socket,
            handshake,
            outer,
            Traffic::Raft,
            async |node, req: Request, limit| {
                req.verify(&self.trust, self.local, node)?;
                self.check_deadline(limit)?;
                dispatch(req, limit).await
            },
            timing,
        )
        .await
    }

    pub(super) async fn serve_control<T: serde::de::DeserializeOwned, R: Serialize>(
        &self,
        socket: TcpStream,
        handshake: Permit,
        outer: Instant,
        dispatch: impl AsyncFnOnce(u64, T, &mut Deadline) -> Result<R, Admission>,
    ) -> Result<(), Admission> {
        self.serve_class(
            socket,
            handshake,
            outer,
            Traffic::Control,
            dispatch,
            &mut RpcTiming::default(),
        )
        .await
    }

    async fn serve_class<T: serde::de::DeserializeOwned, R: Serialize>(
        &self,
        socket: TcpStream,
        handshake: Permit,
        outer: Instant,
        traffic: Traffic,
        dispatch: impl AsyncFnOnce(u64, T, &mut Deadline) -> Result<R, Admission>,
        timing: &mut RpcTiming,
    ) -> Result<(), Admission> {
        let control = if traffic == Traffic::Control {
            Some(self.control.as_ref().ok_or(Admission::Compatibility)?)
        } else {
            None
        };
        let control_handshake = control
            .map(|q| permit(&q.handshakes, self.local, 0, "control_handshake"))
            .transpose()?;
        socket.set_nodelay(true).map_err(|_| Admission::Transport)?;
        let until = outer.min(Instant::now() + HANDSHAKE_TIME);
        let mut channel =
            handshake_result(within(until, self.server.accept(Handshake::new(socket))).await)?;
        let (io, session) = channel.get_mut();
        io.complete();
        if Instant::now() >= until {
            return Err(Admission::Deadline);
        }
        let (node, mut limit) = self.authenticate(
            session.peer_certificates(),
            session.alpn_protocol(),
            None,
            outer,
        )?;
        if Instant::now() >= until {
            return Err(Admission::Deadline);
        }
        let _handler = permit(&self.handlers, self.local, node, "inbound_global")?;
        let _peer = permit(
            self.per_peer.get(&node).ok_or(Admission::Registry)?,
            self.local,
            node,
            "inbound_peer",
        )?;
        let _control_handler = control
            .map(|q| permit(&q.handlers, self.local, node, "control_inbound_global"))
            .transpose()?;
        let _control_peer = control
            .map(|q| {
                permit(
                    q.inbound_peer.get(&node).ok_or(Admission::Registry)?,
                    self.local,
                    node,
                    "control_inbound_peer",
                )
            })
            .transpose()?;
        drop(control_handshake);
        drop(handshake);
        let cap = if control.is_some() {
            CONTROL_BYTES
        } else {
            D1D1_MAX_WIRE_BYTES
        };
        let req = read_bounded(&mut channel, limit.end, cap, &mut timing.receive).await?;
        self.check_deadline(&mut limit)?;
        let reply = timeout_at(limit.end, dispatch(node, req, &mut limit))
            .await
            .map_err(|_| Admission::Deadline)??;
        self.check_deadline(&mut limit)?;
        write_bounded(&mut channel, &reply, limit.end, cap, &mut timing.send).await
    }

    pub(super) fn control_deadline(limit: &Deadline) -> Instant {
        limit.end
    }

    pub(super) fn check_deadline(&self, limit: &mut Deadline) -> Result<(), Admission> {
        #[cfg(test)]
        if self.test_expired_clock.load(Ordering::Acquire) {
            return limit.check(Instant::now(), Duration::from_secs(limit.validity.expires));
        }
        limit.check(Instant::now(), (self.clock)()?)
    }

    #[cfg(test)]
    pub(super) async fn call(
        &self,
        target: u64,
        route: &str,
        req: Request,
        outer: Instant,
    ) -> Result<Response, Admission> {
        self.sample(target, route, req, outer, &mut RpcTiming::default())
            .await
    }

    pub(super) async fn sample(
        &self,
        target: u64,
        route: &str,
        req: Request,
        outer: Instant,
        timing: &mut RpcTiming,
    ) -> Result<Response, Admission> {
        req.verify(&self.trust, target, self.local)?;
        let reply = self
            .exchange(target, route, &req, outer, Traffic::Raft, timing)
            .await?;
        req.verify_response(&reply)?;
        Ok(reply)
    }

    pub(in crate::raft_authority) async fn d2_hello(
        &self,
        target: u64,
        route: &str,
        request: &crate::peer_lifecycle::runtime::Hello,
    ) -> Result<AuthenticatedHello, Admission> {
        #[cfg(test)]
        let mut attempt = super::accounting::Attempt::hello(self.local, target, HANDSHAKE_TIME);
        #[cfg(test)]
        let timing = &mut attempt.timing;
        #[cfg(not(test))]
        let timing = &mut RpcTiming::default();
        let reply = self
            .exchange(
                target,
                route,
                request,
                Instant::now() + HANDSHAKE_TIME,
                Traffic::Control,
                timing,
            )
            .await;
        #[cfg(test)]
        attempt.finish(
            reply
                .as_ref()
                .err()
                .map_or("tls_response_received", super::accounting::rejection),
        );
        Ok(AuthenticatedHello {
            reply: reply?,
            observed: Instant::now(),
        })
    }

    pub(in crate::raft_authority) async fn d2_control(
        &self,
        target: u64,
        route: &str,
        request: &crate::peer_lifecycle::runtime::ControlRequest,
        until: Instant,
    ) -> Result<
        crate::peer_lifecycle::runtime::ControlResponse,
        crate::peer_lifecycle::observation::Reason,
    > {
        #[cfg(test)]
        let mut attempt = super::accounting::Attempt::control(
            self.local,
            target,
            request.label(),
            until.saturating_duration_since(Instant::now()),
        );
        #[cfg(test)]
        let timing = &mut attempt.timing;
        #[cfg(not(test))]
        let timing = &mut RpcTiming::default();
        let reply = self
            .exchange(target, route, request, until, Traffic::Control, timing)
            .await;
        let phase = timing.phase;
        let connect_error = timing.connect_error;
        #[cfg(test)]
        attempt.finish(
            reply
                .as_ref()
                .err()
                .map_or("tls_response_received", super::accounting::rejection),
        );
        reply.map_err(|error| Self::probe_rejection(error, phase, connect_error))
    }

    fn probe_rejection(
        error: Admission,
        phase: &str,
        connect_error: Option<io::ErrorKind>,
    ) -> crate::peer_lifecycle::observation::Reason {
        use crate::peer_lifecycle::observation::Reason;
        match error {
            Admission::Busy => Reason::LocalCapacity,
            Admission::Deadline => Reason::Timeout,
            Admission::Handshake
            | Admission::Credential
            | Admission::Profile
            | Admission::Registry => Reason::Tls,
            Admission::Transport if phase == "connect" => match connect_error {
                Some(io::ErrorKind::ConnectionRefused) => Reason::ConnectionRefused,
                Some(
                    io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::AddrNotAvailable
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::InvalidInput,
                ) => Reason::Route,
                _ => Reason::Unknown,
            },
            _ => Reason::Unknown,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange<T: Serialize, R: serde::de::DeserializeOwned>(
        &self,
        target: u64,
        route: &str,
        req: &T,
        outer: Instant,
        traffic: Traffic,
        timing: &mut RpcTiming,
    ) -> Result<R, Admission> {
        timing.phase = "admission";
        let voter = self.trust.target(target, route)?;
        let control = if traffic == Traffic::Control {
            Some(self.control.as_ref().ok_or(Admission::Compatibility)?)
        } else {
            None
        };
        let _global_control = control
            .map(|q| permit(&q.outbound, self.local, target, "control_outbound_global"))
            .transpose()?;
        let _target_control = control
            .map(|q| {
                permit(
                    q.outbound_peer.get(&target).ok_or(Admission::Target)?,
                    self.local,
                    target,
                    "control_outbound_peer",
                )
            })
            .transpose()?;
        let _slot = permit(
            self.outbound.get(&target).ok_or(Admission::Target)?,
            self.local,
            target,
            "outbound_peer",
        )?;
        let start = Instant::now();
        timing.phase = "connect";
        let mut socket = within(outer.min(Instant::now() + Duration::from_secs(2)), async {
            let result = async {
                #[cfg(test)]
                if traffic == Traffic::Control
                    && self
                        .control_connect_fault
                        .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    return Err(io::Error::from(io::ErrorKind::NetworkUnreachable));
                }
                TcpStream::connect(route).await
            }
            .await;
            result.inspect_err(|error| timing.connect_error = Some(error.kind()))
        })
        .await?;
        socket.set_nodelay(true).map_err(|_| Admission::Transport)?;
        timing.connect = start.elapsed();
        self.preface(&mut socket, outer, traffic).await?;
        let start = Instant::now();
        let until = outer.min(Instant::now() + HANDSHAKE_TIME);
        let name = ServerName::try_from(self.trust.san(voter)).map_err(|_| Admission::Target)?;
        timing.phase = "handshake";
        let mut channel = handshake_result(
            within(until, self.client.connect(name, Handshake::new(socket))).await,
        )?;
        timing.handshake = start.elapsed();
        let start = Instant::now();
        let (io, session) = channel.get_mut();
        io.complete();
        if Instant::now() >= until {
            return Err(Admission::Deadline);
        }
        timing.phase = "authorize";
        let (_, mut limit) = self.authenticate(
            session.peer_certificates(),
            session.alpn_protocol(),
            Some(target),
            outer,
        )?;
        if Instant::now() >= until {
            return Err(Admission::Deadline);
        }
        #[cfg(test)]
        if traffic == Traffic::Control
            && self
                .control_connect_fault
                .compare_exchange(2, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            // Exercise the existing validity check using an expired wall
            // sample after successful peer authentication.
            limit.check(Instant::now(), Duration::from_secs(u64::MAX))?;
        }
        limit.check(Instant::now(), (self.clock)()?)?;
        timing.authorize = start.elapsed();
        timing.phase = "request";
        let cap = if control.is_some() {
            CONTROL_BYTES
        } else {
            D1D1_MAX_WIRE_BYTES
        };
        write_bounded(&mut channel, req, limit.end, cap, &mut timing.send).await?;
        timing.phase = "response";
        let reply = read_bounded(&mut channel, limit.end, cap, &mut timing.receive).await?;
        limit.check(Instant::now(), (self.clock)()?)?;
        Ok(reply)
    }
}

fn handshake_result<T>(result: Result<T, Admission>) -> Result<T, Admission> {
    result.map_err(|error| match error {
        Admission::Transport => Admission::Handshake,
        other => other,
    })
}

#[cfg(not(test))]
pub(in crate::raft_authority) type Permit = OwnedSemaphorePermit;

// The test wrapper records a conservative interval: acquire after
// acquiring the real permit, release before dropping the real permit.
#[cfg(test)]
#[derive(Debug)]
pub(in crate::raft_authority) struct Permit {
    // Drop order closes the conservative timestamp interval before release.
    _trace: Option<super::permit_trace::Lease>,
    _inner: OwnedSemaphorePermit,
}

fn permit(
    pool: &Arc<Semaphore>,
    _local: u64,
    _peer: u64,
    _class: &'static str,
) -> Result<Permit, Admission> {
    let owned = pool
        .clone()
        .try_acquire_owned()
        .map_err(|_| Admission::Busy)?;
    #[cfg(not(test))]
    return Ok(owned);
    #[cfg(test)]
    {
        Ok(Permit {
            _trace: super::permit_trace::Lease::acquire(_local, _peer, _class),
            _inner: owned,
        })
    }
}

async fn within<T>(
    end: Instant,
    work: impl Future<Output = io::Result<T>>,
) -> Result<T, Admission> {
    if Instant::now() >= end {
        return Err(Admission::Deadline);
    }
    let result = timeout_at(end, work)
        .await
        .map_err(|_| Admission::Deadline)?;
    if Instant::now() >= end {
        return Err(Admission::Deadline);
    }
    result.map_err(|_| Admission::Transport)
}

#[cfg(test)]
pub(super) async fn read<T: serde::de::DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    end: Instant,
) -> Result<T, Admission> {
    read_measured(io, end, &mut FrameTiming::default()).await
}

#[cfg(test)]
pub(super) async fn read_measured<T: serde::de::DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    end: Instant,
    timing: &mut FrameTiming,
) -> Result<T, Admission> {
    read_bounded(io, end, D1D1_MAX_WIRE_BYTES, timing).await
}

async fn read_bounded<T: serde::de::DeserializeOwned>(
    io: &mut (impl AsyncRead + Unpin),
    end: Instant,
    cap: usize,
    timing: &mut FrameTiming,
) -> Result<T, Admission> {
    let start = Instant::now();
    let len = within(end, io.read_u32()).await? as usize;
    if len == 0 || len > cap {
        return Err(Admission::Encoding);
    }
    let mut bytes = vec![0; len];
    within(end, io.read_exact(&mut bytes)).await?;
    #[cfg(test)]
    {
        timing.bytes = len;
    }
    timing.io = start.elapsed();
    let start = Instant::now();
    let result = serde_json::from_slice(&bytes).map_err(|_| Admission::Encoding);
    timing.codec = start.elapsed();
    if Instant::now() >= end {
        return Err(Admission::Deadline);
    }
    result
}

#[cfg(test)]
pub(super) async fn write(
    io: &mut (impl AsyncWrite + Unpin),
    frame: &impl Serialize,
    end: Instant,
) -> Result<(), Admission> {
    write_measured(io, frame, end, &mut FrameTiming::default()).await
}

#[cfg(test)]
pub(super) async fn write_measured(
    io: &mut (impl AsyncWrite + Unpin),
    frame: &impl Serialize,
    end: Instant,
    timing: &mut FrameTiming,
) -> Result<(), Admission> {
    write_bounded(io, frame, end, D1D1_MAX_WIRE_BYTES, timing).await
}

async fn write_bounded(
    io: &mut (impl AsyncWrite + Unpin),
    frame: &impl Serialize,
    end: Instant,
    cap: usize,
    timing: &mut FrameTiming,
) -> Result<(), Admission> {
    let start = Instant::now();
    let mut bytes = vec![0; 4];
    bytes.extend(lifecycle::encode_json(frame).map_err(|_| Admission::Encoding)?);
    let length = bytes.len() - 4;
    timing.bytes = length;
    if length > cap {
        return Err(Admission::Encoding);
    }
    if Instant::now() >= end {
        return Err(Admission::Deadline);
    }
    bytes[..4].copy_from_slice(&(length as u32).to_be_bytes());
    timing.codec = start.elapsed();
    let start = Instant::now();
    let result = within(end, async {
        io.write_all(&bytes).await?;
        io.flush().await
    })
    .await;
    timing.io = start.elapsed();
    result
}

pub(super) struct Handshake<T> {
    io: T,
    remaining: Option<usize>,
}

impl<T> Handshake<T> {
    pub(in crate::raft_authority) fn new(io: T) -> Self {
        Self {
            io,
            remaining: Some(HANDSHAKE_BYTES),
        }
    }
    pub(in crate::raft_authority) fn complete(&mut self) {
        self.remaining = None;
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Handshake<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(remaining) = self.remaining else {
            return Pin::new(&mut self.io).poll_read(cx, buf);
        };
        if remaining == 0 {
            return Poll::Ready(Err(io::Error::other("peer handshake input limit")));
        }
        let limit = remaining.min(buf.remaining());
        let mut capped = ReadBuf::new(buf.initialize_unfilled_to(limit));
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, &mut capped))?;
        let filled = capped.filled().len();
        buf.advance(filled);
        self.remaining = Some(remaining - filled);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Handshake<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[test]
fn d2c_route_os_error_is_distinct_from_refusal_timeout_and_tls() {
    use crate::peer_lifecycle::observation::Reason;
    let injected = io::Error::from(io::ErrorKind::NetworkUnreachable);
    assert_eq!(
        Endpoint::probe_rejection(Admission::Transport, "connect", Some(injected.kind())),
        Reason::Route
    );
    assert_eq!(
        Endpoint::probe_rejection(
            Admission::Transport,
            "connect",
            Some(io::ErrorKind::ConnectionRefused)
        ),
        Reason::ConnectionRefused
    );
    assert_eq!(
        Endpoint::probe_rejection(Admission::Deadline, "connect", None),
        Reason::Timeout
    );
    assert_eq!(
        Endpoint::probe_rejection(Admission::Handshake, "handshake", None),
        Reason::Tls
    );
}
