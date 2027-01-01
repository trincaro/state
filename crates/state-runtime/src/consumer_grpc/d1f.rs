//! Dedicated consumer mTLS listener. See ADR-0015 for the exact wire contract.
use super::*;
use crate::consumer_protocol::ConsumerAuthorizationPolicy;
use crate::raft_authority::{
    host::RedbHost,
    lifecycle::{
        ACK, ADVANCE, Action, DISCLOSE_EFFECT, EFFECT, ISSUE, Intent, RETIRE, ReceiptReference,
        Registration, RequestKey, ResultKind, SEAL, STATUS,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::bytes::{Buf, BufMut};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};

mod generated {
    tonic::include_proto!("trincaro.state.d1f.v1.Effects");
}
mod management {
    tonic::include_proto!("trincaro.state.d1f.lifecycle.v1.Lifecycle");
}
use generated::effects_server::{Effects, EffectsServer};
use management::lifecycle_server::{Lifecycle, LifecycleServer};

#[derive(Default)]
struct CanonicalBytes {}
impl Codec for CanonicalBytes {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = Self;
    type Decoder = Self;
    fn encoder(&mut self) -> Self {
        Self {}
    }
    fn decoder(&mut self) -> Self {
        Self {}
    }
}
impl Encoder for CanonicalBytes {
    type Item = Vec<u8>;
    type Error = Status;
    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        dst.put_slice(&item);
        Ok(())
    }
}
impl Decoder for CanonicalBytes {
    type Item = Vec<u8>;
    type Error = Status;
    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Status> {
        Ok(Some(src.copy_to_bytes(src.remaining()).to_vec()))
    }
}

/// Trusted local configuration. Never populate the grant from an RPC.
pub struct ListenerConfig {
    pub group: [u8; 32],
    pub registration_json: Vec<u8>,
    pub principals: CertificatePrincipalMap,
    pub consumer_ca_der: Vec<u8>,
    pub server_identity: Identity,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    group: [u8; 32],
    key: RequestKey,
    intent: Intent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Submit,
    Reconcile,
    Status,
    AcknowledgeEffect,
    SealThrough,
    RetireThrough,
    AdvanceGeneration,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    version: u32,
    group: [u8; 32],
    operation: Operation,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Operation {
    Status,
    AcknowledgeEffect {
        reference: ReceiptReference,
        intent: Intent,
    },
    SealThrough {
        generation: u64,
        through: u64,
    },
    RetireThrough {
        generation: u64,
        through: u64,
    },
    AdvanceGeneration {
        generation: u64,
    },
}

enum Call {
    Order(Action),
    Read(Envelope),
    Status,
}

struct Binding {
    group: [u8; 32],
    registration: Registration,
    policy: ConsumerAuthorizationPolicy,
}

impl Binding {
    fn authorized(&self, caller: &TrustedCallerContext, method: Method) -> bool {
        self.policy.authorize_lifecycle(
            caller,
            &self.registration,
            match method {
                Method::Submit => ISSUE | EFFECT,
                Method::Reconcile => DISCLOSE_EFFECT,
                Method::Status => STATUS,
                Method::AcknowledgeEffect => ACK | DISCLOSE_EFFECT,
                Method::SealThrough => SEAL,
                Method::RetireThrough => RETIRE,
                Method::AdvanceGeneration => ADVANCE,
            },
        )
    }

    fn call(&self, method: Method, bytes: &[u8]) -> Option<Call> {
        if matches!(method, Method::Submit | Method::Reconcile) {
            let req = self.decode(bytes)?;
            return Some(if method == Method::Submit {
                Call::Order(Action::Submit {
                    key: req.key,
                    intent: req.intent,
                })
            } else {
                Call::Read(req)
            });
        }
        let frame: Control = serde_json::from_slice(bytes).ok()?;
        if frame.version != 1
            || frame.group != self.group
            || serde_json::to_vec(&frame).ok()? != bytes
        {
            return None;
        }
        Some(match (method, frame.operation) {
            (Method::Status, Operation::Status) => Call::Status,
            (Method::AcknowledgeEffect, Operation::AcknowledgeEffect { reference, intent }) => {
                Call::Order(self.registration.consumer_ack(reference, intent)?)
            }
            (
                Method::SealThrough,
                Operation::SealThrough {
                    generation,
                    through,
                },
            ) if generation > 0 && through > 0 => Call::Order(Action::Seal {
                generation,
                through,
            }),
            (
                Method::RetireThrough,
                Operation::RetireThrough {
                    generation,
                    through,
                },
            ) if generation > 0 && through > 0 => Call::Order(Action::Retire {
                generation,
                through,
            }),
            (Method::AdvanceGeneration, Operation::AdvanceGeneration { generation })
                if generation > 0 =>
            {
                Call::Order(Action::Advance { generation })
            }
            _ => return None,
        })
    }

    fn decode(&self, bytes: &[u8]) -> Option<Envelope> {
        let input: Envelope = serde_json::from_slice(bytes).ok()?;
        (input.version == 1
            && input.group == self.group
            && serde_json::to_vec(&input).ok()? == bytes
            && self.registration.effect_shape(&input.key, &input.intent))
        .then_some(input)
    }
}

struct Service {
    host: Arc<RedbHost>,
    principals: CertificatePrincipalMap,
    binding: Binding,
    submit: Arc<AdmissionController>,
    read: Arc<AdmissionController>,
    controls: Arc<AdmissionController>,
    supervisor: Arc<RpcExecutionSupervisor>,
}

impl Drop for Service {
    fn drop(&mut self) {
        self.host.servicing.store(false, Ordering::Release);
    }
}

/// One listener per host. Retain the host and await shutdown before recovering
/// exclusive ownership with Arc::try_unwrap and stopping the voter.
pub async fn serve(
    host: Arc<RedbHost>,
    config: ListenerConfig,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_inner(host, config, listener, shutdown, false).await
}

/// Explicitly enable domain-wide receipt management in addition to Effects v1.
/// Coordinate all producers and retain durable client outcomes before ACK.
pub async fn serve_with_lifecycle(
    host: Arc<RedbHost>,
    config: ListenerConfig,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_inner(host, config, listener, shutdown, true).await
}

fn lifecycle_routes<T: Lifecycle>(
    enabled: bool,
    handler: T,
    limits: &GrpcTransportLimits,
) -> Option<LifecycleServer<T>> {
    enabled.then(|| {
        LifecycleServer::new(handler)
            .max_decoding_message_size(limits.max_decoding_message_bytes)
            .max_encoding_message_size(limits.max_encoding_message_bytes)
    })
}

async fn serve_inner(
    host: Arc<RedbHost>,
    config: ListenerConfig,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
    enabled: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let registration: Registration = serde_json::from_slice(&config.registration_json)?;
    let mut policy = ConsumerAuthorizationPolicy::default();
    let fingerprint: [u8; 32] = Sha256::digest(&config.consumer_ca_der).into();
    if !host.consumer_roots.contains(&fingerprint)
        || !registration.hosted_by(&host.node, config.group)
        || !policy.configure_lifecycle_grant(registration.clone())
    {
        return Err("untrusted consumer binding".into());
    }
    let encoded = STANDARD.encode(config.consumer_ca_der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line)?);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    let tls = ServerTlsConfig::new()
        .identity(config.server_identity)
        .client_ca_root(Certificate::from_pem(pem));
    let limits = GrpcTransportLimits::default();
    let supervisor = Arc::new(RpcExecutionSupervisor::default());
    let pool = |n| {
        AdmissionController::new(
            n,
            RpcAdmissionLimits {
                max_active_per_principal: n,
                ..Default::default()
            },
        )
    };
    let submit = pool(8)?;
    let read = pool(2)?;
    let controls = pool(2)?;
    if host.servicing.swap(true, Ordering::AcqRel) {
        return Err("consumer service already owned".into());
    }
    let service = Arc::new(Service {
        host,
        principals: config.principals,
        binding: Binding {
            group: config.group,
            registration,
            policy,
        },
        submit,
        read,
        controls,
        supervisor: supervisor.clone(),
    });
    let lifecycle = lifecycle_routes(enabled, Handler(service.clone()), &limits);
    let rpc = EffectsServer::new(Handler(service))
        .max_decoding_message_size(limits.max_decoding_message_bytes)
        .max_encoding_message_size(limits.max_encoding_message_bytes);
    let closing = supervisor.clone();
    let result = Server::builder()
        .tls_config(tls)?
        .add_service(rpc)
        .add_optional_service(lifecycle)
        .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
            shutdown.await;
            closing.close_and_drain().await;
        })
        .await;
    supervisor.close_and_drain().await;
    result?;
    Ok(())
}

#[derive(Clone)]
struct Handler(Arc<Service>);
type Input = Request<tonic::Streaming<Vec<u8>>>;
type Output = Result<Response<Vec<u8>>, Box<Status>>;

#[tonic::async_trait]
impl Effects for Handler {
    async fn submit(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::Submit).await.map_err(|e| *e)
    }
    async fn reconcile(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::Reconcile)
            .await
            .map_err(|e| *e)
    }
}

#[tonic::async_trait]
impl Lifecycle for Handler {
    async fn status(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::Status).await.map_err(|e| *e)
    }
    async fn acknowledge_effect(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::AcknowledgeEffect)
            .await
            .map_err(|e| *e)
    }
    async fn seal_through(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::SealThrough)
            .await
            .map_err(|e| *e)
    }
    async fn retire_through(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::RetireThrough)
            .await
            .map_err(|e| *e)
    }
    async fn advance_generation(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, Method::AdvanceGeneration)
            .await
            .map_err(|e| *e)
    }
}
impl Handler {
    async fn invoke(&self, request: Input, method: Method) -> Output {
        let start = Instant::now();
        let max = RpcLifecycleLimits::default().max_deadline;
        let budget = match request.metadata().get("grpc-timeout") {
            Some(value) => parse_grpc_timeout(value.as_encoded_bytes())?,
            None => max,
        };
        if budget > max {
            return Err(Box::new(Status::resource_exhausted(
                "deadline exceeds limit",
            )));
        }
        let deadline = start + budget;
        tokio::time::timeout_at(deadline.into(), self.handle(request, method, deadline))
            .await
            .map_err(|_| Status::deadline_exceeded("outcome unknown"))?
    }

    async fn handle(&self, request: Input, method: Method, deadline: Instant) -> Output {
        let service = &self.0;
        let chain = request
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .and_then(|tls| tls.peer_certs())
            .ok_or_else(|| Status::unauthenticated("mTLS required"))?;
        let caller = chain
            .first()
            .and_then(|cert| {
                service
                    .principals
                    .caller_from_verified_certificate(cert.as_ref())
            })
            .ok_or_else(|| Status::permission_denied("unmapped consumer"))?;
        let binding = &service.binding;
        if !binding.authorized(&caller, method) {
            return Err(Box::new(Status::permission_denied("action denied")));
        }
        let mut stream = request.into_inner();
        let bytes = stream
            .message()
            .await
            .map_err(|_| Status::invalid_argument("invalid frame"))?
            .ok_or_else(|| Status::invalid_argument("missing message"))?;
        if stream
            .message()
            .await
            .map_err(|_| Status::invalid_argument("invalid frame"))?
            .is_some()
        {
            return Err(Box::new(Status::invalid_argument("multiple messages")));
        }
        let input = binding.call(method, &bytes).ok_or_else(|| {
            Status::invalid_argument(if matches!(method, Method::Submit | Method::Reconcile) {
                "invalid effect"
            } else {
                "invalid lifecycle frame"
            })
        })?;
        let pool = match method {
            Method::Submit => &service.submit,
            Method::Reconcile | Method::Status => &service.read,
            _ => &service.controls,
        };
        let permit = pool.acquire(caller.caller().clone(), deadline).await?;
        if Instant::now() >= deadline {
            return Err(Box::new(Status::deadline_exceeded("not admitted")));
        }
        service.supervisor.register()?;
        let owned = service.clone();
        // Synchronous validated store views must not run on the RPC worker.
        let runtime = tokio::runtime::Handle::current();
        let task = tokio::task::spawn_blocking(move || {
            runtime.block_on(async move {
                let _permit = permit;
                let node = &owned.host.node;
                let policy = &owned.binding.policy;
                match input {
                    Call::Order(action) => node
                        .order_lifecycle(policy, &caller, action)
                        .await
                        .unwrap_or(ResultKind::Unavailable),
                    Call::Read(input) => {
                        node.reconcile_lifecycle(policy, &caller, &input.key, &input.intent)
                            .await
                    }
                    Call::Status => node.lifecycle_status(policy, &caller).await,
                }
            })
        });
        let (send, recv) = oneshot::channel();
        let supervisor = service.supervisor.clone();
        tokio::spawn(async move {
            let _ = send.send(task.await);
            supervisor.complete();
        });
        match recv.await {
            Ok(Ok(ResultKind::Denied)) => Err(Box::new(Status::permission_denied("action denied"))),
            Ok(Ok(ResultKind::Invalid)) => {
                Err(Box::new(Status::invalid_argument("invalid operation")))
            }
            Ok(Ok(ResultKind::Unavailable)) | Err(_) | Ok(Err(_)) => {
                Err(Box::new(Status::unavailable("outcome unknown")))
            }
            Ok(Ok(result)) => Ok(Response::new(
                serde_json::to_vec(&result)
                    .map_err(|_| Status::internal("response unavailable"))?,
            )),
        }
    }
}

#[cfg(test)]
pub(crate) fn local_call(
    registration: Registration,
    method: &str,
    bytes: &[u8],
) -> (Option<Action>, Option<(RequestKey, Intent)>) {
    let method = match method {
        "Status" => Method::Status,
        "Submit" => Method::Submit,
        "Reconcile" => Method::Reconcile,
        "SealThrough" => Method::SealThrough,
        "RetireThrough" => Method::RetireThrough,
        "AcknowledgeEffect" => Method::AcknowledgeEffect,
        "AdvanceGeneration" => Method::AdvanceGeneration,
        _ => panic!(),
    };
    let mut policy = ConsumerAuthorizationPolicy::default();
    assert!(policy.configure_lifecycle_grant(registration.clone()));
    let b = Binding {
        group: [9; 32],
        registration,
        policy,
    };
    let caller = TrustedCallerContext::from_verified_transport(
        crate::consumer_protocol::ConsumerIdentity("reference-proposer".into()),
    )
    .unwrap();
    assert!(b.authorized(&caller, method));
    match b.call(method, bytes).expect("canonical wire request") {
        Call::Order(a) => (Some(a), None),
        Call::Read(e) => (None, Some((e.key, e.intent))),
        Call::Status => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consumer_protocol::ConsumerIdentity;
    use serde_json::json;

    fn binding(permissions: u16) -> Binding {
        let registration:Registration=serde_json::from_value(json!({
            "version":1,"domain":"orders","grant_id":"grant","grant_version":1,
            "principal":"owner","consumer_domain":"control","namespace":"scope",
            "group":"group-v1","configuration":"config-v1","resource":"resource-1","permissions":permissions
        })).unwrap();
        let mut policy = ConsumerAuthorizationPolicy::default();
        assert!(policy.configure_lifecycle_grant(registration.clone()));
        Binding {
            group: [9; 32],
            registration,
            policy,
        }
    }

    fn envelope() -> Envelope {
        Envelope{version:1,group:[9;32],key:RequestKey::new("orders".into(),1,1).unwrap(),
        intent:serde_json::from_value(json!({"Effect":{
            "resource_group":"group-v1","configuration":"config-v1","guard_contract_version":"r3d-v0",
            "request_scope":"scope","request_id":"1-1","binding":[42],"effect_spec":"effect-v1",
            "candidate":"candidate","resource":"resource-1","operation":"increment-i64-v1","delta":1,
            "guard":"NoAuthority","expected_value":null,"at_commit_contract_version":"d1c-at-commit-v0"
        }})).unwrap()}
    }

    #[test]
    fn exact_shape_and_separate_grants() {
        let caller = |name: &str| {
            TrustedCallerContext::from_verified_transport(ConsumerIdentity(name.into())).unwrap()
        };
        let bytes = serde_json::to_vec(&envelope()).unwrap();
        for (mask, submit, read) in [
            (0, false, false),
            (ISSUE, false, false),
            (EFFECT, false, false),
            (ISSUE | EFFECT, true, false),
            (DISCLOSE_EFFECT, false, true),
            (ISSUE | EFFECT | DISCLOSE_EFFECT, true, true),
        ] {
            let b = binding(mask);
            assert_eq!(b.authorized(&caller("owner"), Method::Submit), submit);
            assert_eq!(b.authorized(&caller("owner"), Method::Reconcile), read);
            assert!(!b.authorized(&caller("stranger"), Method::Submit));
            assert!(!b.authorized(&caller("stranger"), Method::Reconcile));
            assert!(b.decode(&bytes).is_some());
        }
    }

    #[test]
    fn strict_binding_refusals() {
        let b = binding(1023);
        let wire = serde_json::to_string(&envelope()).unwrap();
        for altered in [
            format!("{wire} "),
            wire.replacen('{', "{\"caller\":\"owner\",", 1),
            wire.replacen('{', "{\"version\":1,", 1),
            wire.replacen("\"version\":1", "\"version\":2", 1),
            wire.replace("orders", "elsewhere"),
            wire.replace("resource-1", "resource-2"),
            wire.replace("1-1", "1-2"),
            wire.replace("Effect", "Transfer"),
            wire.replace("[42]", "[]"),
        ] {
            assert!(b.decode(altered.as_bytes()).is_none());
        }
        let mut other = envelope();
        other.group[2] = 0;
        assert!(b.decode(&serde_json::to_vec(&other).unwrap()).is_none());
    }

    #[test]
    fn lifecycle_control_binding() {
        let caller = |name: &str| {
            TrustedCallerContext::from_verified_transport(ConsumerIdentity(name.into())).unwrap()
        };
        let reference=serde_json::from_value(json!({"key":envelope().key,"sequence":1,"applied":{"leader_id":{"term":1,"node_id":1},"index":3}})).unwrap();
        for (method, op, needed) in [
            (Method::Status, Operation::Status, STATUS),
            (
                Method::AcknowledgeEffect,
                Operation::AcknowledgeEffect {
                    reference,
                    intent: envelope().intent,
                },
                ACK | DISCLOSE_EFFECT,
            ),
            (
                Method::SealThrough,
                Operation::SealThrough {
                    generation: 1,
                    through: 1,
                },
                SEAL,
            ),
            (
                Method::RetireThrough,
                Operation::RetireThrough {
                    generation: 1,
                    through: 1,
                },
                RETIRE,
            ),
            (
                Method::AdvanceGeneration,
                Operation::AdvanceGeneration { generation: 1 },
                ADVANCE,
            ),
        ] {
            let b = binding(needed);
            assert!(b.authorized(&caller("owner"), method));
            assert!(!b.authorized(&caller("other"), method));
            for bit in (0..10).map(|i| 1 << i).filter(|bit| bit & needed != 0) {
                assert!(!binding(1023 ^ bit).authorized(&caller("owner"), method));
            }
            let mut control = Control {
                version: 1,
                group: [9; 32],
                operation: op,
            };
            let wire = serde_json::to_string(&control).unwrap();
            assert!(b.call(method, wire.as_bytes()).is_some());
            assert!(
                b.call(
                    if method == Method::Status {
                        Method::SealThrough
                    } else {
                        Method::Status
                    },
                    wire.as_bytes()
                )
                .is_none()
            );
            for altered in [
                format!("{wire} "),
                wire.replacen('{', "{\"caller\":0,", 1),
                wire.replacen(":1", ":2", 1),
                wire.replace("orders", "wrong"),
                wire.replace("\"sequence\":1", "\"sequence\":0"),
                wire.replace("\"generation\":1", "\"generation\":0"),
                wire.replace("\"through\":1", "\"through\":0"),
            ] {
                if altered != wire {
                    assert!(b.call(method, altered.as_bytes()).is_none());
                }
            }
            control.group[0] = 0;
            assert!(
                b.call(method, &serde_json::to_vec(&control).unwrap())
                    .is_none()
            );
        }
    }
}
