//! Dedicated consumer mTLS listener. See ADR-0015 for the exact wire contract.
use super::*;
use crate::consumer_protocol::ConsumerAuthorizationPolicy;
use crate::raft_authority::{
    host::RedbHost,
    lifecycle::{
        Action, DISCLOSE_EFFECT, EFFECT, ISSUE, Intent, Registration, RequestKey, ResultKind,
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
use generated::effects_server::{Effects, EffectsServer};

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

struct Binding {
    group: [u8; 32],
    registration: Registration,
    policy: ConsumerAuthorizationPolicy,
}

impl Binding {
    fn authorized(&self, caller: &TrustedCallerContext, submit: bool) -> bool {
        self.policy.authorize_lifecycle(
            caller,
            &self.registration,
            if submit {
                ISSUE | EFFECT
            } else {
                DISCLOSE_EFFECT
            },
        )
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
        supervisor: supervisor.clone(),
    });
    let rpc = EffectsServer::new(Handler(service))
        .max_decoding_message_size(limits.max_decoding_message_bytes)
        .max_encoding_message_size(limits.max_encoding_message_bytes);
    let closing = supervisor.clone();
    let result = Server::builder()
        .tls_config(tls)?
        .add_service(rpc)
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
        self.invoke(request, true).await.map_err(|e| *e)
    }
    async fn reconcile(&self, request: Input) -> Result<Response<Vec<u8>>, Status> {
        self.invoke(request, false).await.map_err(|e| *e)
    }
}

impl Handler {
    async fn invoke(&self, request: Input, submit: bool) -> Output {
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
        tokio::time::timeout_at(deadline.into(), self.handle(request, submit, deadline))
            .await
            .map_err(|_| Status::deadline_exceeded("outcome unknown"))?
    }

    async fn handle(&self, request: Input, submit: bool, deadline: Instant) -> Output {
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
        if !binding.authorized(&caller, submit) {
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
        let input = binding
            .decode(&bytes)
            .ok_or_else(|| Status::invalid_argument("invalid effect"))?;
        let pool = if submit {
            &service.submit
        } else {
            &service.read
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
                if submit {
                    node.order_lifecycle(
                        policy,
                        &caller,
                        Action::Submit {
                            key: input.key,
                            intent: input.intent,
                        },
                    )
                    .await
                    .unwrap_or(ResultKind::Unavailable)
                } else {
                    node.reconcile_lifecycle(policy, &caller, &input.key, &input.intent)
                        .await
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
            assert_eq!(b.authorized(&caller("owner"), true), submit);
            assert_eq!(b.authorized(&caller("owner"), false), read);
            assert!(!b.authorized(&caller("stranger"), true));
            assert!(!b.authorized(&caller("stranger"), false));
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
}
