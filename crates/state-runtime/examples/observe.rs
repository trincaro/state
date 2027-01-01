// Local application example. Use a new, empty private directory per run.
use ed25519_dalek::{Signer, SigningKey};
use std::io::Read;
use trincaro_state_kernel::{
    AuthenticatedEnvelope, NodeIdentity, NodeIncarnation, ObserverContext, PeerRef,
    ProjectionReference, Revision, SemanticFingerprint, SigningKeyGeneration,
};
use trincaro_state_runtime::{
    EvidenceRuntime, Failpoint, KeyStatus, LocalTrustPolicy, PublishStatus, RedbV2Store,
    ResourceLimits,
};

fn main() {
    let path = "worker-evidence.redb";
    assert!(
        !std::path::Path::new(path).try_exists().unwrap(),
        "use a fresh directory"
    );
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let signer = SigningKey::from_bytes(&seed);
    let worker = PeerRef {
        node: NodeIdentity("worker-a".into()),
        incarnation: NodeIncarnation("boot-1".into()),
    };
    let generation = SigningKeyGeneration("key-1".into());
    let payload = b"ready";
    let mut fact = AuthenticatedEnvelope {
        format_version: 1,
        producer: worker.clone(),
        key_generation: generation.clone(),
        domain: "workers".into(),
        namespace: "demo".into(),
        revision: Revision(1),
        schema: "readiness/v1".into(),
        fingerprint: SemanticFingerprint::from_semantic_text("ready"),
        payload_digest: AuthenticatedEnvelope::payload_digest(payload),
        credential_reference: "local".into(),
        signature: vec![],
    };
    fact.signature = signer
        .sign(&fact.canonical_signing_bytes())
        .to_bytes()
        .to_vec();
    let open = || {
        let mut trust = LocalTrustPolicy::default();
        trust.authorize(
            worker.node.clone(),
            worker.incarnation.0.clone(),
            generation.clone(),
            signer.verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        let limits = ResourceLimits {
            max_envelope_bytes: 4096,
            max_payload_bytes: 4096,
            max_streams: 2,
            max_producers: 2,
            ingress_units: 4096,
            verification_units: 2,
            producer_units: 2,
        };
        EvidenceRuntime::recover(RedbV2Store::open(path).unwrap(), trust, limits).unwrap()
    };
    let view = |runtime: &EvidenceRuntime<RedbV2Store>| {
        runtime.observer_projection(
            ObserverContext {
                identity: "controller".into(),
            },
            ProjectionReference {
                identity: "readiness".into(),
                version: 1,
            },
        )
    };
    let mut runtime = open();
    assert_eq!(
        runtime.publish(fact.clone(), payload, Failpoint::None),
        PublishStatus::Accepted
    );
    let before = view(&runtime);
    assert_eq!(before.evidence_references().count(), 1);
    drop(runtime);
    let mut restored = open();
    assert_eq!(view(&restored), before);
    assert_eq!(
        restored.publish(fact, payload, Failpoint::None),
        PublishStatus::Exact
    );
    println!("Accepted one signed observation; recovered the same view; exact replay recognized.");
}
