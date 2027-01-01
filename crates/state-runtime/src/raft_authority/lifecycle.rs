//! Versioned internal reference-group request lifecycle.
#![allow(dead_code)] // Private reference surface, exercised directly by integration fixtures.

use super::*;
use crate::authority_decision::{MAX_BINDING_BYTES, valid_id};

pub(super) const VERSION: u32 = 1;
pub(super) const IMAGE_VERSION: u32 = 4;
pub(super) const MAX_ENTRY: usize = 42 * 1024;
pub(super) const MAX_BATCH: usize = 20;
const MAX_COMMAND: usize = 40 * 1024;
const MAX_COMMAND_SEMANTIC: usize = 10 * 1024;
const MAX_RECEIPT_SEMANTIC: usize = 16 * 1024;
const MAX_METADATA: usize = 4 * 1024;
const SNAPSHOT_RESERVE: usize = 16 * 1024;

/// Serde JSON's default octet arrays serialize each number individually.
/// Keep the same wire and image bytes while producing each lifecycle
/// effect binding in one pass. Legacy vectors still use their original DTO.
#[derive(Default)]
struct JsonOctets {
    buffer: Vec<u8>,
}

impl serde_json::ser::Formatter for JsonOctets {
    fn write_byte_array<W: std::io::Write + ?Sized>(
        &mut self,
        writer: &mut W,
        octets: &[u8],
    ) -> std::io::Result<()> {
        self.buffer.clear();
        self.buffer
            .reserve(octets.len().saturating_mul(4).saturating_add(2));
        self.buffer.push(b'[');
        for (index, octet) in octets.iter().copied().enumerate() {
            if index != 0 {
                self.buffer.push(b',');
            }
            if octet >= 100 {
                self.buffer.push(b'0' + octet / 100);
            }
            if octet >= 10 {
                self.buffer.push(b'0' + octet / 10 % 10);
            }
            self.buffer.push(b'0' + octet % 10);
        }
        self.buffer.push(b']');
        writer.write_all(&self.buffer)
    }
}

pub(super) fn encode_json(value: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes,
        JsonOctets::default(),
    ))?;
    Ok(bytes)
}

fn encoded_size(value: &impl Serialize) -> Option<usize> {
    encode_json(value).ok().map(|bytes| bytes.len())
}

fn encoded_octets_size(octets: &[u8]) -> usize {
    2 + octets.len().saturating_sub(1)
        + octets
            .iter()
            .map(|&n| 1 + usize::from(n >= 10) + usize::from(n >= 100))
            .sum::<usize>()
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestKey {
    version: u32,
    domain: String,
    generation: u64,
    sequence: u64,
}

impl RequestKey {
    pub(crate) fn new(domain: String, generation: u64, sequence: u64) -> Option<Self> {
        let key = Self {
            version: VERSION,
            domain,
            generation,
            sequence,
        };
        key.valid().then_some(key)
    }

    fn valid(&self) -> bool {
        self.version == VERSION
            && valid_id(&self.domain)
            && self.generation != 0
            && self.sequence != 0
    }

    fn legacy_request_id(&self) -> String {
        format!("{}-{}", self.generation, self.sequence)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum MutationKind {
    Effect,
    Transfer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Intent {
    Effect(#[serde(with = "strict_effect")] Box<GuardedEffectCommand>),
    Transfer(Box<AuthorityTransferBindingV1>),
}

// The legacy command's decoder accepts additive fields. Lifecycle bindings
// require an exact semantic shape, including on snapshot and store recovery.
mod strict_effect {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "GuardedEffectCommand", deny_unknown_fields)]
    struct StrictEffect {
        resource_group: String,
        configuration: String,
        guard_contract_version: String,
        request_scope: String,
        request_id: String,
        #[serde(serialize_with = "octets")]
        binding: Vec<u8>,
        effect_spec: String,
        candidate: String,
        resource: String,
        operation: String,
        delta: i64,
        #[serde(with = "StrictGuard")]
        guard: ReplicatedGuard,
        expected_value: Option<i64>,
        at_commit_contract_version: String,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "ReplicatedGuard", deny_unknown_fields)]
    enum StrictGuard {
        NoAuthority,
        CurrentAuthority { holder: String, epoch: u64 },
        MonotonicFence { token: u64 },
        LeaseUnsupported,
        ConsumerDefinedUnsupported,
    }

    fn octets<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub(super) fn serialize<S: serde::Serializer>(
        value: &GuardedEffectCommand,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        StrictEffect::serialize(value, serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        decoder: D,
    ) -> Result<Box<GuardedEffectCommand>, D::Error> {
        StrictEffect::deserialize(decoder).map(Box::new)
    }
}

impl Intent {
    fn kind(&self) -> MutationKind {
        match self {
            Self::Effect(_) => MutationKind::Effect,
            Self::Transfer(_) => MutationKind::Transfer,
        }
    }

    fn canonical(&self) -> Option<Vec<u8>> {
        let bytes = match self {
            Self::Transfer(binding) => binding.canonical_bytes().ok()?,
            Self::Effect(command) => {
                // The old effect binding is opaque here. Bind the typed context
                // and all ordered predicates as well, so those fields cannot be
                // changed on an exact retry or ACK.
                let mut out = vec![VERSION as u8, 0];
                for field in [
                    &command.resource_group,
                    &command.configuration,
                    &command.guard_contract_version,
                    &command.request_scope,
                    &command.request_id,
                    &command.effect_spec,
                    &command.candidate,
                    &command.resource,
                    &command.operation,
                    &command.at_commit_contract_version,
                ] {
                    if !valid_id(field) {
                        return None;
                    }
                    frame(&mut out, field.as_bytes());
                }
                match &command.guard {
                    ReplicatedGuard::NoAuthority => out.push(0),
                    ReplicatedGuard::CurrentAuthority { holder, epoch } if valid_id(holder) => {
                        out.push(1);
                        frame(&mut out, holder.as_bytes());
                        out.extend_from_slice(&epoch.to_be_bytes());
                    }
                    ReplicatedGuard::MonotonicFence { token } if *token != 0 => {
                        out.push(2);
                        out.extend_from_slice(&token.to_be_bytes());
                    }
                    _ => return None,
                }
                out.extend_from_slice(&command.delta.to_be_bytes());
                out.push(u8::from(command.expected_value.is_some()));
                if let Some(value) = command.expected_value {
                    out.extend_from_slice(&value.to_be_bytes());
                }
                if command.binding.is_empty() || command.binding.len() > MAX_BINDING_BYTES {
                    return None;
                }
                frame(&mut out, &command.binding);
                out
            }
        };
        (bytes.len() <= MAX_BINDING_BYTES).then_some(bytes)
    }
}

fn frame(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptReference {
    key: RequestKey,
    sequence: u64,
    applied: LogId<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Action {
    Submit {
        key: RequestKey,
        intent: Intent,
    },
    Seal {
        generation: u64,
        through: u64,
    },
    Ack {
        reference: ReceiptReference,
        intent: Intent,
    },
    Retire {
        generation: u64,
        through: u64,
    },
    Advance {
        generation: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    version: u32,
    action: Action,
    grant_version: u64,
}

#[cfg(test)]
impl Command {
    pub(super) fn retirement(registration: &Registration, action: Action) -> Option<Self> {
        let command = Self {
            version: VERSION,
            grant_version: registration.grant_version,
            action,
        };
        (matches!(command.action, Action::Retire { .. }) && command.matches(registration))
            .then_some(command)
    }
}

impl Command {
    pub(super) fn large_binding(&self) -> bool {
        matches!(&self.action, Action::Submit { intent: Intent::Effect(command), .. }
            | Action::Ack { intent: Intent::Effect(command), .. } if command.binding.len() > 4096)
    }

    fn valid_encoding(&self) -> bool {
        let semantic = match &self.action {
            Action::Submit { key, intent } if key.valid() => {
                intent.canonical().map(|b| b.len() + key.domain.len() + 32)
            }
            Action::Ack { reference, intent }
                if reference.key.valid()
                    && reference.sequence != 0
                    && reference.applied.index != 0 =>
            {
                intent
                    .canonical()
                    .map(|binding| binding.len() + reference.key.domain.len() + 80)
            }
            Action::Seal {
                generation,
                through,
            }
            | Action::Retire {
                generation,
                through,
            } if *generation != 0 && *through != 0 => Some(32),
            Action::Advance { generation } if *generation != 0 => Some(24),
            _ => None,
        };
        self.version == VERSION
            && self.grant_version != 0
            && semantic.is_some_and(|n| n <= MAX_COMMAND_SEMANTIC)
            && encoded_size(self).is_some_and(|n| n <= MAX_COMMAND)
    }
}

pub(crate) const ISSUE: u16 = 1 << 0;
pub(crate) const EFFECT: u16 = 1 << 1;
pub(crate) const TRANSFER: u16 = 1 << 2;
pub(crate) const DISCLOSE_EFFECT: u16 = 1 << 3;
pub(crate) const DISCLOSE_TRANSFER: u16 = 1 << 4;
pub(crate) const STATUS: u16 = 1 << 5;
pub(crate) const ACK: u16 = 1 << 6;
pub(crate) const SEAL: u16 = 1 << 7;
pub(crate) const RETIRE: u16 = 1 << 8;
pub(crate) const ADVANCE: u16 = 1 << 9;
const DISCLOSE_BOTH: u16 = DISCLOSE_EFFECT | DISCLOSE_TRANSFER;
const ALL_PERMISSIONS: u16 = (1 << 10) - 1;

impl MutationKind {
    fn disclose(self) -> u16 {
        match self {
            Self::Effect => DISCLOSE_EFFECT,
            Self::Transfer => DISCLOSE_TRANSFER,
        }
    }

    fn submit(self) -> u16 {
        match self {
            Self::Effect => EFFECT,
            Self::Transfer => TRANSFER,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    version: u32,
    pub(crate) domain: String,
    pub(crate) grant_id: String,
    grant_version: u64,
    pub(crate) principal: String,
    consumer_domain: String,
    namespace: String,
    group: String,
    configuration: String,
    resource: String,
    permissions: u16,
}

#[cfg(feature = "authority-redb")]
impl Registration {
    pub(crate) fn consumer_ack(
        &self,
        reference: ReceiptReference,
        intent: Intent,
    ) -> Option<Action> {
        if !self.effect_shape(&reference.key, &intent) {
            return None;
        }
        let command = Command {
            version: VERSION,
            grant_version: self.grant_version,
            action: Action::Ack { reference, intent },
        };
        command.matches(self).then_some(command.action)
    }

    pub(crate) fn effect_shape(&self, key: &RequestKey, intent: &Intent) -> bool {
        matches!(intent, Intent::Effect(_))
            && self.matches_intent(key, intent)
            && Command {
                version: VERSION,
                grant_version: self.grant_version,
                action: Action::Submit {
                    key: key.clone(),
                    intent: intent.clone(),
                },
            }
            .valid_encoding()
    }

    pub(crate) fn hosted_by(&self, node: &AuthorityNode, group: [u8; 32]) -> bool {
        node.store.view().is_some_and(|view| {
            view.peer_trust
                .as_ref()
                .is_some_and(|trust| trust.d2_digest() == group)
                && view
                    .lifecycle
                    .as_ref()
                    .is_some_and(|m| m.registration == *self)
        })
    }
}

impl Registration {
    pub(crate) fn new(
        record: &DecisionConfigurationRecord,
        domain: String,
        grant_id: String,
        grant_version: u64,
        permissions: u16,
    ) -> Option<Self> {
        let config = record.configuration();
        let grant = &config.proposer;
        let registration = Self {
            version: VERSION,
            domain,
            grant_id,
            grant_version,
            principal: grant.principal.clone(),
            consumer_domain: grant.domain.clone(),
            namespace: grant.namespace.clone(),
            group: config.resource_group.clone(),
            configuration: config.configuration.clone(),
            resource: config.resource.clone(),
            permissions,
        };
        registration.matches(record).then_some(registration)
    }

    pub(crate) fn valid(&self) -> bool {
        self.version == VERSION
            && self.grant_version != 0
            && self.permissions & !ALL_PERMISSIONS == 0
            && [
                &self.domain,
                &self.grant_id,
                &self.principal,
                &self.consumer_domain,
                &self.namespace,
                &self.group,
                &self.configuration,
                &self.resource,
            ]
            .into_iter()
            .all(|id| valid_id(id))
    }

    pub(crate) fn allows(&self, permissions: u16) -> bool {
        self.permissions & permissions == permissions
    }

    fn matches(&self, record: &DecisionConfigurationRecord) -> bool {
        let config = record.configuration();
        let grant = &config.proposer;
        self.valid()
            && record.validate().is_ok()
            && (!self.allows(TRANSFER) || grant.submit)
            && self.principal == grant.principal
            && self.consumer_domain == grant.domain
            && self.namespace == grant.namespace
            && self.resource == config.resource
            && self.group == config.resource_group
            && self.configuration == config.configuration
    }

    fn matches_key(&self, key: &RequestKey) -> bool {
        key.valid() && self.domain == key.domain
    }

    fn matches_intent(&self, key: &RequestKey, intent: &Intent) -> bool {
        let (group, config, resource, scope, request) = match intent {
            Intent::Effect(c) => (
                &c.resource_group,
                &c.configuration,
                &c.resource,
                &c.request_scope,
                &c.request_id,
            ),
            Intent::Transfer(c) => {
                if c.proposer != self.principal
                    || c.proposer_namespace != self.namespace
                    || c.proposer_domain != self.consumer_domain
                {
                    return false;
                }
                (
                    &c.resource_group,
                    &c.configuration,
                    &c.resource,
                    &c.request_scope,
                    &c.request_id,
                )
            }
        };
        self.matches_key(key)
            && *group == self.group
            && *config == self.configuration
            && *resource == self.resource
            && *scope == self.namespace
            && *request == key.legacy_request_id()
    }

    pub(super) fn peer_identity(&self, decision: [u8; 32]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut bytes = b"trincaro-request-lifecycle-v1".to_vec();
        bytes.extend_from_slice(&decision);
        for field in [
            &self.domain,
            &self.grant_id,
            &self.principal,
            &self.consumer_domain,
            &self.namespace,
            &self.group,
            &self.configuration,
            &self.resource,
        ] {
            frame(&mut bytes, field.as_bytes());
        }
        bytes.extend_from_slice(&self.grant_version.to_be_bytes());
        bytes.extend_from_slice(&self.permissions.to_be_bytes());
        Sha256::digest(bytes).into()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub(super) registration: Registration,
    generation: u64,
    sealed: u64,
    retired: u64,
    retired_successes: u64,
    last_change: Option<LogId<u64>>,
}

impl Metadata {
    pub(super) fn new(registration: Registration) -> Self {
        Self {
            registration,
            generation: 1,
            sealed: 0,
            retired: 0,
            retired_successes: 0,
            last_change: None,
        }
    }

    fn window_end(&self) -> u64 {
        self.retired.saturating_add(D1C_REQUEST_CAPACITY as u64)
    }

    fn status(&self) -> Status {
        Status {
            generation: self.generation,
            sealed: self.sealed,
            retired: self.retired,
        }
    }

    fn absent(&self, key: &RequestKey) -> ResultKind {
        match key.generation.cmp(&self.generation) {
            std::cmp::Ordering::Less => ResultKind::ClosedGeneration,
            std::cmp::Ordering::Greater => ResultKind::Invalid,
            std::cmp::Ordering::Equal if key.sequence <= self.retired => ResultKind::Retired,
            std::cmp::Ordering::Equal if key.sequence <= self.sealed => ResultKind::SealedUnapplied,
            std::cmp::Ordering::Equal if key.sequence > self.window_end() => {
                ResultKind::OutsideWindow
            }
            std::cmp::Ordering::Equal => ResultKind::OpenAbsent,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub(crate) generation: u64,
    pub(crate) sealed: u64,
    pub(crate) retired: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ResultFields {
    Effect {
        authority_epoch: Option<u64>,
        fence: Option<u64>,
        value: i64,
    },
    Transfer {
        previous_holder: Option<String>,
        epoch: u64,
        fence: Option<u64>,
    },
}

/// The intent is stored once. The result carries only fields produced by
/// ordering; exact binding bytes are reproduced from the typed intent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    version: u32,
    reference: ReceiptReference,
    owner: String,
    intent: Intent,
    result: ResultFields,
}

#[cfg(test)]
impl Receipt {
    pub(super) fn reference(&self) -> (u64, LogId<u64>) {
        (self.reference.sequence, self.reference.applied)
    }

    pub(super) fn effect_value(&self) -> Option<i64> {
        match self.result {
            ResultFields::Effect { value, .. } => Some(value),
            ResultFields::Transfer { .. } => None,
        }
    }
}

impl Receipt {
    pub(crate) fn ack(&self) -> Option<Action> {
        Some(Action::Ack {
            reference: self.reference.clone(),
            intent: self.intent.clone(),
        })
    }

    fn fits(&self) -> bool {
        // Deterministic JSON for metadata plus raw octets for the effect's
        // length-framed binding. ACK bounds are checked against real JSON.
        let Some(mut size) = encoded_size(self) else {
            return false;
        };
        if let Intent::Effect(command) = &self.intent {
            size = size - encoded_octets_size(&command.binding) + command.binding.len();
        }
        size <= MAX_RECEIPT_SEMANTIC
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pair {
    receipt: Receipt,
    acknowledged: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ResultKind {
    Invalid,
    Denied,
    Unavailable,
    Opaque,
    Conflict,
    OpenAbsent,
    SealedUnapplied,
    Retired,
    ClosedGeneration,
    OutsideWindow,
    Capacity,
    Exhausted,
    EncodingLimit,
    Acknowledged,
    Status(Status),
    Committed(Box<Receipt>),
    Historical(Box<Receipt>),
    EffectRejected(EffectRejection),
    TransferRejected(DecisionError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EffectRejection {
    Authority,
    Fence,
    AtCommit,
    Unsupported,
    Context,
}

impl Action {
    fn permission(&self) -> u16 {
        match self {
            Self::Submit { intent, .. } => ISSUE | intent.kind().submit(),
            Self::Seal { .. } => SEAL,
            Self::Ack { intent, .. } => ACK | intent.kind().disclose(),
            Self::Retire { .. } => RETIRE,
            Self::Advance { .. } => ADVANCE,
        }
    }
}

impl Command {
    fn matches(&self, registration: &Registration) -> bool {
        self.valid_encoding()
            && self.grant_version == registration.grant_version
            && registration.allows(self.action.permission())
            && match &self.action {
                Action::Submit { key, intent } => registration.matches_intent(key, intent),
                Action::Ack { reference, intent } => {
                    registration.matches_intent(&reference.key, intent)
                }
                _ => true,
            }
    }
}

#[cfg(test)]
mod encoding_tests {
    use super::*;

    #[test]
    fn lifecycle_octet_formatter_matches_default_json() {
        struct Octets(Vec<u8>);

        impl Serialize for Octets {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(&self.0)
            }
        }

        for octets in [
            Vec::new(),
            (0..=u8::MAX).collect(),
            vec![u8::MAX; MAX_BINDING_BYTES],
        ] {
            let standard = serde_json::to_vec(&octets).unwrap();
            assert_eq!(encoded_octets_size(&octets), standard.len());
            assert_eq!(encode_json(&Octets(octets)).unwrap(), standard);
        }
    }

    #[test]
    fn exact_ack_and_maximum_batch_fit_actual_json_frames() {
        let log = LogId::new(
            openraft::CommittedLeaderId::new(u64::MAX, u64::MAX),
            u64::MAX,
        );
        let mut command = Command {
            version: VERSION,
            grant_version: u64::MAX,
            action: Action::Ack {
                reference: ReceiptReference {
                    key: RequestKey::new("d".repeat(128), u64::MAX, u64::MAX).unwrap(),
                    sequence: u64::MAX,
                    applied: log,
                },
                intent: Intent::Effect(Box::new(GuardedEffectCommand {
                    resource_group: "g".repeat(128),
                    configuration: "c".repeat(128),
                    guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
                    request_scope: "s".repeat(128),
                    request_id: format!("{}-{}", u64::MAX, u64::MAX),
                    binding: vec![255],
                    effect_spec: "e".repeat(128),
                    candidate: "h".repeat(128),
                    resource: "r".repeat(128),
                    operation: "increment-i64-v1".into(),
                    delta: i64::MIN,
                    guard: ReplicatedGuard::CurrentAuthority {
                        holder: "p".repeat(128),
                        epoch: u64::MAX,
                    },
                    expected_value: Some(i64::MAX),
                    at_commit_contract_version: "d1c-at-commit-v0".into(),
                })),
            },
        };
        let Action::Ack { intent, .. } = &mut command.action else {
            unreachable!()
        };
        let padding = MAX_BINDING_BYTES - intent.canonical().unwrap().len();
        let Intent::Effect(effect) = intent else {
            unreachable!()
        };
        effect.binding.resize(1 + padding, 255);
        assert_eq!(intent.canonical().unwrap().len(), MAX_BINDING_BYTES);
        assert!(command.valid_encoding());
        let ack_bytes = encoded_size(&command).unwrap();
        let entry = Entry::<AuthorityRaftTypes> {
            log_id: log,
            payload: EntryPayload::Normal(ReplicatedCommand::LifecycleV1(Box::new(command))),
        };
        let entry_bytes = encoded_size(&entry).unwrap();
        assert!(entry_bytes <= MAX_ENTRY);
        let vote = Vote::new_committed(u64::MAX, u64::MAX);
        let append = |entries| ConfiguredPeerRequest {
            decision_identity: [255; 32],
            request: WireRequest::Append(AppendEntriesRequest {
                vote,
                prev_log_id: Some(log),
                leader_commit: Some(log),
                entries,
            }),
        };
        let empty = encoded_size(&append(vec![])).unwrap();
        let frame_bytes = encoded_size(&append(vec![entry; MAX_BATCH])).unwrap();
        assert!(empty + MAX_BATCH * (MAX_ENTRY + 1) <= D1D1_MAX_WIRE_BYTES);
        assert!(frame_bytes <= D1D1_MAX_WIRE_BYTES);
        let response = encoded_size(&WireResponse::Append(AppendEntriesResponse::HigherVote(
            vote,
        )))
        .unwrap();
        let snapshot = ConfiguredPeerRequest {
            decision_identity: [255; 32],
            request: WireRequest::Snapshot(InstallSnapshotRequest {
                vote,
                meta: SnapshotMeta {
                    last_log_id: Some(log),
                    last_membership: StoredMembership::default(),
                    snapshot_id: "\"".repeat(128),
                },
                offset: D1D1_MAX_SNAPSHOT_BYTES as u64,
                data: vec![255; D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize],
                done: true,
            }),
        };
        let chunk = encoded_size(&snapshot).unwrap();
        assert!(chunk + SNAPSHOT_RESERVE <= D1D1_MAX_WIRE_BYTES);
        assert!(response <= D1D1_MAX_WIRE_BYTES);
        eprintln!(
            "D1f encoding ACK={ack_bytes} entry={entry_bytes} batch={frame_bytes} response={response} chunk={chunk}"
        );
    }
}

pub(super) fn peer_identity(machine: &PersistedAuthorityMachine) -> Option<[u8; 32]> {
    let decision = machine.decision_configuration.as_ref()?.fingerprint();
    Some(
        machine
            .lifecycle
            .as_ref()
            .map_or(decision, |state| state.registration.peer_identity(decision)),
    )
}

pub(super) fn cluster_name(machine: &PersistedAuthorityMachine) -> String {
    if let Some(trust) = &machine.peer_trust {
        let name = trust.cluster_name();
        return if machine.peer_admissions.is_some() {
            name.replacen("trincaro-d1g1-", "trincaro-d2v1-", 1)
        } else {
            name
        };
    }
    let name = cluster_identity(peer_identity(machine));
    if machine.lifecycle.is_some() {
        name.replacen("trincaro-d1e1-", "trincaro-d1f1-", 1)
    } else {
        name
    }
}

pub(super) fn valid_membership(membership: &openraft::Membership<u64, BasicNode>) -> bool {
    membership.nodes().count() <= 3
        && membership.get_joint_config().len() <= 2
        && membership.get_joint_config().iter().all(|voters| {
            voters.len() <= 3 && voters.iter().all(|id| membership.get_node(id).is_some())
        })
        && membership.nodes().all(|(_, node)| {
            node.addr.len() <= 64 && node.addr.parse::<std::net::SocketAddr>().is_ok()
        })
}

pub(super) fn valid_entry(
    machine: &PersistedAuthorityMachine,
    entry: &Entry<AuthorityRaftTypes>,
) -> bool {
    if let (Some(trust), EntryPayload::Membership(membership)) =
        (&machine.peer_trust, &entry.payload)
        && (!trust.accepts_membership(membership) || entry.log_id != LogId::default())
    {
        return false;
    }
    if let EntryPayload::Normal(ReplicatedCommand::PeerAdmissionV1(command)) = &entry.payload {
        return machine.peer_admissions.is_some()
            && encoded_size(entry).is_some_and(|size| size <= MAX_ENTRY)
            && machine
                .peer_trust
                .as_ref()
                .is_some_and(|trust| super::d2::Table::valid_command(trust, command));
    }
    valid_group_entry(
        machine.lifecycle.as_ref().map(|state| &state.registration),
        entry,
    )
}

pub(super) fn valid_group_entry(
    registration: Option<&Registration>,
    entry: &Entry<AuthorityRaftTypes>,
) -> bool {
    let Some(registration) = registration else {
        return !matches!(
            &entry.payload,
            EntryPayload::Normal(
                ReplicatedCommand::LifecycleV1(_) | ReplicatedCommand::PeerAdmissionV1(_)
            )
        );
    };
    if encoded_size(entry).is_none_or(|size| size > MAX_ENTRY) {
        return false;
    }
    match &entry.payload {
        EntryPayload::Blank => true,
        EntryPayload::Membership(membership) => valid_membership(membership),
        EntryPayload::Normal(ReplicatedCommand::LifecycleV1(command)) => {
            command.matches(registration)
        }
        EntryPayload::Normal(ReplicatedCommand::GrantAuthority(command)) => {
            command.resource == registration.resource
                && valid_id(&command.holder)
                && command.resource_group == registration.group
                && command.configuration == registration.configuration
                && command.guard_contract_version == D1B_GUARD_CONTRACT_VERSION
        }
        EntryPayload::Normal(ReplicatedCommand::InstallFence(command)) => {
            command.resource == registration.resource
                && command.resource_group == registration.group
                && command.configuration == registration.configuration
        }
        EntryPayload::Normal(_) => false,
    }
}

pub(super) fn snapshot_has_room(machine: &PersistedAuthorityMachine) -> bool {
    // The full machine includes the configured membership already. The reserve
    // also covers a second maximal three-node membership, snapshot metadata,
    // and widening all counters, ACK representations, and log identities.
    encoded_size(machine).is_some_and(|size| size <= D1D1_MAX_SNAPSHOT_BYTES - SNAPSHOT_RESERVE)
}

fn find(machine: &PersistedAuthorityMachine, key: &RequestKey) -> Result<usize, usize> {
    machine
        .lifecycle_pairs
        .binary_search_by(|pair| pair.receipt.reference.key.cmp(key))
}

fn disclose(registration: &Registration, result: ResultKind) -> ResultKind {
    let allowed = match &result {
        ResultKind::Committed(receipt) | ResultKind::Historical(receipt) => {
            receipt.owner == registration.principal
                && registration.allows(receipt.intent.kind().disclose())
        }
        _ => registration.allows(DISCLOSE_BOTH),
    };
    if allowed { result } else { ResultKind::Opaque }
}

fn lookup(machine: &PersistedAuthorityMachine, key: &RequestKey, intent: &Intent) -> ResultKind {
    match find(machine, key) {
        Ok(index) => {
            let receipt = &machine.lifecycle_pairs[index].receipt;
            if receipt.intent == *intent {
                ResultKind::Historical(Box::new(receipt.clone()))
            } else {
                ResultKind::Conflict
            }
        }
        Err(_) => machine.lifecycle.as_ref().unwrap().absent(key),
    }
}

fn apply_fresh(
    machine: &mut PersistedAuthorityMachine,
    key: &RequestKey,
    intent: &Intent,
    log: LogId<u64>,
    index: usize,
) -> ResultKind {
    if machine.lifecycle_pairs.len() >= D1C_REQUEST_CAPACITY {
        return ResultKind::Capacity;
    }
    if machine.commit_sequence == u64::MAX {
        return ResultKind::Exhausted;
    }
    let mut next = machine.clone();
    // The legacy pure transitions enforce the existing authority, Evidence,
    // fence and operation preconditions. Their temporary history never enters
    // the durable image. A typed pair replaces it in this same candidate.
    let result = match intent {
        Intent::Effect(command) => match apply_guarded_effect(&mut next, command, log.index) {
            GuardedEffectApplyResult::Committed(receipt) => ResultFields::Effect {
                authority_epoch: receipt.authority_epoch,
                fence: receipt.fence,
                value: next.resources[&command.resource],
            },
            result => {
                let rejection = match result {
                    GuardedEffectApplyResult::RejectedAuthority => EffectRejection::Authority,
                    GuardedEffectApplyResult::RejectedFence => EffectRejection::Fence,
                    GuardedEffectApplyResult::RejectedAtCommit => EffectRejection::AtCommit,
                    GuardedEffectApplyResult::UnsupportedGuardContract => {
                        EffectRejection::Unsupported
                    }
                    _ => EffectRejection::Context,
                };
                return ResultKind::EffectRejected(rejection);
            }
        },
        Intent::Transfer(binding) => {
            let transfer = AuthorityTransferCommand {
                version: 1,
                binding: (**binding).clone(),
                canonical: intent.canonical().unwrap(),
            };
            match apply_scoped_transfer(&mut next, &transfer, log.index) {
                AuthorityTransferResult::Committed(receipt) => ResultFields::Transfer {
                    previous_holder: receipt.previous_holder,
                    epoch: receipt.epoch,
                    fence: receipt.fence,
                },
                AuthorityTransferResult::Rejected(error) => {
                    return ResultKind::TransferRejected(error);
                }
                AuthorityTransferResult::Exhausted => return ResultKind::Exhausted,
                _ => return ResultKind::Invalid,
            }
        }
    };
    let state = next.lifecycle.as_ref().unwrap();
    let receipt = Receipt {
        version: VERSION,
        reference: ReceiptReference {
            key: key.clone(),
            sequence: next.commit_sequence,
            applied: log,
        },
        owner: state.registration.principal.clone(),
        intent: intent.clone(),
        result,
    };
    let ack = Command {
        version: VERSION,
        grant_version: state.registration.grant_version,
        action: receipt.ack().unwrap(),
    };
    if !receipt.fits() || !ack.valid_encoding() {
        return ResultKind::EncodingLimit;
    }
    next.requests.clear();
    next.receipts.clear();
    next.lifecycle_pairs.insert(
        index,
        Pair {
            receipt: receipt.clone(),
            acknowledged: false,
        },
    );
    if !snapshot_has_room(&next) {
        return ResultKind::EncodingLimit;
    }
    *machine = next;
    ResultKind::Committed(Box::new(receipt))
}

pub(super) fn apply(
    machine: &mut PersistedAuthorityMachine,
    command: &Command,
    log: LogId<u64>,
) -> ResultKind {
    let Some(state) = &machine.lifecycle else {
        return ResultKind::Denied;
    };
    let registration = state.registration.clone();
    if !command.matches(&registration) {
        return ResultKind::Denied;
    }
    match &command.action {
        Action::Submit { key, intent } => {
            let result = match find(machine, key) {
                Ok(_) => lookup(machine, key, intent),
                Err(index) if state.absent(key) == ResultKind::OpenAbsent => {
                    apply_fresh(machine, key, intent, log, index)
                }
                Err(_) => state.absent(key),
            };
            return disclose(&registration, result);
        }
        Action::Ack { reference, intent } => {
            let index = match find(machine, &reference.key) {
                Ok(index) => index,
                Err(_) => return disclose(&registration, state.absent(&reference.key)),
            };
            let pair = &mut machine.lifecycle_pairs[index];
            if pair.receipt.owner != registration.principal {
                return ResultKind::Opaque;
            }
            if pair.receipt.intent != *intent {
                return disclose(&registration, ResultKind::Conflict);
            }
            if pair.receipt.reference != *reference {
                return ResultKind::Opaque;
            }
            if !pair.acknowledged {
                pair.acknowledged = true;
                machine.lifecycle.as_mut().unwrap().last_change = Some(log);
            }
            return ResultKind::Acknowledged;
        }
        _ => {}
    }
    let state = machine.lifecycle.as_mut().unwrap();
    let changed = match command.action {
        Action::Seal {
            generation,
            through,
        } if generation == state.generation
            && through > state.sealed
            && through <= state.window_end() =>
        {
            state.sealed = through;
            true
        }
        Action::Retire {
            generation,
            through,
        } if generation == state.generation
            && through > state.retired
            && through <= state.sealed =>
        {
            let end = machine
                .lifecycle_pairs
                .partition_point(|pair| pair.receipt.reference.key.sequence <= through);
            if machine.lifecycle_pairs[..end]
                .iter()
                .all(|pair| pair.acknowledged)
                && let Some(retired) = state.retired_successes.checked_add(end as u64)
            {
                machine.lifecycle_pairs.drain(..end);
                state.retired = through;
                state.retired_successes = retired;
                true
            } else {
                false
            }
        }
        Action::Advance { generation }
            if generation == state.generation
                && state.sealed == state.retired
                && machine.lifecycle_pairs.is_empty()
                && state.generation < u64::MAX =>
        {
            state.generation += 1;
            state.sealed = 0;
            state.retired = 0;
            true
        }
        _ => false,
    };
    if changed {
        state.last_change = Some(log);
    }
    if registration.allows(STATUS) {
        ResultKind::Status(state.status())
    } else {
        ResultKind::Opaque
    }
}

pub(super) fn registration_matches(state: &Metadata, record: &DecisionConfigurationRecord) -> bool {
    state.registration.matches(record)
}

fn compatible_position(older: LogId<u64>, newer: LogId<u64>) -> bool {
    older.index <= newer.index
        && older.leader_id.term <= newer.leader_id.term
        && (older.index != newer.index || older == newer)
}

pub(super) fn validate_machine(machine: &PersistedAuthorityMachine) -> bool {
    let Some(state) = &machine.lifecycle else {
        return false;
    };
    let registration = &state.registration;
    let pairs = &machine.lifecycle_pairs;
    let covered = |log| {
        machine
            .last_applied
            .is_some_and(|applied| compatible_position(log, applied))
    };
    if !machine.requests.is_empty()
        || !machine.receipts.is_empty()
        || pairs.len() > D1C_REQUEST_CAPACITY
        || machine.commit_sequence.checked_sub(state.retired_successes) != Some(pairs.len() as u64)
        || state.generation == 0
        || state.retired > state.sealed
        || state.sealed > state.window_end()
        || state
            .last_change
            .is_some_and(|log| log.index == 0 || !covered(log))
        || (state.last_change.is_none()
            && (state.generation != 1 || state.sealed != 0 || state.retired_successes != 0))
        || !valid_membership(machine.membership.membership())
        || machine.peer_trust.as_ref().is_some_and(|trust| {
            if machine.last_applied.is_none() {
                machine.membership != StoredMembership::default()
            } else {
                *machine.membership.log_id() != Some(LogId::default())
                    || !trust.accepts_membership(machine.membership.membership())
            }
        })
        || machine.membership.log_id().is_some_and(|log| !covered(log))
        || !snapshot_has_room(machine)
        || !encoded_size(state).is_some_and(|size| size <= MAX_METADATA)
        || machine
            .resources
            .keys()
            .chain(machine.fences.keys())
            .chain(machine.authorities.keys())
            .any(|resource| *resource != registration.resource)
        || machine.fences.values().any(|fence| *fence == 0)
        || machine.authorities.values().any(|record| {
            record.epoch == 0
                || !valid_id(&record.holder)
                || record.configuration != registration.configuration
                || record.guard_contract_version != D1B_GUARD_CONTRACT_VERSION
                || record.applied_log_index == 0
                || machine
                    .last_applied
                    .is_none_or(|head| record.applied_log_index > head.index)
        })
    {
        return false;
    }
    let mut previous_key = None;
    let mut by_log = BTreeMap::new();
    let current_authority = machine.authorities.get(&registration.resource);
    for pair in pairs {
        let receipt = &pair.receipt;
        let reference = &receipt.reference;
        let key = &reference.key;
        if receipt.version != VERSION
            || !registration.matches_intent(key, &receipt.intent)
            || receipt.owner != registration.principal
            || !registration.allows(ISSUE | receipt.intent.kind().submit())
            || key.generation != state.generation
            || key.sequence <= state.retired
            || key.sequence > state.window_end()
            || previous_key.is_some_and(|prior| prior >= key)
            || reference.sequence == 0
            || reference.sequence > machine.commit_sequence
            || reference.applied.index == 0
            || !covered(reference.applied)
            || by_log.insert(reference.applied.index, reference).is_some()
            || (pair.acknowledged
                && (!registration.allows(ACK | receipt.intent.kind().disclose())
                    || state
                        .last_change
                        .is_none_or(|log| log.index <= reference.applied.index)))
            || !receipt.fits()
            || !receipt.ack().is_some_and(|action| {
                Command {
                    version: VERSION,
                    grant_version: registration.grant_version,
                    action,
                }
                .valid_encoding()
            })
        {
            return false;
        }
        previous_key = Some(key);
        let valid_result = match (&receipt.intent, &receipt.result) {
            (
                Intent::Effect(command),
                ResultFields::Effect {
                    authority_epoch,
                    fence,
                    value,
                },
            ) => {
                command.delta != 0
                    && command.operation == "increment-i64-v1"
                    && command.guard_contract_version == D1B_GUARD_CONTRACT_VERSION
                    && command.at_commit_contract_version == "d1c-at-commit-v0"
                    && command
                        .expected_value
                        .is_none_or(|before| before.checked_add(command.delta) == Some(*value))
                    && match &command.guard {
                        ReplicatedGuard::NoAuthority => {
                            authority_epoch.is_none() && fence.is_none()
                        }
                        ReplicatedGuard::CurrentAuthority { holder, epoch } => {
                            *authority_epoch == Some(*epoch)
                                && fence.is_none()
                                && current_authority.is_some_and(|current| {
                                    *epoch > 0
                                        && (current.epoch > *epoch
                                            || (current.epoch == *epoch
                                                && current.holder == *holder))
                                })
                        }
                        ReplicatedGuard::MonotonicFence { token } => {
                            *fence == Some(*token) && authority_epoch.is_none()
                        }
                        _ => false,
                    }
            }
            (
                Intent::Transfer(binding),
                ResultFields::Transfer {
                    previous_holder,
                    epoch,
                    fence,
                },
            ) => {
                machine
                    .decision_configuration
                    .as_ref()
                    .is_some_and(|record| {
                        admit(
                            record.configuration(),
                            binding,
                            &DecisionState {
                                epoch: binding.expected_epoch,
                                fence: binding.expected_fence,
                            },
                        )
                        .is_ok()
                    })
                    && binding.expected_epoch.checked_add(1) == Some(*epoch)
                    && previous_holder.is_some() == (binding.expected_epoch != 0)
                    && previous_holder.as_deref().is_none_or(valid_id)
                    && *fence == binding.expected_fence
                    && *fence <= machine.fences.get(&registration.resource).copied()
                    && current_authority.is_some_and(|current| {
                        (current.epoch > *epoch
                            && current.applied_log_index > reference.applied.index)
                            || (current.epoch == *epoch
                                && current.holder == binding.intended_holder
                                && current.applied_log_index == reference.applied.index)
                    })
            }
            _ => false,
        };
        if !valid_result {
            return false;
        }
    }
    by_log
        .values()
        .zip(by_log.values().skip(1))
        .all(|(a, b)| a.sequence < b.sequence && compatible_position(a.applied, b.applied))
}

pub(super) fn preserves(
    previous: &PersistedAuthorityMachine,
    next: &PersistedAuthorityMachine,
) -> bool {
    let (Some(old), Some(new)) = (&previous.lifecycle, &next.lifecycle) else {
        return false;
    };
    if old.registration != new.registration
        || previous.decision_configuration != next.decision_configuration
    {
        return false;
    }
    let prior = previous.last_applied;
    let incoming = next.last_applied;
    if prior.map(|id| id.index) == incoming.map(|id| id.index) {
        return previous == next;
    }
    if incoming.is_none() || prior.is_some_and(|id| !compatible_position(id, incoming.unwrap())) {
        return false;
    }
    let same = old.generation == new.generation;
    let Some(retired) = new.retired_successes.checked_sub(old.retired_successes) else {
        return false;
    };
    let Some(successes) = next.commit_sequence.checked_sub(previous.commit_sequence) else {
        return false;
    };
    let resource = &old.registration.resource;
    if new.generation < old.generation
        || (same && (new.retired < old.retired || new.sealed < old.sealed))
        || old.last_change.is_some_and(|prior| {
            new.last_change
                .is_none_or(|incoming| !compatible_position(prior, incoming))
        })
        || previous.fences.get(resource) > next.fences.get(resource)
        || previous.authorities.get(resource).is_some_and(|prior| {
            next.authorities.get(resource).is_none_or(|current| {
                current != prior
                    && (current.epoch <= prior.epoch
                        || current.applied_log_index <= prior.applied_log_index)
            })
        })
    {
        return false;
    }
    let mut changed =
        (old.generation, old.sealed, old.retired) != (new.generation, new.sealed, new.retired);
    let mut removed = 0;
    for pair in &previous.lifecycle_pairs {
        let key = &pair.receipt.reference.key;
        match find(next, key) {
            Ok(index) => {
                let other = &next.lifecycle_pairs[index];
                if other.receipt != pair.receipt || (pair.acknowledged && !other.acknowledged) {
                    return false;
                }
                changed |= pair.acknowledged != other.acknowledged;
            }
            Err(_) if key.generation < new.generation || (same && key.sequence <= new.retired) => {
                removed += 1
            }
            Err(_) => return false,
        }
    }
    if retired < removed
        || retired > previous.lifecycle_pairs.len() as u64 + successes
        || (same && retired > new.retired - old.retired)
        || ((changed || retired != 0)
            && new
                .last_change
                .is_none_or(|log| prior.is_some_and(|prior| log.index <= prior.index)))
    {
        return false;
    }
    next.lifecycle_pairs.iter().all(|pair| {
        let reference = &pair.receipt.reference;
        find(previous, &reference.key).is_ok()
            || ((!same || reference.key.sequence > old.sealed)
                && reference.sequence > previous.commit_sequence
                && prior.is_none_or(|id| reference.applied.index > id.index))
    })
}

impl AuthorityNode {
    pub(crate) async fn start_lifecycle(
        identity: RaftNodeIdentity,
        endpoint: String,
        storage: PathBuf,
        bootstrap: &ValidatedDecisionBootstrap,
        registration: &Registration,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::start_versioned(
            identity,
            endpoint,
            storage,
            Some(bootstrap),
            Some(registration),
            true,
        )
        .await
    }

    pub(crate) async fn order_lifecycle(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        action: Action,
    ) -> Result<ResultKind, AuthorityRuntimeError> {
        self.order_lifecycle_observed(policy, caller, action)
            .await
            .map(|(_, result)| result)
    }

    pub(super) async fn order_lifecycle_observed(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        action: Action,
    ) -> Result<(Option<LogId<u64>>, ResultKind), AuthorityRuntimeError> {
        let permits = if matches!(action, Action::Submit { .. }) {
            &self.mutation_permits
        } else {
            &self.lifecycle_permits
        };
        let Ok(_permit) = permits.try_acquire() else {
            return Ok((None, ResultKind::Unavailable));
        };
        let command = {
            let Some(guard) = self.store.view() else {
                return Ok((None, ResultKind::Unavailable));
            };
            let Some(state) = &guard.lifecycle else {
                return Ok((None, ResultKind::Denied));
            };
            if !policy.authorize_lifecycle(caller, &state.registration, action.permission()) {
                return Ok((None, ResultKind::Denied));
            }
            let command = Command {
                version: VERSION,
                grant_version: state.registration.grant_version,
                action,
            };
            if !command.matches(&state.registration) {
                return Ok((None, ResultKind::Invalid));
            }
            command
        };
        let proposal = ReplicatedCommand::LifecycleV1(Box::new(command));
        #[cfg(test)]
        let held = self.lifecycle_response_gate.0.lock().unwrap().clone();
        #[cfg(test)]
        let response = if let Some(held) = held {
            // Pause the real caller after Raft accepts the message.
            let response = self
                .raft
                .client_write_ff(proposal)
                .await
                .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
            held.wait().await;
            response
                .await
                .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?
                .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?
        } else {
            self.raft
                .client_write(proposal)
                .await
                .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?
        };
        #[cfg(not(test))]
        let response = self
            .raft
            .client_write(proposal)
            .await
            .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
        let log = *response.log_id();
        match response.data {
            ReplicatedApplyResult::LifecycleV1(result) => Ok((Some(log), result)),
            _ => Err(AuthorityRuntimeError::OpenRaft(
                "wrong lifecycle apply response".into(),
            )),
        }
    }

    pub(crate) async fn lifecycle_status(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
    ) -> ResultKind {
        self.lifecycle_read(policy, caller, None).await
    }

    pub(crate) async fn reconcile_lifecycle(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        key: &RequestKey,
        intent: &Intent,
    ) -> ResultKind {
        self.lifecycle_read(policy, caller, Some((key, intent)))
            .await
    }

    async fn lifecycle_read(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        request: Option<(&RequestKey, &Intent)>,
    ) -> ResultKind {
        self.lifecycle_read_observed(policy, caller, request)
            .await
            .1
    }

    pub(super) async fn lifecycle_read_observed(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        request: Option<(&RequestKey, &Intent)>,
    ) -> (bool, ResultKind) {
        let Ok(_permit) = self.lifecycle_permits.try_acquire() else {
            return (false, ResultKind::Unavailable);
        };
        {
            let Some(guard) = self.store.view() else {
                return (false, ResultKind::Unavailable);
            };
            let Some(state) = &guard.lifecycle else {
                return (false, ResultKind::Denied);
            };
            let permission = request.map_or(STATUS, |(_, intent)| intent.kind().disclose());
            if !policy.authorize_lifecycle(caller, &state.registration, permission) {
                return (false, ResultKind::Denied);
            }
            if let Some((key, intent)) = request
                && (!state.registration.matches_intent(key, intent) || intent.canonical().is_none())
            {
                return (false, ResultKind::Invalid);
            }
        }
        if let Err(_error) = authority_read_barrier(&self.raft).await {
            #[cfg(test)]
            eprintln!(
                "lifecycle read barrier failed: {_error:?}; metrics={}; quarantined={}",
                *self.raft.metrics().borrow(),
                self.store.is_quarantined()
            );
            return (false, ResultKind::Unavailable);
        }
        let Some(guard) = self.store.view() else {
            return (false, ResultKind::Unavailable);
        };
        let Some(state) = &guard.lifecycle else {
            return (false, ResultKind::Unavailable);
        };
        let result = match request {
            Some((key, intent)) => disclose(&state.registration, lookup(&guard, key, intent)),
            None => ResultKind::Status(state.status()),
        };
        (true, result)
    }
}

#[cfg(test)]
pub(super) mod runtime_tests;

impl AuthorityNode {
    /// Existing administrative authority and fence mutations remain available
    /// through the internal driver for this group. Reject incompatible input
    /// before it can enter the group log.
    pub(crate) async fn order_lifecycle_administration(
        &self,
        command: ReplicatedCommand,
    ) -> Result<ReplicatedApplyResult, AuthorityRuntimeError> {
        if !matches!(
            &command,
            ReplicatedCommand::GrantAuthority(_) | ReplicatedCommand::InstallFence(_)
        ) {
            return Err(AuthorityRuntimeError::IdentityConflict(
                "expected authority administration".into(),
            ));
        }
        let payload = EntryPayload::Normal(command);
        {
            let guard = self.store.view().ok_or_else(|| {
                AuthorityRuntimeError::Storage(AuthorityStore::quarantined_error())
            })?;
            if guard.lifecycle.is_none()
                || !valid_entry(
                    &guard,
                    &Entry {
                        log_id: LogId::default(),
                        payload: payload.clone(),
                    },
                )
            {
                return Err(AuthorityRuntimeError::IdentityConflict(
                    "incompatible lifecycle administration".into(),
                ));
            }
        }
        let EntryPayload::Normal(command) = payload else {
            unreachable!()
        };
        self.raft
            .client_write(command)
            .await
            .map(|response| response.data)
            .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))
    }
}
