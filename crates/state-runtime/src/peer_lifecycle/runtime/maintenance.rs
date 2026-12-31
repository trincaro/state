//! Authenticated D2 control state. Callers hold the applied-image view while
//! changing local soft state and reacquire it before accepting a completion.

use super::*;
use crate::peer_lifecycle::reconciliation::{Imports, Record as ExportRecord};
use crate::peer_lifecycle::{observation::*, topology};
use std::collections::BTreeMap;
use tokio::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum ControlRequest {
    Hello(Hello),
    Maintenance(Box<Request>),
}

#[cfg(test)]
impl ControlRequest {
    pub(crate) fn test_wrong_scope(&mut self, wrong_group: bool) {
        let Self::Maintenance(request) = self else {
            panic!("expected maintenance request");
        };
        if wrong_group {
            request.envelope.digest[0] ^= 1;
        } else {
            request.envelope.profile += 1;
        }
    }

    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Hello(_) => "hello",
            Self::Maintenance(request) => match request.body {
                RequestKind::Probe => "probe",
                RequestKind::ProbeVia(_) => "probe_via",
                RequestKind::Topology(..) => "topology",
                RequestKind::Shutdown => "shutdown",
                RequestKind::ObservationPull(_) => "observation_pull",
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum ControlResponse {
    Hello(Hello),
    Maintenance(Response),
}

#[cfg(test)]
impl ControlResponse {
    pub(crate) fn test_stale_helper(&mut self, fixture: &mut Option<ExportRecord>) {
        let Self::Maintenance(response) = self else {
            return;
        };
        let ResponseKind::ObservationPull(records) = &mut response.body else {
            return;
        };
        if let Some(record) = fixture.take() {
            **records = [Some(record), None];
        }
    }
    pub(crate) fn edit_pull(&mut self, fixture: &mut Option<(u64, bool)>) {
        let Self::Maintenance(response) = self else {
            return;
        };
        let ResponseKind::ObservationPull(records) = &mut response.body else {
            return;
        };
        let Some((sequence, alternate)) = fixture.take() else {
            return;
        };
        for record in records.iter_mut().flatten() {
            record.sequence = sequence;
            if alternate {
                record.direct = Reason::Shutdown;
                record.via = None;
                record.helper_unavailable = false;
                record.qualification =
                    crate::peer_lifecycle::reconciliation::Qualification::Unknown;
                record.qualifying_misses = 0;
            }
        }
    }

    pub(crate) fn change_challenge(&mut self) {
        match self {
            Self::Hello(hello) => hello.change_challenge(),
            Self::Maintenance(response) => response.envelope.change_challenge(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    envelope: Hello,
    target: topology::Peer,
    body: RequestKind,
}

#[cfg(test)]
impl Request {
    pub(crate) fn is_direct_probe(&self) -> bool {
        self.body == RequestKind::Probe
    }

    pub(crate) fn is_helper_request(&self) -> bool {
        matches!(self.body, RequestKind::ProbeVia(_))
    }

    pub(crate) fn is_shuffle_sample(&self) -> bool {
        matches!(
            self.body,
            RequestKind::Topology(_, topology::Message::ShuffleReply { .. })
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum RequestKind {
    Probe,
    ProbeVia(topology::Peer),
    Topology(u64, topology::Message),
    Shutdown,
    ObservationPull([Option<PullKey>; 2]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PullKey {
    subject: topology::Peer,
    known: Option<std::num::NonZeroU64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Response {
    envelope: Hello,
    body: ResponseKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum ResponseKind {
    Probe,
    ProbeVia(topology::Peer, Option<Attributed>),
    Topology(topology::Reply),
    Shutdown,
    ObservationPull(Box<[Option<ExportRecord>; 2]>),
}

pub(crate) struct Pending {
    pub(crate) issued: Instant,
    pub(crate) target: u64,
    pub(crate) request: ControlRequest,
    refresh_target: Option<topology::Peer>,
}

pub(crate) enum Indirect<'a> {
    Unneeded,
    Unavailable,
    Response(&'a Pending, &'a ControlResponse),
}

#[derive(Clone, Copy)]
pub(crate) struct Helper {
    pub(crate) subject: topology::Peer,
    pub(crate) reply_until: Instant,
}

#[cfg(test)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Snapshot {
    pub(crate) active: Vec<u64>,
    pub(crate) passive: Vec<u64>,
    pub(crate) pending: Vec<u64>,
    pub(crate) observations: Vec<crate::peer_lifecycle::observation::ObservationSample>,
    pub(crate) imports: Vec<crate::peer_lifecycle::reconciliation::ImportedSample>,
}

struct Floor {
    sequence: u64,
    message: Option<topology::Message>,
    reply: topology::Reply,
}

struct PendingShuffle {
    exchange: [u8; 16],
    contact: topology::Peer,
    sample: [Option<topology::Peer>; 2],
    expires: Instant,
}

impl PendingShuffle {
    fn accepts(&self, exchange: [u8; 16], sent: [Option<topology::Peer>; 2]) -> bool {
        self.exchange == exchange && self.sample == sent
    }
}

pub(crate) struct Maintenance {
    local: u64,
    incarnation: Option<topology::Peer>,
    topology: topology::View,
    observations: Observations,
    imports: Imports,
    incoming: BTreeMap<topology::Peer, Floor>,
    outgoing: BTreeMap<topology::Peer, u64>,
    rotation: usize,
    choice: usize,
    refresh: Option<topology::Peer>,
    shuffle: Option<PendingShuffle>,
    pull_next: bool,
    pull_rotation: usize,
}

impl Maintenance {
    pub(crate) fn new(local: u64, slots: usize) -> Self {
        Self {
            local,
            incarnation: None,
            topology: topology::View::new(local, slots),
            observations: Observations::default(),
            imports: Imports::default(),
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            rotation: 0,
            choice: 0,
            refresh: None,
            shuffle: None,
            pull_next: false,
            pull_rotation: 0,
        }
    }

    fn synchronize(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
    ) -> Option<topology::Peer> {
        let local = process
            .active(table, Some(basis))
            .then(|| process.applied_peer(table, self.local))
            .flatten();
        if self.incarnation != local {
            self.topology.retain(&[]);
            self.observations = Observations::default();
            self.imports = Imports::default();
            self.incoming.clear();
            self.outgoing.clear();
            self.refresh = None;
            self.shuffle = None;
            self.incarnation = local;
        }
        let local = local?;
        let peers = process.applied_peers(table);
        self.topology.retain(&peers);
        self.shuffle = self.shuffle.take().filter(|pending| {
            Instant::now() < pending.expires
                && peers.contains(&pending.contact)
                && self.topology.is_active(pending.contact)
                && pending
                    .sample
                    .iter()
                    .flatten()
                    .all(|peer| peers.contains(peer))
        });
        self.refresh = self.refresh.filter(|peer| peers.contains(peer));
        self.observations
            .retain(process.registry.group, local, &peers);
        self.imports.retain(local, &peers, Instant::now());
        self.incoming.retain(|peer, _| peers.contains(peer));
        for floor in self.incoming.values_mut() {
            if floor
                .message
                .as_ref()
                .is_some_and(|message| !message.subjects().all(|subject| peers.contains(&subject)))
            {
                // Preserve the sequence floor even if the cached request no
                // longer names a current subject.
                floor.message = None;
            }
        }
        self.outgoing.retain(|peer, _| peers.contains(peer));
        Some(local)
    }

    #[cfg(test)]
    pub(crate) fn inspect(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
    ) -> Option<Snapshot> {
        self.synchronize(process, table, basis)?;
        let (active, passive, pending) = self.topology.inspect();
        Some(Snapshot {
            active,
            passive,
            pending,
            observations: self.observations.inspect(Instant::now()),
            imports: self.imports.inspect(),
        })
    }

    #[cfg(test)]
    pub(crate) fn test_import_slot(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        origin: u64,
        subject: u64,
    ) -> Option<crate::peer_lifecycle::reconciliation::ImportSlot> {
        self.synchronize(process, table, basis)?;
        self.imports.inspect_slot(origin, subject, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn test_other_peer(
        &self,
        process: &Process,
        table: &ordered::Table,
        target: u64,
    ) -> Option<u64> {
        process
            .applied_peers(table)
            .into_iter()
            .find(|peer| peer.node != self.local && peer.node != target)
            .map(|peer| peer.node)
    }

    pub(crate) fn targets(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
    ) -> Option<(u64, Option<u64>)> {
        self.synchronize(process, table, basis)?;
        let peers: Vec<_> = process
            .applied_peers(table)
            .into_iter()
            .filter(|peer| peer.node != self.local)
            .collect();
        let subject = peers.get(self.rotation % peers.len().max(1))?.node;
        self.rotation = self.rotation.wrapping_add(1);
        let helper = peers
            .iter()
            .find(|peer| peer.node != subject)
            .map(|peer| peer.node);
        Some((subject, helper))
    }

    #[cfg(test)]
    pub(crate) fn test_skip_topology_sequence(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        target: u64,
    ) -> Option<()> {
        let peer = process.applied_peer(table, target)?;
        let sequence = self.outgoing.entry(peer).or_default();
        *sequence = sequence.checked_add(1)?;
        Some(())
    }

    #[cfg(test)]
    pub(crate) fn test_shuffle(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
    ) -> Option<Pending> {
        let local = self.synchronize(process, table, basis)?;
        let peer = process.applied_peer(table, target)?;
        let sequence = self.outgoing.entry(peer).or_default();
        let next = sequence.checked_add(1)?;
        let exchange =
            BootNonce128::from_csprng(rustls::crypto::ring::default_provider().secure_random)
                .ok()?
                .0;
        let sample = [None, None];
        let pending = process.test_topology_request(
            table,
            basis,
            target,
            next,
            topology::Message::Shuffle {
                exchange,
                origin: local,
                hops: 0,
                sample,
            },
        )?;
        self.shuffle = Some(PendingShuffle {
            exchange,
            contact: peer,
            sample,
            expires: Instant::now() + tokio::time::Duration::from_secs(5),
        });
        *sequence = next;
        Some(pending)
    }

    pub(crate) fn topology_request(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        choice: usize,
    ) -> Option<Pending> {
        let local = self.synchronize(process, table, basis)?;
        self.choice = choice;
        let sampled = Instant::now();
        let peers: Vec<_> = process
            .applied_peers(table)
            .into_iter()
            .filter(|peer| peer.node != local.node && !self.observations.suspects(*peer, sampled))
            .collect();
        self.topology
            .retain_eligible(|peer| !self.observations.suspects(peer, sampled));
        if let Some(peer) = self.refresh.take().filter(|peer| peers.contains(peer)) {
            return Some(Pending {
                issued: Instant::now(),
                target: peer.node,
                refresh_target: Some(peer),
                request: ControlRequest::Hello(
                    process.request(peer.node, table, Some(basis)).ok()?,
                ),
            });
        }
        let mut intent = self.topology.maintenance(local, &peers, self.choice)?;
        if let topology::Message::Shuffle {
            exchange,
            origin,
            sample,
            ..
        } = &mut intent.message
            && *origin == local
        {
            if self.shuffle.is_some() {
                return None;
            }
            *exchange =
                BootNonce128::from_csprng(rustls::crypto::ring::default_provider().secure_random)
                    .ok()?
                    .0;
            self.shuffle = Some(PendingShuffle {
                exchange: *exchange,
                contact: intent.target,
                sample: *sample,
                expires: sampled + tokio::time::Duration::from_secs(5),
            });
        }
        let sequence = self.outgoing.entry(intent.target).or_default();
        let request = sequence.checked_add(1).and_then(|next| {
            let request = process.make_request(
                table,
                basis,
                intent.target.node,
                RequestKind::Topology(next, intent.message.clone()),
            )?;
            *sequence = next;
            Some(request)
        });
        if request.is_none() {
            self.topology.complete(&intent, None, self.choice);
        }
        request
    }

    pub(crate) fn maintenance_request(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        choice: usize,
    ) -> Option<Pending> {
        self.synchronize(process, table, basis)?;
        let pull = self.pull_next;
        self.pull_next = !pull;
        if pull {
            self.scheduled_pull(process, table, basis)
                .or_else(|| self.topology_request(process, table, basis, choice))
        } else {
            self.topology_request(process, table, basis, choice)
                .or_else(|| self.scheduled_pull(process, table, basis))
        }
    }

    fn scheduled_pull(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
    ) -> Option<Pending> {
        let peers = process.applied_peers(table);
        let origins: Vec<_> = peers
            .iter()
            .filter(|peer| peer.node != self.local)
            .collect();
        let origin = **origins.get(self.pull_rotation % origins.len().max(1))?;
        self.pull_rotation = self.pull_rotation.wrapping_add(1);
        self.pull_request(process, table, basis, origin.node)
    }

    pub(crate) fn pull_request(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
    ) -> Option<Pending> {
        let local = self.synchronize(process, table, basis)?;
        let origin = process.applied_peer(table, target)?;
        if origin == local {
            return None;
        }
        let mut keys = [None; 2];
        for (slot, subject) in keys.iter_mut().zip(
            process
                .applied_peers(table)
                .into_iter()
                .filter(|peer| *peer != origin),
        ) {
            *slot = Some(PullKey {
                subject,
                known: self
                    .imports
                    .sequence(origin, subject)
                    .and_then(NonZeroU64::new),
            });
        }
        process.make_request(
            table,
            basis,
            origin.node,
            RequestKind::ObservationPull(keys),
        )
    }

    pub(crate) fn receive(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        source: u64,
        request: &Request,
        until: Instant,
    ) -> Option<Result<ControlResponse, Helper>> {
        let local = self.synchronize(process, table, basis)?;
        let checked = process.checked_sender(table, local, source, request);
        #[cfg(test)]
        if checked.is_none()
            && (request.envelope.profile != PROFILE
                || request.envelope.digest != process.registry.group.0)
        {
            eprintln!(
                "d2_control_scope_rejection receiver={} sender={source} group={} profile={}",
                local.node,
                request.envelope.digest != process.registry.group.0,
                request.envelope.profile,
            );
        }
        let sender = checked?;
        let body = match &request.body {
            RequestKind::Probe => ResponseKind::Probe,
            RequestKind::ObservationPull(keys) => {
                if keys[0].is_none()
                    || (keys[0]
                        .zip(keys[1])
                        .is_some_and(|(a, b)| a.subject == b.subject))
                    || keys.iter().flatten().any(|key| {
                        key.subject == local
                            || process.applied_peer(table, key.subject.node) != Some(key.subject)
                    })
                {
                    return None;
                }
                ResponseKind::ObservationPull(Box::new(keys.map(|key| {
                    let key = key?;
                    self.observations.export(key.subject)
                })))
            }
            RequestKind::Shutdown => {
                self.observations.record(
                    (process.registry.group, local),
                    sender,
                    basis,
                    Sample {
                        direct: Reason::Shutdown,
                        via: None,
                        helper_unavailable: false,
                        issued: Instant::now(),
                    },
                    Instant::now(),
                );
                ResponseKind::Shutdown
            }
            RequestKind::ProbeVia(subject) => {
                if subject.node == source
                    || subject.node == local.node
                    || process.applied_peer(table, subject.node) != Some(*subject)
                {
                    return None;
                }
                return Some(Err(Helper {
                    subject: *subject,
                    reply_until: until,
                }));
            }
            RequestKind::Topology(sequence, message) => {
                if *sequence == 0
                    || !message.bounded()
                    || !message
                        .subjects()
                        .all(|peer| process.applied_peer(table, peer.node) == Some(peer))
                {
                    return None;
                }
                if let topology::Message::ShuffleReply { exchange, sent, .. } = message {
                    // A forwarded reply can come from the third registered
                    // peer. Its token and echoed sample bind it to this walk.
                    self.shuffle
                        .as_ref()
                        .filter(|pending| pending.accepts(*exchange, *sent))?;
                }
                let reply = self.receive_topology(sender, *sequence, message)?;
                if matches!(message, topology::Message::ShuffleReply { .. })
                    && reply == topology::Reply::Seen
                {
                    self.shuffle = None;
                }
                ResponseKind::Topology(reply)
            }
        };
        Some(Ok(process.maintenance_reply(table, basis, request, body)))
    }

    fn receive_topology(
        &mut self,
        sender: topology::Peer,
        sequence: u64,
        message: &topology::Message,
    ) -> Option<topology::Reply> {
        let floor = self.incoming.get(&sender);
        if let Some(floor) = floor {
            if sequence == floor.sequence && floor.message.as_ref() == Some(message) {
                return Some(
                    if floor.reply == topology::Reply::Accepted && !self.topology.is_active(sender)
                    {
                        topology::Reply::Repair
                    } else {
                        floor.reply
                    },
                );
            }
            if sequence <= floor.sequence {
                return None;
            }
        }
        let reply = if sequence != floor.map_or(1, |floor| floor.sequence.saturating_add(1)) {
            self.topology.forget(sender);
            topology::Reply::Repair
        } else {
            self.topology.receive(sender, message.clone(), self.choice)
        };
        self.incoming.insert(
            sender,
            Floor {
                sequence,
                message: Some(message.clone()),
                reply,
            },
        );
        Some(reply)
    }

    pub(crate) fn finish(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        pending: &Pending,
        response: Option<ControlResponse>,
    ) -> Option<Option<Reason>> {
        let local = self.synchronize(process, table, basis)?;
        let request = match &pending.request {
            ControlRequest::Hello(request) => {
                let Some(ControlResponse::Hello(reply)) = response else {
                    return None;
                };
                if process.current_sender(table, request) != Some(local)
                    || request.challenge != reply.challenge
                    || !process.verify(&reply, pending.target, HelloKind::Response, table)
                {
                    return None;
                }
                let peer = process.current_sender(table, &reply)?;
                if pending.refresh_target != Some(peer) {
                    return None;
                }
                self.topology.learn_direct_contact(peer, self.choice);
                return Some(None);
            }
            ControlRequest::Maintenance(request) => request,
        };
        if !process.still_pending(table, local, request) {
            return None;
        }
        let response_basis = match &response {
            Some(ControlResponse::Maintenance(response)) => response.envelope.context.basis,
            _ => None,
        };
        let response =
            response.and_then(|response| process.associate(table, local, request, &response));
        if let RequestKind::ObservationPull(keys) = &request.body {
            let Some(ResponseKind::ObservationPull(records)) = &response else {
                return None;
            };
            let peers = process.applied_peers(table);
            for (record, key) in records.iter().zip(keys) {
                if let Some(record) = record
                    && (key.is_none_or(|key| key.subject != record.subject)
                        || !record.valid(request.target, &peers)
                        || !response_basis.is_some_and(|at| {
                            ordered::position(at).covers(ordered::position(record.basis))
                        })
                        || !process.valid_observation_basis(
                            table,
                            record.origin,
                            record.subject,
                            record.basis,
                        )
                        || record.via.is_some_and(|via| {
                            !process.valid_observation_basis(
                                table,
                                via.helper,
                                record.subject,
                                via.basis,
                            )
                        }))
                {
                    return None;
                }
            }
            for record in records.iter().flatten().copied() {
                self.imports.merge(
                    &process.registry.group.0,
                    request.target,
                    &peers,
                    record,
                    Instant::now(),
                );
            }
        }
        if let RequestKind::Topology(_, message) = &request.body {
            let reply = match response {
                Some(ResponseKind::Topology(reply)) => Some(reply),
                _ => None,
            };
            let intent = topology::Intent {
                target: request.target,
                message: message.clone(),
            };
            self.topology.complete(&intent, reply, self.choice);
            if let topology::Message::Shuffle { exchange, .. } = message
                && reply != Some(topology::Reply::Seen)
                && self
                    .shuffle
                    .as_ref()
                    .is_some_and(|pending| pending.exchange == *exchange)
            {
                self.shuffle = None;
            }
            if reply == Some(topology::Reply::Repair) {
                self.topology.forget(request.target);
                self.refresh = Some(request.target);
            }
        }
        Some(match response {
            Some(ResponseKind::Probe) => Some(Reason::Direct),
            _ => None,
        })
    }

    pub(crate) fn round(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        direct: &Pending,
        reason: Reason,
        indirect: Indirect<'_>,
    ) -> Option<()> {
        let local = self.synchronize(process, table, basis)?;
        let ControlRequest::Maintenance(request) = &direct.request else {
            return None;
        };
        if !process.still_pending(table, local, request) {
            return None;
        }
        let attempt_helper = !matches!(indirect, Indirect::Unneeded);
        let via = (|| {
            let Indirect::Response(pending, response) = indirect else {
                return None;
            };
            let ControlRequest::Maintenance(helper) = &pending.request else {
                return None;
            };
            if helper.body != RequestKind::ProbeVia(request.target)
                || !process.still_pending(table, local, helper)
            {
                return None;
            }
            match process.associate(table, local, helper, response)? {
                ResponseKind::ProbeVia(_, via) => via,
                _ => None,
            }
        })();
        let (_, repair) = self.observations.record(
            (process.registry.group, local),
            request.target,
            basis,
            Sample {
                direct: reason,
                via,
                helper_unavailable: attempt_helper && via.is_none(),
                issued: direct.issued,
            },
            Instant::now(),
        )?;
        if repair {
            self.topology.forget(request.target);
        }
        Some(())
    }

    pub(crate) fn helper_reply(
        &mut self,
        process: &Process,
        table: &ordered::Table,
        basis: LogId<u64>,
        request: &Request,
        result: Option<(&Pending, Reason)>,
        until: Instant,
    ) -> Option<ControlResponse> {
        let local = self.synchronize(process, table, basis)?;
        let RequestKind::ProbeVia(subject) = request.body else {
            return None;
        };
        process.checked_sender(table, local, request.envelope.context.node, request)?;
        let now = Instant::now();
        if now >= until || process.applied_peer(table, subject.node) != Some(subject) {
            return None;
        }
        let evidence = result.and_then(|(pending, reason)| {
            let ControlRequest::Maintenance(direct) = &pending.request else {
                return None;
            };
            if direct.target != subject || !process.still_pending(table, local, direct) {
                return None;
            }
            self.observations.record(
                (process.registry.group, local),
                subject,
                basis,
                Sample {
                    direct: reason,
                    via: None,
                    helper_unavailable: false,
                    issued: pending.issued,
                },
                now,
            )?;
            // Attribute inhibition as well as a completed remote exchange.
            // These reasons cannot qualify as a healthy miss.
            self.observations.attributed(subject, now)
        });
        Some(process.maintenance_reply(
            table,
            basis,
            request,
            ResponseKind::ProbeVia(subject, evidence),
        ))
    }
}

impl Process {
    fn valid_observation_basis(
        &self,
        table: &ordered::Table,
        origin: topology::Peer,
        subject: topology::Peer,
        basis: LogId<u64>,
    ) -> bool {
        [origin, subject].into_iter().all(|peer| {
            table
                .row(&self.registry, peer.node)
                .is_some_and(|row| ordered::position(basis).covers(row.applied))
        })
    }
    fn applied_peers(&self, table: &ordered::Table) -> Vec<topology::Peer> {
        self.registry
            .peers
            .iter()
            .filter_map(|peer| self.applied_peer(table, peer.node.0.get()))
            .collect()
    }

    fn applied_peer(&self, table: &ordered::Table, node: u64) -> Option<topology::Peer> {
        let row = table.row(&self.registry, node)?;
        Some(topology::Peer {
            node,
            generation: row.incarnation.generation.0.get(),
            nonce: row.incarnation.incarnation.nonce.0,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_hello_request(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
    ) -> Option<Pending> {
        Some(Pending {
            issued: Instant::now(),
            target,
            request: ControlRequest::Hello(self.request(target, table, Some(basis)).ok()?),
            refresh_target: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_reply_associated(
        &self,
        table: &ordered::Table,
        pending: &Pending,
        reply: &ControlResponse,
    ) -> bool {
        let Some(local) = self.applied_peer(table, self.local.node.0.get()) else {
            return false;
        };
        let ControlRequest::Maintenance(request) = &pending.request else {
            return false;
        };
        match self.associate(table, local, request, reply) {
            Some(ResponseKind::ObservationPull(records)) => records
                .iter()
                .flatten()
                .any(|record| record.subject.node == 2 || record.origin.node == 2),
            other => other.is_some(),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_topology_request(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
        sequence: u64,
        message: topology::Message,
    ) -> Option<Pending> {
        self.make_request(
            table,
            basis,
            target,
            RequestKind::Topology(sequence, message),
        )
    }

    pub(crate) fn shutdown_request(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
    ) -> Option<Pending> {
        self.make_request(table, basis, target, RequestKind::Shutdown)
    }

    fn make_request(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
        body: RequestKind,
    ) -> Option<Pending> {
        if target == self.local.node.0.get() || !self.active(table, Some(basis)) {
            return None;
        }
        Some(Pending {
            issued: Instant::now(),
            target,
            refresh_target: None,
            request: ControlRequest::Maintenance(Box::new(Request {
                envelope: self.request(target, table, Some(basis)).ok()?,
                target: self.applied_peer(table, target)?,
                body,
            })),
        })
    }

    pub(crate) fn helper_probe(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        helper: Helper,
    ) -> Option<Pending> {
        if self.applied_peer(table, helper.subject.node) != Some(helper.subject) {
            return None;
        }
        self.probe_request(table, basis, helper.subject.node, None)
    }

    pub(crate) fn probe_request(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        target: u64,
        via: Option<u64>,
    ) -> Option<Pending> {
        let body = match via {
            None => RequestKind::Probe,
            Some(subject) => RequestKind::ProbeVia(self.applied_peer(table, subject)?),
        };
        self.make_request(table, basis, target, body)
    }

    fn checked_sender(
        &self,
        table: &ordered::Table,
        local: topology::Peer,
        source: u64,
        request: &Request,
    ) -> Option<topology::Peer> {
        if request.target != local
            || source == local.node
            || !self.verify(&request.envelope, source, HelloKind::Request, table)
        {
            return None;
        }
        self.current_sender(table, &request.envelope)
    }

    fn current_sender(&self, table: &ordered::Table, envelope: &Hello) -> Option<topology::Peer> {
        let context = &envelope.context;
        let peer = self.applied_peer(table, context.node)?;
        (Some(peer.generation) == context.admitted
            && peer.nonce == context.nonce
            && context.basis.is_some())
        .then_some(peer)
    }

    fn still_pending(
        &self,
        table: &ordered::Table,
        local: topology::Peer,
        request: &Request,
    ) -> bool {
        self.current_sender(table, &request.envelope) == Some(local)
            && self.applied_peer(table, request.target.node) == Some(request.target)
            && match &request.body {
                RequestKind::ProbeVia(subject) => {
                    self.applied_peer(table, subject.node) == Some(*subject)
                }
                RequestKind::Topology(_, message) => message
                    .subjects()
                    .all(|peer| self.applied_peer(table, peer.node) == Some(peer)),
                RequestKind::ObservationPull(keys) => keys
                    .iter()
                    .flatten()
                    .all(|key| self.applied_peer(table, key.subject.node) == Some(key.subject)),
                _ => true,
            }
    }

    fn maintenance_reply(
        &self,
        table: &ordered::Table,
        basis: LogId<u64>,
        request: &Request,
        body: ResponseKind,
    ) -> ControlResponse {
        ControlResponse::Maintenance(Response {
            envelope: Hello {
                profile: PROFILE,
                digest: self.registry.group.0,
                destination: request.envelope.context.node,
                challenge: request.envelope.challenge,
                kind: HelloKind::Response,
                context: self.context(table, Some(basis)),
            },
            body,
        })
    }

    fn associate(
        &self,
        table: &ordered::Table,
        local: topology::Peer,
        request: &Request,
        response: &ControlResponse,
    ) -> Option<ResponseKind> {
        let ControlResponse::Maintenance(response) = response else {
            return None;
        };
        if !self.still_pending(table, local, request)
            || response.envelope.challenge != request.envelope.challenge
            || !self.verify(
                &response.envelope,
                request.target.node,
                HelloKind::Response,
                table,
            )
            || self.current_sender(table, &response.envelope) != Some(request.target)
        {
            return None;
        }
        match (&request.body, &response.body) {
            (RequestKind::Probe, ResponseKind::Probe)
            | (RequestKind::Shutdown, ResponseKind::Shutdown)
            | (RequestKind::ObservationPull(_), ResponseKind::ObservationPull(_))
            | (RequestKind::Topology(..), ResponseKind::Topology(_)) => Some(response.body.clone()),
            (RequestKind::ProbeVia(subject), ResponseKind::ProbeVia(observed, None))
                if subject == observed =>
            {
                Some(response.body.clone())
            }
            (RequestKind::ProbeVia(subject), ResponseKind::ProbeVia(observed, Some(via)))
                if subject == observed
                    && via.helper == request.target
                    && via.sequence > 0
                    && response.envelope.context.basis == Some(via.basis)
                    && self.applied_peer(table, subject.node) == Some(*subject) =>
            {
                Some(response.body.clone())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use topology::{Message, Peer, Reply};

    #[test]
    fn d2d_maximum_width_pull_fits_control_envelope() {
        use crate::peer_lifecycle::reconciliation::Qualification;

        let basis = LogId::new(openraft::LeaderId::new(u64::MAX, u64::MAX), u64::MAX);
        let peer = |offset| Peer {
            node: u64::MAX - offset,
            generation: u64::MAX,
            nonce: [u8::MAX; 16],
        };
        let keys = [peer(1), peer(2)].map(|subject| {
            Some(PullKey {
                subject,
                known: Some(NonZeroU64::MAX),
            })
        });
        let request = ControlRequest::Maintenance(Box::new(Request {
            envelope: Process::max_width_fixture(),
            target: peer(0),
            body: RequestKind::ObservationPull(keys),
        }));
        let records = [peer(1), peer(2)].map(|subject| {
            Some(ExportRecord {
                origin: peer(0),
                subject,
                sequence: u64::MAX,
                basis,
                direct: Reason::ConnectionRefused,
                via: Some(Attributed {
                    helper: if subject == peer(1) { peer(2) } else { peer(1) },
                    basis,
                    sequence: u64::MAX,
                    reason: Reason::ConnectionRefused,
                }),
                helper_unavailable: false,
                qualification: Qualification::Miss,
                qualifying_misses: 2,
            })
        });
        let response = ControlResponse::Maintenance(Response {
            envelope: Process::max_width_fixture(),
            body: ResponseKind::ObservationPull(Box::new(records)),
        });
        let request = serde_json::to_vec(&request).unwrap();
        let response = serde_json::to_vec(&response).unwrap();
        eprintln!(
            "maximum pull request={} response={}",
            request.len(),
            response.len()
        );
        assert!(request.len() <= 4096);
        assert!(response.len() <= 4096);
        assert!(serde_json::from_slice::<ControlRequest>(&request).is_ok());
        assert!(serde_json::from_slice::<ControlResponse>(&response).is_ok());
    }

    #[test]
    fn d2c_control_duplicate_stale_gap_and_exhaustion_preserve_the_view() {
        let peer = |node| Peer {
            node,
            generation: 1,
            nonce: [node as u8; 16],
        };
        let [b, c] = [peer(2), peer(3)];
        let mut state = Maintenance::new(1, 1);
        assert_eq!(
            state.receive_topology(b, 1, &Message::Join),
            Some(Reply::Accepted)
        );
        assert_eq!(
            state.receive_topology(b, 1, &Message::Join),
            Some(Reply::Accepted)
        );
        assert_eq!(state.receive_topology(b, 1, &Message::Disconnect), None);
        assert_eq!(
            state.receive_topology(c, 1, &Message::Join),
            Some(Reply::Accepted)
        );
        assert_eq!(
            state.receive_topology(b, 1, &Message::Join),
            Some(Reply::Repair)
        );
        assert_eq!(state.topology.inspect().0, vec![3]);
        assert_eq!(
            state.receive_topology(c, 3, &Message::Disconnect),
            Some(Reply::Repair)
        );
        assert_eq!(state.receive_topology(c, 2, &Message::Join), None);
        assert_eq!(
            state.receive_topology(c, 4, &Message::Join),
            Some(Reply::Accepted)
        );
        assert_eq!(
            state.receive_topology(c, u64::MAX, &Message::Join),
            Some(Reply::Repair)
        );
        assert_eq!(state.receive_topology(c, 1, &Message::Join), None);
        assert!(state.topology.inspect().0.is_empty());
    }

    #[test]
    fn d2c_shuffle_reply_requires_exact_pending_token_and_sample() {
        let peer = Peer {
            node: 2,
            generation: 1,
            nonce: [4; 16],
        };
        let pending = PendingShuffle {
            exchange: [1; 16],
            contact: peer,
            sample: [Some(peer), None],
            expires: Instant::now() + tokio::time::Duration::from_secs(5),
        };
        assert!(pending.accepts([1; 16], [Some(peer), None]));
        assert!(!pending.accepts([2; 16], [Some(peer), None]));
        assert!(!pending.accepts([1; 16], [None, Some(peer)]));
    }

    #[test]
    fn d2c_control_maximum_width_envelopes_fit_the_existing_frame_cap() {
        let envelope = Process::max_width_fixture();
        let peer = Peer {
            node: u64::MAX,
            generation: u64::MAX,
            nonce: [u8::MAX; 16],
        };
        let sample = [Some(peer); 2];
        let request = ControlRequest::Maintenance(Box::new(Request {
            envelope: envelope.clone(),
            target: peer,
            body: RequestKind::Topology(
                u64::MAX,
                Message::ShuffleReply {
                    exchange: [u8::MAX; 16],
                    sample,
                    sent: sample,
                },
            ),
        }));
        let response = ControlResponse::Maintenance(Response {
            envelope,
            body: ResponseKind::ProbeVia(
                peer,
                Some(Attributed {
                    helper: peer,
                    basis: LogId::new(openraft::LeaderId::new(u64::MAX, u64::MAX), u64::MAX),
                    sequence: u64::MAX,
                    reason: Reason::ConnectionRefused,
                }),
            ),
        });
        assert!(serde_json::to_vec(&request).unwrap().len() <= 4096);
        assert!(serde_json::to_vec(&response).unwrap().len() <= 4096);
    }
}
