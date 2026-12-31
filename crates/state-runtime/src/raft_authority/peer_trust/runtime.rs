use super::*;

#[derive(Clone)]
pub(in crate::raft_authority) struct NetworkFactory {
    #[cfg(test)]
    pub(in crate::raft_authority) local: u64,
    pub(in crate::raft_authority) secure: Option<Arc<tls::Endpoint>>,
    pub(in crate::raft_authority) compatibility: Option<[u8; 32]>,
}

pub(in crate::raft_authority) struct Network {
    legacy: TcpNetwork,
    secure: Option<Arc<tls::Endpoint>>,
    target: u64,
    #[cfg(test)]
    local: u64,
}

impl RaftNetworkFactory<AuthorityRaftTypes> for NetworkFactory {
    type Network = Network;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> Network {
        Network {
            legacy: TcpNetwork {
                target: node.addr.clone(),
                decision_identity: self.compatibility,
            },
            secure: self.secure.clone(),
            target,
            #[cfg(test)]
            local: self.local,
        }
    }
}

impl Network {
    async fn call(&self, rpc: WireRequest, option: RPCOption) -> Result<WireResponse, CallError> {
        let start = tokio::time::Instant::now();
        let kind = rpc_kind(&rpc);
        let budget = option.hard_ttl();
        #[cfg(test)]
        let kind = if kind == "heartbeat" && read_barrier_trace::heartbeat_span().is_some() {
            "read_heartbeat"
        } else {
            kind
        };
        #[cfg(test)]
        let mut attempt = accounting::Attempt::begin(
            self.local,
            self.target,
            self.secure.is_some(),
            kind,
            &rpc,
            budget,
        );
        #[cfg(test)]
        let timing = &mut attempt.timing;
        #[cfg(not(test))]
        let timing = &mut tls::RpcTiming::default();

        if let WireRequest::Append(append) = &rpc
            && let Some(hint) = large_binding_batch_hint(append)
        {
            #[cfg(test)]
            attempt.finish("batch_hint");
            return Err(CallError::Batch(Box::new(hint)));
        }
        if matches!(&rpc, WireRequest::Snapshot(chunk) if chunk.data.len() > D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize)
        {
            #[cfg(test)]
            attempt.finish("protocol_rejected");
            return Err(CallError::Unreachable(Unreachable::new(
                &std::io::Error::other("snapshot chunk exceeds transport limit"),
            )));
        }

        let result = if let Some(endpoint) = &self.secure {
            endpoint
                .sample(
                    self.target,
                    &self.legacy.target,
                    Request {
                        version: VERSION,
                        digest: endpoint.digest(),
                        destination: self.target,
                        rpc,
                    },
                    start + budget,
                    timing,
                )
                .await
                .map(|response| response.rpc)
        } else {
            self.legacy
                .send_measured(rpc, timing)
                .await
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::TimedOut {
                        Admission::Deadline
                    } else {
                        Admission::Transport
                    }
                })
        };
        let result = result.and_then(|response| {
            let expected = match kind {
                "vote" => matches!(response, WireResponse::Vote(_)),
                "snapshot" => matches!(response, WireResponse::Snapshot(_)),
                _ => matches!(response, WireResponse::Append(_)),
            };
            expected.then_some(response).ok_or(Admission::Response)
        });
        tracing::debug!(target: "trincaro::peer", kind, peer = self.target,
            budget_us = budget.as_micros(), total_us = start.elapsed().as_micros(),
            connect_us = timing.connect.as_micros(), handshake_us = timing.handshake.as_micros(),
            authorize_us = timing.authorize.as_micros(),
            request_encode_us = timing.send.codec.as_micros(),
            request_write_us = timing.send.io.as_micros(),
            response_read_us = timing.receive.io.as_micros(),
            response_decode_us = timing.receive.codec.as_micros(),
            rejection = ?result.as_ref().err(), "outbound Raft RPC");
        #[cfg(test)]
        read_barrier_trace::event(
            "secure_outbound",
            format_args!(
                "kind={kind} peer={} budget_us={} total_us={} connect_us={} handshake_us={} authorize_us={} request_encode_us={} request_write_us={} response_read_us={} response_decode_us={} rejection={:?}",
                self.target,
                budget.as_micros(),
                start.elapsed().as_micros(),
                timing.connect.as_micros(),
                timing.handshake.as_micros(),
                timing.authorize.as_micros(),
                timing.send.codec.as_micros(),
                timing.send.io.as_micros(),
                timing.receive.io.as_micros(),
                timing.receive.codec.as_micros(),
                result.as_ref().err(),
            ),
        );
        #[cfg(test)]
        attempt.finish(
            result
                .as_ref()
                .err()
                .map_or("validated_response", accounting::rejection),
        );
        result.map_err(|error| {
            CallError::Unreachable(Unreachable::new(&std::io::Error::other(format!(
                "Raft transport: {error:?}"
            ))))
        })
    }
}

impl RaftNetwork<AuthorityRaftTypes> for Network {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<AuthorityRaftTypes>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        // Preserve the plain adapter's normal path outside an opted-in campaign.
        if self.secure.is_none() && !account_legacy() {
            return self.legacy.append_entries(rpc, option).await;
        }
        let WireResponse::Append(response) = self
            .call(WireRequest::Append(rpc), option)
            .await
            .map_err(CallError::into_rpc)?
        else {
            unreachable!("secure response kind was verified")
        };
        Ok(response)
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        // Preserve the plain adapter's normal path outside an opted-in campaign.
        if self.secure.is_none() && !account_legacy() {
            return self.legacy.vote(rpc, option).await;
        }
        let WireResponse::Vote(response) = self
            .call(WireRequest::Vote(rpc), option)
            .await
            .map_err(CallError::into_rpc)?
        else {
            unreachable!("secure response kind was verified")
        };
        Ok(response)
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<AuthorityRaftTypes>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, BasicNode, RaftError<u64, openraft::error::InstallSnapshotError>>,
    > {
        // Preserve the plain adapter's normal path outside an opted-in campaign.
        if self.secure.is_none() && !account_legacy() {
            return self.legacy.install_snapshot(rpc, option).await;
        }
        let WireResponse::Snapshot(response) = self
            .call(WireRequest::Snapshot(rpc), option)
            .await
            .map_err(CallError::into_rpc)?
        else {
            unreachable!("secure response kind was verified")
        };
        Ok(response)
    }
}

fn account_legacy() -> bool {
    #[cfg(test)]
    return read_barrier_trace::enabled();
    #[cfg(not(test))]
    false
}

enum CallError {
    Batch(Box<openraft::error::PayloadTooLarge>),
    Unreachable(Unreachable),
}

impl CallError {
    #[allow(clippy::result_large_err)] // OpenRaft fixes the trait error type.
    fn into_rpc<E: std::error::Error>(self) -> RPCError<u64, BasicNode, RaftError<u64, E>> {
        match self {
            Self::Batch(hint) => (*hint).into(),
            Self::Unreachable(error) => RPCError::Unreachable(error),
        }
    }
}

fn rpc_kind(rpc: &WireRequest) -> &'static str {
    match rpc {
        WireRequest::Vote(_) => "vote",
        WireRequest::Append(a) if a.entries.is_empty() => "heartbeat",
        WireRequest::Append(_) => "append",
        WireRequest::Snapshot(_) => "snapshot",
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(in crate::raft_authority) struct RejectionWitness(Arc<[AtomicU64; 12]>);

#[cfg(test)]
impl RejectionWitness {
    pub(super) fn count(&self, stage: Admission) -> u64 {
        self.0[stage as usize].load(Ordering::Acquire)
    }

    fn observe(&self, stage: Admission) {
        self.0[stage as usize].fetch_add(1, Ordering::Release);
    }
}

#[cfg(test)]
pub(in crate::raft_authority) struct ListenerWitnesses {
    pub(in crate::raft_authority) rejections: RejectionWitness,
    pub(in crate::raft_authority) append_response_gate: PeerHeartbeatGate,
    pub(in crate::raft_authority) isolated_source: Arc<AtomicU64>,
    pub(in crate::raft_authority) control_before_dispatch: PeerHeartbeatGate,
    pub(in crate::raft_authority) snapshot_before_dispatch: PeerHeartbeatGate,
    pub(in crate::raft_authority) control_bad_challenge: Arc<std::sync::atomic::AtomicBool>,
    pub(in crate::raft_authority) control_dispatches: Arc<AtomicU64>,
}

pub(in crate::raft_authority) async fn listen(
    listener: TcpListener,
    mut shutdown: oneshot::Receiver<()>,
    endpoint: Arc<tls::Endpoint>,
    raft: AuthorityRaft,
    machine: PersistedAuthorityMachine,
    control: Option<super::super::D2Runtime>,
    #[cfg(test)] witnesses: ListenerWitnesses,
) {
    let machine = Arc::new(machine);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let Ok((mut socket, _)) = accepted else { break };
                let Ok(permit) = endpoint.handshake_permit() else {
                    tracing::debug!(target: "trincaro::peer", "inbound handshake quota exhausted");
                    continue;
                };
                let outer = tokio::time::Instant::now() + D1D1_PEER_HANDLER_TIMEOUT;
                let (endpoint, raft, machine) = (endpoint.clone(), raft.clone(), machine.clone());
                let control = control.clone();
                #[cfg(test)]
                let rejections = witnesses.rejections.clone();
                #[cfg(test)]
                let append_response_gate = witnesses.append_response_gate.clone();
                #[cfg(test)]
                let isolated_source = witnesses.isolated_source.clone();
                #[cfg(test)]
                let control_before_dispatch = witnesses.control_before_dispatch.clone();
                #[cfg(test)]
                let snapshot_before_dispatch = witnesses.snapshot_before_dispatch.clone();
                #[cfg(test)]
                let control_bad_challenge = witnesses.control_bad_challenge.clone();
                #[cfg(test)]
                let control_dispatches = witnesses.control_dispatches.clone();
                tasks.spawn(async move {
                    let mut timing = tls::RpcTiming::default();
                    let result = async {
                    if endpoint.classify(&mut socket, outer).await? == tls::Traffic::Control {
                        let runtime = control.as_ref().ok_or(Admission::Compatibility)?;
                        return endpoint.serve_control(socket, permit, outer, async |source, request, limit| {
                            #[cfg(test)]
                            control_before_dispatch.wait().await;
                            endpoint.check_deadline(limit)?;
                            #[cfg(test)]
                            control_dispatches.fetch_add(1, Ordering::Release);
                            let reply = match request {
                                crate::peer_lifecycle::runtime::ControlRequest::Hello(hello) => {
                                    runtime.respond(source, hello)
                                        .map(crate::peer_lifecycle::runtime::ControlResponse::Hello)
                                }
                                crate::peer_lifecycle::runtime::ControlRequest::Maintenance(request) => {
                                    runtime.respond_maintenance(source, *request, tls::Endpoint::control_deadline(limit)).await
                                }
                            }.ok_or(Admission::Sender)?;
                            #[cfg(test)]
                            let reply = {
                                let mut reply = reply;
                                if control_bad_challenge.swap(false, Ordering::AcqRel) {
                                    reply.change_challenge();
                                }
                                reply
                            };
                            Ok(reply)
                        }).await;
                    }
                    endpoint.serve_checked(socket, permit, outer, async |req, limit| {
                        #[cfg(test)]
                        {
                            // The envelope has already bound the RPC vote to the TLS peer.
                            let source = match &req.rpc {
                                WireRequest::Vote(rpc) => rpc.vote.leader_id.node_id,
                                WireRequest::Append(rpc) => rpc.vote.leader_id.node_id,
                                WireRequest::Snapshot(rpc) => rpc.vote.leader_id.node_id,
                            };
                            let isolated = isolated_source.load(Ordering::Acquire);
                            if isolated == u64::MAX || isolated == source {
                                return Err(Admission::Transport);
                            }
                        }
                        let validation = tokio::time::Instant::now();
                        let kind = rpc_kind(&req.rpc);
                        match &req.rpc {
                            WireRequest::Append(append) if append.entries.len() > lifecycle::MAX_BATCH
                                || !append.entries.iter().all(|e| lifecycle::valid_entry(&machine, e)) => return Err(Admission::Encoding),
                            WireRequest::Snapshot(chunk) if
                                chunk.data.len() > D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize
                                || chunk.meta.snapshot_id.len() > 128
                                || chunk.meta.last_log_id.is_none()
                                || !machine.peer_trust.as_ref().expect("secure mode").accepts_membership(chunk.meta.last_membership.membership())
                                || chunk.offset.checked_add(chunk.data.len() as u64).is_none_or(|end| end > D1D1_MAX_SNAPSHOT_BYTES as u64) => return Err(Admission::Encoding),
                            _ => {}
                        }
                        #[cfg(test)]
                        if kind == "snapshot" {
                            snapshot_before_dispatch.wait().await;
                        }
                        endpoint.check_deadline(limit)?;
                        let dispatched = tokio::time::Instant::now();
                        let rpc = match req.rpc {
                            WireRequest::Vote(vote) => raft.vote(vote).await.ok().map(WireResponse::Vote),
                            WireRequest::Append(append) => raft.append_entries(append).await.ok().map(WireResponse::Append),
                            WireRequest::Snapshot(chunk) => raft.install_snapshot(chunk).await.ok().map(WireResponse::Snapshot),
                        };
                        #[cfg(test)]
                        if kind == "append" && rpc.is_some() {
                            append_response_gate.wait().await;
                        }
                        tracing::debug!(target: "trincaro::peer", kind, validation_us = (dispatched - validation).as_micros(),
                            actor_us = dispatched.elapsed().as_micros(), responded = rpc.is_some(), "authenticated Raft dispatch");
                        #[cfg(test)]
                        read_barrier_trace::event("secure_dispatch", format_args!("kind={kind} validation_us={} actor_us={} responded={}", (dispatched - validation).as_micros(), dispatched.elapsed().as_micros(), rpc.is_some()));
                        Ok(Response { version: req.version, digest: req.digest, rpc: rpc.ok_or(Admission::Transport)? })
                    }, &mut timing).await
                    }.await;
                    if let Err(stage) = result {
                        #[cfg(test)]
                        rejections.observe(stage);
                        #[cfg(test)]
                        read_barrier_trace::event("secure_inbound_rejection", format_args!("stage={stage:?}"));
                        tracing::debug!(target: "trincaro::peer", ?stage, "inbound Raft rejection");
                    }
                });
            }
        }
    }
    tasks.shutdown().await;
}
