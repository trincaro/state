use super::*;
use crate::peer_lifecycle::observation::{DIRECT, ROUND, Reason};
use d2_process::{ControlResponse, Indirect, Pending, Request};
use tokio::time::{Instant, sleep_until};

const PERIOD: Duration = Duration::from_secs(1);

pub(super) struct Task(Option<JoinHandle<()>>);

impl Task {
    pub(super) fn start(runtime: D2Runtime) -> Self {
        Self(Some(tokio::spawn(runtime.maintain())))
    }

    pub(super) async fn stop(mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

impl D2Runtime {
    fn with_context<T>(
        &self,
        action: impl FnOnce(&mut d2_process::Maintenance, &d2::Table, LogId<u64>) -> Option<T>,
    ) -> Option<T> {
        if self.endpoint.check_local_validity().is_err() {
            return None;
        }
        self.view(|table, basis| {
            let basis = basis?;
            let mut maintenance = self.maintenance.lock().expect("maintenance mutex");
            action(&mut maintenance, table, basis)
        })
        .flatten()
    }

    #[cfg(test)]
    pub(super) fn inspect_maintenance(&self) -> Option<d2_process::Snapshot> {
        self.with_context(|state, table, basis| state.inspect(&self.process, table, basis))
    }

    #[cfg(test)]
    pub(super) fn test_import_slot(
        &self,
        origin: u64,
        subject: u64,
    ) -> Option<d2_process::ImportSlot> {
        self.with_context(|state, table, basis| {
            state.test_import_slot(&self.process, table, basis, origin, subject)
        })
    }

    #[cfg(test)]
    pub(super) fn configure_maintenance(&self, slots: usize) {
        let local = self
            .store
            .state
            .lock()
            .expect("authority store mutex poisoned")
            .node_identity
            .as_ref()
            .expect("initialized identity")
            .raft_node_id;
        *self.maintenance.lock().expect("maintenance mutex") =
            d2_process::Maintenance::new(local, slots);
    }

    pub(super) async fn notify_shutdown(&self) {
        let notice = self.with_context(|state, table, basis| {
            let (target, _) = state.targets(&self.process, table, basis)?;
            self.process.shutdown_request(table, basis, target)
        });
        if let Some(notice) = notice {
            let _ = self.exchange(&notice, Instant::now() + DIRECT).await;
        }
    }

    async fn exchange(&self, pending: &Pending, until: Instant) -> Result<ControlResponse, Reason> {
        if Instant::now() >= until {
            return Err(Reason::LocalSchedule);
        }
        let route = {
            let Some(state) = self.store.view() else {
                return Err(Reason::Unknown);
            };
            state
                .peer_trust
                .as_ref()
                .and_then(|trust| trust.membership().remove(&pending.target))
                .ok_or(Reason::Unknown)?
                .addr
        };
        self.endpoint
            .d2_control(pending.target, &route, &pending.request, until)
            .await
    }

    pub(super) async fn respond_maintenance(
        &self,
        source: u64,
        request: Request,
        until: Instant,
    ) -> Option<ControlResponse> {
        let until = until.min(Instant::now() + ROUND);
        #[cfg(test)]
        if request.is_direct_probe()
            && matches!(self.probe_hold_source.load(Ordering::Acquire), held if held == source || held == u64::MAX)
        {
            // Gate the authenticated direct reply for this direction only.
            let delay = self.probe_delay_ms.load(Ordering::Acquire);
            if delay == 0 {
                sleep_until(until.min(Instant::now() + DIRECT)).await;
                return None;
            }
            sleep_until(until.min(Instant::now() + Duration::from_millis(delay))).await;
            if Instant::now() >= until {
                return None;
            }
        }
        #[cfg(test)]
        let held_sample = request.is_shuffle_sample() && self.sample_gate.is_held();
        #[cfg(test)]
        if held_sample {
            self.sample_gate.wait().await;
        }
        let received = self.with_context(|state, table, basis| {
            state.receive(&self.process, table, basis, source, &request, until)
        });
        #[cfg(test)]
        if held_sample && received.is_none() {
            self.stale_samples.fetch_add(1, Ordering::Release);
        }
        match received? {
            Ok(reply) => {
                #[cfg(test)]
                let reply = {
                    let mut reply = reply;
                    reply.edit_pull(&mut self.pull_fixture.lock().unwrap());
                    reply.test_stale_helper(&mut self.stale_helper_fixture.lock().unwrap());
                    reply
                };
                Some(reply)
            }
            Err(helper) => {
                let pending = self.with_context(|_, table, basis| {
                    self.process.helper_probe(table, basis, helper)
                });
                let result = if let Some(pending) = &pending {
                    // One direct exchange, with nonwaiting outbound admission.
                    let reason = self
                        .direct(pending, helper.reply_until.min(Instant::now() + DIRECT))
                        .await;
                    Some((pending, reason))
                } else {
                    None
                };
                let reply = self.with_context(|state, table, basis| {
                    state.helper_reply(&self.process, table, basis, &request, result, until)
                });
                #[cfg(test)]
                if request.is_helper_request() && reply.is_some() {
                    let delay = self.helper_response_delay_ms.load(Ordering::Acquire);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        eprintln!(
                            "d2c_late_helper pid={} response_ready=true",
                            std::process::id()
                        );
                    }
                }
                reply
            }
        }
    }

    async fn direct(&self, pending: &Pending, until: Instant) -> Reason {
        match self.exchange(pending, until).await {
            Err(reason) => reason,
            Ok(response) if Instant::now() < until => self
                .with_context(|state, table, basis| {
                    state
                        .finish(&self.process, table, basis, pending, Some(response))
                        .flatten()
                })
                .unwrap_or(Reason::Unknown),
            Ok(_) => Reason::LocalSchedule,
        }
    }

    pub(super) async fn probe_round(&self, scheduled: Instant) {
        let pair = self.with_context(|state, table, basis| {
            let (subject, helper) = state.targets(&self.process, table, basis)?;
            let direct = self.process.probe_request(table, basis, subject, None)?;
            let indirect = helper.and_then(|helper| {
                self.process
                    .probe_request(table, basis, helper, Some(subject))
            });
            Some((direct, indirect))
        });
        let Some((direct, indirect)) = pair else {
            return;
        };
        let started = Instant::now();
        let direct_reason = if started.duration_since(scheduled) > DIRECT {
            Reason::LocalSchedule
        } else {
            self.direct(&direct, started + DIRECT).await
        };
        let until = started + ROUND;
        let attempt_helper = matches!(
            direct_reason,
            Reason::ConnectionRefused | Reason::Route | Reason::Timeout | Reason::Tls
        );
        let requested = indirect.as_ref().filter(|_| attempt_helper);
        let response = if let Some(helper) = requested {
            self.exchange(helper, until)
                .await
                .ok()
                .filter(|_| Instant::now() < until)
        } else {
            None
        };
        let via = match (requested, response.as_ref()) {
            (Some(helper), Some(response)) => Indirect::Response(helper, response),
            (Some(_), None) => Indirect::Unavailable,
            (None, _) => Indirect::Unneeded,
        };
        self.with_context(|state, table, basis| {
            state.round(&self.process, table, basis, &direct, direct_reason, via)
        });
    }

    #[cfg(test)]
    pub(super) async fn test_hello(&self, target: u64) {
        let pending = self
            .with_context(|_, table, basis| self.process.test_hello_request(table, basis, target))
            .unwrap();
        let _ = self.exchange(&pending, Instant::now() + ROUND).await;
    }

    #[cfg(test)]
    pub(super) fn test_skip_topology_sequence(&self, target: u64) {
        self.with_context(|state, table, _| {
            state.test_skip_topology_sequence(&self.process, table, target)
        })
        .unwrap();
    }

    #[cfg(test)]
    pub(super) async fn test_held_publication(&self, target: u64, mode: u8) -> bool {
        let (direct, request) = self
            .with_context(|state, table, basis| {
                let direct = self.process.probe_request(table, basis, target, None)?;
                let request = match mode {
                    0 => self.process.probe_request(table, basis, target, None)?,
                    1 => {
                        let helper = state.test_other_peer(&self.process, table, target)?;
                        self.process
                            .probe_request(table, basis, helper, Some(target))?
                    }
                    2 => state.test_shuffle(&self.process, table, basis, target)?,
                    3 | 4 => state.pull_request(&self.process, table, basis, target)?,
                    _ => return None,
                };
                Some((direct, request))
            })
            .expect("applied old context");
        let until = Instant::now() + if mode == 1 { ROUND } else { DIRECT };
        let response = self
            .exchange(&request, until)
            .await
            .expect("timely authenticated response");
        assert!(Instant::now() < until);
        assert!(
            self.with_context(|_, table, _| Some(
                self.process
                    .test_reply_associated(table, &request, &response)
            ))
            .unwrap()
        );
        self.publication_gate.wait().await;
        let result = self.with_context(|state, table, basis| {
            if mode >= 2 {
                state
                    .finish(&self.process, table, basis, &request, Some(response))
                    .map(|_| ())
            } else {
                let (reason, indirect) = if mode == 0 {
                    (Reason::Direct, Indirect::Unneeded)
                } else {
                    (Reason::Timeout, Indirect::Response(&request, &response))
                };
                state.round(&self.process, table, basis, &direct, reason, indirect)
            }
        });
        result.is_none()
    }

    #[cfg(test)]
    pub(super) async fn test_topology(
        &self,
        target: u64,
        sequence: u64,
        message: crate::peer_lifecycle::topology::Message,
    ) -> bool {
        let pending = self.with_context(|_, table, basis| {
            self.process
                .test_topology_request(table, basis, target, sequence, message)
        });
        let Some(pending) = pending else { return false };
        self.exchange(&pending, Instant::now() + DIRECT)
            .await
            .is_ok()
    }

    async fn topology_maintenance(&self) {
        let mut sample = [0; 1];
        if rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut sample)
            .is_err()
        {
            return;
        }
        #[cfg(not(test))]
        let include_pull = true;
        #[cfg(test)]
        let include_pull = self.pull_enabled.load(Ordering::Acquire);
        self.maintenance_turn(usize::from(sample[0]), include_pull)
            .await;
    }

    #[cfg(test)]
    pub(super) async fn topology_turn(&self, choice: usize) {
        self.maintenance_turn(choice, false).await;
    }

    async fn maintenance_turn(&self, choice: usize, include_pull: bool) {
        let pending = self.with_context(|state, table, basis| {
            if include_pull {
                state.maintenance_request(&self.process, table, basis, choice)
            } else {
                state.topology_request(&self.process, table, basis, choice)
            }
        });
        if let Some(pending) = pending {
            self.finish_maintenance_exchange(pending).await;
        }
    }

    #[cfg(test)]
    pub(super) async fn test_pull(&self, target: u64) -> bool {
        let pending = self.with_context(|state, table, basis| {
            state.pull_request(&self.process, table, basis, target)
        });
        if let Some(pending) = pending {
            self.finish_maintenance_exchange(pending).await
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(super) async fn test_pull_wrong_scope(&self, target: u64, wrong_group: bool) -> bool {
        let mut pending = self
            .with_context(|state, table, basis| {
                state.pull_request(&self.process, table, basis, target)
            })
            .expect("applicable authenticated origin");
        pending.request.test_wrong_scope(wrong_group);
        matches!(
            self.exchange(&pending, Instant::now() + DIRECT).await,
            Err(Reason::Unknown)
        )
    }

    async fn finish_maintenance_exchange(&self, pending: Pending) -> bool {
        let until = Instant::now() + DIRECT;
        let response = self
            .exchange(&pending, until)
            .await
            .ok()
            .filter(|_| Instant::now() < until);
        let received = response.is_some();
        let finished = self
            .with_context(|state, table, basis| {
                state.finish(&self.process, table, basis, &pending, response)
            })
            .is_some();
        received && finished
    }

    async fn maintain(self) {
        let mut jitter = [0; 1];
        let random = rustls::crypto::ring::default_provider().secure_random;
        let _ = random.fill(&mut jitter);
        let mut next = Instant::now() + PERIOD + Duration::from_millis(u64::from(jitter[0]));
        loop {
            sleep_until(next).await;
            let scheduled = next;
            next = Instant::now() + PERIOD;
            #[cfg(test)]
            if self.maintenance_paused.load(Ordering::Acquire) {
                continue;
            }
            #[cfg(test)]
            let scheduled = {
                let late = self.periodic_late_ms.load(Ordering::Acquire);
                if std::env::var_os("TRINCARO_TEST_D2C_PERIODIC").is_some() {
                    eprintln!(
                        "d2c_periodic_enter pid={} lateness_us={} injected_ms={late}",
                        std::process::id(),
                        scheduled.elapsed().as_micros()
                    );
                }
                scheduled - Duration::from_millis(late)
            };
            self.probe_round(scheduled).await;
            self.topology_maintenance().await;
            #[cfg(test)]
            if std::env::var_os("TRINCARO_TEST_D2C_PERIODIC").is_some() {
                eprintln!(
                    "d2c_periodic_exit pid={} elapsed_us={} view={:?}",
                    std::process::id(),
                    scheduled.elapsed().as_micros(),
                    self.inspect_maintenance()
                );
            }
        }
    }
}
