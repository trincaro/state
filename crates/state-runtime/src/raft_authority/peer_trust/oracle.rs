//! Test fixture oracle. Identities and expected observations are independent
//! of the certificate parser, descriptor codec and production authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Result {
    FailedProof,
    UnknownIdentity,
    WrongTarget,
    Incompatible,
    RefuseDispatch,
    Dispatch,
}

#[derive(Clone, Copy)]
pub(super) struct Observation {
    pub verified_by_tls: bool,
    pub offered_identity: &'static str,
    pub intended: Option<u64>,
    pub group: u8,
    pub version: u8,
    pub receiver: u64,
    pub destination: u64,
    pub declared: u64,
}

pub(super) fn observe(input: Observation) -> Result {
    if !input.verified_by_tls {
        return Result::FailedProof;
    }
    let peer = match input.offered_identity {
        "alpha.000102030405060708090a0b0c0d0e0f.peer.test" => 1,
        "beta.000102030405060708090a0b0c0d0e0f.peer.test" => 2,
        "gamma.000102030405060708090a0b0c0d0e0f.peer.test" => 3,
        _ => return Result::UnknownIdentity,
    };
    if input.intended.is_some_and(|expected| expected != peer) {
        return Result::WrongTarget;
    }
    if (input.group, input.version) != (1, 1) {
        return Result::Incompatible;
    }
    if (input.destination, input.declared) != (input.receiver, peer) {
        return Result::RefuseDispatch;
    }
    Result::Dispatch
}
