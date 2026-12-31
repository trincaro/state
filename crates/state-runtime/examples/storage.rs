// SPDX-License-Identifier: Apache-2.0
use trincaro_state_runtime::raft_authority::host::{Backend, Profile};

fn main() {
    assert_eq!(Profile::D1Only.fresh(None).unwrap(), Backend::Json);
    assert!(Profile::D1Only.fresh(Some(Backend::Redb)).is_err());
    let json = Profile::D2.fresh(Some(Backend::Json)).unwrap();
    assert_eq!(json, Backend::Json);
    let default = Profile::D2.fresh(None);
    #[cfg(feature = "authority-redb")]
    assert_eq!(default.unwrap(), Backend::Redb);
    #[cfg(not(feature = "authority-redb"))]
    assert!(default.is_err());
    println!("Fresh selection checked. Reopen requires the original backend.");
}
