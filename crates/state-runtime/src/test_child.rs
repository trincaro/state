use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::Duration;

use serde::{Serialize, de::DeserializeOwned};

const READY_PATH: &str = "TRINCARO_TEST_CHILD_READY_PATH";

/// Owns the fixture process even if a test panics before its shutdown step.
pub(crate) struct TestChild {
    process: Child,
    readiness: PathBuf,
}

impl TestChild {
    pub(crate) fn spawn(command: &mut Command, readiness: PathBuf) -> Self {
        assert!(!readiness.exists(), "stale child readiness {readiness:?}");
        let process = command
            .env(READY_PATH, &readiness)
            .spawn()
            .expect("spawn fixture child");
        Self { process, readiness }
    }

    pub(crate) fn id(&self) -> u32 {
        self.process.id()
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.process.try_wait()
    }

    pub(crate) async fn exit(&mut self) -> ExitStatus {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = self.try_wait().expect("check fixture child exit") {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("fixture child {} did not exit", self.id()))
    }

    pub(crate) async fn ready<T: DeserializeOwned>(&mut self) -> T {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match std::fs::read(&self.readiness) {
                    Ok(bytes) => {
                        return serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                            panic!(
                                "child {} invalid readiness {:?}: {error}",
                                self.id(),
                                self.readiness
                            )
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => panic!(
                        "child {} readiness {:?}: {error}",
                        self.id(),
                        self.readiness
                    ),
                }
                if let Some(status) = self.try_wait().expect("check fixture child status") {
                    panic!("child {} exited before readiness: {status}", self.id());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            let status = self.try_wait();
            panic!(
                "child {} readiness timed out at {:?}, exit={:?}",
                self.id(),
                self.readiness,
                status
            )
        })
    }
}

impl Drop for TestChild {
    fn drop(&mut self) {
        if !matches!(self.process.try_wait(), Ok(Some(_))) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
        let _ = std::fs::remove_file(&self.readiness);
        let _ = std::fs::remove_file(pending_path(&self.readiness));
    }
}

fn pending_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".pending");
    PathBuf::from(name)
}

pub(crate) fn publish_ready(value: &impl Serialize) {
    let path = PathBuf::from(std::env::var_os(READY_PATH).expect("fixture readiness path"));
    let pending = pending_path(&path);
    std::fs::write(
        &pending,
        serde_json::to_vec(value).expect("encode fixture readiness"),
    )
    .expect("write fixture readiness");
    std::fs::rename(pending, path).expect("publish fixture readiness");
}
