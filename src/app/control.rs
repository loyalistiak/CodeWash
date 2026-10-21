//! Owner-only local control. Clients never open a writable run journal.
#![cfg(target_os = "linux")]
use crate::{
    bridge::frame,
    domain::{
        cli::CliMessage,
        event::Checkpoint,
        identity::{Digest, IdentityError, OperationId, RecordRef, RunId, WireVersion},
        lifecycle::Stage,
        records::ReviewDecision,
        validation::invalid,
    },
    evidence::{blobs, journal::random_bytes},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub run_id: RunId,
    pub stage: Stage,
    pub policy_ref: RecordRef,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub checkpoint: Option<Checkpoint>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub artifact_hash: Option<Digest>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub plan_ref: Option<RecordRef>,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub review_ref: Option<RecordRef>,
    pub summary: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
pub enum Action {
    Show {},
    AuthorizeRun {},
    ApproveChange {},
    Review { decision: ReviewDecision },
    Export { destination: String },
    Cancel {},
    Revoke { grant: RecordRef },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: WireVersion,
    pub run_id: RunId,
    pub operation_id: OperationId,
    pub token: String,
    #[serde(deserialize_with = "crate::domain::validation::nullable")]
    pub expected: Option<View>,
    pub command: Action,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub schema_version: WireVersion,
    pub accepted: bool,
    pub view: View,
    pub message: CliMessage,
}
pub struct Pending {
    stream: UnixStream,
    pub request: Request,
}
impl Pending {
    pub fn reply(mut self, response: &Response) -> Result<(), IdentityError> {
        frame::write(response, &mut self.stream)?;
        self.stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| invalid("control response closed"))
    }
}
pub struct Server {
    listener: UnixListener,
    root: PathBuf,
    token: String,
    uid: rustix::process::Uid,
    cache: BTreeMap<OperationId, (Digest, Response)>,
    pending_revocations: Vec<Pending>,
}
fn owned(root: &Path) -> Result<(), IdentityError> {
    blobs::private_directory(root)?;
    if fs::symlink_metadata(root)
        .map_err(|_| IdentityError::MissingBlob)?
        .uid()
        != rustix::process::geteuid().as_raw()
    {
        return Err(invalid("local control state has another owner"));
    }
    Ok(())
}
fn token(root: &Path) -> Result<String, IdentityError> {
    let path = root.join("session.token");
    blobs::private_file(&path)?;
    let t = fs::read_to_string(path).map_err(|_| IdentityError::MissingBlob)?;
    if t.len() != 64
        || !t
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("invalid local session token"));
    }
    Ok(t)
}
fn peer(stream: &UnixStream, uid: rustix::process::Uid) -> Result<(), IdentityError> {
    let cred = rustix::net::sockopt::socket_peercred(stream)
        .map_err(|_| invalid("local peer credentials unavailable"))?;
    if cred.uid != uid {
        return Err(invalid("local control peer owner differs"));
    }
    Ok(())
}
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |n, (a, b)| n | (a ^ b)) == 0
}
impl Server {
    pub fn bind(root: &Path) -> Result<Self, IdentityError> {
        owned(root)?;
        let socket = root.join("control.sock");
        let directory =
            fs::File::open(root).map_err(|_| invalid("control directory unavailable"))?;
        let short = PathBuf::from(format!(
            "/proc/self/fd/{}/control.sock",
            directory.as_raw_fd()
        ));
        let listener = UnixListener::bind(&short)
            .map_err(|_| invalid("local control endpoint unavailable"))?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .map_err(|_| invalid("control permissions failed"))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| invalid("control nonblocking mode unavailable"))?;
        let bytes = [random_bytes()?.as_slice(), random_bytes()?.as_slice()].concat();
        let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut file = blobs::create_private(&root.join("session.token"))?;
        file.write_all(token.as_bytes())
            .map_err(|_| invalid("session token write failed"))?;
        file.sync_all()
            .map_err(|_| invalid("session token sync failed"))?;
        blobs::sync_directory(root)?;
        Ok(Self {
            listener,
            root: root.into(),
            token,
            uid: rustix::process::geteuid(),
            cache: BTreeMap::new(),
            pending_revocations: vec![],
        })
    }
    pub fn poll(&self) -> Result<Option<Pending>, IdentityError> {
        let (mut stream, _) = match self.listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
            Err(_) => return Err(invalid("control accept failed")),
        };
        peer(&stream, self.uid)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| invalid("control timeout unavailable"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| invalid("control timeout unavailable"))?;
        let request: Request = frame::read(&mut stream)?;
        if !same(&request.token, &self.token) {
            return Err(invalid("control session token rejected"));
        }
        Ok(Some(Pending { stream, request }))
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn hold_revocation(&mut self, p: Pending) {
        self.pending_revocations.push(p);
    }
    pub fn previous(&self, r: &Request) -> Result<Option<Response>, IdentityError> {
        if let Some((hash, response)) = self.cache.get(&r.operation_id) {
            if *hash != Digest::of_bytes(&serde_json::to_vec(r)?) {
                return Err(invalid("operation ID was reused with different input"));
            }
            return Ok(Some(response.clone()));
        }
        if self.cache.len() >= 128 && !matches!(r.command, Action::Show {}) {
            return Err(invalid("control operation budget exhausted"));
        }
        Ok(None)
    }
    pub fn remember(&mut self, r: &Request, response: &Response) -> Result<(), IdentityError> {
        if !matches!(r.command, Action::Show {}) {
            self.cache.insert(
                r.operation_id,
                (Digest::of_bytes(&serde_json::to_vec(r)?), response.clone()),
            );
        }
        Ok(())
    }
    pub fn check(r: &Request, current: &View) -> Result<(), IdentityError> {
        if r.run_id != current.run_id
            || (!matches!(r.command, Action::Show {} | Action::Cancel {})
                && r.expected.as_ref() != Some(current))
        {
            return Err(invalid(
                "CW_STALE_VIEW: refresh current run, evidence and authority",
            ));
        }
        Ok(())
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        // Processing owners drop their journal before this server. Revocation
        // first requests a stop; the sole writer then records it after shutdown.
        for pending in std::mem::take(&mut self.pending_revocations) {
            let expected = pending.request.expected.clone();
            let result = (|| {
                use crate::{
                    domain::records::{RecordEnvelope, RevocationPayload, StoredRecord},
                    evidence::{journal::RecordObject, sqlite::SqliteJournal},
                    ports::store::MutationJournal,
                };
                let Action::Revoke { grant } = pending.request.command else {
                    return Err(invalid("pending operation is not a revocation"));
                };
                let mut store = SqliteJournal::open(&self.root, None)?;
                let h = store.history()?;
                let actor = h
                    .records
                    .values()
                    .find_map(|r| {
                        if let RecordObject::Run(r) = r {
                            Some(r.record().payload().requested_by.clone())
                        } else {
                            None
                        }
                    })
                    .ok_or(invalid("run owner missing"))?;
                let revocation = StoredRecord::new(RecordEnvelope::new(
                    crate::domain::identity::RecordId::from_random_bytes(random_bytes()?),
                    h.run_id,
                    crate::evidence::journal::now()?,
                    None,
                    RevocationPayload {
                        authorization_ref: grant,
                        actor,
                        reason_code: crate::domain::error::BuiltinReason::AuthRevoked.into(),
                    },
                )?)?;
                store.append_revocation(&revocation)?;
                let state = store.view()?;
                let mut view = expected.clone().ok_or(invalid("revocation view missing"))?;
                view.stage = state.writer.stage;
                view.checkpoint = Some(state.journal);
                view.artifact_hash = Some(state.writer.active_artifact);
                let mut m = CliMessage::utility(
                    crate::domain::cli::MessageKind::Result,
                    None,
                    "Revocation recorded after the controlled stop; inspect the retained run outcome.",
                );
                m.run_id = Some(h.run_id);
                m.stage = Some(state.writer.stage);
                m.outcome = state.outcome;
                m.artifact_hash = Some(state.writer.active_artifact);
                m.record_refs = vec![revocation.reference()];
                Ok::<_, IdentityError>(Response {
                    schema_version: WireVersion::V0_1_0,
                    accepted: true,
                    view,
                    message: m,
                })
            })();
            if let Ok(response) = result {
                let _ = pending.reply(&response);
            } else if let Some(view) = expected {
                let m = CliMessage::utility(
                    crate::domain::cli::MessageKind::Error,
                    Some("CW_EFFECT_UNCERTAIN"),
                    "Revocation could not be confirmed; the processing owner stopped. Inspect retained evidence.",
                );
                let _ = pending.reply(&Response {
                    schema_version: WireVersion::V0_1_0,
                    accepted: false,
                    view,
                    message: m,
                });
            }
        }
        let _ = fs::remove_file(self.root.join("control.sock"));
        let _ = fs::remove_file(self.root.join("session.token"));
    }
}

pub fn client(
    root: &Path,
    run_id: RunId,
    expected: Option<View>,
    command: Action,
) -> Result<Response, IdentityError> {
    owned(root)?;
    let directory = fs::File::open(root).map_err(|_| invalid("control directory unavailable"))?;
    let mut stream = UnixStream::connect(format!(
        "/proc/self/fd/{}/control.sock",
        directory.as_raw_fd()
    ))
    .map_err(|_| invalid("no live owner; view the run or recover without resuming"))?;
    peer(&stream, rustix::process::geteuid())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| invalid("control timeout unavailable"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| invalid("control timeout unavailable"))?;
    let request = Request {
        schema_version: WireVersion::V0_1_0,
        run_id,
        operation_id: OperationId::from_random_bytes(random_bytes()?),
        token: token(root)?,
        expected,
        command,
    };
    frame::write(&request, &mut stream)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| invalid("control request closed"))?;
    let response: Response = frame::read(&mut stream)?;
    response.message.validate()?;
    Ok(response)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn view() -> View {
        View {
            run_id: RunId::from_random_bytes([1; 16]),
            stage: Stage::Preparing,
            policy_ref: RecordRef {
                record_id: crate::domain::identity::RecordId::from_random_bytes([2; 16]),
                record_hash: Digest::of_bytes(b"policy"),
            },
            checkpoint: None,
            artifact_hash: None,
            plan_ref: None,
            review_ref: None,
            summary: "Exact current authority view".into(),
        }
    }
    #[test]
    fn effects_require_the_current_view_and_run_even_with_a_valid_local_session() {
        let v = view();
        let mut r = Request {
            schema_version: WireVersion::V0_1_0,
            run_id: v.run_id,
            operation_id: OperationId::from_random_bytes([3; 16]),
            token: "00".repeat(32),
            expected: Some(v.clone()),
            command: Action::AuthorizeRun {},
        };
        Server::check(&r, &v).unwrap();
        r.expected.as_mut().unwrap().policy_ref.record_hash = Digest::of_bytes(b"other-policy");
        assert!(Server::check(&r, &v).is_err());
        r.expected = None;
        assert!(Server::check(&r, &v).is_err());
        r.command = Action::Show {};
        Server::check(&r, &v).unwrap();
        r.run_id = RunId::from_random_bytes([4; 16]);
        assert!(Server::check(&r, &v).is_err());
    }
    #[test]
    #[ignore = "Requires local Unix socket syscalls; exercised separately in CI"]
    fn ci_local_control_roundtrip_and_operation_replay_are_bound_to_exact_input() {
        let d = crate::workspace::capture::tests::Temp::new();
        let mut server = Server::bind(&d.state).unwrap();
        let v = view();
        std::thread::scope(|scope| {
            let path = d.state.clone();
            let run = v.run_id;
            let handle = scope.spawn(move || client(&path, run, None, Action::Show {}).unwrap());
            let started = std::time::Instant::now();
            let pending = loop {
                if let Some(p) = server.poll().unwrap() {
                    break p;
                }
                assert!(started.elapsed() < Duration::from_secs(3));
                std::thread::yield_now();
            };
            Server::check(&pending.request, &v).unwrap();
            let response = Response {
                schema_version: WireVersion::V0_1_0,
                accepted: true,
                view: v.clone(),
                message: CliMessage::utility(
                    crate::domain::cli::MessageKind::Result,
                    None,
                    "Current view verified",
                ),
            };
            pending.reply(&response).unwrap();
            assert_eq!(handle.join().unwrap().view, v);
        });
        let request = Request {
            schema_version: WireVersion::V0_1_0,
            run_id: v.run_id,
            operation_id: OperationId::from_random_bytes([3; 16]),
            token: token(&d.state).unwrap(),
            expected: Some(v.clone()),
            command: Action::AuthorizeRun {},
        };
        let response = Response {
            schema_version: WireVersion::V0_1_0,
            accepted: true,
            view: v.clone(),
            message: CliMessage::utility(
                crate::domain::cli::MessageKind::Result,
                None,
                "Decision admitted",
            ),
        };
        assert!(server.previous(&request).unwrap().is_none());
        server.remember(&request, &response).unwrap();
        assert!(server.previous(&request).unwrap().unwrap().accepted);
        let mut different = request;
        different.command = Action::ApproveChange {};
        assert!(server.previous(&different).is_err());
        assert_eq!(
            fs::symlink_metadata(d.state.join("control.sock"))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        drop(server);
        assert!(!d.state.join("control.sock").exists());
        assert!(!d.state.join("session.token").exists());
    }
    #[test]
    #[ignore = "Requires local Unix socket syscalls; exercised separately in CI"]
    fn ci_local_control_socket_requires_private_state_and_current_token() {
        let d = crate::workspace::capture::tests::Temp::new();
        let server = Server::bind(&d.state).unwrap();
        assert_eq!(token(&d.state).unwrap().len(), 64);
        let directory = fs::File::open(&d.state).unwrap();
        let mut s = UnixStream::connect(format!(
            "/proc/self/fd/{}/control.sock",
            directory.as_raw_fd()
        ))
        .unwrap();
        s.write_all(b"\0\0\0\x02{}").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(server.poll().is_err());
        assert!(!same("secret", "secrex"));
        assert!(same("same", "same"));
    }
}
