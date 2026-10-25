//! Owner-only local control. Clients never open a writable run journal.
#![cfg(target_os = "linux")]
use crate::{
    bridge::frame,
    domain::{
        cli::CliMessage,
        event::Checkpoint,
        identity::{
            Digest, IdentityError, OperationId, ProposalId, RecordRef, RunId, WireVersion,
        },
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
    Clarify { preserve: Vec<ProposalId> },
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
    active_operation: Option<Request>,
    pending_cancels: Vec<(Pending, View)>,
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
            active_operation: None,
            pending_cancels: vec![],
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
    pub fn hold_cancel(&mut self, p: Pending, view: View) {
        self.pending_cancels.push((p, view));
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
        if self.cache.len() >= 128
            && !matches!(
                r.command,
                Action::Show {} | Action::Cancel {} | Action::Revoke { .. }
            )
        {
            return Err(invalid("control operation budget exhausted"));
        }
        Ok(None)
    }
    pub fn remember(&mut self, r: &Request, response: &Response) -> Result<(), IdentityError> {
        if self.cache.len() >= 128
            && !self.cache.contains_key(&r.operation_id)
            && !matches!(
                r.command,
                Action::Show {} | Action::Cancel {} | Action::Revoke { .. }
            )
        {
            return Err(invalid("control operation budget exhausted"));
        }
        if r.run_id != response.view.run_id {
            return Err(invalid("operation response run differs"));
        }
        if !matches!(r.command, Action::Show {}) {
            let hash = Digest::of_bytes(&serde_json::to_vec(r)?);
            if let Some((old, _)) = self.cache.get(&r.operation_id)
                && *old != hash
            {
                return Err(invalid("operation ID was reused with different input"));
            }
            save_result(&self.root, r.operation_id, hash, response)?;
            self.cache.insert(r.operation_id, (hash, response.clone()));
        }
        Ok(())
    }
    pub fn admit(&mut self, r: &Request, response: &Response) -> Result<(), IdentityError> {
        if self.active_operation.is_some() {
            return Err(invalid("another control decision is pending"));
        }
        self.remember(r, response)?;
        self.active_operation = Some(r.clone());
        Ok(())
    }
    /// Only the processing owner calls this after the corresponding journal
    /// commit. Socket acknowledgement and successful effect completion differ.
    pub fn complete(&mut self, response: &Response) -> Result<(), IdentityError> {
        if response.message.code.as_deref() == Some("CW_OPERATION_PENDING") {
            return Err(invalid("completion cannot remain pending"));
        }
        if let Some(request) = self.active_operation.clone() {
            self.remember(&request, response)?;
            self.active_operation = None;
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
fn save_result(
    root: &Path,
    operation: OperationId,
    request_hash: Digest,
    response: &Response,
) -> Result<(), IdentityError> {
    #[derive(Serialize)]
    struct Saved<'a> {
        request_hash: Digest,
        response: &'a Response,
    }
    let pending = response.message.code.as_deref() == Some("CW_OPERATION_PENDING");
    let path = root.join(format!(
        "control-{}.{}.json",
        operation,
        if pending { "pending" } else { "result" }
    ));
    let bytes = serde_json::to_vec(&Saved {
        request_hash,
        response,
    })?;
    if path.exists() {
        blobs::private_file(&path)?;
        if fs::read(&path).map_err(|_| invalid("operation result unavailable"))? != bytes {
            return Err(invalid("attempt to replace a recorded operation result"));
        }
        return Ok(());
    }
    let temporary = root.join(format!("control-{}.writing", operation));
    let mut file = blobs::create_private(&temporary)?;
    file.write_all(&bytes)
        .map_err(|_| invalid("operation result write failed"))?;
    file.sync_all()
        .map_err(|_| invalid("operation result sync failed"))?;
    fs::rename(&temporary, &path).map_err(|_| invalid("operation result publication failed"))?;
    blobs::sync_directory(root)
}
fn load_result(root: &Path, request: &Request) -> Result<Option<Response>, IdentityError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Saved {
        request_hash: Digest,
        response: Response,
    }
    let path = root.join(format!("control-{}.result.json", request.operation_id));
    if !path
        .try_exists()
        .map_err(|_| invalid("operation result lookup failed"))?
    {
        return Ok(None);
    }
    blobs::private_file(&path)?;
    if fs::metadata(&path)
        .map_err(|_| invalid("operation result unavailable"))?
        .len()
        > 2_097_152
    {
        return Err(invalid("operation result exceeds bound"));
    }
    let saved: Saved = crate::domain::identity::decode_json(
        &fs::read(path).map_err(|_| invalid("operation result unavailable"))?,
    )?;
    if saved.request_hash != Digest::of_bytes(&serde_json::to_vec(request)?)
        || saved.response.view.run_id != request.run_id
        || saved.response.message.code.as_deref() == Some("CW_OPERATION_PENDING")
    {
        return Err(invalid("operation result does not bind this request"));
    }
    saved.response.message.validate()?;
    Ok(Some(saved.response))
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(request) = self.active_operation.clone()
            && let Some((_, mut response)) = self.cache.get(&request.operation_id).cloned()
        {
            response.accepted = false;
            response.message.kind = crate::domain::cli::MessageKind::Error;
            response.message.code = Some("CW_EFFECT_UNCERTAIN".into());
            response.message.message = "The owner stopped before confirming this operation result; inspect retained evidence. The operation will not be replayed.".into();
            let _ = self.complete(&response);
        }
        for (pending, preview) in std::mem::take(&mut self.pending_cancels) {
            let request = pending.request.clone();
            let result = (|| {
                let history = crate::evidence::sqlite::SqliteJournal::snapshot(&self.root)?;
                let state = history.replay()?;
                let mut view = preview;
                view.stage = state.writer.stage;
                view.checkpoint = Some(state.journal);
                view.artifact_hash = state.writer.active_artifact;
                let confirmed = state.writer.stage == Stage::Terminal
                    && state.outcome == Some(crate::domain::lifecycle::Outcome::Cancelled);
                let mut message = CliMessage::utility(
                    if confirmed {
                        crate::domain::cli::MessageKind::Result
                    } else {
                        crate::domain::cli::MessageKind::Error
                    },
                    Some(if confirmed {
                        "CW_OPERATION_COMMITTED"
                    } else {
                        "CW_EFFECT_UNCERTAIN"
                    }),
                    if confirmed {
                        "Cancellation and terminal outcome recorded."
                    } else {
                        "Cancellation was requested; its final effect is unconfirmed. Inspect retained evidence."
                    },
                );
                message.run_id = Some(history.run_id);
                message.stage = Some(state.writer.stage);
                message.outcome = state.outcome;
                message.artifact_hash = state.writer.active_artifact;
                Ok::<_, IdentityError>(Response {
                    schema_version: WireVersion::V0_1_0,
                    accepted: confirmed,
                    view,
                    message,
                })
            })();
            if let Ok(response) = result
                && self.remember(&request, &response).is_ok()
            {
                let _ = pending.reply(&response);
            }
        }
        // Processing owners drop their journal before this server. Revocation
        // first requests a stop; the sole writer then records it after shutdown.
        for pending in std::mem::take(&mut self.pending_revocations) {
            let expected = pending.request.expected.clone();
            let result = (|| {
                use crate::{
                    domain::records::{RecordEnvelope, RevocationPayload, StoredRecord},
                    evidence::{journal::RecordObject, sqlite::SqliteJournal},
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
                store.record_stopped_revocation(&revocation)?;
                let state = store.view()?;
                let mut view = expected.clone().ok_or(invalid("revocation view missing"))?;
                view.stage = state.writer.stage;
                view.checkpoint = Some(state.journal);
                view.artifact_hash = state.writer.active_artifact;
                let mut m = CliMessage::utility(
                    crate::domain::cli::MessageKind::Result,
                    None,
                    "Revocation recorded after the controlled stop; inspect the retained run outcome.",
                );
                m.code = Some("CW_OPERATION_COMMITTED".into());
                m.run_id = Some(h.run_id);
                m.stage = Some(state.writer.stage);
                m.outcome = state.outcome;
                m.artifact_hash = state.writer.active_artifact;
                m.record_refs = vec![revocation.reference()];
                Ok::<_, IdentityError>(Response {
                    schema_version: WireVersion::V0_1_0,
                    accepted: true,
                    view,
                    message: m,
                })
            })();
            if let Ok(response) = result {
                if self.remember(&pending.request, &response).is_ok() {
                    let _ = pending.reply(&response);
                }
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

pub(crate) fn prepare(
    root: &Path,
    run_id: RunId,
    expected: Option<View>,
    command: Action,
    operation_id: OperationId,
) -> Result<Request, IdentityError> {
    owned(root)?;
    Ok(Request {
        schema_version: WireVersion::V0_1_0,
        run_id,
        operation_id,
        token: token(root)?,
        expected,
        command,
    })
}

/// Reuse an exact request after a lost reply. A durable result is checked before
/// connecting, including after the foreground owner has exited.
pub(crate) fn send(root: &Path, request: &Request) -> Result<Response, IdentityError> {
    owned(root)?;
    let directory = fs::File::open(root).map_err(|_| invalid("control directory unavailable"))?;
    let started = std::time::Instant::now();
    loop {
        if let Some(response) = load_result(root, request)? {
            return Ok(response);
        }
        let exchanged = (|| {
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
            frame::write(request, &mut stream)?;
            stream
                .shutdown(std::net::Shutdown::Write)
                .map_err(|_| invalid("control request closed"))?;
            let response: Response = frame::read(&mut stream)?;
            response.message.validate()?;
            if response.view.run_id != request.run_id {
                return Err(invalid("control response run differs"));
            }
            Ok::<_, IdentityError>(response)
        })();
        let response = match exchanged {
            Ok(response) => response,
            Err(error) => return load_result(root, request)?.ok_or(error),
        };
        if response.message.code.as_deref() != Some("CW_OPERATION_PENDING")
            || started.elapsed() >= Duration::from_secs(25)
        {
            return Ok(response);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn client(
    root: &Path,
    run_id: RunId,
    expected: Option<View>,
    command: Action,
) -> Result<Response, IdentityError> {
    let request = prepare(
        root,
        run_id,
        expected,
        command,
        OperationId::from_random_bytes(random_bytes()?),
    )?;
    send(root, &request)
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
    fn operation_request() -> Request {
        Request {
            schema_version: WireVersion::V0_1_0,
            run_id: view().run_id,
            operation_id: OperationId::from_random_bytes([3; 16]),
            token: "private-session-token".into(),
            expected: Some(view()),
            command: Action::AuthorizeRun {},
        }
    }
    fn operation_response(code: &str) -> Response {
        Response {
            schema_version: WireVersion::V0_1_0,
            accepted: true,
            view: view(),
            message: CliMessage::utility(
                crate::domain::cli::MessageKind::Result,
                Some(code),
                "Recorded operation result",
            ),
        }
    }
    #[test]
    fn operation_results_distinguish_pending_from_immutable_committed_results() {
        let d = crate::workspace::capture::tests::Temp::new();
        let request = operation_request();
        let hash = Digest::of_bytes(&serde_json::to_vec(&request).unwrap());
        let pending = operation_response("CW_OPERATION_PENDING");
        save_result(&d.state, request.operation_id, hash, &pending).unwrap();
        assert!(load_result(&d.state, &request).unwrap().is_none());
        let committed = operation_response("CW_OPERATION_COMMITTED");
        save_result(&d.state, request.operation_id, hash, &committed).unwrap();
        save_result(&d.state, request.operation_id, hash, &committed).unwrap();
        let observed = load_result(&d.state, &request).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&observed).unwrap(),
            serde_json::to_value(&committed).unwrap()
        );
        let mut changed = committed;
        changed.message.message = "different result".into();
        assert!(save_result(&d.state, request.operation_id, hash, &changed).is_err());
        let data = fs::read_to_string(
            d.state
                .join(format!("control-{}.result.json", request.operation_id)),
        )
        .unwrap();
        assert!(!data.contains(&request.token));
    }
    #[test]
    fn retained_operation_result_rejects_different_input_tampering_and_unsafe_files() {
        let d = crate::workspace::capture::tests::Temp::new();
        let request = operation_request();
        let response = operation_response("CW_OPERATION_COMMITTED");
        save_result(
            &d.state,
            request.operation_id,
            Digest::of_bytes(&serde_json::to_vec(&request).unwrap()),
            &response,
        )
        .unwrap();
        for change in 0..3 {
            let mut changed = request.clone();
            match change {
                0 => changed.command = Action::ApproveChange {},
                1 => changed.token.push('x'),
                _ => changed.expected = None,
            }
            assert!(load_result(&d.state, &changed).is_err());
        }
        let path = d
            .state
            .join(format!("control-{}.result.json", request.operation_id));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_result(&d.state, &request).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"{}").unwrap();
        assert!(load_result(&d.state, &request).is_err());
    }
    #[test]
    fn incomplete_operation_result_write_is_never_treated_as_completion() {
        let d = crate::workspace::capture::tests::Temp::new();
        let request = operation_request();
        let path = d
            .state
            .join(format!("control-{}.writing", request.operation_id));
        blobs::create_private(&path)
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        assert!(load_result(&d.state, &request).unwrap().is_none());
        assert!(
            save_result(
                &d.state,
                request.operation_id,
                Digest::of_bytes(b"request"),
                &operation_response("CW_OPERATION_COMMITTED")
            )
            .is_err()
        );
    }
    #[test]
    #[ignore = "Requires local Unix socket syscalls; exercised separately in CI"]
    fn ci_local_control_decision_budget_cannot_disable_cancellation() {
        let d = crate::workspace::capture::tests::Temp::new();
        let mut server = Server::bind(&d.state).unwrap();
        let request = operation_request();
        for n in 0..128u8 {
            server.cache.insert(
                OperationId::from_random_bytes([n; 16]),
                (
                    Digest::of_bytes(b"other-request"),
                    operation_response("CW_OPERATION_COMMITTED"),
                ),
            );
        }
        let mut next = request.clone();
        next.operation_id = OperationId::from_random_bytes([200; 16]);
        assert!(server.previous(&next).is_err());
        next.command = Action::Cancel {};
        assert!(server.previous(&next).unwrap().is_none());
        server
            .remember(&next, &operation_response("CW_OPERATION_COMMITTED"))
            .unwrap();
        assert!(server.previous(&next).unwrap().unwrap().accepted);
        next.command = Action::ApproveChange {};
        assert!(server.previous(&next).is_err());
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
        let pending = operation_response("CW_OPERATION_PENDING");
        server.admit(&request, &pending).unwrap();
        assert_eq!(
            server
                .previous(&request)
                .unwrap()
                .unwrap()
                .message
                .code
                .as_deref(),
            Some("CW_OPERATION_PENDING")
        );
        assert!(server.complete(&pending).is_err());
        server.complete(&response).unwrap();
        assert!(server.previous(&request).unwrap().unwrap().accepted);
        let mut different = request.clone();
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
        assert!(load_result(&d.state, &request).unwrap().unwrap().accepted);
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
