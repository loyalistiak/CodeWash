//! SQLite mutation journal, exclusive writer lease, and restart quarantine.
//!
//! DELETE/EXTRA and foreign keys are verified at startup. Blobs precede database
//! references; records, event completion, usage and candidate projection commit
//! together. A reopened nonterminal run is closed INCOMPLETE, never resumed.
//! Accepted export additionally requires verified publication and its durable
//! receipt. Interrupted processing is quarantined rather than replayed.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Some storage ports are exercised only by contract tests."
    )
)]
use super::{
    blobs::{self, BlobStore, invalid},
    journal::{self, EvidenceBatch, History, RecordObject, ReplayedView},
};
use crate::{
    app::recovery,
    domain::{
        artifact::{ArtifactManifest, Entry},
        error::ReasonCode,
        event::{Checkpoint, EventData, EventType, StoredEvent},
        identity::{
            IdentityError, OperationId, RecordId, RecordRef, RunId, Timestamp, decode_json,
        },
        lifecycle::{Outcome, RunMode, Stage, Transition},
        records::{
            Actor, AuthorizationPayload, GrantKind, PlanPayload, RecordPayload, ReviewPayload,
            RevocationPayload, StoredRecord, TransformationPayload,
        },
    },
    ports::store::{MutationIntent, MutationJournal, WriterCheckpoint},
    workspace::staging::Candidate,
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

const APPLICATION_ID: i64 = 0x43574153;
const SCHEMA: &str = r#"
CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), run_id TEXT NOT NULL, mode TEXT NOT NULL, projection BLOB NOT NULL) STRICT;
CREATE TABLE records (id TEXT PRIMARY KEY, hash TEXT NOT NULL, kind TEXT NOT NULL, body BLOB NOT NULL, UNIQUE(id,hash)) STRICT;
CREATE TABLE record_edges (owner TEXT NOT NULL, target TEXT NOT NULL, target_hash TEXT NOT NULL, PRIMARY KEY(owner,target), FOREIGN KEY(owner) REFERENCES records(id), FOREIGN KEY(target,target_hash) REFERENCES records(id,hash) DEFERRABLE INITIALLY DEFERRED) STRICT;
CREATE TABLE manifests (hash TEXT PRIMARY KEY, body BLOB NOT NULL) STRICT;
CREATE TABLE intents (operation_id TEXT PRIMARY KEY, body BLOB NOT NULL) STRICT;
CREATE TABLE events (sequence INTEGER PRIMARY KEY CHECK(sequence>0), event_id TEXT NOT NULL UNIQUE, hash TEXT NOT NULL UNIQUE, body BLOB NOT NULL) STRICT;
PRAGMA application_id=1129791827;
PRAGMA user_version=1;
"#;
fn sql<T>(result: rusqlite::Result<T>) -> Result<T, IdentityError> {
    result.map_err(|_| invalid("SQLite evidence operation failed"))
}

struct WriterLease {
    file: File,
    path: PathBuf,
    root: PathBuf,
    #[cfg(unix)]
    root_identity: (u64, u64),
}
impl WriterLease {
    fn acquire(root: &Path) -> Result<Self, IdentityError> {
        blobs::private_directory(root)?;
        let root = blobs::io(root.canonicalize())?;
        let path = root.join("writer.lock");
        if path.exists() {
            blobs::private_file(&path)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = blobs::io(options.open(&path))?;
        file.try_lock()
            .map_err(|_| invalid("another evidence writer owns this store"))?;
        #[cfg(unix)]
        let m = blobs::io(fs::metadata(&root))?;
        let lease = Self {
            file,
            path,
            root,
            #[cfg(unix)]
            root_identity: (m.dev(), m.ino()),
        };
        lease.check()?;
        blobs::sync_directory(&lease.root)?;
        Ok(lease)
    }
    fn check(&self) -> Result<(), IdentityError> {
        blobs::private_directory(&self.root)?;
        blobs::private_file(&self.path)?;
        #[cfg(unix)]
        {
            let parent = blobs::io(fs::metadata(&self.root))?;
            let path = blobs::io(fs::symlink_metadata(&self.path))?;
            let held = blobs::io(self.file.metadata())?;
            if (parent.dev(), parent.ino()) != self.root_identity
                || (path.dev(), path.ino()) != (held.dev(), held.ino())
            {
                return Err(invalid("evidence writer lease identity changed"));
            }
        }
        Ok(())
    }
}
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    None,
    BeforeCommit,
    AfterCommit,
    BeforeClarificationCommit,
    AfterClarificationCommit,
    ExitAfterIntent,
    ExitBeforePromotionCommit,
    ExitAfterPromotionCommit,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Other,
    Intent,
    Promotion,
    Clarification,
}

pub struct SqliteJournal {
    db: Connection,
    lease: WriterLease,
    blobs: BlobStore,
    view: ReplayedView,
    #[cfg(unix)]
    database_identity: (u64, u64),
    #[cfg(test)]
    fault: Fault,
}
impl SqliteJournal {
    fn connection(root: &Path) -> Result<Connection, IdentityError> {
        let path = root.join("journal.sqlite");
        blobs::private_file(&path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let db = sql(Connection::open_with_flags(path, flags))?;
        sql(db.busy_timeout(Duration::ZERO))?;
        sql(db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;"))?;
        Self::settings(&db)?;
        Ok(db)
    }
    fn settings(db: &Connection) -> Result<(), IdentityError> {
        let mode: String = sql(db.query_row("PRAGMA journal_mode", [], |r| r.get(0)))?;
        let sync: i64 = sql(db.query_row("PRAGMA synchronous", [], |r| r.get(0)))?;
        let fk: i64 = sql(db.query_row("PRAGMA foreign_keys", [], |r| r.get(0)))?;
        let trusted: i64 = sql(db.query_row("PRAGMA trusted_schema", [], |r| r.get(0)))?;
        if mode != "delete" || sync != 3 || fk != 1 || trusted != 0 {
            return Err(invalid(
                "required SQLite persistence settings are unavailable",
            ));
        }
        Ok(())
    }
    pub fn create(
        root: &Path,
        run_id: RunId,
        mode: RunMode,
        batch: EvidenceBatch,
        events: Vec<StoredEvent>,
        expected: Checkpoint,
    ) -> Result<Self, IdentityError> {
        let lease = WriterLease::acquire(root)?;
        if lease.root.join("QUARANTINED").exists() {
            return Err(invalid("evidence store is quarantined"));
        }
        let db_file = blobs::create_private(&lease.root.join("journal.sqlite"))?;
        blobs::io(db_file.sync_all())?;
        blobs::sync_directory(&lease.root)?;
        let blob_store = BlobStore::open(&lease.root, true)?;
        for (hash, bytes) in &batch.blobs {
            blob_store.put(*hash, bytes)?;
        }
        let mut history = History {
            run_id,
            mode,
            records: BTreeMap::new(),
            manifests: BTreeMap::new(),
            intents: BTreeMap::new(),
            events,
        };
        Self::merge(&mut history, batch)?;
        history.verify_objects(&blob_store)?;
        let view = history.replay()?;
        if view.journal != expected || view.writer.stage == Stage::Terminal {
            return Err(invalid("initial journal checkpoint or stage is invalid"));
        }
        let mut db = Self::connection(&lease.root)?;
        let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute_batch(SCHEMA))?;
        sql(tx.execute(
            "INSERT INTO meta VALUES(1,?1,?2,?3)",
            params![
                run_id.to_string(),
                mode.as_str(),
                serde_json::to_vec(&view)?
            ],
        ))?;
        Self::write_objects(&tx, &history)?;
        Self::write_events(&tx, &history.events)?;
        sql(tx.commit())?;
        blobs::sync_directory(&lease.root)?;
        #[cfg(unix)]
        let m = blobs::io(fs::symlink_metadata(lease.root.join("journal.sqlite")))?;
        let store = Self {
            db,
            lease,
            blobs: blob_store,
            view,
            #[cfg(unix)]
            database_identity: (m.dev(), m.ino()),
            #[cfg(test)]
            fault: Fault::None,
        };
        store.validate()?;
        Ok(store)
    }
    /// An optional independently held prefix checkpoint detects tail loss or a
    /// changed prefix. A store owner's complete rewrite is outside this trust model.
    /// A consistent read transaction does not take the writer lease, recover,
    /// change projections, or create a missing database. It closes as soon as
    /// the immutable journal and saved projection are copied: blobs are
    /// published before their references and never replaced, so validating them
    /// afterwards cannot weaken the snapshot while it avoids holding a SQLite
    /// read lock through potentially expensive evidence verification.
    pub fn snapshot(root: &Path) -> Result<History, IdentityError> {
        blobs::private_directory(root)?;
        blobs::private_file(&root.join("journal.sqlite"))?;
        let db = sql(Connection::open_with_flags(
            root.join("journal.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ))?;
        sql(db.execute_batch("PRAGMA synchronous=EXTRA; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; BEGIN DEFERRED;"))?;
        Self::integrity(&db)?;
        let h = Self::load(&db)?;
        if h.replay()? != Self::saved_view(&db)? {
            return Err(invalid("read projection differs from journal"));
        }
        sql(db.execute_batch("COMMIT;"))?;
        h.verify_objects(&BlobStore::open(root, false)?)?;
        Ok(h)
    }
    pub fn open(root: &Path, anchor: Option<Checkpoint>) -> Result<Self, IdentityError> {
        Self::open_mode(root, anchor, false, None)
    }
    pub fn recover(root: &Path, anchor: Option<Checkpoint>) -> Result<Self, IdentityError> {
        Self::open_mode(root, anchor, true, None)
    }
    /// Recover only if the verified head still matches the operator's view.
    /// The comparison occurs under the writer lease before any recovery effect.
    pub fn recover_at(root: &Path, expected: Checkpoint) -> Result<Self, IdentityError> {
        Self::open_mode(root, Some(expected), true, Some(expected))
    }
    fn open_mode(
        root: &Path,
        anchor: Option<Checkpoint>,
        reconcile: bool,
        expected_head: Option<Checkpoint>,
    ) -> Result<Self, IdentityError> {
        let lease = WriterLease::acquire(root)?;
        if lease.root.join("QUARANTINED").exists() {
            return Err(invalid("evidence store is quarantined"));
        }
        let result = (|| {
            let db = Self::connection(&lease.root)?;
            Self::integrity(&db)?;
            let history = Self::load(&db)?;
            let blob_store = BlobStore::open(&lease.root, false)?;
            history.verify_objects(&blob_store)?;
            let view = history.replay()?;
            let saved = Self::saved_view(&db)?;
            if saved != view {
                return Err(invalid(
                    "stored projection differs from verified journal replay",
                ));
            }
            if let Some(anchor) = anchor
                && !history.events.iter().any(|e| e.checkpoint() == anchor)
            {
                return Err(invalid("independent journal checkpoint does not match"));
            }
            Ok((db, blob_store, view))
        })();
        let (db, blob_store, view) = match result {
            Ok(v) => v,
            Err(e) => {
                Self::mark_quarantine(&lease.root);
                return Err(e);
            }
        };
        if expected_head.is_some_and(|expected| view.journal != expected) {
            return Err(invalid("independent journal checkpoint is stale"));
        }
        #[cfg(unix)]
        let m = blobs::io(fs::symlink_metadata(lease.root.join("journal.sqlite")))?;
        #[cfg(unix)]
        let database_identity = (m.dev(), m.ino());
        let mut store = Self {
            db,
            lease,
            blobs: blob_store,
            view,
            #[cfg(unix)]
            database_identity,
            #[cfg(test)]
            fault: Fault::None,
        };
        if reconcile
            && store.view.writer.stage == Stage::Exporting
            && store.try_reconcile_publication().unwrap_or(false)
        {
            return Ok(store);
        }
        if store.view.writer.stage != Stage::Terminal
            && let Err(e) = store.recover_interrupted()
        {
            Self::mark_quarantine(&store.lease.root);
            return Err(e);
        }
        Ok(store)
    }
    fn mark_quarantine(root: &Path) {
        if let Ok(mut f) = blobs::create_private(&root.join("QUARANTINED")) {
            let _=f.write_all(b"Evidence integrity or recovery is uncertain. Preserve this store; start a new run.\n");
            let _ = f.sync_all();
            let _ = blobs::sync_directory(root);
        }
    }
    fn check_files(&self) -> Result<(), IdentityError> {
        self.lease.check()?;
        let path = self.lease.root.join("journal.sqlite");
        blobs::private_file(&path)?;
        #[cfg(unix)]
        {
            let m = blobs::io(fs::symlink_metadata(path))?;
            if (m.dev(), m.ino()) != self.database_identity {
                return Err(invalid("evidence database identity changed"));
            }
        }
        Self::settings(&self.db)
    }
    fn integrity(db: &Connection) -> Result<(), IdentityError> {
        Self::settings(db)?;
        let app: i64 = sql(db.query_row("PRAGMA application_id", [], |r| r.get(0)))?;
        let version: i64 = sql(db.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if app != APPLICATION_ID || version != 1 {
            return Err(invalid(
                "unsupported evidence database application or schema version",
            ));
        }
        let mut st = sql(db.prepare("PRAGMA integrity_check"))?;
        let rows =
            sql(st.query_map([], |r| r.get::<_, String>(0)))?.collect::<rusqlite::Result<Vec<_>>>();
        if sql(rows)? != vec!["ok"] {
            return Err(invalid("SQLite integrity check failed"));
        }
        let mut st = sql(db.prepare("PRAGMA foreign_key_check"))?;
        let mut rows = sql(st.query([]))?;
        if sql(rows.next())?.is_some() {
            return Err(invalid("evidence foreign key violation"));
        }
        let mut st = sql(db.prepare(
            "SELECT type,name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        ))?;
        let names =
            sql(st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))))?
                .collect::<rusqlite::Result<Vec<_>>>();
        let expected = [
            "events",
            "intents",
            "manifests",
            "meta",
            "record_edges",
            "records",
        ]
        .map(|s| ("table".to_string(), s.to_string()));
        if sql(names)? != expected {
            return Err(invalid("unexpected evidence schema objects"));
        }
        Ok(())
    }
    fn saved_view(db: &Connection) -> Result<ReplayedView, IdentityError> {
        let b: Vec<u8> =
            sql(db.query_row("SELECT projection FROM meta WHERE id=1", [], |r| r.get(0)))?;
        decode_json(&b)
    }
    fn load(db: &Connection) -> Result<History, IdentityError> {
        let (run, mode): (String, String) = sql(db.query_row(
            "SELECT run_id,mode FROM meta WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        let mut h = History {
            run_id: run.parse()?,
            mode: mode
                .parse()
                .map_err(|_| invalid("unsupported persisted run mode"))?,
            records: BTreeMap::new(),
            manifests: BTreeMap::new(),
            intents: BTreeMap::new(),
            events: vec![],
        };
        let mut s = sql(db.prepare("SELECT id,hash,kind,body FROM records ORDER BY id"))?;
        let rows = sql(s.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        }))?;
        for row in rows {
            let (id, hash, kind, b) = sql(row)?;
            let r = RecordObject::from_json(&b)?;
            if r.reference().record_id.to_string() != id
                || r.reference().record_hash.to_string() != hash
                || serde_json::to_value(r.record_type())?.as_str() != Some(kind.as_str())
            {
                return Err(invalid("record row and immutable body disagree"));
            }
            h.records.insert(r.reference().record_id, r);
        }
        let mut s = sql(db.prepare("SELECT hash,body FROM manifests ORDER BY hash"))?;
        for row in sql(s.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }))? {
            let (hash, b) = sql(row)?;
            let m = ArtifactManifest::from_json(&b)?;
            if m.digest()?.to_string() != hash {
                return Err(IdentityError::DigestMismatch);
            }
            h.manifests.insert(m.digest()?, m);
        }
        let mut s = sql(db.prepare("SELECT operation_id,body FROM intents ORDER BY operation_id"))?;
        for row in sql(s.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }))? {
            let (op, b) = sql(row)?;
            let i: MutationIntent = decode_json(&b)?;
            if i.operation_id.to_string() != op {
                return Err(invalid("intent row and body disagree"));
            }
            h.intents.insert(i.operation_id, i);
        }
        let mut s =
            sql(db.prepare("SELECT sequence,event_id,hash,body FROM events ORDER BY sequence"))?;
        for row in sql(s.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        }))? {
            let (seq, id, hash, b) = sql(row)?;
            let e = StoredEvent::from_json(&b)?;
            if i64::try_from(e.event().sequence().get()).ok() != Some(seq)
                || e.event().event_id().to_string() != id
                || e.event_hash().to_string() != hash
            {
                return Err(invalid("event row and immutable body disagree"));
            }
            h.events.push(e);
        }
        let actual_edges = {
            let mut s = sql(db.prepare(
                "SELECT owner,target,target_hash FROM record_edges ORDER BY owner,target",
            ))?;
            let rows = sql(s.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            }))?;
            sql(rows.collect::<rusqlite::Result<Vec<_>>>())?
        };
        let mut expected_edges = vec![];
        for r in h.records.values() {
            for e in r.references() {
                expected_edges.push((
                    r.reference().record_id.to_string(),
                    e.record_id.to_string(),
                    e.record_hash.to_string(),
                ));
            }
        }
        expected_edges.sort();
        expected_edges.dedup();
        if actual_edges != expected_edges {
            return Err(invalid(
                "record edge projection disagrees with immutable references",
            ));
        }
        Ok(h)
    }
    fn validate(&self) -> Result<History, IdentityError> {
        self.check_files()?;
        Self::integrity(&self.db)?;
        let h = Self::load(&self.db)?;
        h.verify_objects(&self.blobs)?;
        if h.replay()? != self.view || Self::saved_view(&self.db)? != self.view {
            return Err(invalid("stale or corrupt evidence projection"));
        }
        Ok(h)
    }
    fn merge(h: &mut History, batch: EvidenceBatch) -> Result<(), IdentityError> {
        for r in batch.records {
            let id = r.reference().record_id;
            if let Some(old) = h.records.get(&id) {
                if old.bytes()? != r.bytes()? {
                    return Err(invalid("attempt to replace immutable record"));
                }
            } else {
                h.records.insert(id, r);
            }
        }
        for m in batch.manifests {
            let hash = m.digest()?;
            if let Some(old) = h.manifests.get(&hash) {
                if old != &m {
                    return Err(IdentityError::DigestMismatch);
                }
            } else {
                h.manifests.insert(hash, m);
            }
        }
        Ok(())
    }
    fn write_objects(db: &Connection, h: &History) -> Result<(), IdentityError> {
        for r in h.records.values() {
            let reference = r.reference();
            let kind = serde_json::to_value(r.record_type())?;
            sql(db.execute(
                "INSERT OR IGNORE INTO records(id,hash,kind,body) VALUES(?1,?2,?3,?4)",
                params![
                    reference.record_id.to_string(),
                    reference.record_hash.to_string(),
                    kind.as_str(),
                    r.bytes()?
                ],
            ))?;
        }
        for r in h.records.values() {
            for target in r.references() {
                sql(db.execute(
                    "INSERT OR IGNORE INTO record_edges VALUES(?1,?2,?3)",
                    params![
                        r.reference().record_id.to_string(),
                        target.record_id.to_string(),
                        target.record_hash.to_string()
                    ],
                ))?;
            }
        }
        for (hash, m) in &h.manifests {
            sql(db.execute(
                "INSERT OR IGNORE INTO manifests VALUES(?1,?2)",
                params![hash.to_string(), m.canonical_bytes()?],
            ))?;
        }
        for (op, i) in &h.intents {
            sql(db.execute(
                "INSERT OR IGNORE INTO intents VALUES(?1,?2)",
                params![op.to_string(), serde_json::to_vec(i)?],
            ))?;
        }
        Ok(())
    }
    fn write_events(db: &Connection, events: &[StoredEvent]) -> Result<(), IdentityError> {
        for e in events {
            sql(db.execute(
                "INSERT INTO events VALUES(?1,?2,?3,?4)",
                params![
                    i64::try_from(e.event().sequence().get())
                        .map_err(|_| IdentityError::InvalidUInt)?,
                    e.event().event_id().to_string(),
                    e.event_hash().to_string(),
                    serde_json::to_vec(e)?
                ],
            ))?;
        }
        Ok(())
    }
    fn commit(&mut self, h: History, kind: WriteKind) -> Result<(), IdentityError> {
        self.check_files()?;
        h.verify_objects(&self.blobs)?;
        let next = h.replay()?;
        let old = self.view.clone();
        let saved = serde_json::to_vec(&old)?;
        let tx = sql(self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        if Self::saved_view(&tx)? != old {
            return Err(invalid("journal checkpoint changed before transaction"));
        }
        Self::write_objects(&tx, &h)?;
        let start = usize::try_from(old.journal.sequence().get())
            .map_err(|_| IdentityError::InvalidUInt)?;
        Self::write_events(&tx, &h.events[start..])?;
        #[cfg(test)]
        {
            if kind == WriteKind::Clarification && self.fault == Fault::BeforeClarificationCommit {
                return Err(invalid("injected failure before atomic clarification"));
            }
            if kind == WriteKind::Promotion && self.fault == Fault::BeforeCommit {
                return Err(invalid("injected failure before atomic promotion"));
            }
            if kind == WriteKind::Promotion && self.fault == Fault::ExitBeforePromotionCommit {
                Self::crash_boundary(&self.lease.root);
            }
        }
        let changed = sql(tx.execute(
            "UPDATE meta SET projection=?1 WHERE id=1 AND projection=?2",
            params![serde_json::to_vec(&next)?, saved],
        ))?;
        if changed != 1 {
            return Err(invalid("journal checkpoint compare-and-swap failed"));
        }
        sql(tx.commit())?;
        self.view = next;
        #[cfg(test)]
        {
            if kind == WriteKind::Clarification && self.fault == Fault::AfterClarificationCommit {
                return Err(invalid("injected lost clarification acknowledgement"));
            }
            if kind == WriteKind::Promotion && self.fault == Fault::AfterCommit {
                return Err(invalid("injected lost commit acknowledgement"));
            }
            if (kind == WriteKind::Intent && self.fault == Fault::ExitAfterIntent)
                || (kind == WriteKind::Promotion && self.fault == Fault::ExitAfterPromotionCommit)
            {
                Self::crash_boundary(&self.lease.root);
            }
        }
        #[cfg(not(test))]
        let _ = kind;
        self.check_files()?;
        Ok(())
    }
    pub fn prepare(&mut self, batch: EvidenceBatch) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        for (hash, bytes) in &batch.blobs {
            self.blobs.put(*hash, bytes)?;
        }
        let refs = batch
            .records
            .iter()
            .map(RecordObject::reference)
            .collect::<Vec<_>>();
        Self::merge(&mut h, batch)?;
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::RecordsAdded,
                operation_id: None,
                record_refs: refs,
                transition: None,
            },
            journal::now()?,
        )?;
        self.commit(h, WriteKind::Other)
    }
    /// Persist source admission before reading bytes. The writer lease is kept
    /// by the same foreground owner from PREPARING through capture completion.
    pub fn begin_capture(
        &mut self,
        grant: Option<&StoredRecord<AuthorizationPayload>>,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        if self.view.writer.stage != Stage::Preparing || self.view.writer.active_artifact.is_some()
        {
            return Err(invalid("capture requires the original preparing owner"));
        }
        if let Some(grant) = grant {
            Self::merge(
                &mut h,
                EvidenceBatch {
                    records: vec![RecordObject::new(grant)?],
                    ..Default::default()
                },
            )?;
            Self::add_at(&mut h, vec![grant.reference()], at)?;
        }
        Self::transition_at(
            &mut h,
            Transition::new(Some(Stage::Preparing), Stage::Capturing, None, None)
                .map_err(|_| invalid("capture transition failed"))?,
            vec![],
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    pub fn complete_capture(
        &mut self,
        batch: EvidenceBatch,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        if self.view.writer.stage != Stage::Capturing
            || self.view.writer.active_artifact.is_some()
            || batch
                .records
                .iter()
                .filter(|r| matches!(r, RecordObject::Capture(_)))
                .count()
                != 1
        {
            return Err(invalid("capture completion requires one stable source"));
        }
        for (hash, bytes) in &batch.blobs {
            self.blobs.put(*hash, bytes)?;
        }
        let refs = batch.records.iter().map(RecordObject::reference).collect();
        Self::merge(&mut h, batch)?;
        Self::add_at(&mut h, refs, at)?;
        Self::transition_at(
            &mut h,
            Transition::new(Some(Stage::Capturing), Stage::Analyzing, None, None)
                .map_err(|_| invalid("analysis transition failed"))?,
            vec![],
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    /// A controlled stop can finish before a secondary revocation client gets
    /// the writer lease. Retain that observation without resuming the run or
    /// changing its already recorded terminal outcome.
    pub fn record_stopped_revocation(
        &mut self,
        revocation: &StoredRecord<RevocationPayload>,
    ) -> Result<(), IdentityError> {
        let mut h = self.validate()?;
        if self.view.writer.stage != Stage::Terminal
            || matches!(
                self.view.outcome,
                Some(Outcome::Exported | Outcome::Inspected)
            )
            || self.view.writer.unfinished_operation.is_some()
        {
            return Err(invalid("revocation observation requires a stopped run"));
        }
        revocation.verify_reference(&revocation.reference(), h.run_id)?;
        let p = revocation.record().payload();
        let owner = h
            .records
            .values()
            .find_map(|r| {
                if let RecordObject::Run(r) = r {
                    Some(&r.record().payload().requested_by)
                } else {
                    None
                }
            })
            .ok_or(invalid("run owner missing"))?;
        if &p.actor != owner
            || !matches!(
                h.resolve(p.authorization_ref),
                Ok(RecordObject::Authorization(_))
            )
        {
            return Err(invalid("stopped revocation owner or grant differs"));
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(revocation)?],
                ..Default::default()
            },
        )?;
        Self::add_at(
            &mut h,
            vec![revocation.reference()],
            revocation.record().recorded_at(),
        )?;
        self.commit(h, WriteKind::Other)
    }
    pub fn stop_source(
        &mut self,
        outcome: Outcome,
        reason: ReasonCode,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        if !matches!(self.view.writer.stage, Stage::Preparing | Stage::Capturing)
            || self.view.writer.active_artifact.is_some()
            || matches!(outcome, Outcome::Inspected | Outcome::Exported)
        {
            return Err(invalid("source stop requires a pre-capture run"));
        }
        Self::transition_at(
            &mut h,
            Transition::new(
                Some(self.view.writer.stage),
                Stage::Terminal,
                Some(outcome),
                Some(reason),
            )
            .map_err(|_| invalid("source stop transition failed"))?,
            vec![],
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    fn wash_checkpoint(
        &self,
        expected: Checkpoint,
        stage: Stage,
    ) -> Result<History, IdentityError> {
        self.writable()?;
        let h = self.validate()?;
        if h.mode != RunMode::Wash
            || self.view.journal != expected
            || self.view.writer.stage != stage
            || self.view.writer.unfinished_operation.is_some()
        {
            return Err(invalid("stale or incompatible WASH checkpoint"));
        }
        Ok(h)
    }
    fn add_at(
        h: &mut History,
        mut refs: Vec<RecordRef>,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        refs.sort_by_key(|r| r.record_id);
        if refs.windows(2).any(|w| w[0].record_id == w[1].record_id) {
            return Err(invalid("duplicate WASH evidence identity"));
        }
        journal::append(
            h,
            EventData {
                event_type: EventType::RecordsAdded,
                operation_id: None,
                record_refs: refs,
                transition: None,
            },
            at,
        )?;
        Ok(())
    }
    fn transition_at(
        h: &mut History,
        transition: Transition,
        refs: Vec<RecordRef>,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        journal::append(
            h,
            EventData {
                event_type: EventType::StateChanged,
                operation_id: None,
                record_refs: refs,
                transition: Some(transition),
            },
            at,
        )?;
        Ok(())
    }
    /// Commit the complete proposed PLAN/DECISION closure and both planning
    /// transitions together. A recorded plan grants no permission to stage it.
    pub fn record_wash_plan(
        &mut self,
        expected: Checkpoint,
        batch: EvidenceBatch,
        plan: &StoredRecord<PlanPayload>,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let stage = self.view.writer.stage;
        if !matches!(stage, Stage::Analyzing | Stage::Planning) {
            return Err(invalid("planning is outside the initial or rework gate"));
        }
        let mut h = self.wash_checkpoint(expected, stage)?;
        if stage == Stage::Planning
            && h.events.last().is_some_and(|event| {
                event.event().transition().is_some_and(|transition| {
                    transition.from() == Some(Stage::AwaitingAuthorization)
                        && transition.to() == Stage::Planning
                })
            })
        {
            return Err(invalid(
                "selected source replan must record its clarification and derivative plan together",
            ));
        }
        plan.verify_reference(&plan.reference(), h.run_id)?;
        let latest = h
            .events
            .iter()
            .rev()
            .flat_map(|e| e.event().record_refs())
            .find(|r| matches!(h.resolve(**r), Ok(RecordObject::Plan(_))))
            .copied();
        let previous = plan.record().payload().previous_plan_ref;
        if Some(plan.record().payload().input_artifact_hash) != self.view.writer.active_artifact
            || plan.record().recorded_at() > at
            || if stage == Stage::Planning {
                previous != latest || previous.is_none()
            } else {
                previous.is_some()
            }
        {
            return Err(invalid(
                "plan does not bind the current capture and previous revision",
            ));
        }
        let refs = batch
            .records
            .iter()
            .map(RecordObject::reference)
            .collect::<Vec<_>>();
        if !refs.contains(&plan.reference()) {
            return Err(invalid("WASH evidence batch lacks its exact PLAN"));
        }
        for (hash, bytes) in &batch.blobs {
            self.blobs.put(*hash, bytes)?;
        }
        Self::merge(&mut h, batch)?;
        if h.plan(plan.reference())? != plan {
            return Err(invalid(
                "persisted WASH plan differs from the supplied PLAN",
            ));
        }
        if stage == Stage::Analyzing {
            Self::transition_at(
                &mut h,
                Transition::new(Some(Stage::Analyzing), Stage::Planning, None, None)
                    .map_err(|_| invalid("invalid initial planning transition"))?,
                vec![],
                at,
            )?;
        }
        Self::add_at(&mut h, refs, at)?;
        Self::transition_at(
            &mut h,
            Transition::new(
                Some(Stage::Planning),
                Stage::AwaitingAuthorization,
                None,
                None,
            )
            .map_err(|_| invalid("invalid WASH authorization transition"))?,
            vec![plan.reference()],
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    /// Atomically retain a human plan-clarification REVIEW and the narrowed
    /// PLAN/DECISION closure it authorizes for reconsideration. This changes no
    /// source bytes and creates no CHANGE grant; the new plan returns to the
    /// normal AWAITING_AUTHORIZATION boundary.
    pub fn record_clarified_wash_plan(
        &mut self,
        expected: Checkpoint,
        review: &StoredRecord<ReviewPayload>,
        batch: EvidenceBatch,
        plan: &StoredRecord<PlanPayload>,
        session: &Actor,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let mut h = self.wash_checkpoint(expected, Stage::AwaitingAuthorization)?;
        review.verify_reference(&review.reference(), h.run_id)?;
        plan.verify_reference(&plan.reference(), h.run_id)?;
        let review_payload = review.record().payload();
        if review_payload.reviewer != *session
            || review.record().recorded_at() != at
            || plan.record().recorded_at() != at
            || Some(plan.record().payload().input_artifact_hash) != self.view.writer.active_artifact
            || review_payload.plan_ref
                != h.events
                    .iter()
                    .rev()
                    .flat_map(|event| event.event().record_refs())
                    .find(|reference| matches!(h.resolve(**reference), Ok(RecordObject::Plan(_))))
                    .copied()
                    .ok_or(invalid("current WASH plan is missing"))?
        {
            return Err(invalid("clarification is stale or belongs to another plan"));
        }
        let mut decisions = vec![];
        let mut plans = 0usize;
        for record in &batch.records {
            match record {
                RecordObject::Plan(found) if found.reference() == plan.reference() => plans += 1,
                RecordObject::Decision(decision) => decisions.push(decision.clone()),
                _ => {
                    return Err(invalid(
                        "clarified plan batch contains unsupported evidence",
                    ));
                }
            }
        }
        if plans != 1 {
            return Err(invalid(
                "clarified plan batch does not contain its exact PLAN",
            ));
        }
        crate::review::binding::clarified_replan(&h, review, plan, &decisions)?;
        let refs = batch
            .records
            .iter()
            .map(RecordObject::reference)
            .collect::<Vec<_>>();
        for (hash, bytes) in &batch.blobs {
            self.blobs.put(*hash, bytes)?;
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(review)?],
                ..Default::default()
            },
        )?;
        Self::merge(&mut h, batch)?;
        if h.plan(plan.reference())? != plan {
            return Err(invalid(
                "persisted clarified plan differs from the supplied PLAN",
            ));
        }
        Self::add_at(&mut h, vec![review.reference()], at)?;
        Self::transition_at(
            &mut h,
            Transition::new(
                Some(Stage::AwaitingAuthorization),
                Stage::Planning,
                None,
                None,
            )
            .map_err(|_| invalid("invalid plan clarification transition"))?,
            vec![review.reference()],
            at,
        )?;
        Self::add_at(&mut h, refs, at)?;
        Self::transition_at(
            &mut h,
            Transition::new(
                Some(Stage::Planning),
                Stage::AwaitingAuthorization,
                None,
                None,
            )
            .map_err(|_| invalid("invalid clarified plan authorization transition"))?,
            vec![plan.reference()],
            at,
        )?;
        self.commit(h, WriteKind::Clarification)
    }
    /// Persist an already checked CHANGE grant and enter TRANSFORMING for the
    /// exact currently displayed plan. The mutation executor rechecks authority.
    pub fn authorize_wash(
        &mut self,
        expected: Checkpoint,
        plan: RecordRef,
        grant: &StoredRecord<AuthorizationPayload>,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let mut h = self.wash_checkpoint(expected, Stage::AwaitingAuthorization)?;
        let last = h
            .events
            .iter()
            .rev()
            .find(|e| e.event().transition().is_some())
            .ok_or(invalid("WASH journal is empty"))?
            .event();
        if last
            .transition()
            .is_none_or(|t| t.to() != Stage::AwaitingAuthorization)
            || last.record_refs() != [plan]
        {
            return Err(invalid(
                "CHANGE authority does not target the current WASH plan",
            ));
        }
        grant.verify_reference(&grant.reference(), h.run_id)?;
        let p = grant.record().payload();
        let proposed = h.plan(plan)?.record().payload();
        if p.grant_kind != GrantKind::Change
            || p.bindings.plan_ref != Some(plan)
            || p.bindings.artifact_hash != self.view.writer.active_artifact
            || p.policy_ref != proposed.policy_ref
            || grant.record().recorded_at() > at
        {
            return Err(invalid(
                "CHANGE grant is not bound to the current WASH candidate",
            ));
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(grant)?],
                ..Default::default()
            },
        )?;
        Self::add_at(&mut h, vec![grant.reference()], at)?;
        Self::transition_at(
            &mut h,
            Transition::new(
                Some(Stage::AwaitingAuthorization),
                Stage::Transforming,
                None,
                None,
            )
            .map_err(|_| invalid("invalid WASH transformation transition"))?,
            vec![plan, grant.reference()],
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    /// Close known pre-effect failures or explicitly uncertain effects. This
    /// method cannot manufacture INSPECTED/EXPORTED or skip candidate validation.
    pub fn stop_wash(
        &mut self,
        expected: Checkpoint,
        outcome: Outcome,
        reason: ReasonCode,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        if h.mode != RunMode::Wash
            || self.view.journal != expected
            || matches!(outcome, Outcome::Inspected | Outcome::Exported)
            || (self.view.writer.unfinished_operation.is_some() && outcome != Outcome::Incomplete)
        {
            return Err(invalid("invalid or uncertain WASH terminal outcome"));
        }
        let transition = Transition::new(
            Some(self.view.writer.stage),
            Stage::Terminal,
            Some(outcome),
            Some(reason),
        )
        .map_err(|_| invalid("invalid WASH terminal transition"))?;
        Self::transition_at(&mut h, transition, vec![], at)?;
        self.commit(h, WriteKind::Other)
    }
    /// Add a complete validation report and its required evidence under the
    /// current phase/checkpoint. This never advances review on an incomplete check.
    pub fn rework_capture(
        &mut self,
        expected: Checkpoint,
        batch: EvidenceBatch,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let mut h = self.wash_checkpoint(expected, Stage::Planning)?;
        let references = batch
            .records
            .iter()
            .map(RecordObject::reference)
            .collect::<Vec<_>>();
        if batch
            .records
            .iter()
            .any(|r| !matches!(r, RecordObject::Capture(_) | RecordObject::Finding(_)))
        {
            return Err(invalid(
                "rework capture accepts only current capture/finding observations",
            ));
        }
        for (hash, bytes) in &batch.blobs {
            self.blobs.put(*hash, bytes)?;
        }
        Self::merge(&mut h, batch)?;
        Self::add_at(&mut h, references, at)?;
        self.commit(h, WriteKind::Other)
    }
    pub fn record_model_call(
        &mut self,
        expected: Checkpoint,
        call: &StoredRecord<crate::domain::records::ModelCallPayload>,
        registry: &crate::profiles::registry::Registry,
        pin: &crate::domain::policy::ProfilePin,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let stage = self.view.writer.stage;
        if !matches!(stage, Stage::Analyzing | Stage::Planning) {
            return Err(invalid("model call is outside planning"));
        }
        let mut h = self.wash_checkpoint(expected, stage)?;
        call.verify_reference(&call.reference(), h.run_id)?;
        if call.record().recorded_at() > at
            || Some(call.record().payload().context_artifact_hash)
                != self.view.writer.active_artifact
        {
            return Err(invalid("model observation is stale"));
        }
        let attachments = registry.attachments(pin)?;
        let manifest = ArtifactManifest::new(
            attachments
                .iter()
                .map(|(hash, bytes)| {
                    Entry::from_bytes(
                        format!(
                            "model-{}.json",
                            hash.to_string().trim_start_matches("sha256:")
                        )
                        .parse()
                        .expect("digest path"),
                        bytes,
                        false,
                    )
                })
                .collect(),
        )?;
        for (hash, bytes) in &attachments {
            self.blobs.put(*hash, bytes)?;
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(call)?],
                blobs: attachments,
                manifests: vec![manifest],
            },
        )?;
        Self::add_at(&mut h, vec![call.reference()], at)?;
        self.commit(h, WriteKind::Other)
    }
    pub fn record_validation(
        &mut self,
        expected: Checkpoint,
        batch: EvidenceBatch,
        report: &StoredRecord<crate::domain::records::ValidationReportPayload>,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        use crate::domain::validation::ValidationStage;
        let stage = if report.record().payload().stage == ValidationStage::Candidate {
            Stage::Validating
        } else if self.view.writer.stage == Stage::Planning {
            Stage::Planning
        } else {
            Stage::Analyzing
        };
        let mut h = self.wash_checkpoint(expected, stage)?;
        report.verify_reference(&report.reference(), h.run_id)?;
        if report.record().recorded_at() > at
            || report
                .record()
                .payload()
                .artifact_hash
                .is_some_and(|hash| Some(hash) != self.view.writer.active_artifact)
        {
            return Err(invalid(
                "validation report time/artifact differs from the current phase",
            ));
        }
        let refs = batch
            .records
            .iter()
            .map(RecordObject::reference)
            .collect::<Vec<_>>();
        if !refs.contains(&report.reference()) {
            return Err(invalid("validation batch lacks its exact report"));
        }
        for (hash, bytes) in &batch.blobs {
            self.blobs.put(*hash, bytes)?;
        }
        Self::merge(&mut h, batch)?;
        Self::add_at(&mut h, refs, at)?;
        self.commit(h, WriteKind::Other)
    }
    pub fn ready_for_review(
        &mut self,
        expected: Checkpoint,
        preflight: RecordRef,
        compared: &crate::validation::results::ComparedValidation,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        use crate::domain::validation::{Aggregate, ValidationStage};
        let mut h = self.wash_checkpoint(expected, Stage::Validating)?;
        let report = |reference| match h.resolve(reference)? {
            RecordObject::ValidationReport(r) => Ok(r),
            _ => Err(invalid("review gate requires VALIDATION_REPORT")),
        };
        let p = report(preflight)?;
        let b = report(compared.baseline())?;
        let c = report(compared.candidate())?;
        let mut measured_preflight = false;
        for check in &p.record().payload().checks {
            if let Some(d) = &check.diagnostic {
                let normalized: crate::validation::results::Diagnostic =
                    crate::domain::identity::decode_json(&self.diagnostic_bytes(d)?)?;
                if let Some(probe) = &normalized.runner_observation {
                    let observation: crate::profiles::qualify::ProbeObservation =
                        crate::domain::identity::decode_json(&self.diagnostic_bytes(probe)?)?;
                    if observation.host_fingerprint != compared.runner_host() {
                        return Err(invalid("preflight and comparison runner hosts differ"));
                    }
                    measured_preflight = true;
                }
            }
        }
        if !measured_preflight {
            return Err(invalid(
                "preflight has no retained runner boundary evidence",
            ));
        }
        if p.record().payload().stage != ValidationStage::Preflight
            || p.record().payload().aggregate != Aggregate::Pass
            || b.record().payload().stage != ValidationStage::Baseline
            || c.record().payload().stage != ValidationStage::Candidate
            || b.record().payload().aggregate != Aggregate::Pass
            || c.record().payload().aggregate != Aggregate::Pass
            || p.record().payload().environment != b.record().payload().environment
            || b.record().payload().environment != c.record().payload().environment
            || Some(compared.artifact()) != self.view.writer.active_artifact
            || c.record().payload().artifact_hash != Some(compared.artifact())
        {
            return Err(invalid(
                "review requires current passing preflight/baseline/candidate evidence",
            ));
        }
        let plan = |r: RecordRef| match h.resolve(r)? {
            RecordObject::ValidationPlan(p) => Ok(p),
            _ => Err(invalid("validation plan is unresolved")),
        };
        let first = plan(p.record().payload().validation_plan_ref)?;
        let comparison = plan(b.record().payload().validation_plan_ref)?;
        if comparison.reference() != c.record().payload().validation_plan_ref
            || first.record().payload().policy_ref != comparison.record().payload().policy_ref
        {
            return Err(invalid("review gate validation policy/plan changed"));
        }
        let policy = match h.resolve(comparison.record().payload().policy_ref)? {
            RecordObject::Policy(p) => p,
            _ => return Err(invalid("validation policy is unresolved")),
        };
        if policy
            .record()
            .payload()
            .configuration()
            .validation
            .optional_failure
            == crate::domain::policy::OptionalFailure::Block
            && b.record()
                .payload()
                .checks
                .iter()
                .chain(c.record().payload().checks.iter())
                .any(|r| {
                    r.result != crate::domain::validation::CheckStatus::Pass
                        && r.result != crate::domain::validation::CheckStatus::NotApplicable
                })
        {
            return Err(invalid(
                "an optional check blocks review under current policy",
            ));
        }
        let mut refs = vec![preflight, compared.baseline(), compared.candidate()];
        refs.sort_by_key(|r| r.record_id);
        Self::transition_at(
            &mut h,
            Transition::new(Some(Stage::Validating), Stage::AwaitingReview, None, None)
                .map_err(|_| invalid("invalid validated review transition"))?,
            refs,
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    /// Close a limited, non-executing inspection. INSPECTED is not an accepted
    /// export and makes no claim that unsupported content passed validation.
    pub fn finish_inspection(
        &mut self,
        at: crate::domain::identity::Timestamp,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        if h.mode != RunMode::Inspect
            || self.view.writer.stage != Stage::Analyzing
            || self.view.writer.unfinished_operation.is_some()
            || self.view.writer.applied_files.get() != 0
        {
            return Err(invalid(
                "only an analyzed non-mutating INSPECT run may finish inspection",
            ));
        }
        let refs = h
            .records
            .values()
            .filter(|r| matches!(r, RecordObject::Capture(_) | RecordObject::Finding(_)))
            .map(RecordObject::reference)
            .collect();
        let transition = Transition::new(
            Some(Stage::Analyzing),
            Stage::Terminal,
            Some(Outcome::Inspected),
            None,
        )
        .map_err(|_| invalid("invalid inspection transition"))?;
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::StateChanged,
                operation_id: None,
                record_refs: refs,
                transition: Some(transition),
            },
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    pub fn view(&self) -> Result<ReplayedView, IdentityError> {
        self.validate()?;
        Ok(self.view.clone())
    }
    pub fn history(&self) -> Result<History, IdentityError> {
        self.validate()
    }
    /// A serialized effect holds this sole writer immutably. Recheck its lease
    /// and persisted checkpoint without rehashing every immutable blob per file.
    pub fn unchanged(&self, expected: Checkpoint) -> Result<(), IdentityError> {
        self.check_files()?;
        if self.view.journal != expected || Self::saved_view(&self.db)? != self.view {
            return Err(invalid(
                "writer checkpoint changed during serialized export",
            ));
        }
        Ok(())
    }
    pub fn blob(&self, hash: crate::domain::identity::Digest) -> Result<Vec<u8>, IdentityError> {
        self.check_files()?;
        self.blobs.read(hash)
    }
    pub fn record_review(
        &mut self,
        expected: Checkpoint,
        review: &StoredRecord<crate::domain::records::ReviewPayload>,
        session: &crate::domain::records::Actor,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        use crate::domain::records::ReviewDecision;
        let mut h = self.wash_checkpoint(expected, Stage::AwaitingReview)?;
        let p = review.record().payload();
        if p.reviewer != *session
            || Some(p.artifact_hash) != self.view.writer.active_artifact
            || review.record().recorded_at() != at
        {
            return Err(invalid("stale review or session binding"));
        }
        let expected_payload =
            crate::review::summary::build(&h, session.clone(), p.decision, p.limitations.clone())?;
        if *p != expected_payload {
            return Err(invalid(
                "review bindings differ from the displayed current candidate",
            ));
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(review)?],
                ..Default::default()
            },
        )?;
        Self::add_at(&mut h, vec![review.reference()], at)?;
        match p.decision {
            ReviewDecision::ApproveExport => {}
            ReviewDecision::Rework => Self::transition_at(
                &mut h,
                Transition::new(Some(Stage::AwaitingReview), Stage::Planning, None, None)
                    .map_err(|_| invalid("invalid rework transition"))?,
                vec![review.reference()],
                at,
            )?,
            ReviewDecision::Reject => Self::transition_at(
                &mut h,
                Transition::new(
                    Some(Stage::AwaitingReview),
                    Stage::Terminal,
                    Some(Outcome::Cancelled),
                    Some(crate::domain::error::BuiltinReason::Cancelled.into()),
                )
                .map_err(|_| invalid("invalid rejected review transition"))?,
                vec![review.reference()],
                at,
            )?,
        }
        self.commit(h, WriteKind::Other)
    }
    pub fn authorize_export(
        &mut self,
        expected: Checkpoint,
        grant: &StoredRecord<AuthorizationPayload>,
        session: &crate::domain::records::Actor,
        at: Timestamp,
    ) -> Result<Checkpoint, IdentityError> {
        let mut h = self.wash_checkpoint(expected, Stage::AwaitingReview)?;
        let p = grant.record().payload();
        let review_ref = p
            .bindings
            .review_ref
            .ok_or(invalid("export grant omits review"))?;
        let latest = h
            .events
            .iter()
            .rev()
            .flat_map(|e| e.event().record_refs().iter())
            .find(|r| matches!(h.resolve(**r), Ok(RecordObject::Review(_))))
            .copied();
        if latest != Some(review_ref)
            || p.bindings.artifact_hash != self.view.writer.active_artifact
            || grant.record().recorded_at() > at
        {
            return Err(invalid("export grant targets stale approval"));
        }
        let RecordObject::Review(current) = h.resolve(review_ref)? else {
            return Err(invalid("review missing"));
        };
        let wanted = crate::review::summary::build(
            &h,
            session.clone(),
            crate::domain::records::ReviewDecision::ApproveExport,
            current.record().payload().limitations.clone(),
        )?;
        if current.record().payload() != &wanted {
            return Err(invalid(
                "approval belongs to an earlier plan or validation gate",
            ));
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(grant)?],
                ..Default::default()
            },
        )?;
        let token = p
            .bindings
            .destination_token
            .as_deref()
            .ok_or(invalid("export grant omits destination"))?;
        crate::review::binding::export_authority(
            &h,
            review_ref,
            grant.reference(),
            session,
            token,
            at,
        )?;
        Self::add_at(&mut h, vec![grant.reference()], at)?;
        let mut refs = vec![review_ref, grant.reference()];
        refs.sort_by_key(|r| r.record_id);
        Self::transition_at(
            &mut h,
            Transition::new(Some(Stage::AwaitingReview), Stage::Exporting, None, None)
                .map_err(|_| invalid("invalid export transition"))?,
            refs,
            at,
        )?;
        self.commit(h, WriteKind::Other)?;
        Ok(self.view.journal)
    }
    pub fn prepare_export(
        &mut self,
        expected: Checkpoint,
        manifest: &StoredRecord<crate::domain::records::ExportManifestPayload>,
        operation: OperationId,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let mut h = self.wash_checkpoint(expected, Stage::Exporting)?;
        if manifest.record().payload().evidence_checkpoint != expected
            || manifest.record().recorded_at() > at
        {
            return Err(invalid("export manifest checkpoint is stale"));
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(manifest)?],
                ..Default::default()
            },
        )?;
        Self::add_at(&mut h, vec![manifest.reference()], at)?;
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::ExportPrepared,
                operation_id: Some(operation),
                record_refs: vec![manifest.reference()],
                transition: None,
            },
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    pub fn publication_locator(
        &self,
        destination: &crate::export::publish::Destination,
        operation: OperationId,
    ) -> Result<(), IdentityError> {
        self.check_files()?;
        let mut f = blobs::create_private(
            &self
                .lease
                .root
                .join(format!("publication-{operation}.json")),
        )?;
        blobs::io(f.write_all(&serde_json::to_vec(&destination.locator(operation))?))?;
        blobs::io(f.sync_all())?;
        blobs::sync_directory(&self.lease.root)
    }
    fn try_reconcile_publication(&mut self) -> Result<bool, IdentityError> {
        let Some(op) = self.view.writer.unfinished_operation else {
            return Ok(false);
        };
        let path = self.lease.root.join(format!("publication-{op}.json"));
        blobs::private_file(&path)?;
        if blobs::io(fs::metadata(&path))?.len() > 65536 {
            return Err(invalid("publication locator exceeds bound"));
        }
        let locator: crate::export::publish::PublicationLocator =
            decode_json(&blobs::io(fs::read(path))?)?;
        if locator.operation != op {
            return Err(invalid("publication locator operation differs"));
        }
        let published = locator.recover()?;
        self.complete_export_inner(&published, journal::now()?, true)?;
        Ok(true)
    }
    pub fn complete_export(
        &mut self,
        published: &crate::export::publish::PublishedExport,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        self.complete_export_inner(published, at, false)
    }
    fn complete_export_inner(
        &mut self,
        published: &crate::export::publish::PublishedExport,
        at: Timestamp,
        reconciled: bool,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        let receipt = published.receipt();
        let p = receipt.record().payload();
        if self.view.writer.stage != Stage::Exporting
            || self.view.writer.unfinished_operation != Some(p.operation_id)
            || p.verified_at > at
        {
            return Err(invalid("publication does not match the pending export"));
        }
        published.verify()?;
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(receipt)?],
                ..Default::default()
            },
        )?;
        if reconciled {
            let intent = h
                .events
                .iter()
                .find(|e| {
                    e.event().event_type() == EventType::ExportPrepared
                        && e.event().operation_id() == Some(p.operation_id)
                })
                .ok_or(invalid("publication intent missing"))?
                .event_hash();
            let recovery = StoredRecord::new(crate::domain::records::RecordEnvelope::new(
                RecordId::from_random_bytes(journal::random_bytes()?),
                h.run_id,
                at,
                None,
                crate::domain::records::RecoveryPayload {
                    interrupted_operation_id: p.operation_id,
                    intent_event_hash: intent,
                    observed_artifact_hash: Some(p.output_artifact_hash),
                    receipt_ref: Some(receipt.reference()),
                    disposition: crate::domain::records::RecoveryDisposition::PublishedConfirmed,
                    action: crate::domain::records::RecoveryAction::ReconciledExport,
                    reason_code: "PROFILE_PUBLISHED_CONFIRMED"
                        .parse()
                        .map_err(|_| invalid("invalid recovery reason"))?,
                },
            )?)?;
            Self::merge(
                &mut h,
                EvidenceBatch {
                    records: vec![RecordObject::new(&recovery)?],
                    ..Default::default()
                },
            )?;
            journal::append(
                &mut h,
                EventData {
                    event_type: EventType::RecoveryRecorded,
                    operation_id: Some(p.operation_id),
                    record_refs: vec![recovery.reference()],
                    transition: None,
                },
                at,
            )?;
        }
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::ExportPublished,
                operation_id: Some(p.operation_id),
                record_refs: vec![receipt.reference()],
                transition: None,
            },
            at,
        )?;
        Self::transition_at(
            &mut h,
            Transition::new(
                Some(Stage::Exporting),
                Stage::Terminal,
                Some(Outcome::Exported),
                None,
            )
            .map_err(|_| invalid("invalid completed export transition"))?,
            vec![receipt.reference()],
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    pub fn orphan_blobs(&self) -> Result<Vec<crate::domain::identity::Digest>, IdentityError> {
        let h = self.validate()?;
        let pins = super::retention::pinned(&h)?;
        Ok(self
            .blobs
            .inventory()?
            .into_iter()
            .filter(|d| !pins.contains(d))
            .collect())
    }
    /// User-authorized orphan cleanup. Canonical records and every referenced
    /// blob remain available; no retention action widens export authority.
    pub fn retain(
        &mut self,
        expected: Checkpoint,
        planned: &StoredRecord<crate::domain::records::RetentionPayload>,
        at: Timestamp,
    ) -> Result<StoredRecord<crate::domain::records::RetentionPayload>, IdentityError> {
        use crate::domain::records::{ActorBasis, ActorKind, RetentionReason, RetentionStatus};
        self.check_files()?;
        if self.view.quarantined {
            return Err(invalid("quarantined evidence cannot be retained"));
        }
        let mut h = self.validate()?;
        let p = planned.record().payload();
        if self.view.journal != expected
            || self.view.writer.unfinished_operation.is_some()
            || self.view.writer.stage != Stage::Terminal
            || p.status != RetentionStatus::Planned
            || p.actor.kind != ActorKind::Human
            || p.actor.identity_basis != ActorBasis::LocalSession
            || p.reason != RetentionReason::OrphanCleanup
            || planned.record().recorded_at() != at
            || p.affected_blob_hashes.len() > 1024
        {
            return Err(invalid("explicit terminal orphan retention required"));
        }
        planned.verify_reference(&planned.reference(), h.run_id)?;
        let owner = h
            .records
            .values()
            .find_map(|r| {
                if let RecordObject::Run(r) = r {
                    Some(&r.record().payload().requested_by)
                } else {
                    None
                }
            })
            .ok_or(invalid("retention owner missing"))?;
        if &p.actor != owner {
            return Err(invalid("retention actor does not own the run"));
        }
        super::retention::check(&h, p)?;
        if h.records.values().any(|r|matches!(r,RecordObject::Retention(r)if r.record().payload().operation_id==p.operation_id)){return Err(invalid("retention operation ID already used"));}
        for hash in &p.affected_blob_hashes {
            self.blobs.read(*hash)?;
        }
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(planned)?],
                ..Default::default()
            },
        )?;
        Self::add_at(&mut h, vec![planned.reference()], at)?;
        self.commit(h, WriteKind::Other)?;
        let deletion = (|| {
            for hash in &p.affected_blob_hashes {
                let fresh = self.validate()?;
                super::retention::check(&fresh, p)?;
                self.blobs.remove_orphan(*hash)?;
            }
            Ok::<(), IdentityError>(())
        })();
        let mut h = self.validate()?;
        let at = journal::now()?;
        let mut result = p.clone();
        result.status = if deletion.is_ok() {
            RetentionStatus::Completed
        } else {
            RetentionStatus::Failed
        };
        result.effective_at = if deletion.is_ok() { Some(at) } else { None };
        let result = StoredRecord::new(crate::domain::records::RecordEnvelope::new(
            RecordId::from_random_bytes(journal::random_bytes()?),
            h.run_id,
            at,
            Some(planned.reference()),
            result,
        )?)?;
        Self::merge(
            &mut h,
            EvidenceBatch {
                records: vec![RecordObject::new(&result)?],
                ..Default::default()
            },
        )?;
        if deletion.is_ok() {
            journal::append(
                &mut h,
                EventData {
                    event_type: EventType::RetentionApplied,
                    operation_id: Some(p.operation_id),
                    record_refs: vec![result.reference()],
                    transition: None,
                },
                at,
            )?;
        } else {
            Self::add_at(&mut h, vec![result.reference()], at)?;
        }
        self.commit(h, WriteKind::Other)?;
        Ok(result)
    }
    pub fn events(&self) -> Result<Vec<StoredEvent>, IdentityError> {
        Ok(self.validate()?.events)
    }
    pub fn record<P: RecordPayload>(
        &self,
        reference: crate::domain::identity::RecordRef,
    ) -> Result<StoredRecord<P>, IdentityError> {
        let h = self.validate()?;
        StoredRecord::from_json(&h.resolve(reference)?.bytes()?)
    }
    pub fn diagnostic_bytes(
        &self,
        reference: &crate::domain::identity::BlobRef,
    ) -> Result<Vec<u8>, IdentityError> {
        self.validate()?;
        let bytes = self.blobs.read(reference.digest)?;
        reference.verify(Some(&bytes))?;
        Ok(bytes)
    }
    fn writable(&self) -> Result<(), IdentityError> {
        if self.view.quarantined || self.view.writer.stage == Stage::Terminal {
            return Err(invalid("this run is closed; start a new run"));
        }
        Ok(())
    }
    fn recover_interrupted(&mut self) -> Result<(), IdentityError> {
        let mut h = self.validate()?;
        let at = journal::now()?;
        if let Some(op) = self.view.writer.unfinished_operation {
            let intent = h
                .events
                .iter()
                .find(|e| {
                    matches!(
                        e.event().event_type(),
                        EventType::MutationIntent | EventType::ExportPrepared
                    ) && e.event().operation_id() == Some(op)
                })
                .ok_or(invalid("unfinished operation has no intent"))?
                .event_hash();
            let observation = recovery::interrupted_mutation(
                h.run_id,
                op,
                intent,
                RecordId::from_random_bytes(journal::random_bytes()?),
                at,
            )?;
            let r = observation.reference();
            h.records
                .insert(r.record_id, RecordObject::new(&observation)?);
            journal::append(
                &mut h,
                EventData {
                    event_type: EventType::RecoveryRecorded,
                    operation_id: Some(op),
                    record_refs: vec![r],
                    transition: None,
                },
                at,
            )?;
        }
        let transition = Transition::new(
            Some(self.view.writer.stage),
            Stage::Terminal,
            Some(Outcome::Incomplete),
            Some(crate::domain::error::BuiltinReason::EffectUncertain.into()),
        )
        .map_err(|_| invalid("cannot close interrupted run"))?;
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::StateChanged,
                operation_id: None,
                record_refs: vec![],
                transition: Some(transition),
            },
            at,
        )?;
        self.commit(h, WriteKind::Other)
    }
    #[cfg(test)]
    fn crash_boundary(root: &Path) -> ! {
        // The parent kills this process with SIGKILL after seeing the marker.
        // No Rust/SQLite destructor or orderly process shutdown runs.
        let mut marker = blobs::create_private(&root.join("test-crash-boundary")).unwrap();
        marker.write_all(b"ready").unwrap();
        marker.sync_all().unwrap();
        loop {
            std::thread::park();
        }
    }
    #[cfg(test)]
    pub(crate) fn inject(&mut self, fault: Fault) {
        self.fault = fault;
    }
}
impl MutationJournal for SqliteJournal {
    fn checkpoint(&self) -> Result<WriterCheckpoint, IdentityError> {
        Ok(self.view()?.writer)
    }
    fn revocations(&self) -> Result<Vec<StoredRecord<RevocationPayload>>, IdentityError> {
        Ok(self
            .validate()?
            .records
            .values()
            .filter_map(|r| match r {
                RecordObject::Revocation(r) => Some(r.clone()),
                _ => None,
            })
            .collect())
    }
    fn begin(&mut self, intent: &MutationIntent, at: Timestamp) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        h.verify_intent(intent)?;
        if self.view.writer.stage != Stage::Transforming
            || self.view.writer.unfinished_operation.is_some()
            || self.view.writer.active_artifact != Some(intent.input_hash)
            || h.intents.contains_key(&intent.operation_id)
        {
            return Err(invalid("duplicate, stale or out-of-stage mutation intent"));
        }
        h.intents.insert(intent.operation_id, intent.clone());
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::MutationIntent,
                operation_id: Some(intent.operation_id),
                record_refs: journal::intent_refs(intent),
                transition: None,
            },
            at,
        )?;
        self.commit(h, WriteKind::Intent)
    }
    fn promote(
        &mut self,
        applied: &StoredRecord<TransformationPayload>,
        candidate: &Candidate,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        let payload = applied.record().payload();
        if self.view.writer.unfinished_operation != Some(payload.operation_id) {
            return Err(invalid("promotion lacks current pending intent"));
        }
        candidate
            .verify()
            .map_err(|_| invalid("candidate verification failed before promotion"))?;
        for e in candidate.manifest().entries() {
            if let Entry::File {
                path, blob_hash, ..
            } = e
            {
                let bytes = blobs::io(fs::read(candidate.path().join(path.as_str())))?;
                self.blobs.put(*blob_hash, &bytes)?;
            }
        }
        let hash = candidate.manifest().digest()?;
        if h.intents[&payload.operation_id].expected_hash != hash {
            return Err(invalid("candidate differs from expected intent artifact"));
        }
        h.manifests.insert(hash, candidate.manifest().clone());
        let object = RecordObject::new(applied)?;
        if h.records.contains_key(&object.reference().record_id) {
            return Err(invalid("transformation record ID already exists"));
        }
        h.records.insert(object.reference().record_id, object);
        let at = applied.record().recorded_at();
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::MutationCompleted,
                operation_id: Some(payload.operation_id),
                record_refs: vec![applied.reference()],
                transition: None,
            },
            at,
        )?;
        let transition = Transition::new(Some(Stage::Transforming), Stage::Validating, None, None)
            .map_err(|_| invalid("invalid mutation completion transition"))?;
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::StateChanged,
                operation_id: None,
                record_refs: vec![applied.reference()],
                transition: Some(transition),
            },
            at,
        )?;
        self.commit(h, WriteKind::Promotion)
    }
    fn abort(&mut self, operation: OperationId) -> Result<(), IdentityError> {
        self.writable()?;
        let mut h = self.validate()?;
        if self.view.writer.unfinished_operation != Some(operation) {
            return Err(invalid("abort has no matching unfinished operation"));
        }
        journal::append(
            &mut h,
            EventData {
                event_type: EventType::MutationAborted,
                operation_id: Some(operation),
                record_refs: vec![],
                transition: None,
            },
            journal::now()?,
        )?;
        self.commit(h, WriteKind::Other)
    }
    fn append_revocation(
        &mut self,
        revocation: &StoredRecord<RevocationPayload>,
    ) -> Result<(), IdentityError> {
        self.writable()?;
        self.prepare(EvidenceBatch {
            records: vec![RecordObject::new(revocation)?],
            ..Default::default()
        })
    }
}
