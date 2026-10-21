//! Closed model messages and exact request-to-proposal binding.
//!
//! Generated text carries no executable commands or authority. The application
//! assigns identities, supplies complete captured files and computes new hashes.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Model dispatch consumers are being integrated.")
)]
use super::{
    identity::{Digest, IdentityError, OperationId, RelativePath, WireVersion, decode_json},
    validation::{closed, invalid, nonblank, tags},
};
use std::collections::{BTreeMap, BTreeSet};
pub const MAX_FRAME: usize = 262144;
pub const MAX_FILES: usize = 4;
pub const MAX_FILE_BYTES: usize = 8192;
pub const MAX_REPLACEMENT_BYTES: usize = 65536;
tags!(IntentKind{RemoveMarker=>"REMOVE_MARKER",EditMetadata=>"EDIT_METADATA",Refactor=>"REFACTOR"});
tags!(ContextRole{Editable=>"EDITABLE",ReadOnly=>"READ_ONLY"});
tags!(ProposalStatus{Proposal=>"PROPOSAL",NoChange=>"NO_CHANGE",Unsupported=>"UNSUPPORTED"});
closed!(Intent{intent_id:OperationId,kind:IntentKind,instruction:String,target_paths:Vec<RelativePath>});
closed!(ContextFile {
    path: RelativePath,
    blob_hash: Digest,
    role: ContextRole,
    content_utf8: String
});
closed!(ModelRequest{schema_version:WireVersion,call_id:OperationId,artifact_hash:Digest,intents:Vec<Intent>,files:Vec<ContextFile>});
closed!(ProposedChange{intent_ids:Vec<OperationId>,path:RelativePath,before_blob_hash:Digest,replacement_utf8:String});
closed!(ModelProposal{schema_version:WireVersion,call_id:OperationId,artifact_hash:Digest,status:ProposalStatus,changes:Vec<ProposedChange>,limitations:Vec<String>});
impl Intent {
    pub fn validate(&self) -> Result<(), IdentityError> {
        nonblank(&self.instruction)?;
        if self.instruction.len() > 4096
            || self.target_paths.is_empty()
            || self.target_paths.len() > MAX_FILES
            || self.target_paths.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(invalid("invalid intent bounds or target order"));
        }
        Ok(())
    }
}
impl ContextFile {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.content_utf8.len() > MAX_FILE_BYTES
            || Digest::of_bytes(self.content_utf8.as_bytes()) != self.blob_hash
        {
            return Err(invalid(
                "context file exceeds bounds or differs from captured hash",
            ));
        }
        Ok(())
    }
}
impl ModelRequest {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.files.is_empty()
            || self.files.len() > MAX_FILES
            || self.intents.is_empty()
            || self.intents.len() > 32
            || self.files.windows(2).any(|w| w[0].path >= w[1].path)
            || self
                .intents
                .windows(2)
                .any(|w| w[0].intent_id >= w[1].intent_id)
        {
            return Err(invalid("invalid request file/intent inventory"));
        }
        for f in &self.files {
            f.validate()?;
        }
        for intent in &self.intents {
            intent.validate()?;
            if intent.target_paths.iter().any(|p| {
                !self
                    .files
                    .iter()
                    .any(|f| f.path == *p && f.role == ContextRole::Editable)
            }) {
                return Err(invalid("intent target is not an editable context file"));
            }
        }
        Ok(())
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_FRAME {
            return Err(invalid("oversized model request"));
        }
        decode_json(bytes)
    }
}
impl ProposedChange {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.intent_ids.is_empty()
            || self.intent_ids.len() > 32
            || self.intent_ids.windows(2).any(|w| w[0] >= w[1])
            || self.replacement_utf8.len() > MAX_REPLACEMENT_BYTES
        {
            return Err(invalid("invalid proposed change bounds"));
        }
        Ok(())
    }
}
impl ModelProposal {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.changes.len() > MAX_FILES
            || self.limitations.len() > 32
            || (self.status == ProposalStatus::Proposal) == self.changes.is_empty()
        {
            return Err(invalid("proposal status or size disagrees with changes"));
        }
        let mut paths = BTreeSet::new();
        let mut bytes = 0usize;
        for c in &self.changes {
            c.validate()?;
            bytes = bytes
                .checked_add(c.replacement_utf8.len())
                .ok_or(IdentityError::InvalidUInt)?;
            if !paths.insert(&c.path) || bytes > MAX_REPLACEMENT_BYTES {
                return Err(invalid(
                    "duplicate proposal path or excessive replacement bytes",
                ));
            }
        }
        for l in &self.limitations {
            nonblank(l)?;
            if l.len() > 4096 {
                return Err(invalid("oversized model limitation"));
            }
        }
        Ok(())
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_FRAME {
            return Err(invalid("oversized model proposal"));
        }
        decode_json(bytes)
    }
    pub fn verify_request(&self, request: &ModelRequest) -> Result<(), IdentityError> {
        self.validate()?;
        request.validate()?;
        if self.call_id != request.call_id || self.artifact_hash != request.artifact_hash {
            return Err(invalid("proposal call or artifact binding differs"));
        }
        let intents = request
            .intents
            .iter()
            .map(|i| (i.intent_id, i))
            .collect::<BTreeMap<_, _>>();
        for c in &self.changes {
            let f = request
                .files
                .iter()
                .find(|f| f.path == c.path)
                .ok_or(invalid("proposal path absent from context"))?;
            if f.role != ContextRole::Editable
                || f.blob_hash != c.before_blob_hash
                || f.content_utf8 == c.replacement_utf8
            {
                return Err(invalid(
                    "proposal targets read-only, stale or unchanged bytes",
                ));
            }
            for id in &c.intent_ids {
                if intents
                    .get(id)
                    .is_none_or(|i| !i.target_paths.contains(&c.path))
                {
                    return Err(invalid("proposal cites an absent or unrelated intent"));
                }
            }
        }
        Ok(())
    }
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::domain::identity::canonical_json;
    pub fn request() -> ModelRequest {
        ModelRequest {
            schema_version: WireVersion::V0_1_0,
            call_id: OperationId::from_random_bytes([1; 16]),
            artifact_hash: Digest::of_bytes(b"artifact"),
            intents: vec![Intent {
                intent_id: OperationId::from_random_bytes([2; 16]),
                kind: IntentKind::Refactor,
                instruction: "Rename local value".into(),
                target_paths: vec!["src/a.rs".parse().unwrap()],
            }],
            files: vec![ContextFile {
                path: "src/a.rs".parse().unwrap(),
                blob_hash: Digest::of_bytes(b"fn old() {}\r\n"),
                role: ContextRole::Editable,
                content_utf8: "fn old() {}\r\n".into(),
            }],
        }
    }
    pub fn proposal() -> ModelProposal {
        let r = request();
        ModelProposal {
            schema_version: WireVersion::V0_1_0,
            call_id: r.call_id,
            artifact_hash: r.artifact_hash,
            status: ProposalStatus::Proposal,
            changes: vec![ProposedChange {
                intent_ids: vec![r.intents[0].intent_id],
                path: r.files[0].path.clone(),
                before_blob_hash: r.files[0].blob_hash,
                replacement_utf8: "fn new() {}\r\n".into(),
            }],
            limitations: vec![],
        }
    }
    #[test]
    fn proposal_rejects_stale_ids_hashes_intents_readonly_paths_and_duplicates() {
        let r = request();
        let p = proposal();
        p.verify_request(&r).unwrap();
        for n in 0..8 {
            let mut q = p.clone();
            match n {
                0 => q.call_id = OperationId::from_random_bytes([9; 16]),
                1 => q.artifact_hash = Digest::of_bytes(b"other"),
                2 => q.changes[0].path = "other.rs".parse().unwrap(),
                3 => q.changes[0].before_blob_hash = Digest::of_bytes(b"other"),
                4 => q.changes[0].intent_ids[0] = OperationId::from_random_bytes([9; 16]),
                5 => q.changes.push(q.changes[0].clone()),
                6 => q.changes[0].replacement_utf8 = r.files[0].content_utf8.clone(),
                _ => q.status = ProposalStatus::NoChange,
            }
            assert!(q.verify_request(&r).is_err(), "case {n}");
        }
        let mut r = r;
        r.files[0].role = ContextRole::ReadOnly;
        assert!(p.verify_request(&r).is_err());
    }
    #[test]
    fn closed_messages_reject_duplicate_unknown_positional_trailing_and_invalid_unicode() {
        let bytes = serde_json::to_vec(&proposal()).unwrap();
        for bad in [
            b"[]".to_vec(),
            [bytes.clone(), b" trailing".to_vec()].concat(),
            bytes.iter().copied().chain(b"{}".iter().copied()).collect(),
            String::from_utf8(bytes.clone())
                .unwrap()
                .replacen('{', "{\"status\":\"PROPOSAL\",", 1)
                .into_bytes(),
            String::from_utf8(bytes.clone())
                .unwrap()
                .replacen('{', "{\"tool_calls\":[],", 1)
                .into_bytes(),
            String::from_utf8(bytes)
                .unwrap()
                .replace("fn new() {}\\r\\n", "\\ud800")
                .into_bytes(),
        ] {
            assert!(ModelProposal::from_bytes(&bad).is_err());
        }
        assert!(ModelProposal::from_bytes(&vec![b' '; MAX_FRAME + 1]).is_err());
    }
    #[test]
    fn full_file_context_and_replacement_bytes_are_exact() {
        let r = request();
        let bytes = serde_json::to_vec(&r).unwrap();
        assert_eq!(ModelRequest::from_bytes(&bytes).unwrap(), r);
        let p = proposal();
        let bytes = canonical_json(&serde_json::to_vec(&p).unwrap()).unwrap();
        assert_eq!(ModelProposal::from_bytes(&bytes).unwrap(), p);
        let mut r = r;
        r.files[0].content_utf8.push('x');
        assert!(r.validate().is_err());
        let mut p = p;
        p.changes[0].replacement_utf8 = "x".repeat(MAX_REPLACEMENT_BYTES + 1);
        assert!(p.validate().is_err());
    }
    #[test]
    fn nochange_and_unsupported_are_valid_observations_without_fabricated_changes() {
        for status in [ProposalStatus::NoChange, ProposalStatus::Unsupported] {
            let mut p = proposal();
            p.status = status;
            p.changes.clear();
            p.verify_request(&request()).unwrap();
        }
    }
}
