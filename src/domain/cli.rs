//! Versioned presentation messages. These views never authorize effects.
use super::{
    identity::{Digest, IdentityError, RecordRef, RunId, UInt, WireVersion},
    lifecycle::{Outcome, Stage},
    validation::{closed, invalid, tags},
};
tags!(MessageKind{Status=>"STATUS",Gate=>"GATE",Result=>"RESULT",Error=>"ERROR"});
tags!(GateKind{Run=>"RUN",Finding=>"FINDING",Change=>"CHANGE",Candidate=>"CANDIDATE",Export=>"EXPORT"});
tags!(Unit{Files=>"FILES",Checks=>"CHECKS",ModelCalls=>"MODEL_CALLS"});
closed!(Counts{completed:UInt,#[serde(deserialize_with="super::validation::nullable")]total:Option<UInt>,unit:Unit});
closed!(CliMessage{
    schema_version:WireVersion,kind:MessageKind,#[serde(deserialize_with="super::validation::nullable")]run_id:Option<RunId>,#[serde(deserialize_with="super::validation::nullable")]stage:Option<Stage>,#[serde(deserialize_with="super::validation::nullable")]outcome:Option<Outcome>,#[serde(deserialize_with="super::validation::nullable")]gate:Option<GateKind>,
    #[serde(deserialize_with="super::validation::nullable")]artifact_hash:Option<Digest>,#[serde(deserialize_with="super::validation::nullable")]code:Option<String>,message:String,#[serde(deserialize_with="super::validation::nullable")]counts:Option<Counts>,record_refs:Vec<RecordRef>,limitations:Vec<String>,#[serde(deserialize_with="super::validation::nullable")]next_action:Option<String>
});
impl Counts {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.total.is_some_and(|t| self.completed > t) {
            return Err(invalid("invalid measured counts"));
        }
        Ok(())
    }
}
impl CliMessage {
    pub fn utility(kind: MessageKind, code: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            schema_version: WireVersion::V0_1_0,
            kind,
            run_id: None,
            stage: None,
            outcome: None,
            gate: None,
            artifact_hash: None,
            code: code.map(str::to_owned),
            message: message.into(),
            counts: None,
            record_refs: vec![],
            limitations: vec![],
            next_action: None,
        }
    }
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.message.trim().is_empty()
            || self.message.len() > 65536
            || self.record_refs.len() > 10000
            || self.limitations.len() > 1000
            || (self.kind == MessageKind::Gate) != self.gate.is_some()
            || self.outcome.is_some() && self.stage != Some(Stage::Terminal)
            || self.stage == Some(Stage::Terminal) && self.outcome.is_none()
            || self
                .counts
                .as_ref()
                .is_some_and(|c| c.total.is_some_and(|t| c.completed > t))
        {
            return Err(invalid("invalid CLI presentation message"));
        }
        Ok(())
    }
    pub fn exit(&self) -> u8 {
        match self.outcome {
            Some(Outcome::Exported | Outcome::Inspected) => 0,
            Some(Outcome::Blocked) => 3,
            Some(Outcome::Failed) => 4,
            Some(Outcome::Incomplete) => 5,
            Some(Outcome::Cancelled) => 130,
            None => {
                if self.kind == MessageKind::Error {
                    2
                } else {
                    0
                }
            }
        }
    }
}
