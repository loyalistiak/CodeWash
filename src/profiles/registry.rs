//! Immutable canonical profile/configuration resolution with exact pins.
//!
//! Installing bytes records identity only. Runtime qualification is a separate
//! measured operation and never follows from a profile name or valid schema.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "Registry consumers are being integrated.")
)]
use crate::domain::{
    identity::{Digest, IdentityError, canonical_json, decode_json},
    policy::ProfilePin,
    profiles::{CheckDefinition, Definition, DocumentPin, ProfileDocument},
    validation::{CheckSpec, invalid},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Registry {
    profiles: BTreeMap<(String, String), (Digest, ProfileDocument, Vec<u8>)>,
    documents: BTreeMap<String, (Digest, Vec<u8>)>,
}
impl Registry {
    pub fn insert(&mut self, pin: &ProfilePin, bytes: &[u8]) -> Result<(), IdentityError> {
        pin.verify_bytes(Some(bytes))?;
        if canonical_json(bytes)? != bytes {
            return Err(invalid("profile bytes must already be canonical"));
        }
        let doc: ProfileDocument = decode_json(bytes)?;
        doc.validate()?;
        if doc.profile_id != pin.profile_id || doc.profile_version != pin.profile_version {
            return Err(invalid("profile name/version does not match its pin"));
        }
        let key = (pin.profile_id.clone(), pin.profile_version.clone());
        if self
            .profiles
            .get(&key)
            .is_some_and(|(hash, _, old)| *hash != pin.digest || old != bytes)
        {
            return Err(invalid("profile name/version is immutable"));
        }
        self.profiles.insert(key, (pin.digest, doc, bytes.to_vec()));
        Ok(())
    }
    pub fn document(&mut self, pin: &DocumentPin, bytes: &[u8]) -> Result<(), IdentityError> {
        pin.validate()?;
        if Digest::of_bytes(bytes) != pin.digest {
            return Err(IdentityError::DigestMismatch);
        }
        if self
            .documents
            .get(&pin.name)
            .is_some_and(|(hash, old)| *hash != pin.digest || old != bytes)
        {
            return Err(invalid("configuration name is immutable"));
        }
        self.documents
            .insert(pin.name.clone(), (pin.digest, bytes.to_vec()));
        Ok(())
    }
    pub fn resolve(&self, pin: &ProfilePin) -> Result<&ProfileDocument, IdentityError> {
        let (hash, doc, _) = self
            .profiles
            .get(&(pin.profile_id.clone(), pin.profile_version.clone()))
            .ok_or(invalid("profile is unavailable"))?;
        if *hash != pin.digest {
            return Err(IdentityError::DigestMismatch);
        }
        Ok(doc)
    }
    pub fn bytes(&self, pin: &ProfilePin) -> Result<&[u8], IdentityError> {
        self.resolve(pin)?;
        Ok(&self.profiles[&(pin.profile_id.clone(), pin.profile_version.clone())].2)
    }
    pub fn configuration(&self, pin: &DocumentPin) -> Result<&[u8], IdentityError> {
        let (hash, bytes) = self
            .documents
            .get(&pin.name)
            .ok_or(invalid("configuration is unavailable"))?;
        if *hash != pin.digest {
            return Err(IdentityError::DigestMismatch);
        }
        Ok(bytes)
    }
    pub fn check(&self, spec: &CheckSpec) -> Result<&CheckDefinition, IdentityError> {
        spec.validate()?;
        match &self.resolve(&spec.configuration.profile)?.definition {
            Definition::Check(check)
                if check.tool == spec.tool && check.settings.category() == spec.category =>
            {
                Ok(check)
            }
            _ => Err(invalid("check/profile/tool/category binding mismatch")),
        }
    }
    pub fn attachments(
        &self,
        pin: &ProfilePin,
    ) -> Result<BTreeMap<Digest, Vec<u8>>, IdentityError> {
        let mut result = BTreeMap::new();
        let mut active = BTreeSet::new();
        self.collect(pin, &mut active, &mut result)?;
        Ok(result)
    }
    fn collect(
        &self,
        pin: &ProfilePin,
        active: &mut BTreeSet<Digest>,
        out: &mut BTreeMap<Digest, Vec<u8>>,
    ) -> Result<(), IdentityError> {
        if out.contains_key(&pin.digest) {
            return Ok(());
        }
        if active.len() >= 64 || !active.insert(pin.digest) {
            return Err(invalid("profile dependency cycle or depth exceeded"));
        }
        let document = self.resolve(pin)?;
        let pins: Vec<&DocumentPin> = match &document.definition {
            Definition::Runner(d) => vec![&d.seccomp, &d.environment, &d.dependency_snapshot],
            Definition::Model(d) => vec![
                &d.seccomp,
                &d.environment,
                &d.weight_manifest,
                &d.template,
                &d.tokenizer,
                &d.request_template,
                &d.response_schema,
            ],
            Definition::Check(d) => {
                if let Some(runner) = &d.runner_profile {
                    self.collect(runner, active, out)?;
                }
                match &d.settings {
                    crate::domain::profiles::Settings::Rust { rustfmt_config, .. } => {
                        vec![rustfmt_config]
                    }
                    crate::domain::profiles::Settings::Dependency {
                        config,
                        advisory_snapshot,
                        ..
                    } => vec![config, advisory_snapshot],
                    crate::domain::profiles::Settings::Core { ruleset, .. } => vec![ruleset],
                }
            }
        };
        for p in pins {
            out.insert(p.digest, self.configuration(p)?.to_vec());
        }
        out.insert(pin.digest, self.bytes(pin)?.to_vec());
        active.remove(&pin.digest);
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::validation::plan::tests::{Fixture, doc};
    #[test]
    fn profile_names_and_versions_are_immutable_and_raw_pins_are_exact() {
        let mut f = Fixture::new();
        let pin = f.profiles.comparison[0].clone();
        let bytes = f.registry.bytes(&pin).unwrap().to_vec();
        f.registry.insert(&pin, &bytes).unwrap();
        let mut changed = f.registry.resolve(&pin).unwrap().clone();
        let Definition::Check(d) = &mut changed.definition else {
            panic!()
        };
        d.timeout_ms = crate::domain::identity::UInt::new(2);
        let bytes = canonical_json(&serde_json::to_vec(&changed).unwrap()).unwrap();
        let mut other = pin.clone();
        other.digest = Digest::of_bytes(&bytes);
        assert!(f.registry.insert(&other, &bytes).is_err());
        other.profile_version = "2".into();
        assert!(f.registry.insert(&other, &bytes).is_err());
        let pretty = serde_json::to_vec_pretty(&changed).unwrap();
        other = pin;
        other.digest = Digest::of_bytes(&pretty);
        assert!(f.registry.insert(&other, &pretty).is_err());
    }
    #[test]
    fn configuration_identity_and_complete_profile_attachment_closure_are_verified() {
        let mut f = Fixture::new();
        let config = doc(&mut f.registry, "independent", b"original");
        let changed = DocumentPin {
            name: config.name.clone(),
            digest: Digest::of_bytes(b"changed"),
        };
        assert!(f.registry.document(&changed, b"changed").is_err());
        assert!(f.registry.configuration(&changed).is_err());
        let pin = &f.profiles.comparison[0];
        let attachments = f.registry.attachments(pin).unwrap();
        assert!(attachments.len() >= 6);
        for (hash, bytes) in attachments {
            assert_eq!(hash, Digest::of_bytes(&bytes));
        }
        let document = f.registry.resolve(pin).unwrap().clone();
        let bytes = f.registry.bytes(pin).unwrap().to_vec();
        let mut incomplete = Registry::default();
        incomplete.insert(pin, &bytes).unwrap();
        assert!(incomplete.attachments(pin).is_err());
        assert!(matches!(document.definition, Definition::Check(_)));
    }
}
