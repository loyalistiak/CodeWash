//! Trusted policy inheritance and restrictive effective-policy compilation.
//!
//! Resolve exact typed records within a caller-selected run, then intersect
//! stable-ID allow rules and retain every restriction. The result can become a
//! new POLICY record; it grants no authority and does not qualify profiles.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Policy evaluation and application consumers are pending."
    )
)]

use crate::domain::{
    identity::{IdentityError, RecordId, RecordRef, RunId, Timestamp},
    policy::{Action, AutomationMode, OptionalFailure, PolicyConfiguration, Rule},
    records::{PolicyPayload, RecordEnvelope, StoredRecord},
};
use std::collections::{BTreeMap, BTreeSet};

/// Explicit bounds on unique graph nodes and total inherited-reference edges.
#[derive(Clone, Copy, Debug)]
pub struct CompileLimits {
    pub max_records: usize,
    pub max_edges: usize,
}

/// Immutable verified compilation with the complete source closure for audit.
#[derive(Clone, Debug)]
pub struct CompiledPolicy {
    run_id: RunId,
    root: RecordRef,
    sources: Vec<RecordRef>,
    configuration: PolicyConfiguration,
}
impl CompiledPolicy {
    pub fn root(&self) -> RecordRef {
        self.root
    }
    pub fn sources(&self) -> &[RecordRef] {
        &self.sources
    }
    pub fn configuration(&self) -> &PolicyConfiguration {
        &self.configuration
    }
    /// Create a new envelope before persistence/granting. The root remains a dependency.
    pub fn into_record(
        self,
        policy_id: String,
        policy_version: String,
        record_id: RecordId,
        recorded_at: Timestamp,
    ) -> Result<RecordEnvelope<PolicyPayload>, IdentityError> {
        RecordEnvelope::new(
            record_id,
            self.run_id,
            recorded_at,
            None,
            PolicyPayload::new(policy_id, policy_version, self.configuration)?,
        )
    }
}
fn invalid(message: &'static str) -> IdentityError {
    IdentityError::InvalidDocument(message)
}

/// The resolver must return a POLICY record; wrong payloads cannot enter this API.
/// Every supplied record is revalidated for exact ID/hash and expected run.
pub fn compile(
    root: RecordRef,
    expected_run: RunId,
    limits: CompileLimits,
    mut resolve: impl FnMut(&RecordRef) -> Result<StoredRecord<PolicyPayload>, IdentityError>,
) -> Result<CompiledPolicy, IdentityError> {
    let nodes = graph(root, limits, |reference| {
        let stored = resolve(reference)?;
        stored.verify_reference(reference, expected_run)?;
        Ok(stored.record().payload().configuration().clone())
    })?;
    // Reject conflicting non-null pins even if another layer disables inference.
    let mut model_pin = None;
    let mut declarations: BTreeMap<&str, &Rule> = BTreeMap::new();
    for (_, config) in nodes.values() {
        if let Some(pin) = &config.model.profile {
            if model_pin.is_some_and(|previous| previous != pin) {
                return Err(invalid("inherited model profile pins conflict"));
            }
            model_pin = Some(pin);
        }
        // Check every declaration before intersection can remove a rule ID.
        for rule in &config.rules {
            if let Some(previous) = declarations.insert(&rule.rule_id, rule) {
                if previous.is_permissive() && rule.is_permissive() {
                    previous.intersect_allow(rule)?;
                } else if normalized_rule(previous) != normalized_rule(rule) {
                    return Err(invalid("inherited rule ID has incompatible declarations"));
                }
            }
        }
    }
    let mut configuration = nodes
        .get(&root.record_id)
        .ok_or(invalid("root policy is missing"))?
        .1
        .clone();
    // Fold each declaration once, in stable ID order, including shared ancestors.
    for (id, (_, inherited)) in &nodes {
        if *id != root.record_id {
            configuration = restrict(&configuration, inherited)?;
        }
    }
    canonicalize(&mut configuration);
    configuration.inherited_policy_refs = vec![root];
    configuration.validate()?;
    Ok(CompiledPolicy {
        run_id: expected_run,
        root,
        sources: nodes.values().map(|(reference, _)| *reference).collect(),
        configuration,
    })
}

// Iterative DFS avoids a call-stack dependency on untrusted inheritance depth.
// This helper separates graph correctness from storage/hash verification.
fn graph(
    root: RecordRef,
    limits: CompileLimits,
    mut resolve: impl FnMut(&RecordRef) -> Result<PolicyConfiguration, IdentityError>,
) -> Result<BTreeMap<RecordId, (RecordRef, PolicyConfiguration)>, IdentityError> {
    if limits.max_records == 0 {
        return Err(invalid("policy record budget must be positive"));
    }
    let mut nodes = BTreeMap::new();
    let mut active = BTreeSet::new();
    let mut completed = BTreeSet::new();
    let mut stack = vec![(root, false)];
    let mut edges = 0usize;
    while let Some((reference, exit)) = stack.pop() {
        let id = reference.record_id;
        if exit {
            active.remove(&id);
            completed.insert(id);
            continue;
        }
        if let Some((prior, _)) = nodes.get(&id) {
            let prior: &RecordRef = prior;
            if prior.record_hash != reference.record_hash {
                return Err(invalid("inherited record ID has conflicting hashes"));
            }
        }
        if active.contains(&id) {
            return Err(invalid("policy inheritance cycle"));
        }
        if completed.contains(&id) {
            continue;
        }
        if nodes.len() >= limits.max_records {
            return Err(invalid("policy record budget exceeded"));
        }
        let config = resolve(&reference)?;
        config.validate()?;
        edges = edges
            .checked_add(config.inherited_policy_refs.len())
            .ok_or(invalid("policy edge budget overflow"))?;
        if edges > limits.max_edges {
            return Err(invalid("policy edge budget exceeded"));
        }
        active.insert(id);
        stack.push((reference, true));
        for parent in config.inherited_policy_refs.iter().rev() {
            stack.push((*parent, false));
        }
        nodes.insert(id, (reference, config));
    }
    Ok(nodes)
}

fn canonicalize(config: &mut PolicyConfiguration) {
    config.rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    for rule in &mut config.rules {
        rule.matcher.scope.paths.sort();
        rule.matcher.detector_rule_ids.sort();
    }
    config.protected_paths.sort();
    config.validation.required_categories.sort();
    config.automation.automatic_rule_ids.sort();
}

fn normalized_rule(rule: &Rule) -> Rule {
    let mut rule = rule.clone();
    rule.matcher.scope.paths.sort();
    rule.matcher.detector_rule_ids.sort();
    rule
}

fn restrict(
    a: &PolicyConfiguration,
    b: &PolicyConfiguration,
) -> Result<PolicyConfiguration, IdentityError> {
    a.validate()?;
    b.validate()?;
    if a.execution.profile != b.execution.profile {
        return Err(invalid("inherited execution profile pins conflict"));
    }
    let mut result = a.clone();
    result.model.profile = match (&a.model.profile, &b.model.profile) {
        (Some(a), Some(b)) if a != b => {
            return Err(invalid("inherited model profile pins conflict"));
        }
        (Some(a), Some(_)) => Some(a.clone()),
        _ => None,
    };
    result.execution.limits = a.execution.limits.intersection(&b.execution.limits)?;
    result.budget_caps = a.budget_caps.intersection(&b.budget_caps);
    result.protected_paths = a
        .protected_paths
        .iter()
        .chain(&b.protected_paths)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    result.validation.required_categories = a
        .validation
        .required_categories
        .iter()
        .chain(&b.validation.required_categories)
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if b.validation.optional_failure == OptionalFailure::Block {
        result.validation.optional_failure = OptionalFailure::Block;
    }

    let left: BTreeMap<_, _> = a.rules.iter().map(|r| (&r.rule_id, r)).collect();
    let right: BTreeMap<_, _> = b.rules.iter().map(|r| (&r.rule_id, r)).collect();
    let ids: BTreeSet<_> = left.keys().chain(right.keys()).copied().collect();
    let mut rules: Vec<Rule> = vec![];
    for id in ids {
        match (left.get(id), right.get(id)) {
            (Some(a), Some(b)) if a.is_permissive() && b.is_permissive() => {
                if let Some(rule) = a.intersect_allow(b)? {
                    rules.push(rule);
                }
            }
            (Some(a), Some(b)) => {
                let a = normalized_rule(a);
                let b = normalized_rule(b);
                if a != b {
                    return Err(invalid("inherited rule ID has incompatible declarations"));
                }
                rules.push(a);
            }
            (Some(rule), None) | (None, Some(rule)) if !rule.is_permissive() => {
                rules.push((*rule).clone())
            }
            _ => {} // An allow absent from any layer cannot survive intersection.
        }
    }
    result.rules = rules;
    result.automation.mode = if a.automation.mode == AutomationMode::ReviewEachPlan
        || b.automation.mode == AutomationMode::ReviewEachPlan
    {
        AutomationMode::ReviewEachPlan
    } else {
        AutomationMode::Bounded
    };
    result.automation.automatic_rule_ids = if result.automation.mode
        == AutomationMode::ReviewEachPlan
    {
        vec![]
    } else {
        a.automation
            .automatic_rule_ids
            .iter()
            .filter(|id| {
                b.automation.automatic_rule_ids.contains(id)
                    && result.rules.iter().any(|r| {
                        r.rule_id == **id && matches!(r.action, Action::Remove | Action::Transform)
                    })
            })
            .cloned()
            .collect()
    };
    canonicalize(&mut result);
    result.validate()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        identity::{Digest, UInt},
        policy::{Scope, ScopeKind, tests::configuration},
    };
    use serde_json::json;

    fn run() -> RunId {
        RunId::from_random_bytes([1; 16])
    }
    fn id(n: u8) -> RecordId {
        RecordId::from_random_bytes([n; 16])
    }
    fn reference(n: u8) -> RecordRef {
        RecordRef {
            record_id: id(n),
            record_hash: Digest::of_bytes(&[n]),
        }
    }
    fn limits() -> CompileLimits {
        CompileLimits {
            max_records: 64,
            max_edges: 256,
        }
    }
    fn stored(n: u8, config: PolicyConfiguration) -> StoredRecord<PolicyPayload> {
        StoredRecord::new(
            RecordEnvelope::new(
                id(n),
                run(),
                "2026-10-20T00:00:00.000Z".parse().unwrap(),
                None,
                PolicyPayload::new(format!("policy-{n}"), "1".into(), config).unwrap(),
            )
            .unwrap(),
        )
        .unwrap()
    }
    fn compile_records(
        root: &StoredRecord<PolicyPayload>,
        records: &[StoredRecord<PolicyPayload>],
    ) -> Result<CompiledPolicy, IdentityError> {
        compile(root.reference(), run(), limits(), |r| {
            records
                .iter()
                .find(|s| s.reference().record_id == r.record_id)
                .cloned()
                .ok_or(IdentityError::MissingBlob)
        })
    }
    fn exact(paths: &[&str]) -> Scope {
        Scope {
            kind: ScopeKind::ExactPaths,
            paths: paths.iter().map(|p| p.parse().unwrap()).collect(),
        }
    }
    fn bounded(c: &mut PolicyConfiguration) {
        c.automation.mode = AutomationMode::Bounded;
        c.automation.automatic_rule_ids = vec!["remove-marker".into()];
    }

    #[test]
    fn root_only_compiles_and_creates_a_new_bound_policy_record() {
        let root = stored(2, configuration());
        let compiled = compile_records(&root, std::slice::from_ref(&root)).unwrap();
        assert_eq!(compiled.root(), root.reference());
        assert_eq!(compiled.sources(), &[root.reference()]);
        assert_eq!(
            compiled.configuration().inherited_policy_refs,
            vec![root.reference()]
        );
        let record = compiled
            .into_record(
                "effective".into(),
                "1".into(),
                id(3),
                "2026-10-20T00:00:01.000Z".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(
            record.payload().configuration().inherited_policy_refs,
            vec![root.reference()]
        );
        assert_ne!(record.digest().unwrap(), root.record_hash());
    }
    #[test]
    fn exact_id_hash_run_and_resolver_failures_block_compilation() {
        let root = stored(2, configuration());
        assert!(matches!(
            compile(root.reference(), run(), limits(), |_| Err(
                IdentityError::MissingBlob
            )),
            Err(IdentityError::MissingBlob)
        ));
        assert!(
            compile(
                root.reference(),
                RunId::from_random_bytes([9; 16]),
                limits(),
                |_| Ok(root.clone())
            )
            .is_err()
        );
        assert!(
            compile(
                RecordRef {
                    record_hash: Digest::of_bytes(b"tampered"),
                    ..root.reference()
                },
                run(),
                limits(),
                |_| Ok(root.clone())
            )
            .is_err()
        );
        assert!(
            compile(root.reference(), run(), limits(), |_| Ok(stored(
                3,
                configuration()
            )))
            .is_err()
        );
        assert!(
            compile(root.reference(), run(), limits(), |_| {
                let mut v = json!(root);
                v["record"]["payload"]["policy_version"] = json!("2");
                StoredRecord::<PolicyPayload>::from_json(&serde_json::to_vec(&v).unwrap())
            })
            .is_err()
        );
        assert!(
            compile(root.reference(), run(), limits(), |_| {
                let mut v = json!(root);
                v["record"]["record_type"] = json!("CAPTURE");
                StoredRecord::<PolicyPayload>::from_json(&serde_json::to_vec(&v).unwrap())
            })
            .is_err()
        );
    }
    #[test]
    fn transitive_missing_or_wrong_parent_is_not_ignored() {
        let parent = stored(3, configuration());
        let mut c = configuration();
        c.inherited_policy_refs = vec![parent.reference()];
        let root = stored(2, c);
        assert!(compile_records(&root, std::slice::from_ref(&root)).is_err());
        let compiled = compile_records(&root, &[root.clone(), parent]).unwrap();
        assert_eq!(compiled.sources().len(), 2);
    }
    #[test]
    fn graph_rejects_direct_indirect_cycles_and_conflicting_bindings() {
        for indirect in [false, true] {
            let error = graph(reference(2), limits(), |r| {
                let mut c = configuration();
                c.inherited_policy_refs = vec![if indirect && r.record_id == id(2) {
                    reference(3)
                } else {
                    reference(2)
                }];
                Ok(c)
            })
            .unwrap_err();
            assert!(matches!(
                error,
                IdentityError::InvalidDocument("policy inheritance cycle")
            ));
        }
        let error = graph(reference(2), limits(), |r| {
            let mut c = configuration();
            if r.record_id == id(2) {
                c.inherited_policy_refs = vec![reference(3), reference(4)];
            } else if r.record_id == id(4) {
                c.inherited_policy_refs = vec![RecordRef {
                    record_hash: Digest::of_bytes(b"conflict"),
                    ..reference(3)
                }];
            }
            Ok(c)
        })
        .unwrap_err();
        assert!(matches!(
            error,
            IdentityError::InvalidDocument("inherited record ID has conflicting hashes")
        ));
    }
    #[test]
    fn diamond_graph_resolves_shared_ancestor_once_and_is_order_independent() {
        let ancestor = stored(5, configuration());
        let mut c = configuration();
        c.inherited_policy_refs = vec![ancestor.reference()];
        let left = stored(3, c.clone());
        let right = stored(4, c);
        let mut c = configuration();
        c.inherited_policy_refs = vec![left.reference(), right.reference()];
        let root = stored(2, c.clone());
        let all = [root.clone(), left.clone(), right.clone(), ancestor.clone()];
        let mut calls = BTreeMap::new();
        let first = compile(root.reference(), run(), limits(), |r| {
            *calls.entry(r.record_id).or_insert(0) += 1;
            all.iter()
                .find(|s| s.reference() == *r)
                .cloned()
                .ok_or(IdentityError::MissingBlob)
        })
        .unwrap();
        assert_eq!(first.sources().len(), 4);
        assert!(calls.values().all(|n| *n == 1));
        c.inherited_policy_refs.reverse();
        let reversed = stored(2, c);
        let second =
            compile_records(&reversed, &[reversed.clone(), right, left, ancestor]).unwrap();
        let mut a = first.configuration().clone();
        let mut b = second.configuration().clone();
        a.inherited_policy_refs.clear();
        b.inherited_policy_refs.clear();
        assert_eq!(a, b);
    }
    #[test]
    fn graph_node_and_edge_budgets_are_explicit_and_checked() {
        assert!(
            graph(
                reference(2),
                CompileLimits {
                    max_records: 0,
                    max_edges: 0
                },
                |_| Ok(configuration())
            )
            .is_err()
        );
        let one = CompileLimits {
            max_records: 1,
            max_edges: 1,
        };
        assert!(
            graph(reference(2), one, |_| {
                let mut c = configuration();
                c.inherited_policy_refs = vec![reference(3)];
                Ok(c)
            })
            .is_err()
        );
        assert!(
            graph(
                reference(2),
                CompileLimits {
                    max_records: 4,
                    max_edges: 0
                },
                |_| {
                    let mut c = configuration();
                    c.inherited_policy_refs = vec![reference(3)];
                    Ok(c)
                }
            )
            .is_err()
        );
        assert!(
            graph(
                reference(2),
                CompileLimits {
                    max_records: 1,
                    max_edges: 0
                },
                |_| Ok(configuration())
            )
            .is_ok()
        );
    }
    #[test]
    fn deep_graph_uses_iterative_traversal() {
        let refs: Vec<_> = (0..1500u32)
            .map(|n| {
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&n.to_be_bytes());
                RecordRef {
                    record_id: RecordId::from_random_bytes(b),
                    record_hash: Digest::of_bytes(&n.to_be_bytes()),
                }
            })
            .collect();
        let positions: BTreeMap<_, _> = refs
            .iter()
            .enumerate()
            .map(|(i, r)| (r.record_id, i))
            .collect();
        let result = graph(
            refs[0],
            CompileLimits {
                max_records: 1500,
                max_edges: 1499,
            },
            |r| {
                let i = positions[&r.record_id];
                let mut c = configuration();
                if i + 1 < refs.len() {
                    c.inherited_policy_refs = vec![refs[i + 1]];
                }
                Ok(c)
            },
        )
        .unwrap();
        assert_eq!(result.len(), 1500);
    }
    #[test]
    fn allow_scopes_and_detector_lists_intersect_without_wildcard_fallback() {
        let mut a = configuration();
        let mut b = a.clone();
        a.rules[0].matcher.scope = exact(&["a", "b"]);
        b.rules[0].matcher.scope = exact(&["b", "c"]);
        a.rules[0].matcher.detector_rule_ids = vec!["x".into(), "y".into()];
        b.rules[0].matcher.detector_rule_ids = vec!["y".into(), "z".into()];
        let result = restrict(&a, &b).unwrap();
        assert_eq!(result.rules[0].matcher.scope, exact(&["b"]));
        assert_eq!(result.rules[0].matcher.detector_rule_ids, vec!["y"]);
        b.rules[0].matcher.detector_rule_ids = vec!["none".into()];
        assert!(restrict(&a, &b).unwrap().rules.is_empty());
        b.rules[0].matcher.detector_rule_ids = a.rules[0].matcher.detector_rule_ids.clone();
        b.rules[0].matcher.scope = exact(&["absent"]);
        assert!(restrict(&a, &b).unwrap().rules.is_empty());
        b.rules.clear();
        assert!(restrict(&a, &b).unwrap().rules.is_empty());
    }
    #[test]
    fn all_captured_scope_is_identity_and_empty_exact_scope_is_deny_all() {
        let all = configuration().rules[0].matcher.scope.clone();
        let exact = exact(&["z", "a"]);
        assert_eq!(all.intersection(&exact), exact.intersection(&all));
        assert_eq!(all.intersection(&all), all);
        assert!(
            exact
                .intersection(&Scope {
                    kind: ScopeKind::ExactPaths,
                    paths: vec![]
                })
                .paths
                .is_empty()
        );
    }
    #[test]
    fn explicit_refactor_any_detector_intersects_named_detectors() {
        let mut a = configuration();
        a.rules[0].action = Action::Transform;
        a.rules[0].matcher.category = crate::domain::policy::RuleCategory::RefactorRequest;
        a.rules[0].matcher.detector_rule_ids.clear();
        let mut b = a.clone();
        b.rules[0].matcher.detector_rule_ids = vec!["named".into()];
        assert_eq!(
            restrict(&a, &b).unwrap().rules[0].matcher.detector_rule_ids,
            vec!["named"]
        );
        assert!(
            restrict(&a, &a).unwrap().rules[0]
                .matcher
                .detector_rule_ids
                .is_empty()
        );
    }
    #[test]
    fn restrictions_union_and_conflicting_same_id_never_becomes_an_allow() {
        let mut a = configuration();
        let mut b = a.clone();
        let mut block = a.rules[0].clone();
        block.rule_id = "block".into();
        block.action = Action::Block;
        b.rules.push(block);
        a.protected_paths = vec!["b".parse().unwrap()];
        b.protected_paths = vec!["a".parse().unwrap(), "b".parse().unwrap()];
        let merged = restrict(&a, &b).unwrap();
        assert_eq!(
            merged.protected_paths,
            vec!["a".parse().unwrap(), "b".parse().unwrap()]
        );
        assert!(merged.rules.iter().any(|r| r.action == Action::Block));
        b.rules[0].action = Action::Block;
        assert!(restrict(&a, &b).is_err());
        b.rules[0] = a.rules[0].clone();
        b.rules[0].reason_code = "PROFILE_DIFFERENT".parse().unwrap();
        assert!(restrict(&a, &b).is_err());
    }
    #[test]
    fn identical_restrictions_ignore_collection_order_but_not_content() {
        let mut a = configuration();
        a.rules[0].action = Action::Preserve;
        a.rules[0].matcher.scope = exact(&["a", "b"]);
        a.rules[0].matcher.detector_rule_ids = vec!["x".into(), "y".into()];
        let mut b = a.clone();
        b.rules[0].matcher.scope.paths.reverse();
        b.rules[0].matcher.detector_rule_ids.reverse();
        assert!(restrict(&a, &b).is_ok());
        b.rules[0].matcher.scope = exact(&["a"]);
        assert!(restrict(&a, &b).is_err());
    }
    #[test]
    fn automation_intersects_and_human_review_always_wins() {
        let mut a = configuration();
        bounded(&mut a);
        let mut b = a.clone();
        assert_eq!(
            restrict(&a, &b).unwrap().automation.automatic_rule_ids,
            vec!["remove-marker"]
        );
        b.automation.automatic_rule_ids.clear();
        assert!(
            restrict(&a, &b)
                .unwrap()
                .automation
                .automatic_rule_ids
                .is_empty()
        );
        b.automation.mode = AutomationMode::ReviewEachPlan;
        assert_eq!(
            restrict(&a, &b).unwrap().automation.mode,
            AutomationMode::ReviewEachPlan
        );
        b.automation.mode = AutomationMode::Bounded;
        b.rules.clear();
        assert!(restrict(&a, &b).unwrap().rules.is_empty());
    }
    #[test]
    fn budget_and_execution_intersections_keep_zero_and_every_minimum() {
        let mut a = configuration();
        let mut b = a.clone();
        let mut high = json!(a.budget_caps);
        for v in high.as_object_mut().unwrap().values_mut() {
            *v = json!(u64::MAX.to_string());
        }
        a.budget_caps = serde_json::from_value(high).unwrap();
        let merged = restrict(&a, &b).unwrap();
        assert_eq!(merged.budget_caps, b.budget_caps);
        assert!(merged.budget_caps.is_within(&a.budget_caps));
        a.execution.limits.memory_bytes = UInt::new(100);
        b.execution.limits.memory_bytes = UInt::new(7);
        a.execution.limits.swap_bytes = UInt::new(10);
        a.execution.limits.cpu_quota_us = UInt::new(u64::MAX);
        let merged = restrict(&a, &b).unwrap();
        assert_eq!(merged.execution.limits.memory_bytes.get(), 7);
        assert_eq!(merged.execution.limits.swap_bytes.get(), 0);
        assert_eq!(merged.execution.limits.cpu_quota_us.get(), 1);
        b.execution.limits.cpu_period_us = UInt::new(2);
        assert!(restrict(&a, &b).is_err());
    }
    #[test]
    fn mismatched_execution_or_model_pins_reject_and_null_disables_model() {
        let a = configuration();
        let mut b = a.clone();
        b.execution.profile.digest = Digest::of_bytes(b"different");
        assert!(restrict(&a, &b).is_err());
        b = a.clone();
        b.model.profile = Some(b.execution.profile.clone());
        assert!(restrict(&a, &b).unwrap().model.profile.is_none());
        let mut a = b.clone();
        a.model.profile.as_mut().unwrap().digest = Digest::of_bytes(b"other");
        assert!(restrict(&a, &b).is_err());
    }
    #[test]
    fn model_pin_conflicts_are_not_hidden_by_a_null_layer() {
        let disabled = stored(3, configuration());
        let mut c = configuration();
        c.model.profile = Some(c.execution.profile.clone());
        let model = stored(4, c.clone());
        c.model.profile.as_mut().unwrap().digest = Digest::of_bytes(b"other");
        c.inherited_policy_refs = vec![disabled.reference(), model.reference()];
        let root = stored(2, c);
        assert!(compile_records(&root, &[root.clone(), disabled, model]).is_err());
    }
    #[test]
    fn rule_identity_conflicts_are_not_hidden_by_an_empty_allow_layer() {
        let mut empty = configuration();
        empty.rules.clear();
        let empty = stored(3, empty);
        let mut denied = configuration();
        denied.rules[0].action = Action::Block;
        let denied = stored(4, denied);
        let mut c = configuration();
        c.inherited_policy_refs = vec![empty.reference(), denied.reference()];
        let root = stored(2, c);
        assert!(compile_records(&root, &[root.clone(), empty, denied]).is_err());
    }

    #[test]
    fn optional_failure_block_and_all_required_checks_survive_merge() {
        let a = configuration();
        let mut b = a.clone();
        b.validation.optional_failure = OptionalFailure::HumanReview;
        assert_eq!(
            restrict(&a, &b).unwrap().validation.optional_failure,
            OptionalFailure::Block
        );
        assert_eq!(
            restrict(&b, &a).unwrap().validation.optional_failure,
            OptionalFailure::Block
        );
        assert_eq!(
            restrict(&a, &b)
                .unwrap()
                .validation
                .required_categories
                .len(),
            8
        );
    }
    #[test]
    fn merge_is_commutative_idempotent_and_sorted_for_compatible_facts() {
        let mut a = configuration();
        let mut b = a.clone();
        a.rules[0].matcher.scope = exact(&["b", "a"]);
        b.rules[0].matcher.scope = exact(&["b"]);
        a.protected_paths = vec!["z".parse().unwrap()];
        b.protected_paths = vec!["a".parse().unwrap()];
        assert_eq!(restrict(&a, &b).unwrap(), restrict(&b, &a).unwrap());
        let merged = restrict(&a, &b).unwrap();
        assert_eq!(restrict(&merged, &merged).unwrap(), merged);
    }
}
