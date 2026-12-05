use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct VersionVector(pub BTreeMap<String, u64>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CausalOrder {
    Equal,
    Before,
    After,
    Concurrent,
}

impl VersionVector {
    pub fn increment(&mut self, device_id: &str) {
        let counter = self.0.entry(device_id.to_string()).or_insert(0);
        *counter += 1;
    }

    pub fn get(&self, device_id: &str) -> u64 {
        self.0.get(device_id).copied().unwrap_or(0)
    }

    pub fn merge(&mut self, other: &Self) {
        for (device, counter) in &other.0 {
            let current = self.0.entry(device.clone()).or_insert(0);
            *current = (*current).max(*counter);
        }
    }

    pub fn compare(&self, other: &Self) -> CausalOrder {
        let mut less = false;
        let mut greater = false;

        for device in self.0.keys().chain(other.0.keys()) {
            let a = self.get(device);
            let b = other.get(device);

            less |= a < b;
            greater |= a > b;
        }

        match (less, greater) {
            (false, false) => CausalOrder::Equal,
            (true, false) => CausalOrder::Before,
            (false, true) => CausalOrder::After,
            (true, true) => CausalOrder::Concurrent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_equal_versions() {
        let mut a = VersionVector::default();
        a.increment("A");

        assert_eq!(a.compare(&a.clone()), CausalOrder::Equal);
    }

    #[test]
    fn detects_causal_order() {
        let mut a = VersionVector::default();
        a.increment("A");

        let mut b = a.clone();
        b.increment("B");

        assert_eq!(a.compare(&b), CausalOrder::Before);
        assert_eq!(b.compare(&a), CausalOrder::After);
    }

    #[test]
    fn detects_concurrent_edits() {
        let mut base = VersionVector::default();
        base.increment("A");

        let mut a = base.clone();
        let mut b = base;

        a.increment("A");
        b.increment("B");

        assert_eq!(a.compare(&b), CausalOrder::Concurrent);
        assert_eq!(b.compare(&a), CausalOrder::Concurrent);
    }

    #[test]
    fn merge_preserves_both_histories() {
        let mut a = VersionVector::default();
        a.increment("A");
        a.increment("A");

        let mut b = VersionVector::default();
        b.increment("A");
        b.increment("B");

        a.merge(&b);

        assert_eq!(a.get("A"), 2);
        assert_eq!(a.get("B"), 1);
    }

    #[test]
    fn resolution_dominates_both_versions() {
        let mut a = VersionVector::default();
        a.increment("A");

        let mut b = a.clone();
        a.increment("A");
        b.increment("B");

        let mut resolved = a.clone();
        resolved.merge(&b);
        resolved.increment("A");

        assert_eq!(resolved.compare(&a), CausalOrder::After);
        assert_eq!(resolved.compare(&b), CausalOrder::After);
    }
}

/// Determines whether an incoming version is obsolete or already known,
/// and which existing versions it causally supersedes.
#[derive(Debug, PartialEq, Eq)]
pub enum MergeDecision {
    Ignore,
    Accept { superseded: Vec<usize> },
}

pub fn merge_decision(incoming: &VersionVector, existing: &[VersionVector]) -> MergeDecision {
    let mut superseded = Vec::new();

    for (index, current) in existing.iter().enumerate() {
        match incoming.compare(current) {
            CausalOrder::Before | CausalOrder::Equal => {
                return MergeDecision::Ignore;
            }
            CausalOrder::After => {
                superseded.push(index);
            }
            CausalOrder::Concurrent => {}
        }
    }

    MergeDecision::Accept { superseded }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    fn vector(a: u64, b: u64) -> VersionVector {
        let mut v = VersionVector::default();

        if a > 0 {
            v.0.insert("A".into(), a);
        }

        if b > 0 {
            v.0.insert("B".into(), b);
        }

        v
    }

    #[test]
    fn concurrent_versions_are_preserved() {
        assert_eq!(
            merge_decision(&vector(1, 1), &[vector(2, 0)]),
            MergeDecision::Accept { superseded: vec![] }
        );
    }

    #[test]
    fn obsolete_version_is_ignored() {
        assert_eq!(
            merge_decision(&vector(1, 0), &[vector(2, 0)]),
            MergeDecision::Ignore
        );
    }

    #[test]
    fn duplicate_version_is_ignored() {
        assert_eq!(
            merge_decision(&vector(2, 1), &[vector(2, 1)]),
            MergeDecision::Ignore
        );
    }

    #[test]
    fn resolution_supersedes_all_conflicting_versions() {
        assert_eq!(
            merge_decision(&vector(3, 1), &[vector(2, 0), vector(1, 1)]),
            MergeDecision::Accept {
                superseded: vec![0, 1]
            }
        );
    }

    #[test]
    fn update_can_supersede_only_one_conflicting_version() {
        assert_eq!(
            merge_decision(&vector(3, 0), &[vector(2, 0), vector(1, 1)]),
            MergeDecision::Accept {
                superseded: vec![0]
            }
        );
    }
}

impl VersionVector {
    pub fn valid(&self) -> bool {
        !self.0.is_empty()
            && self.0.iter().all(|(device, counter)| {
                uuid::Uuid::parse_str(device).is_ok()
                    && *counter > 0
                    && *counter <= 9_007_199_254_740_991
            })
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    const DEVICE: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn rejects_empty_vector() {
        assert!(!VersionVector::default().valid());
    }

    #[test]
    fn rejects_invalid_device_id() {
        let mut vector = VersionVector::default();
        vector.0.insert("invalid-device".into(), 1);
        assert!(!vector.valid());
    }

    #[test]
    fn rejects_zero_counter() {
        let mut vector = VersionVector::default();
        vector.0.insert(DEVICE.into(), 0);
        assert!(!vector.valid());
    }

    #[test]
    fn rejects_excessive_counter() {
        let mut vector = VersionVector::default();
        vector.0.insert(DEVICE.into(), u64::MAX);
        assert!(!vector.valid());
    }

    #[test]
    fn accepts_valid_vector() {
        let mut vector = VersionVector::default();
        vector.increment(DEVICE);
        assert!(vector.valid());
    }
}
