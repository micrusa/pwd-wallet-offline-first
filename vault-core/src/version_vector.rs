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
