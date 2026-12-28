//! Immutable lookup acceleration only: names still retain every prior candidate.
#[cfg(test)]
use super::DiscoveredType;
use super::{ClassificationIndex, TypeIdentity};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct IdentityNameIndex {
    by_name: BTreeMap<String, BTreeSet<TypeIdentity>>,
}

impl IdentityNameIndex {
    pub(super) fn new<'a>(identities: impl IntoIterator<Item = &'a TypeIdentity>) -> Self {
        let mut by_name = BTreeMap::<String, BTreeSet<TypeIdentity>>::new();
        for identity in identities {
            by_name
                .entry(identity.name.clone())
                .or_default()
                .insert(identity.clone());
        }
        Self { by_name }
    }

    pub(super) fn matching(&self, name: &str) -> Vec<&TypeIdentity> {
        #[cfg(test)]
        if LINEAR_REFERENCE.get() {
            return self
                .by_name
                .values()
                .flatten()
                .filter(|identity| identity.name == name)
                .collect();
        }
        self.by_name.get(name).into_iter().flatten().collect()
    }

    fn matching_names(&self, names: &BTreeSet<String>) -> BTreeSet<&TypeIdentity> {
        #[cfg(test)]
        if LINEAR_REFERENCE.get() {
            return self
                .by_name
                .values()
                .flatten()
                .filter(|identity| names.contains(&identity.name))
                .collect();
        }
        names.iter().flat_map(|name| self.matching(name)).collect()
    }
}

impl ClassificationIndex<'_> {
    pub(super) fn flow_candidates(&self, names: &BTreeSet<String>) -> BTreeSet<&TypeIdentity> {
        let names_index = self.flow_names.get_or_init(|| {
            IdentityNameIndex::new(
                self.evidence_surfaces
                    .definitions
                    .keys()
                    .chain(self.exact.keys()),
            )
        });
        names_index.matching_names(names)
    }
}

// Historical lookup retained solely for the differential worklist fixture.
#[cfg(test)]
pub(super) fn resolve_type_identity(
    records: &BTreeMap<TypeIdentity, DiscoveredType>,
    names: &IdentityNameIndex,
    source: &str,
    module: &str,
    name: &str,
) -> Option<TypeIdentity> {
    let local = TypeIdentity {
        source: source.into(),
        module: module.into(),
        name: name.into(),
    };
    if records.contains_key(&local) {
        return Some(local);
    }
    // Discovery later retains only authorities. Preserve uniqueness over that
    // current subset rather than over all names originally indexed.
    let mut matches = names
        .matching(name)
        .into_iter()
        .filter(|identity| records.contains_key(*identity));
    let only = matches.next()?.clone();
    matches.next().is_none().then_some(only)
}

#[cfg(test)]
thread_local! {
    static LINEAR_REFERENCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(super) fn with_linear_reference<T>(query: impl FnOnce() -> T) -> T {
    #[must_use]
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            LINEAR_REFERENCE.set(self.0);
        }
    }
    let _restore = Restore(LINEAR_REFERENCE.replace(true));
    query()
}

#[cfg(test)]
mod tests {
    use super::{IdentityNameIndex, TypeIdentity, with_linear_reference};

    #[test]
    fn renamed_deep_duplicate_names_keep_exact_lookup_candidates() {
        let identities = [
            TypeIdentity {
                source: "src/a.rs".into(),
                module: "deep::one".into(),
                name: "NeutralV81".into(),
            },
            TypeIdentity {
                source: "src/a.rs".into(),
                module: "deep::two".into(),
                name: "NeutralV81".into(),
            },
            TypeIdentity {
                source: "src/b.rs".into(),
                module: "deep::two".into(),
                name: "NeutralV81".into(),
            },
            TypeIdentity {
                source: "src/b.rs".into(),
                module: "deep::two".into(),
                name: "OtherV92".into(),
            },
        ];
        let index = IdentityNameIndex::new(&identities);
        for name in ["NeutralV81", "OtherV92", "MissingV63"] {
            let expected = identities
                .iter()
                .filter(|identity| identity.name == name)
                .collect::<Vec<_>>();
            assert_eq!(index.matching(name), expected);
            assert_eq!(with_linear_reference(|| index.matching(name)), expected);
        }
    }
}
