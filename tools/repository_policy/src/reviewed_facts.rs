//! Reviewed facts are approvals, not discovery scope. Both families reconcile
//! against the canonical semantic index; source declarations are only proposals.
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewedFacts {
    schema: u32,
    #[serde(deserialize_with = "unique_review_identities")]
    pub unsafe_reviews: BTreeMap<String, UnsafeReview>,
    #[serde(deserialize_with = "unique_review_identities")]
    pub transition_reviews: BTreeMap<String, TransitionReview>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnsafeReview {
    pub protected_resource: String,
    pub exclusivity_proof: String,
    pub unwind_behavior: String,
    pub evidence: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransitionReview {
    pub context: TransitionContext,
    pub primitive_contract: String,
    pub linearization_fact: String,
    pub fact_invalidator: String,
    pub weakened_behavior: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransitionContext {
    pub callable: String,
    pub owner_declaration: String,
    pub operation: String,
    pub primitive_context: Option<String>,
    pub invariant: String,
    pub transition: String,
    pub field: String,
    pub expected_failure: Option<String>,
}

struct ReviewedIdentities<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ReviewedIdentities<T> {
    type Value = BTreeMap<String, T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("unique reviewed semantic identities")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut result = BTreeMap::new();
        while let Some((identity, review)) = map.next_entry::<String, T>()? {
            if result.insert(identity.clone(), review).is_some() {
                return Err(de::Error::custom(format!(
                    "duplicate review identity {identity}"
                )));
            }
        }
        Ok(result)
    }
}

fn unique_review_identities<'de, D, T>(deserializer: D) -> Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_map(ReviewedIdentities(PhantomData))
}

pub(crate) fn read(root: &Path) -> Result<ReviewedFacts, Vec<String>> {
    let path = root.join("ci/policy/reviewed_facts.json");
    let bytes =
        std::fs::read(&path).map_err(|error| vec![format!("{}: {error}", path.display())])?;
    parse(&bytes).map_err(|error| vec![format!("{}: {error}", path.display())])
}

fn parse(bytes: &[u8]) -> Result<ReviewedFacts, String> {
    let reviewed: ReviewedFacts =
        serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if reviewed.schema != 2 {
        return Err("unsupported reviewed-facts schema".to_owned());
    }
    Ok(reviewed)
}

pub(crate) fn reconcile_transitions(
    discovered: &BTreeMap<String, TransitionContext>,
    reviewed: &BTreeMap<String, TransitionReview>,
) -> Vec<String> {
    let mut errors = Vec::new();
    for (identity, context) in discovered {
        if context.primitive_context.is_none() {
            errors.push(format!(
                "{identity}: core transition primitive implementation is unresolved"
            ));
        }
        match reviewed.get(identity) {
            None => errors.push(format!(
                "{identity}: core transition proposal has no reviewed primitive/context fact"
            )),
            Some(review) if review.context != *context => errors.push(format!(
                "{identity}: reviewed core transition context is stale"
            )),
            Some(review) => {
                if [
                    &review.primitive_contract,
                    &review.linearization_fact,
                    &review.fact_invalidator,
                    &review.weakened_behavior,
                    &review.evidence,
                ]
                .iter()
                .any(|field| field.trim().is_empty() || field.as_str() == "UNREVIEWED")
                {
                    errors.push(format!(
                        "{identity}: reviewed core transition proof is incomplete"
                    ));
                }
            }
        }
    }
    for identity in reviewed
        .keys()
        .filter(|identity| !discovered.contains_key(*identity))
    {
        errors.push(format!(
            "{identity}: reviewed core transition has no discovered proposal"
        ));
    }
    errors
}

#[cfg(test)]
mod tests;
