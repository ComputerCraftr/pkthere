use super::{TARGET_ALL, TARGET_FREEBSD, TARGET_LINUX, TARGET_MACOS, TARGET_WINDOWS, TargetMask};
use quote::ToTokens;
use std::collections::BTreeMap;
use syn::parse::Parser as _;

fn loom_domain() -> BTreeMap<String, bool> {
    BTreeMap::from([
        ("test".to_owned(), true),
        ("loom".to_owned(), true),
        ("miri".to_owned(), false),
    ])
}

/// Only discard a declaration proved inactive. An unsupported condition
/// must still participate in ambiguity detection.
pub(crate) fn excluded_from_loom(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .any(|attr| {
            attr.parse_args::<syn::Meta>()
                .ok()
                .and_then(|meta| known_cfg_value(&meta, &loom_domain()))
                == Some(CfgTruth::Known(false))
        })
}

/// Positive provenance needs implication, unlike the conservative overlap
/// used for safety discovery. Unsupported cfg algebra stays unresolved.
pub(crate) fn loom_condition_requirements(
    attrs: &[syn::Attribute],
) -> Option<BTreeMap<String, bool>> {
    let model_domain = loom_domain();
    let mut requirements = model_domain.clone();
    let mut pending = Vec::new();
    for attribute in attrs {
        if attribute.path().is_ident("cfg_attr") {
            let syn::Meta::List(list) = &attribute.meta else {
                return None;
            };
            let items = parse_meta_list(list)?;
            if items.len() < 2
                || known_cfg_value(&items[0], &model_domain) != Some(CfgTruth::Known(false))
            {
                // An active or unresolved conditional attribute may change
                // the declaration. Only a provably absent attribute is inert.
                return None;
            }
        }
        if attribute.path().is_ident("cfg") {
            pending.push((attribute.parse_args::<syn::Meta>().ok()?, true));
        }
    }
    while let Some((meta, positive)) = pending.pop() {
        match known_cfg_value(&meta, &model_domain)? {
            CfgTruth::Known(value) if value == positive => continue,
            CfgTruth::Known(_) => return None,
            CfgTruth::Unknown => {}
        }
        if let syn::Meta::List(list) = &meta {
            let items = parse_meta_list(list)?;
            if list.path.is_ident("all") && positive {
                pending.extend(items.into_iter().map(|item| (item, true)));
            } else if list.path.is_ident("not") && items.len() == 1 {
                pending.push((items.into_iter().next()?, !positive));
            } else {
                return None;
            }
        } else if requirements
            .insert(meta.to_token_stream().to_string(), positive)
            .is_some_and(|prior| prior != positive)
        {
            return None;
        }
    }
    Some(requirements)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgTruth {
    Known(bool),
    Unknown,
}

fn known_cfg_value(meta: &syn::Meta, domain: &BTreeMap<String, bool>) -> Option<CfgTruth> {
    enum Frame {
        Evaluate(Box<syn::Meta>),
        ReduceNot,
        ReduceAll(usize),
        ReduceAny(usize),
    }
    let mut frames = vec![Frame::Evaluate(Box::new(meta.clone()))];
    let mut values = Vec::new();
    while let Some(frame) = frames.pop() {
        match frame {
            Frame::Evaluate(meta) => match meta.as_ref() {
                syn::Meta::List(list) => {
                    let items = parse_meta_list(list)?;
                    let reduce = if list.path.is_ident("not") && items.len() == 1 {
                        Frame::ReduceNot
                    } else if list.path.is_ident("all") {
                        Frame::ReduceAll(items.len())
                    } else if list.path.is_ident("any") {
                        Frame::ReduceAny(items.len())
                    } else {
                        return None;
                    };
                    frames.push(reduce);
                    frames.extend(items.into_iter().rev().map(Box::new).map(Frame::Evaluate));
                }
                leaf => {
                    leaf.path().get_ident()?;
                    if let syn::Meta::NameValue(value) = &leaf
                        && !matches!(
                            &value.value,
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(_),
                                ..
                            })
                        )
                    {
                        return None;
                    }
                    values.push(
                        domain
                            .get(&leaf.to_token_stream().to_string())
                            .copied()
                            .map_or(CfgTruth::Unknown, CfgTruth::Known),
                    );
                }
            },
            Frame::ReduceNot => {
                let nested = match values.pop()? {
                    CfgTruth::Known(value) => CfgTruth::Known(!value),
                    CfgTruth::Unknown => CfgTruth::Unknown,
                };
                values.push(nested);
            }
            Frame::ReduceAll(count) => {
                let start = values.len().checked_sub(count)?;
                let nested = values.drain(start..).collect::<Vec<_>>();
                let decisive = false;
                values.push(if nested.contains(&CfgTruth::Known(decisive)) {
                    CfgTruth::Known(decisive)
                } else if nested.contains(&CfgTruth::Unknown) {
                    CfgTruth::Unknown
                } else {
                    CfgTruth::Known(!decisive)
                });
            }
            Frame::ReduceAny(count) => {
                let start = values.len().checked_sub(count)?;
                let nested = values.drain(start..).collect::<Vec<_>>();
                let decisive = true;
                values.push(if nested.contains(&CfgTruth::Known(decisive)) {
                    CfgTruth::Known(decisive)
                } else if nested.contains(&CfgTruth::Unknown) {
                    CfgTruth::Unknown
                } else {
                    CfgTruth::Known(!decisive)
                });
            }
        }
    }
    (values.len() == 1).then(|| values.pop()).flatten()
}

#[derive(Clone, Copy)]
pub(crate) struct CfgTargetDomain {
    pub(crate) possible: TargetMask,
    pub(crate) guaranteed: TargetMask,
}

impl CfgTargetDomain {
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            possible: self.possible.intersect(other.possible),
            guaranteed: self.guaranteed.intersect(other.guaranteed),
        }
    }
}

pub(crate) fn cfg_target_mask(attrs: &[syn::Attribute]) -> TargetMask {
    cfg_target_domain(attrs).possible
}

pub(crate) fn cfg_target_domain(attrs: &[syn::Attribute]) -> CfgTargetDomain {
    let mut pending = attrs
        .iter()
        .map(|attr| (exact_target_truth(TARGET_ALL), attr.meta.clone()))
        .collect::<Vec<_>>();
    let mut presence = exact_target_truth(TARGET_ALL);
    while let Some((premise, attribute)) = pending.pop() {
        if attribute.path().is_ident("cfg") {
            let condition = match &attribute {
                syn::Meta::List(list) => syn::parse2::<syn::Meta>(list.tokens.clone())
                    .map(|meta| meta_target_truth(&meta))
                    .unwrap_or_else(|_| unknown_target_truth()),
                _ => unknown_target_truth(),
            };
            // cfg_attr(p, cfg(q)) requires !p || q; p may itself be a
            // conjunction of nested cfg_attr premises.
            let implication = (
                premise.1.union(condition.0),
                premise.0.intersect(condition.1),
            );
            presence = (
                presence.0.intersect(implication.0),
                presence.1.union(implication.1),
            );
        } else if attribute.path().is_ident("cfg_attr") {
            let items = match &attribute {
                syn::Meta::List(list) => parse_meta_list(list),
                _ => None,
            };
            let Some(items) = items.filter(|items| items.len() >= 2) else {
                presence.1 = TargetMask::all();
                continue;
            };
            let mut items = items.into_iter();
            let condition =
                meta_target_truth(&items.next().expect("conditional attribute premise"));
            let premise = (
                premise.0.intersect(condition.0),
                premise.1.union(condition.1),
            );
            pending.extend(items.map(|item| (premise, item)));
        }
    }
    CfgTargetDomain {
        possible: presence.0,
        guaranteed: TargetMask::from_bits(TARGET_ALL & !presence.1.0),
    }
}

fn meta_target_truth(meta: &syn::Meta) -> (TargetMask, TargetMask) {
    enum Frame {
        Evaluate(Box<syn::Meta>),
        Intersect(usize),
        Union(usize),
        Complement,
    }
    let mut frames = vec![Frame::Evaluate(Box::new(meta.clone()))];
    // Track both possible truth values. Negation of a known OS predicate is
    // exact, while negation of an unresolved feature/environment remains
    // conservative. An upper-bound mask alone cannot represent that distinction.
    let mut values = Vec::<(TargetMask, TargetMask)>::new();
    while let Some(frame) = frames.pop() {
        match frame {
            Frame::Evaluate(meta) => match meta.as_ref() {
                syn::Meta::Path(path) if path.is_ident("unix") => values.push(exact_target_truth(
                    TARGET_LINUX | TARGET_MACOS | TARGET_FREEBSD,
                )),
                syn::Meta::Path(path) if path.is_ident("windows") => {
                    values.push(exact_target_truth(TARGET_WINDOWS));
                }
                syn::Meta::Path(_) => values.push(unknown_target_truth()),
                syn::Meta::NameValue(value) => values.push(name_value_target_truth(value)),
                syn::Meta::List(list) => {
                    let Some(items) = parse_meta_list(list) else {
                        values.push(unknown_target_truth());
                        continue;
                    };
                    if list.path.is_ident("all") {
                        frames.push(Frame::Intersect(items.len()));
                        frames.extend(items.into_iter().rev().map(Box::new).map(Frame::Evaluate));
                    } else if list.path.is_ident("any") {
                        frames.push(Frame::Union(items.len()));
                        frames.extend(items.into_iter().rev().map(Box::new).map(Frame::Evaluate));
                    } else if list.path.is_ident("not") && items.len() == 1 {
                        frames.push(Frame::Complement);
                        frames.push(Frame::Evaluate(Box::new(
                            items.into_iter().next().expect("one cfg item"),
                        )));
                    } else {
                        values.push(unknown_target_truth());
                    }
                }
            },
            Frame::Intersect(count) => {
                let start = values.len().saturating_sub(count);
                let combined = values.drain(start..).fold(
                    (TargetMask::all(), TargetMask::from_bits(0)),
                    |left, right| (left.0.intersect(right.0), left.1.union(right.1)),
                );
                values.push(combined);
            }
            Frame::Union(count) => {
                let start = values.len().saturating_sub(count);
                let combined = values.drain(start..).fold(
                    (TargetMask::from_bits(0), TargetMask::all()),
                    |left, right| (left.0.union(right.0), left.1.intersect(right.1)),
                );
                values.push(combined);
            }
            Frame::Complement => {
                let (positive, negative) = values.pop().unwrap_or_else(unknown_target_truth);
                values.push((negative, positive));
            }
        }
    }
    values.pop().unwrap_or_else(unknown_target_truth)
}

fn exact_target_truth(bits: u8) -> (TargetMask, TargetMask) {
    (
        TargetMask::from_bits(bits),
        TargetMask::from_bits(TARGET_ALL & !bits),
    )
}

fn unknown_target_truth() -> (TargetMask, TargetMask) {
    (TargetMask::all(), TargetMask::all())
}

fn parse_meta_list(list: &syn::MetaList) -> Option<Vec<syn::Meta>> {
    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated
        .parse2(list.tokens.clone())
        .ok()
        .map(|items| items.into_iter().collect())
}

fn name_value_target_truth(value: &syn::MetaNameValue) -> (TargetMask, TargetMask) {
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(literal),
        ..
    }) = &value.value
    else {
        return unknown_target_truth();
    };
    match (
        value.path.get_ident().map(ToString::to_string),
        literal.value(),
    ) {
        (Some(key), value) if key == "target_os" && value == "linux" => {
            exact_target_truth(TARGET_LINUX)
        }
        (Some(key), value) if key == "target_os" && value == "macos" => {
            exact_target_truth(TARGET_MACOS)
        }
        (Some(key), value) if key == "target_os" && value == "windows" => {
            exact_target_truth(TARGET_WINDOWS)
        }
        (Some(key), value) if key == "target_os" && value == "freebsd" => {
            exact_target_truth(TARGET_FREEBSD)
        }
        // The scheduling universe is the four standard GitHub/FreeBSD target
        // domains above. Among those targets only macOS has Apple as vendor.
        (Some(key), value) if key == "target_vendor" && value == "apple" => {
            exact_target_truth(TARGET_MACOS)
        }
        (Some(key), value) if key == "target_family" && value == "unix" => {
            exact_target_truth(TARGET_LINUX | TARGET_MACOS | TARGET_FREEBSD)
        }
        (Some(key), value) if key == "target_family" && value == "windows" => {
            exact_target_truth(TARGET_WINDOWS)
        }
        (Some(key), value) if key == "target_env" && value == "musl" => {
            (TargetMask::from_bits(TARGET_LINUX), TargetMask::all())
        }
        _ => unknown_target_truth(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TARGET_FREEBSD, TARGET_LINUX, TARGET_MACOS, TARGET_WINDOWS, TargetMask, cfg_target_domain,
        loom_condition_requirements, meta_target_truth,
    };

    #[test]
    fn cfg_negation_preserves_known_domains_without_erasing_unknown_alternatives() {
        let mask = |source| meta_target_truth(&syn::parse_str(source).unwrap()).0;
        let linux = TargetMask::from_bits(TARGET_LINUX);
        let macos = TargetMask::from_bits(TARGET_MACOS);
        assert!(!mask("not(target_os = \"linux\")").overlaps(linux));
        assert!(mask("not(target_os = \"linux\")").overlaps(macos));
        assert_eq!(mask("not(not(target_os = \"linux\"))"), linux);
        assert_eq!(
            mask("not(any(not(target_os = \"linux\"), unknown_flag))"),
            linux
        );
        for condition in [
            "not(unknown_flag)",
            "not(feature = \"renamed\")",
            "not(target_env = \"musl\")",
            "not(all(target_os = \"linux\", unknown_flag))",
            "not(decoy::target_os = \"linux\")",
        ] {
            assert_eq!(mask(condition), TargetMask::all(), "{condition}");
        }
        assert_eq!(mask("any()"), TargetMask::from_bits(0));
        assert_eq!(mask("not(any())"), TargetMask::all());
        assert_eq!(mask("not(all())"), TargetMask::from_bits(0));
    }

    #[test]
    fn apple_vendor_and_nested_evidence_module_preserve_exact_host_domains() {
        let parse = |condition| meta_target_truth(&syn::parse_str(condition).unwrap());
        let apple = TargetMask::from_bits(TARGET_MACOS);
        let non_apple = TargetMask::from_bits(TARGET_LINUX | TARGET_WINDOWS | TARGET_FREEBSD);
        assert_eq!(parse("target_vendor = \"apple\""), (apple, non_apple));
        assert_eq!(parse("not(target_vendor = \"apple\")"), (non_apple, apple));
        assert_eq!(
            parse("target_vendor = \"unrecognized\""),
            (TargetMask::all(), TargetMask::all())
        );
        let syntax = syn::parse_file(
            "#[cfg(all(test, any(windows, target_vendor = \"apple\")))] mod renamed { #[test] fn deep_v91() {} }",
        ).unwrap();
        let records = crate::function_logic::collect_function_records("fixture.rs", &syntax, false);
        let record = records
            .iter()
            .find(|record| record.name == "deep_v91")
            .expect("nested test");
        assert_eq!(
            record.target_mask,
            TargetMask::from_bits(TARGET_WINDOWS | TARGET_MACOS)
        );
        assert!(
            !record
                .target_mask
                .overlaps(TargetMask::from_bits(TARGET_LINUX | TARGET_FREEBSD))
        );
    }

    #[test]
    fn nested_conditional_attributes_separate_possible_from_guaranteed_presence() {
        let domain = |attributes: &str| {
            let syntax = syn::parse_file(&format!("{attributes} struct Renamed;")).unwrap();
            let syn::Item::Struct(item) = &syntax.items[0] else {
                panic!("struct fixture")
            };
            cfg_target_domain(&item.attrs)
        };
        let absent_linux = domain("#[cfg_attr(target_os = \"linux\", cfg(any()))]");
        assert!(
            !absent_linux
                .possible
                .overlaps(TargetMask::from_bits(TARGET_LINUX))
        );
        assert_eq!(absent_linux.possible, absent_linux.guaranteed);
        let uncertain = domain("#[cfg_attr(unknown_flag, cfg(any()))]");
        assert_eq!(uncertain.possible, TargetMask::all());
        assert_eq!(uncertain.guaranteed, TargetMask::from_bits(0));
        let nested =
            domain("#[cfg_attr(target_os = \"linux\", cfg_attr(unknown_flag, cfg(any())))]");
        assert_eq!(nested.possible, TargetMask::all());
        assert_eq!(nested.guaranteed, absent_linux.guaranteed);
        let inert = domain("#[cfg_attr(any(), cfg(any()))]");
        assert_eq!(inert.possible, TargetMask::all());
        assert_eq!(inert.guaranteed, TargetMask::all());
        let linux_only = domain("#[cfg_attr(not(target_os = \"linux\"), cfg(any()))]");
        assert_eq!(linux_only.possible, TargetMask::from_bits(TARGET_LINUX));
        assert_eq!(linux_only.possible, linux_only.guaranteed);
    }

    #[test]
    fn only_provably_inactive_conditional_attributes_preserve_model_domain() {
        let baseline = loom_condition_requirements(&[]);
        for attribute in [
            "#[cfg_attr(not(test), deny(unsafe_code))]",
            "#[cfg_attr(miri, cfg(renamed_v71))]",
            "#[cfg_attr(not(all(test, loom)), cfg_attr(unknown_v82, cfg(renamed_v73)))]",
            "#[cfg_attr(all(not(test), unknown_v82), deny(unsafe_code))]",
        ] {
            let syntax = syn::parse_file(&format!("{attribute} fn renamed_v91() {{}}")).unwrap();
            let syn::Item::Fn(function) = &syntax.items[0] else {
                unreachable!()
            };
            assert_eq!(
                loom_condition_requirements(&function.attrs),
                baseline,
                "{attribute}"
            );
        }
        for attribute in [
            "#[cfg_attr(test, cfg(not(loom)))]",
            "#[cfg_attr(test, cfg_attr(not(test), deny(unsafe_code)))]",
            "#[cfg_attr(unknown_v82, deny(unsafe_code))]",
            "#[cfg_attr(not(not(test)), deny(unsafe_code))]",
            "#[cfg_attr(not(test))]",
        ] {
            let syntax = syn::parse_file(&format!("{attribute} fn renamed_v92() {{}}")).unwrap();
            let syn::Item::Fn(function) = &syntax.items[0] else {
                unreachable!()
            };
            assert!(
                loom_condition_requirements(&function.attrs).is_none(),
                "{attribute}"
            );
        }
    }
}
