//! Literal module linkage, not an alternate source membership inventory.
//!
//! Semantics: https://doc.rust-lang.org/reference/items/modules.html#the-path-attribute
//! Explicit-file child-directory semantics additionally follow rustc_expand::module.
use std::path::{Component, Path, PathBuf};
use syn::parse::Parser as _;

pub(super) fn has_path(attributes: &[syn::Attribute]) -> bool {
    attributes
        .iter()
        .any(|attribute| meta_has_path(&attribute.meta))
}

fn meta_has_path(meta: &syn::Meta) -> bool {
    if meta.path().is_ident("path") {
        return true;
    }
    if let syn::Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
    {
        let parser = syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated;
        return parser
            .parse2(list.tokens.clone())
            .map_or(true, |nested| nested.iter().any(meta_has_path));
    }
    false
}

pub(super) fn resolve(
    root: &Path,
    base: &Path,
    attributes: &[syn::Attribute],
) -> Result<Option<PathBuf>, String> {
    let mut path = None;
    for attribute in attributes {
        if attribute.path().is_ident("cfg_attr") && meta_has_path(&attribute.meta) {
            return Err(
                "conditional path attributes require an unambiguous cfg-domain resolution".into(),
            );
        }
        if !attribute.path().is_ident("path") {
            continue;
        }
        if path.is_some() {
            return Err("duplicate module path attributes".into());
        }
        let syn::Meta::NameValue(value) = &attribute.meta else {
            return Err("module path must be a literal string".into());
        };
        let syn::Expr::Lit(expression) = &value.value else {
            return Err("module path must be a literal string".into());
        };
        let syn::Lit::Str(value) = &expression.lit else {
            return Err("module path must be a literal string".into());
        };
        path = Some(normalize(root, base, &value.value())?);
    }
    Ok(path)
}

fn normalize(root: &Path, base: &Path, literal: &str) -> Result<PathBuf, String> {
    let path = Path::new(literal);
    if literal.is_empty() || literal.contains('\\') || path.is_absolute() {
        return Err("module path must be a nonempty portable relative path".into());
    }
    let mut normalized = base.to_path_buf();
    if !normalized.starts_with(root) {
        return Err("module path base is outside candidate".into());
    }
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir if normalized != root => {
                normalized.pop();
            }
            _ => return Err("module path escapes isolated candidate".into()),
        }
        if std::fs::symlink_metadata(&normalized)
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err("module path traverses a symlink".into());
        }
    }
    let relative = normalized
        .strip_prefix(root)
        .map_err(|_| "module path escapes isolated candidate")?;
    let mut prefix = root.to_path_buf();
    for component in relative.components() {
        prefix.push(component);
        match std::fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err("module path traverses a symlink".into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("inspect candidate module path: {error}")),
        }
    }
    let actual = base
        .join(path)
        .canonicalize()
        .map_err(|error| format!("candidate module path is unavailable: {error}"))?;
    if actual != normalized {
        return Err("module path does not resolve to its exact candidate location".into());
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::normalize;
    use super::resolve;
    #[test]
    fn renamed_deep_literal_paths_reject_escapes_and_ambiguous_cfg() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("candidate-path-test-{unique}"));
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let base = root.join("src/renamed/deep");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(root.join("src/packet_io")).unwrap();
        std::fs::write(root.join("src/packet_io/mod.rs"), "").unwrap();
        for declaration in [
            "#[path=\"../../../../outside.rs\"] mod item;",
            "#[path=\"/absolute.rs\"] mod item;",
            "#[path=concat!(\"x\", \".rs\")] mod item;",
            "#[path=\"x.rs\"] #[path=\"y.rs\"] mod item;",
            "#[cfg_attr(test,path=\"x.rs\")] mod item;",
            "#[cfg_attr(test,cfg_attr(unix,path=\"x.rs\"))] mod item;",
        ] {
            let item = syn::parse_str::<syn::ItemMod>(declaration).unwrap();
            assert!(resolve(&root, &base, &item.attrs).is_err(), "{declaration}");
        }
        let item =
            syn::parse_str::<syn::ItemMod>("#[path=\"../../packet_io/mod.rs\"] mod item;").unwrap();
        assert_eq!(
            resolve(&root, &base, &item.attrs).unwrap(),
            Some(root.join("src/packet_io/mod.rs"))
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("src/packet_io"), base.join("alias")).unwrap();
            for literal in ["alias/mod.rs", "alias/../deep/alias/mod.rs"] {
                assert!(
                    normalize(&root, &base, literal)
                        .unwrap_err()
                        .contains("symlink")
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
