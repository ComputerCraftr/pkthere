use std::cell::OnceCell;
use std::path::Path;
use std::rc::Rc;

/// Owns the canonical source tree and its single parsed syntax inventory until
/// the thread-local cache and all callers release their shared references.
pub(super) struct CanonicalRustIndex {
    repository: pkthere_repository_policy::RepositorySemanticIndex,
}

impl CanonicalRustIndex {
    pub(super) fn entries(&self) -> &[pkthere_repository_policy::RustSource] {
        self.semantic().sources()
    }

    pub(super) fn semantic(&self) -> &pkthere_repository_policy::RustSemanticIndex {
        self.repository.rust()
    }

    pub(super) fn repository(&self) -> &pkthere_repository_policy::RepositorySemanticIndex {
        &self.repository
    }
}

pub(super) fn index() -> Rc<CanonicalRustIndex> {
    thread_local! {
        static INDEX: OnceCell<Rc<CanonicalRustIndex>> = const { OnceCell::new() };
    }
    INDEX.with(|index| cached(index, build_index))
}

fn cached<T>(cache: &OnceCell<Rc<T>>, build: impl FnOnce() -> T) -> Rc<T> {
    Rc::clone(cache.get_or_init(|| Rc::new(build())))
}

fn build_index() -> CanonicalRustIndex {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .expect("canonical repository root");
    let repository =
        pkthere_repository_policy::load_repository(&root).unwrap_or_else(|violations| {
            panic!(
                "canonical Rust inventory violations:\n{}",
                violations
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        });
    CanonicalRustIndex { repository }
}

pub(crate) fn assert_cargo_inventory_is_exhaustive() {
    let index = index();
    let semantic_index = index.semantic();
    assert!(
        !semantic_index.sources().is_empty(),
        "Rust source inventory is empty"
    );
    for source in semantic_index.sources() {
        assert!(
            !source.owners().is_empty(),
            "{} has no Cargo target owner",
            source.relative().display()
        );
    }
}

pub(crate) fn assert_repository_layout_is_clean() {
    let index = index();
    pkthere_repository_policy::evaluate(
        index.semantic(),
        pkthere_repository_policy::LayoutConfig::default(),
    )
    .assert_clean();
}

#[cfg(test)]
mod tests {
    use super::cached;
    use std::cell::OnceCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    #[must_use]
    struct ParsedFixture {
        syntax: syn::File,
        dropped: Arc<AtomicUsize>,
    }

    impl ParsedFixture {
        fn new(dropped: Arc<AtomicUsize>) -> Self {
            Self {
                syntax: syn::parse_file("struct ScopedSyntax;").expect("fixture syntax"),
                dropped,
            }
        }
    }

    impl Drop for ParsedFixture {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn cached_syntax_remains_owned_until_the_last_caller_releases_it() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let owner = {
            let cache = OnceCell::new();
            let first = cached(&cache, || ParsedFixture::new(Arc::clone(&dropped)));
            let second = cached(&cache, || panic!("cached syntax must not be rebuilt"));
            assert!(Rc::ptr_eq(&first, &second));
            assert_eq!(first.syntax.items.len(), 1);
            first
        };
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        let weak = Rc::downgrade(&owner);
        drop(owner);
        assert!(weak.upgrade().is_none());
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn thread_local_cache_releases_non_send_syntax_after_each_test_thread() {
        thread_local! {
            static CACHE: OnceCell<Rc<ParsedFixture>> = const { OnceCell::new() };
        }
        let dropped = Arc::new(AtomicUsize::new(0));
        for completed in 1..=3 {
            let observed = Arc::clone(&dropped);
            thread::spawn(move || {
                CACHE.with(|cache| {
                    let owner = cached(cache, || ParsedFixture::new(observed));
                    let retained = cached(cache, || panic!("one AST per thread"));
                    assert!(Rc::ptr_eq(&owner, &retained));
                    assert_eq!(owner.syntax.items.len(), 1);
                });
            })
            .join()
            .expect("fixture thread");
            assert_eq!(dropped.load(Ordering::SeqCst), completed);
        }
    }
}
