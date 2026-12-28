pub fn allocating_call_identity(path: &syn::Path) -> Option<String> {
    let segments = path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>();
    let tail = segments
        .iter()
        .rev()
        .take(2)
        .rev()
        .cloned()
        .collect::<Vec<_>>()
        .join("::");
    matches!(
        tail.as_str(),
        "alloc::alloc"
            | "alloc::alloc_zeroed"
            | "alloc::realloc"
            | "Box::new"
            | "Box::pin"
            | "Box::from"
            | "Box::default"
            | "Box::new_uninit"
            | "Box::new_zeroed"
            | "Vec::new"
            | "Vec::from"
            | "Vec::from_iter"
            | "Vec::with_capacity"
            | "Vec::default"
            | "VecDeque::from"
            | "String::new"
            | "String::from"
            | "String::from_iter"
            | "String::from_utf8"
            | "String::from_utf8_lossy"
            | "String::from_utf16"
            | "String::from_utf16_lossy"
            | "String::with_capacity"
            | "String::default"
            | "Arc::new"
            | "Arc::new_cyclic"
            | "Arc::from"
            | "Rc::new"
            | "Rc::new_cyclic"
            | "Rc::from"
            | "Cow::Owned"
            | "CString::new"
            | "OsString::from"
            | "PathBuf::from"
            | "HashMap::new"
            | "HashMap::default"
            | "HashMap::from_iter"
            | "HashMap::with_capacity"
            | "HashSet::new"
            | "HashSet::default"
            | "HashSet::from_iter"
            | "HashSet::with_capacity"
            | "BTreeMap::new"
            | "BTreeMap::default"
            | "BTreeMap::from_iter"
            | "BTreeSet::new"
            | "BTreeSet::default"
            | "BTreeSet::from_iter"
            | "VecDeque::new"
            | "VecDeque::default"
            | "VecDeque::from_iter"
            | "VecDeque::with_capacity"
            | "BinaryHeap::new"
            | "BinaryHeap::default"
            | "BinaryHeap::from"
            | "BinaryHeap::from_iter"
            | "BinaryHeap::with_capacity"
            | "Error::new"
            | "Error::other"
    )
    .then_some(tail)
}

pub fn allocating_or_lazy_method(name: &str) -> bool {
    matches!(
        name,
        "to_string"
            | "to_owned"
            | "to_vec"
            | "to_path_buf"
            | "to_os_string"
            | "collect"
            | "collect_into"
            | "get_or_init"
            | "get_or_insert"
            | "get_or_insert_with"
            | "get_or_try_init"
            | "or_default"
            | "or_insert"
            | "or_insert_with"
            | "push"
            | "push_back"
            | "push_front"
            | "push_str"
            | "append"
            | "reserve"
            | "reserve_exact"
            | "try_reserve"
            | "try_reserve_exact"
            | "resize"
            | "resize_with"
            | "extend"
            | "extend_from_slice"
            | "extend_from_within"
            | "replace_range"
            | "splice"
            | "split_off"
            | "concat"
            | "join"
            | "repeat"
            | "shrink_to_fit"
            | "insert"
            | "insert_entry"
            | "or_insert_with_key"
            | "try_insert"
            | "into_boxed_slice"
            | "into_boxed_str"
    )
}

pub fn intrinsically_allocating_or_lazy_method(name: &str) -> bool {
    matches!(
        name,
        "to_string"
            | "to_owned"
            | "to_vec"
            | "to_path_buf"
            | "to_os_string"
            | "collect"
            | "collect_into"
            | "get_or_init"
            | "get_or_insert"
            | "get_or_insert_with"
            | "get_or_try_init"
            | "or_default"
            | "or_insert"
            | "or_insert_with"
            | "concat"
            | "join"
            | "repeat"
            | "split_off"
            | "into_boxed_slice"
            | "into_boxed_str"
    )
}

pub fn forbidden_drop_cleanup_call(name: &str) -> bool {
    matches!(
        name,
        "call"
            | "call_mut"
            | "call_once"
            | "clone"
            | "clone_from"
            | "close"
            | "complete"
            | "downgrade"
            | "drop"
            | "drop_in_place"
            | "exit"
            | "finish"
            | "forget"
            | "park"
            | "reclaim"
            | "release"
            | "replace"
            | "retire"
            | "return_owner"
            | "shutdown"
            | "sleep"
            | "swap"
            | "terminalize"
            | "upgrade"
    ) || name.starts_with("reclaim_")
        || name.starts_with("release_")
        || name.starts_with("retire_")
        || name.starts_with("return_")
        || name.starts_with("terminal_")
}

pub fn forbidden_drop_cleanup_method(name: &str) -> bool {
    matches!(
        name,
        "accept"
            | "bind"
            | "call"
            | "call_mut"
            | "call_once"
            | "clear"
            | "clone"
            | "clone_from"
            | "close"
            | "complete"
            | "connect"
            | "connect_timeout"
            | "drain"
            | "exit"
            | "finish"
            | "flush"
            | "join"
            | "lock"
            | "notify"
            | "notify_all"
            | "notify_one"
            | "park"
            | "park_timeout"
            | "peek"
            | "peek_from"
            | "read"
            | "read_exact"
            | "reclaim"
            | "recv"
            | "recv_from"
            | "recv_msg"
            | "recvmsg"
            | "release"
            | "retire"
            | "return_owner"
            | "send"
            | "send_to"
            | "send_msg"
            | "sendmsg"
            | "shutdown"
            | "sleep"
            | "take"
            | "take_error"
            | "terminalize"
            | "try_lock"
            | "unpark"
            | "unlock"
            | "upgrade"
            | "wait"
            | "wait_timeout"
            | "wait_timeout_while"
            | "wait_while"
            | "wake"
            | "wake_by_ref"
            | "write"
            | "write_all"
    ) || name.starts_with("reclaim_")
        || name.starts_with("release_")
        || name.starts_with("retire_")
        || name.starts_with("return_")
        || name.starts_with("terminal_")
}

pub fn forbidden_drop_macro(name: &str) -> bool {
    matches!(
        name,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "dbg"
            | "debug"
            | "eprint"
            | "eprintln"
            | "error"
            | "format"
            | "format_args"
            | "info"
            | "log"
            | "panic"
            | "print"
            | "println"
            | "todo"
            | "trace"
            | "unimplemented"
            | "unreachable"
            | "vec"
            | "warn"
            | "write"
            | "writeln"
    )
}
