use crate::cli::RuntimeConfig;
use nix::unistd::{self, Gid, Group, Uid, User};
use std::io;

#[must_use = "the verified privilege transition must be consumed before startup continues"]
pub(crate) struct PrivilegeTransitionCompleteV1 {
    _private: (),
}

impl PrivilegeTransitionCompleteV1 {
    pub(crate) fn complete(self) {}
}

pub(crate) fn drop_privileges(cfg: &RuntimeConfig) -> io::Result<PrivilegeTransitionCompleteV1> {
    if !unistd::geteuid().is_root() {
        if cfg.run_as_user.is_some() || cfg.run_as_group.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "--user/--group requires a root privilege-transition owner",
            ));
        }
        #[cfg(target_os = "linux")]
        linux::harden_existing_unprivileged()?;
        verify_unprivileged_identity()?;
        return Ok(PrivilegeTransitionCompleteV1 { _private: () });
    }

    let user_name = cfg
        .run_as_user
        .as_ref()
        .ok_or_else(|| io::Error::other("must specify --user when running as root"))?;
    let user = User::from_name(user_name)
        .map_err(|error| io::Error::other(format!("user lookup failed for {user_name}: {error}")))?
        .ok_or_else(|| io::Error::other(format!("user {user_name} not found")))?;
    let gid = resolve_target_group(cfg, user.gid)?;

    drop_root_to_identity(user.uid, gid)?;
    Ok(PrivilegeTransitionCompleteV1 { _private: () })
}

fn drop_root_to_identity(uid: Uid, gid: Gid) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    replace_darwin_groups(gid)?;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    clear_supplementary_groups()?;
    #[cfg(target_os = "linux")]
    linux::prepare_irreversible_drop()?;
    set_all_group_ids(gid)?;
    set_all_user_ids(uid)?;
    #[cfg(target_os = "linux")]
    linux::finish_irreversible_drop()?;
    verify_target_identity(uid, gid)?;
    verify_root_cannot_be_regained()?;
    Ok(())
}

fn resolve_target_group(cfg: &RuntimeConfig, default: Gid) -> io::Result<Gid> {
    let Some(group_name) = cfg.run_as_group.as_ref() else {
        return Ok(default);
    };
    Group::from_name(group_name)
        .map_err(|error| {
            io::Error::other(format!("group lookup failed for {group_name}: {error}"))
        })?
        .map(|group| group.gid)
        .ok_or_else(|| io::Error::other(format!("group {group_name} not found")))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn replace_darwin_groups(gid: Gid) -> io::Result<()> {
    // XNU always retains an effective group slot. An empty setgroups
    // request would populate it with zero, so install the target directly.
    let target = gid.as_raw();
    // SAFETY: target is the one initialized group read synchronously at bootstrap.
    if unsafe { libc::setgroups(1, &target) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn clear_supplementary_groups() -> io::Result<()> {
    // SAFETY: a zero group count requires no backing array; this call occurs
    // before UID/GID transition while the process still owns that privilege.
    let result = unsafe { libc::setgroups(0, std::ptr::null()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn set_all_group_ids(gid: Gid) -> io::Result<()> {
    // SAFETY: setresgid accepts scalar IDs; the resolved target is used for
    // real, effective, and saved identities so no privileged saved ID remains.
    let result = unsafe { libc::setresgid(gid.as_raw(), gid.as_raw(), gid.as_raw()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn set_all_group_ids(gid: Gid) -> io::Result<()> {
    // SAFETY: setregid receives the validated target for both real and
    // effective identities; Darwin updates the saved identity accordingly.
    let result = unsafe { libc::setregid(gid.as_raw(), gid.as_raw()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn set_all_user_ids(uid: Uid) -> io::Result<()> {
    // SAFETY: setresuid accepts scalar IDs; the resolved target is used for
    // real, effective, and saved identities so no privileged saved ID remains.
    let result = unsafe { libc::setresuid(uid.as_raw(), uid.as_raw(), uid.as_raw()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn set_all_user_ids(uid: Uid) -> io::Result<()> {
    // SAFETY: setreuid receives the validated target for both real and
    // effective identities; Darwin updates the saved identity accordingly.
    let result = unsafe { libc::setreuid(uid.as_raw(), uid.as_raw()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn verify_target_identity(uid: Uid, gid: Gid) -> io::Result<()> {
    if unistd::getuid() != uid
        || unistd::geteuid() != uid
        || unistd::getgid() != gid
        || unistd::getegid() != gid
    {
        return Err(io::Error::other(
            "real/effective identity verification failed after privilege drop",
        ));
    }
    // SAFETY: zero capacity with a null pointer queries the current
    // supplementary-group count without writing memory.
    let group_count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if group_count < 0 {
        return Err(io::Error::other(format!(
            "supplementary-group verification: {}",
            io::Error::last_os_error()
        )));
    }
    #[cfg(target_os = "freebsd")]
    let groups_cleared = {
        let kernel = nix::sys::utsname::uname().map_err(io::Error::from)?;
        let release = kernel
            .release()
            .to_str()
            .ok_or_else(|| io::Error::other("invalid FreeBSD release"))?;
        let groups = unistd::getgroups().map_err(io::Error::from)?;
        usize::try_from(group_count) == Ok(groups.len())
            && freebsd_groups_cleared(release, gid, &groups)
    };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let groups_cleared = {
        let mut sole = 0;
        // SAFETY: the kernel can write at most one gid_t to this live slot.
        let read = unsafe { libc::getgroups(1, &mut sole) };
        darwin_groups_cleared(group_count, read, sole, gid)
    };
    #[cfg(not(any(target_os = "freebsd", target_os = "macos", target_os = "ios")))]
    let groups_cleared = group_count == 0;
    if !groups_cleared {
        return Err(io::Error::other(
            "supplementary groups remain after privilege drop",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    verify_saved_identity(uid, gid)?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn verify_saved_identity(uid: Uid, gid: Gid) -> io::Result<()> {
    let (mut real_uid, mut effective_uid, mut saved_uid) = (0, 0, 0);
    // SAFETY: all three output pointers refer to distinct initialized scalar
    // storage exclusively owned by this function.
    if unsafe { libc::getresuid(&mut real_uid, &mut effective_uid, &mut saved_uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if [real_uid, effective_uid, saved_uid]
        .into_iter()
        .any(|value| value != uid.as_raw())
    {
        return Err(io::Error::other(
            "real/effective/saved user identity verification failed",
        ));
    }

    let (mut real_gid, mut effective_gid, mut saved_gid) = (0, 0, 0);
    // SAFETY: all three output pointers refer to distinct initialized scalar
    // storage exclusively owned by this function.
    if unsafe { libc::getresgid(&mut real_gid, &mut effective_gid, &mut saved_gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if [real_gid, effective_gid, saved_gid]
        .into_iter()
        .any(|value| value != gid.as_raw())
    {
        return Err(io::Error::other(
            "real/effective/saved group identity verification failed",
        ));
    }
    Ok(())
}

fn verify_unprivileged_identity() -> io::Result<()> {
    if unistd::geteuid().is_root() || unistd::getegid().as_raw() == 0 {
        return Err(io::Error::other(
            "runtime identity retains a root effective ID",
        ));
    }
    Ok(())
}

fn verify_root_cannot_be_regained() -> io::Result<()> {
    // SAFETY: this is a deliberate postcondition probe. Success would be a
    // fatal verification error; failure leaves the current identity intact.
    let result = unsafe { libc::setuid(0) };
    if result == 0 {
        return Err(io::Error::other(
            "root identity could be regained after privilege drop",
        ));
    }
    if io::Error::last_os_error().kind() != io::ErrorKind::PermissionDenied {
        return Err(io::Error::other(
            "root-regain probe failed with an unexpected OS error",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(any(target_os = "macos", target_os = "ios", test))]
fn darwin_groups_cleared(count: i32, read: i32, sole: libc::gid_t, effective: Gid) -> bool {
    count == 1 && read == 1 && sole == effective.as_raw()
}

// FreeBSD getgroups(2) included the effective GID in slot zero before
// 15.0. Only that exact slot is permitted on the legacy ABI.
#[cfg(any(target_os = "freebsd", test))]
fn freebsd_groups_cleared(release: &str, effective: Gid, groups: &[Gid]) -> bool {
    match release
        .split_once('.')
        .and_then(|(major, _)| major.parse::<u32>().ok())
    {
        Some(1..=14) => groups == [effective],
        Some(15..) => groups.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Gid, darwin_groups_cleared, freebsd_groups_cleared};

    #[test]
    fn darwin_group_verification_requires_only_the_exact_effective_identity() {
        let target = Gid::from_raw(1001);
        assert!(darwin_groups_cleared(1, 1, 1001, target));
        for (count, read, gid) in [
            (1, 1, 0),
            (1, 1, 1002),
            (2, 1, 1001),
            (1, -1, 1001),
            (0, 0, 0),
        ] {
            assert!(!darwin_groups_cleared(count, read, gid, target));
        }
    }

    #[test]
    fn freebsd_group_verification_excludes_every_supplementary_identity() {
        let gid = Gid::from_raw(1001);
        let extra = Gid::from_raw(1002);
        assert!(freebsd_groups_cleared("14.4-RELEASE", gid, &[gid]));
        assert!(freebsd_groups_cleared("15.1-RELEASE", gid, &[]));
        assert!(!freebsd_groups_cleared("14.4", gid, &[]));
        assert!(!freebsd_groups_cleared("14.4", gid, &[extra]));
        assert!(!freebsd_groups_cleared("14.4", gid, &[gid, extra]));
        assert!(!freebsd_groups_cleared("14.4", gid, &[gid, gid]));
        assert!(!freebsd_groups_cleared("15.1", gid, &[gid]));
        assert!(!freebsd_groups_cleared("unknown", gid, &[]));
    }
}
