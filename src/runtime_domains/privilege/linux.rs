use std::io;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const SECURE_NOROOT: libc::c_ulong = 1 << 0;
const SECURE_NOROOT_LOCKED: libc::c_ulong = 1 << 1;
const SECURE_NO_SETUID_FIXUP: libc::c_ulong = 1 << 2;
const SECURE_NO_SETUID_FIXUP_LOCKED: libc::c_ulong = 1 << 3;
const SECURE_KEEP_CAPS_LOCKED: libc::c_ulong = 1 << 5;
const SECURE_NO_CAP_AMBIENT_RAISE: libc::c_ulong = 1 << 6;
const SECURE_NO_CAP_AMBIENT_RAISE_LOCKED: libc::c_ulong = 1 << 7;
const REQUIRED_SECUREBITS: libc::c_ulong = SECURE_NOROOT
    | SECURE_NOROOT_LOCKED
    | SECURE_NO_SETUID_FIXUP
    | SECURE_NO_SETUID_FIXUP_LOCKED
    | SECURE_KEEP_CAPS_LOCKED
    | SECURE_NO_CAP_AMBIENT_RAISE
    | SECURE_NO_CAP_AMBIENT_RAISE_LOCKED;

#[repr(C)]
struct CapabilityHeaderV1 {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq)]
#[must_use]
struct CapabilityDataV1 {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

pub(super) fn prepare_irreversible_drop() -> io::Result<()> {
    set_prctl(libc::PR_SET_KEEPCAPS, 0, "clear keepcaps")?;
    drop_bounding_set()?;
    set_prctl(
        libc::PR_SET_SECUREBITS,
        REQUIRED_SECUREBITS,
        "lock securebits",
    )
}

pub(super) fn finish_irreversible_drop() -> io::Result<()> {
    write_capabilities([CapabilityDataV1::default(); 2])?;
    set_prctl(
        libc::PR_CAP_AMBIENT,
        libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
        "clear ambient capabilities",
    )?;
    set_prctl(libc::PR_SET_NO_NEW_PRIVS, 1, "install no_new_privs")?;
    verify_irreversible_drop()
}

pub(super) fn harden_existing_unprivileged() -> io::Result<()> {
    write_capabilities([CapabilityDataV1::default(); 2])?;
    set_prctl(
        libc::PR_CAP_AMBIENT,
        libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
        "clear ambient capabilities",
    )?;
    set_prctl(libc::PR_SET_NO_NEW_PRIVS, 1, "install no_new_privs")?;
    verify_common_unprivileged_state()
}

fn verify_irreversible_drop() -> io::Result<()> {
    verify_common_unprivileged_state()?;
    let securebits = read_prctl(libc::PR_GET_SECUREBITS, "read securebits")?;
    if securebits & REQUIRED_SECUREBITS != REQUIRED_SECUREBITS {
        return Err(io::Error::other("required securebits are not locked"));
    }
    verify_bounding_set_empty()
}

fn verify_common_unprivileged_state() -> io::Result<()> {
    if read_prctl(libc::PR_GET_KEEPCAPS, "read keepcaps")? != 0 {
        return Err(io::Error::other("keepcaps remains enabled"));
    }
    if read_prctl(libc::PR_GET_NO_NEW_PRIVS, "read no_new_privs")? != 1 {
        return Err(io::Error::other("no_new_privs is not installed"));
    }
    if read_capabilities()?
        .into_iter()
        .any(|word| word != CapabilityDataV1::default())
    {
        return Err(io::Error::other("a process capability remains active"));
    }
    Ok(())
}

fn drop_bounding_set() -> io::Result<()> {
    for capability in 0_u64..=63 {
        // SAFETY: PR_CAPBSET_DROP accepts one scalar capability ordinal;
        // unsupported ordinals report EINVAL and are not valid set bits.
        let result = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability) };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINVAL) {
                return Err(io::Error::other(format!(
                    "drop capability bounding bit {capability}: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn verify_bounding_set_empty() -> io::Result<()> {
    for capability in 0_u64..=63 {
        // SAFETY: PR_CAPBSET_READ accepts one scalar capability ordinal and
        // has no pointer or ownership preconditions.
        let result = unsafe { libc::prctl(libc::PR_CAPBSET_READ, capability) };
        if result > 0 {
            return Err(io::Error::other(format!(
                "capability bounding bit {capability} remains set"
            )));
        }
        if result < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn write_capabilities(data: [CapabilityDataV1; 2]) -> io::Result<()> {
    let mut header = CapabilityHeaderV1 {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    // SAFETY: capset receives pointers to one initialized header and the
    // required two initialized V3 data words for the current process.
    let result = unsafe {
        libc::syscall(
            libc::SYS_capset,
            std::ptr::from_mut(&mut header),
            data.as_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_capabilities() -> io::Result<[CapabilityDataV1; 2]> {
    let mut header = CapabilityHeaderV1 {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapabilityDataV1::default(); 2];
    // SAFETY: capget receives pointers to one initialized header and two
    // writable V3 data words owned exclusively by this function.
    let result = unsafe {
        libc::syscall(
            libc::SYS_capget,
            std::ptr::from_mut(&mut header),
            data.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(data)
}

fn set_prctl(option: libc::c_int, value: libc::c_ulong, operation: &str) -> io::Result<()> {
    // SAFETY: each selected prctl operation accepts one scalar argument and
    // no pointer; trailing variadic arguments are explicitly zeroed.
    let result = unsafe { libc::prctl(option, value, 0, 0, 0) };
    if result != 0 {
        return Err(io::Error::other(format!(
            "{operation}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn read_prctl(option: libc::c_int, operation: &str) -> io::Result<libc::c_ulong> {
    // SAFETY: each selected prctl getter takes no meaningful variadic
    // arguments; all trailing values are explicitly zeroed.
    let result = unsafe { libc::prctl(option, 0, 0, 0, 0) };
    if result < 0 {
        return Err(io::Error::other(format!(
            "{operation}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(result as libc::c_ulong)
}
