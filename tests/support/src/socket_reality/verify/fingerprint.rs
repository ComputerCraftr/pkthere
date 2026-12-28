//! Fingerprint the execution domain of the process exercising the socket.
use super::implementation::error;
use super::{RealityExecutionFingerprintV1, VerificationError};
use crate::socket_reality::case::RealityCase;
#[cfg(not(windows))]
use std::process::Command;
#[cfg(windows)]
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
#[cfg(windows)]
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

#[cfg(windows)]
fn kernel_identity() -> Result<String, VerificationError> {
    // Restricted reality jobs cannot spawn cmd.exe. Query the kernel from
    // the process that actually owns the socket instead.
    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: u32::try_from(size_of::<OSVERSIONINFOW>())
            .map_err(|_| error("Windows version buffer size overflow"))?,
        ..OSVERSIONINFOW::default()
    };
    // SAFETY: version is a writable, correctly sized OSVERSIONINFOW and
    // RtlGetVersion does not retain its address after returning.
    let status = unsafe { RtlGetVersion(&mut version) };
    if status != 0 || version.dwBuildNumber == 0 {
        return Err(error(format!(
            "Windows kernel identity unavailable: NTSTATUS {status:#x}"
        )));
    }
    Ok(format!(
        "Windows {}.{}.{} {}",
        version.dwMajorVersion,
        version.dwMinorVersion,
        version.dwBuildNumber,
        std::env::consts::ARCH
    ))
}

#[cfg(not(windows))]
fn kernel_identity() -> Result<String, VerificationError> {
    let mut command = Command::new("uname");
    command.args(["-s", "-r", "-m"]);
    let output = command.output().map_err(|io_error| {
        error(format!(
            "could not collect exact kernel identity for socket reality: {io_error}"
        ))
    })?;
    if !output.status.success() {
        return Err(error(format!(
            "kernel identity command failed for socket reality: {:?}",
            output.status.code()
        )));
    }
    let kernel_release = String::from_utf8(output.stdout)
        .map_err(|utf8_error| error(format!("kernel identity was not UTF-8: {utf8_error}")))?
        .trim()
        .to_owned();
    if kernel_release.is_empty() {
        return Err(error(
            "kernel identity command returned an empty fingerprint",
        ));
    }
    Ok(kernel_release)
}

pub fn execution_fingerprint(
    requested: RealityCase,
) -> Result<RealityExecutionFingerprintV1, VerificationError> {
    let kernel_release = kernel_identity()?;
    Ok(RealityExecutionFingerprintV1 {
        os: std::env::consts::OS,
        architecture: std::env::consts::ARCH,
        kernel_release,
        requested_case: requested,
        requested_socket: requested.socket_create_spec(),
    })
}
