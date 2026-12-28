"""Build-environment sanitization for reproducible CI artifacts."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Mapping


def stored_git_environment(source: Mapping[str, str]) -> dict[str, str]:
    """Read stored Git objects without ambient metadata or execution."""
    environment = {
        key: value
        for key, value in source.items()
        if not key.upper().startswith("GIT_")
    }
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
        }
    )
    return environment


QUALITY_PIP_OVERRIDES = frozenset({"PIP_COMPILE", "PIP_NO_COMPILE", "PIP_CONFIG_FILE"})


def quality_bootstrap_environment(source: Mapping[str, str]) -> dict[str, str]:
    """Exclude inherited pip compilation and configuration overrides."""
    environment = {
        name: value
        for name, value in source.items()
        if name.upper() not in QUALITY_PIP_OVERRIDES
    }
    environment["PIP_CONFIG_FILE"] = os.devnull
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


_EXACT_BUILD_VARIABLES = frozenset(
    {
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_RUSTDOCFLAGS",
        "CARGO_BUILD_TARGET",
        "CC",
        "CXX",
        "AR",
        "CFLAGS",
        "CXXFLAGS",
        "LDFLAGS",
        "HOST_CC",
        "HOST_CXX",
        "HOST_AR",
        "HOST_CFLAGS",
        "HOST_CXXFLAGS",
        "HOST_LDFLAGS",
        "TARGET_CC",
        "TARGET_CXX",
        "TARGET_AR",
        "TARGET_CFLAGS",
        "TARGET_CXXFLAGS",
        "TARGET_LDFLAGS",
        "CARGO_INCREMENTAL",
        "CARGO_MANIFEST_DIR",
        "CARGO_MANIFEST_PATH",
        "CARGO_CRATE_NAME",
        "CARGO_BIN_NAME",
        "CARGO_PRIMARY_PACKAGE",
        "RUSTC_BOOTSTRAP",
        "RUSTUP_TOOLCHAIN",
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
        "LIBRARY_PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
    }
)
_BUILD_VARIABLE_PATTERNS = (
    "CARGO_TARGET_*_RUSTFLAGS",
    "CARGO_TARGET_*_RUSTDOCFLAGS",
    "CARGO_TARGET_*_LINKER",
    "CARGO_TARGET_*_RUNNER",
    "CC_*",
    "CXX_*",
    "AR_*",
    "CFLAGS_*",
    "CXXFLAGS_*",
    "LDFLAGS_*",
    "CARGO_PROFILE_*",
    "CARGO_PKG_*",
    "CARGO_CFG_*",
    "DYLD_*",
    "PKG_CONFIG*",
)
_OPERATIONAL_CARGO_VARIABLES = frozenset(
    {
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_JOBS",
        "CARGO_TERM_COLOR",
        "CARGO_TERM_VERBOSE",
        "CARGO_TERM_QUIET",
        "CARGO_TERM_PROGRESS_WHEN",
        "CARGO_TERM_PROGRESS_WIDTH",
    }
)


def sanitize_environment(
    source: Mapping[str, str],
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Remove ambient compiler policy without exposing variable values."""

    environment = dict(source)
    removed = tuple(
        sorted(
            name
            for name in environment
            if name in _EXACT_BUILD_VARIABLES
            or any(
                fnmatch.fnmatchcase(name, pattern)
                for pattern in _BUILD_VARIABLE_PATTERNS
            )
        )
    )
    for name in removed:
        del environment[name]
    unsupported = sorted(
        name
        for name in environment
        if name.startswith(("CARGO_", "RUSTC_", "RUSTDOC_"))
        and name not in _OPERATIONAL_CARGO_VARIABLES
    )
    if unsupported:
        raise RuntimeError(
            "unclassified build environment variables: " + ", ".join(unsupported)
        )
    return environment, removed
