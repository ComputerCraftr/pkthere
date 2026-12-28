"""Typed CI evidence identities."""

from __future__ import annotations

import hashlib
import os
import stat
from abc import abstractmethod
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ArtifactIdentity:
    path: Path
    sha256: str
    mode: int
    uid: int
    gid: int
    privilege_metadata: str

    @classmethod
    def inspect(cls, path: Path, privilege_metadata: str) -> ArtifactIdentity:
        metadata = path.stat()
        return cls(
            path=path,
            sha256=sha256_file(path),
            mode=stat.S_IMODE(metadata.st_mode),
            uid=getattr(metadata, "st_uid", 0),
            gid=getattr(metadata, "st_gid", 0),
            privilege_metadata=privilege_metadata,
        )

    def evidence_payload(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "mode": self.mode,
            "uid": self.uid,
            "gid": self.gid,
            "privilege_metadata": self.privilege_metadata,
        }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def workspace_path(root: Path, path: Path) -> Path:
    return path if path.is_absolute() else root / path


def inspect_artifact_identity(root: Path, path: Path) -> ArtifactIdentity:
    resolved = workspace_path(root, path)
    getxattr = getattr(os, "getxattr", None)
    try:
        capability = (
            getxattr(resolved, "security.capability").hex()
            if getxattr is not None
            else "none"
        )
    except OSError:
        capability = "none"
    return ArtifactIdentity.inspect(
        resolved,
        f"mode={resolved.stat().st_mode:o};linux-capability={capability}",
    )


def record_evidence_bindings(
    log_file: Path, label: str, bindings: tuple[object, ...]
) -> None:
    lines = [f"\n=== {label} bindings ===\n"]
    lines.extend(f"{binding!r}\n" for binding in bindings)
    with log_file.open("a", encoding="utf-8") as stream:
        stream.writelines(lines)
    print(f"Bound {len(bindings)} {label} row(s); details retained in the CI log")


@dataclass(frozen=True)
class EvidenceContract:
    invariant_id: str
    evidence_class: str


@dataclass(frozen=True)
class DiscoveredTestEvidence:
    evidence_id: str
    invariant_id: str
    evidence_class: str
    package: str
    target_flag: str
    target_name: str | None
    test_name: str
    executable: str


class EvidenceBindingMixin:
    evidence_id: str
    evidence_class: str
    package: str
    target_flag: str
    target_name: str | None
    test_name: str

    @property
    @abstractmethod
    def invariant_id(self) -> str: ...

    def bind_discovered_test(
        self, listing_output: str, executable: str
    ) -> DiscoveredTestEvidence:
        require_exactly_one_listed_rust_test(listing_output, self.test_name)
        return DiscoveredTestEvidence(
            evidence_id=self.evidence_id,
            invariant_id=self.invariant_id,
            evidence_class=self.evidence_class,
            package=self.package,
            target_flag=self.target_flag,
            target_name=self.target_name,
            test_name=self.test_name,
            executable=executable,
        )


from ci.pkthere_ci.test_discovery import require_exactly_one_listed_rust_test
