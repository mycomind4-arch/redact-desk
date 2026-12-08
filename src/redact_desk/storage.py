import hashlib
import os
import re
from pathlib import Path

from .config import Settings
from .migrations import LOCAL_ORGANIZATION_ID


class StorageLayout:
    def __init__(self, settings: Settings):
        self.settings = settings

    @staticmethod
    def _safe_component(value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("Invalid storage path component.")
        return value

    def original_path(self, organization_id: str, document_id: str) -> Path:
        organization = self._safe_component(organization_id)
        document = self._safe_component(document_id)
        return self.settings.originals_dir / organization / f"{document}.pdf"

    def release_path(self, organization_id: str, document_id: str) -> Path:
        organization = self._safe_component(organization_id)
        document = self._safe_component(document_id)
        return self.settings.releases_dir / organization / f"{document}-release.pdf"

    def manifest_path(self, organization_id: str, document_id: str) -> Path:
        organization = self._safe_component(organization_id)
        document = self._safe_component(document_id)
        return self.settings.manifests_dir / organization / f"{document}-manifest.json"

    def ensure_parent(self, path: Path) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(path.parent, 0o700)

    def secure_existing_files(self, organization_id: str, document_ids: list[str]) -> None:
        if os.name != "posix":
            return
        for document_id in document_ids:
            paths = (
                self.original_path(organization_id, document_id),
                self.release_path(organization_id, document_id),
                self.manifest_path(organization_id, document_id),
            )
            for path in paths:
                self.ensure_parent(path)
                if path.is_file():
                    os.chmod(path, 0o600)

    def migrate_legacy_files(self, document_ids: list[str]) -> None:
        for document_id in document_ids:
            document = self._safe_component(document_id)
            mappings = (
                (
                    self.settings.originals_dir / f"{document}.pdf",
                    self.original_path(LOCAL_ORGANIZATION_ID, document),
                ),
                (
                    self.settings.releases_dir / f"{document}-release.pdf",
                    self.release_path(LOCAL_ORGANIZATION_ID, document),
                ),
                (
                    self.settings.manifests_dir / f"{document}-manifest.json",
                    self.manifest_path(LOCAL_ORGANIZATION_ID, document),
                ),
            )
            for legacy, destination in mappings:
                self._migrate_one(legacy, destination)

    def _migrate_one(self, legacy: Path, destination: Path) -> None:
        self.ensure_parent(destination)
        if destination.is_file() and os.name == "posix":
            os.chmod(destination, 0o600)
        if not legacy.exists():
            return

        if not destination.exists():
            os.replace(legacy, destination)
            if os.name == "posix":
                os.chmod(destination, 0o600)
            return

        if self._sha256(legacy) == self._sha256(destination):
            if os.name == "posix":
                os.chmod(destination, 0o600)
            legacy.unlink()
            return

        raise RuntimeError(
            f"Legacy storage conflict between {legacy} and {destination}; both files were preserved."
        )

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
