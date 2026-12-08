import os
import stat

import pytest

from redact_desk.migrations import LOCAL_ORGANIZATION_ID
from redact_desk.storage import StorageLayout


def test_paths_are_partitioned_by_organization(settings) -> None:
    layout = StorageLayout(settings)

    first = layout.original_path("org-first", "doc-1")
    second = layout.original_path("org-second", "doc-1")

    assert first != second
    assert first == settings.originals_dir / "org-first" / "doc-1.pdf"
    assert layout.release_path("org-first", "doc-1") == (
        settings.releases_dir / "org-first" / "doc-1-release.pdf"
    )
    assert layout.manifest_path("org-first", "doc-1") == (
        settings.manifests_dir / "org-first" / "doc-1-manifest.json"
    )


@pytest.mark.parametrize(
    "organization_id,document_id",
    [("../escape", "doc-1"), ("org-first", "../escape"), ("org/first", "doc-1")],
)
def test_paths_reject_unsafe_components(settings, organization_id, document_id) -> None:
    layout = StorageLayout(settings)

    with pytest.raises(ValueError, match="Invalid storage path component"):
        layout.original_path(organization_id, document_id)


def test_legacy_files_move_to_local_and_migration_is_idempotent(settings) -> None:
    settings.ensure_directories()
    original = settings.originals_dir / "doc-1.pdf"
    release = settings.releases_dir / "doc-1-release.pdf"
    manifest = settings.manifests_dir / "doc-1-manifest.json"
    original.write_bytes(b"%PDF-legacy")
    release.write_bytes(b"%PDF-release")
    manifest.write_text('{"document_id":"doc-1"}', encoding="utf-8")
    layout = StorageLayout(settings)

    layout.migrate_legacy_files(["doc-1"])
    layout.migrate_legacy_files(["doc-1"])

    assert layout.original_path(LOCAL_ORGANIZATION_ID, "doc-1").read_bytes() == b"%PDF-legacy"
    assert layout.release_path(LOCAL_ORGANIZATION_ID, "doc-1").read_bytes() == b"%PDF-release"
    assert layout.manifest_path(LOCAL_ORGANIZATION_ID, "doc-1").read_text(
        encoding="utf-8"
    ) == '{"document_id":"doc-1"}'
    assert not original.exists()
    assert not release.exists()
    assert not manifest.exists()


def test_identical_legacy_duplicate_is_removed(settings) -> None:
    settings.ensure_directories()
    layout = StorageLayout(settings)
    legacy = settings.originals_dir / "doc-1.pdf"
    destination = layout.original_path(LOCAL_ORGANIZATION_ID, "doc-1")
    destination.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_bytes(b"same-content")
    destination.write_bytes(b"same-content")

    layout.migrate_legacy_files(["doc-1"])

    assert not legacy.exists()
    assert destination.read_bytes() == b"same-content"


def test_conflicting_legacy_and_destination_files_fail_closed(settings) -> None:
    settings.ensure_directories()
    layout = StorageLayout(settings)
    legacy = settings.originals_dir / "doc-1.pdf"
    destination = layout.original_path(LOCAL_ORGANIZATION_ID, "doc-1")
    destination.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_bytes(b"legacy-content")
    destination.write_bytes(b"different-content")

    with pytest.raises(RuntimeError, match="conflict"):
        layout.migrate_legacy_files(["doc-1"])

    assert legacy.read_bytes() == b"legacy-content"
    assert destination.read_bytes() == b"different-content"


def test_storage_directories_are_owner_only(settings) -> None:
    settings.ensure_directories()
    directories = (
        settings.originals_dir,
        settings.releases_dir,
        settings.manifests_dir,
    )
    if os.name == "posix":
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in directories)


def test_organization_storage_directory_is_owner_only(settings) -> None:
    layout = StorageLayout(settings)
    path = layout.original_path("org-private", "doc-private")
    layout.ensure_parent(path)

    if os.name == "posix":
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_existing_document_files_are_restricted_at_startup(settings) -> None:
    layout = StorageLayout(settings)
    original = layout.original_path("org-existing", "doc-existing")
    release = layout.release_path("org-existing", "doc-existing")
    manifest = layout.manifest_path("org-existing", "doc-existing")
    for path in (original, release, manifest):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"private")
        path.chmod(0o644)

    layout.secure_existing_files("org-existing", ["doc-existing"])

    if os.name == "posix":
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in (original, release, manifest))
        assert stat.S_IMODE(original.parent.stat().st_mode) == 0o700
