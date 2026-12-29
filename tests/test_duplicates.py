"""
tests/test_duplicates.py

Strictly isolated, read-only unit tests for Analysis/duplicates.py:
- Staged duplicate pipeline (>128 KB true duplicates across size -> partial -> full -> byte stages)
- Same-size same-head/tail different-middle files eliminated at Stage 4 (full hash)
- Hard links deduplicated by (st_dev, st_ino) (skipped_hardlinks >= 1, never reported as duplicates)
- File & directory symlinks skipped (skipped_symlinks), excluded dirs (.git, Library/Mobile Documents,
  Library/CloudStorage), protected system dirs (/System, /private/etc), null-byte scan_dirs safely ignored
- Cloud-only APFS dataless files (SF_DATALESS and st_blocks == 0 with st_size > 0): os.open NEVER called
  and skipped_cloud_files increments
- Mid-hash file mutation caught & counted in skipped_changed_files
- duplicates_to_candidates (unprotected -> Tier C review; any copy in ~/Documents -> Tier D blocked)
- format_duplicates_report rendering

All files live strictly inside pytest tmp_path.
"""

import os
from types import SimpleNamespace
import pytest

from Analysis import duplicates as DUP
from Analysis.duplicates import (
    SF_DATALESS,
    duplicates_to_candidates,
    find_duplicate_files,
    format_duplicates_report,
    is_cloud_only_file,
)


def _make_home(tmp_path):
    home = tmp_path / "home"
    for rel in (
        "Downloads",
        "Documents",
        "Library/Mobile Documents/com~apple~CloudDocs",
        "Library/CloudStorage/OneDrive",
    ):
        (home / rel).mkdir(parents=True, exist_ok=True)
    return home


# ===========================================================================
# 1. Staged pipeline: >128 KB true duplicates & Stage 4 middle-diff elimination
# ===========================================================================


def test_find_duplicate_files_staged_pipeline_and_middle_diff_elimination(tmp_path):
    home = _make_home(tmp_path)
    scan_dir = home / "Downloads"

    head = b"H" * (64 * 1024)
    tail = b"T" * (64 * 1024)
    mid_a = b"A" * (32 * 1024)
    mid_b = b"B" * (32 * 1024)

    # >128 KB (160 KB) true duplicates
    dup1 = scan_dir / "dup_1.bin"
    dup2 = scan_dir / "sub" / "dup_2.bin"
    dup2.parent.mkdir(parents=True, exist_ok=True)
    dup1.write_bytes(head + mid_a + tail)
    dup2.write_bytes(head + mid_a + tail)

    # Same size (160 KB), same first 64 KB & last 64 KB, DIFFERENT middle 32 KB ->
    # passes Stage 2 (size) and Stage 3 (partial hash), eliminated at Stage 4 (full hash)
    diff_mid = scan_dir / "same_head_tail_diff_mid.bin"
    diff_mid.write_bytes(head + mid_b + tail)

    # Unique-size file -> eliminated at Stage 2
    unique = scan_dir / "unique.bin"
    unique.write_bytes(b"U" * (140 * 1024))

    report = find_duplicate_files(
        scan_dirs=[str(scan_dir)],
        home_dir=str(home),
        min_size_bytes=1024,
        verify_bytes=True,
    )

    assert report["total_groups"] == 1
    assert report["total_duplicate_files"] == 2
    assert report["total_wasted_bytes"] == 160 * 1024

    group = report["groups"][0]
    assert group["count"] == 2
    assert group["file_size_bytes"] == 160 * 1024
    assert group["wasted_bytes"] == 160 * 1024
    assert {f["path"] for f in group["files"]} == {str(dup1), str(dup2)}

    stats = report["stats"]
    assert stats["files_scanned"] == 4
    assert stats["size_candidates"] == 3
    assert stats["partial_hash_candidates"] == 3
    assert stats["full_hashes_computed"] == 3


# ===========================================================================
# 2. Hard links deduplicated by (st_dev, st_ino)
# ===========================================================================


def test_find_duplicate_files_deduplicates_hardlinks(tmp_path):
    home = _make_home(tmp_path)
    scan_dir = home / "Downloads"

    orig = scan_dir / "original.bin"
    orig.write_bytes(b"X" * 4096)
    hardlink = scan_dir / "hardlink.bin"
    os.link(orig, hardlink)

    report = find_duplicate_files(
        scan_dirs=[str(scan_dir)],
        home_dir=str(home),
        min_size_bytes=1024,
    )
    assert report["total_groups"] == 0
    assert report["groups"] == []
    assert report["stats"]["skipped_hardlinks"] >= 1


# ===========================================================================
# 3. Symlinks, excluded dirs, cloud dirs, protected system dirs, null-byte paths
# ===========================================================================


def test_find_duplicate_files_skips_symlinks_excluded_cloud_system_and_null_dirs(tmp_path):
    home = _make_home(tmp_path)
    scan_dir = home / "Downloads"

    payload = b"Z" * 4096
    real_file = scan_dir / "real.bin"
    real_file.write_bytes(payload)

    # File symlink pointing to real_file -> must be skipped, NOT treated as duplicate
    os.symlink(real_file, scan_dir / "file_symlink.bin")

    # Directory symlink pointing to an external directory with an identical file -> skipped
    ext_dir = tmp_path / "external_dir"
    ext_dir.mkdir()
    (ext_dir / "copy.bin").write_bytes(payload)
    os.symlink(ext_dir, scan_dir / "dir_symlink")

    # Excluded .git directory inside scan_dir -> skipped
    git_dir = scan_dir / ".git"
    git_dir.mkdir()
    (git_dir / "dup_in_git.bin").write_bytes(payload)

    # Cloud-backed directories -> skipped even if explicitly passed
    icloud_dir = home / "Library/Mobile Documents/com~apple~CloudDocs"
    cloudstorage_dir = home / "Library/CloudStorage/OneDrive"
    (icloud_dir / "dup_icloud.bin").write_bytes(payload)
    (cloudstorage_dir / "dup_onedrive.bin").write_bytes(payload)

    report = find_duplicate_files(
        scan_dirs=[
            str(scan_dir),
            str(icloud_dir),
            str(cloudstorage_dir),
            "/System",
            "/private/etc",
            f"{scan_dir}\x00evil",
        ],
        home_dir=str(home),
        min_size_bytes=1024,
    )

    assert report["total_groups"] == 0
    assert report["stats"]["skipped_symlinks"] >= 2
    assert report["stats"]["files_scanned"] == 1


# ===========================================================================
# 4. Cloud-only APFS dataless files: os.open NEVER called
# ===========================================================================


@pytest.mark.parametrize("mode", ["sf_dataless", "zero_blocks"])
def test_find_duplicate_files_never_opens_cloud_only_dataless_files(tmp_path, monkeypatch, mode):
    home = _make_home(tmp_path)
    scan_dir = home / "Downloads"
    f1 = scan_dir / "cloud_1.bin"
    f2 = scan_dir / "cloud_2.bin"
    f1.write_bytes(b"C" * 4096)
    f2.write_bytes(b"C" * 4096)

    # Unit-check helper directly
    assert is_cloud_only_file(SimpleNamespace(st_flags=SF_DATALESS, st_blocks=8, st_size=4096)) is True
    assert is_cloud_only_file(SimpleNamespace(st_flags=0, st_blocks=0, st_size=4096)) is True
    assert is_cloud_only_file(SimpleNamespace(st_flags=0, st_blocks=0, st_size=0)) is False
    assert is_cloud_only_file(SimpleNamespace(st_flags=0, st_blocks=8, st_size=4096)) is False

    real_lstat = os.lstat
    target_paths = {os.path.normpath(str(f1)), os.path.normpath(str(f2))}

    def fake_lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.path.normpath(str(path)) in target_paths:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_size=st.st_size,
                st_mtime_ns=st.st_mtime_ns,
                st_dev=st.st_dev,
                st_ino=st.st_ino,
                st_flags=SF_DATALESS if mode == "sf_dataless" else 0,
                st_blocks=8 if mode == "sf_dataless" else 0,
            )
        return st

    opened_paths = []
    real_open = os.open

    def spy_open(path, *args, **kwargs):
        opened_paths.append(os.path.normpath(str(path)))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(DUP.os, "lstat", fake_lstat)
    monkeypatch.setattr(DUP.os, "open", spy_open)

    report = find_duplicate_files(
        scan_dirs=[str(scan_dir)],
        home_dir=str(home),
        min_size_bytes=1024,
    )

    assert opened_paths == []
    assert report["total_groups"] == 0
    assert report["stats"]["skipped_cloud_files"] == 2


# ===========================================================================
# 5. Mid-hash file mutation caught & counted in skipped_changed_files
# ===========================================================================


def test_find_duplicate_files_catches_mid_hash_mutation(tmp_path, monkeypatch):
    home = _make_home(tmp_path)
    scan_dir = home / "Downloads"
    f1 = scan_dir / "file_a.bin"
    f2 = scan_dir / "file_b.bin"
    f1.write_bytes(b"M" * 4096)
    f2.write_bytes(b"M" * 4096)

    mutated = {"done": False}
    real_partial = DUP._compute_partial_hash

    def mutating_partial(path, expected_size, expected_mtime_ns):
        if not mutated["done"] and os.path.normpath(path) == os.path.normpath(str(f2)):
            mutated["done"] = True
            # Mutate size & mtime of f2 right before partial hashing reads it
            with open(f2, "ab") as fp:
                fp.write(b"EXTRA_MUTATION")
        return real_partial(path, expected_size, expected_mtime_ns)

    monkeypatch.setattr(DUP, "_compute_partial_hash", mutating_partial)

    report = find_duplicate_files(
        scan_dirs=[str(scan_dir)],
        home_dir=str(home),
        min_size_bytes=1024,
    )
    assert report["total_groups"] == 0
    assert report["stats"]["skipped_changed_files"] >= 1


# ===========================================================================
# 6. duplicates_to_candidates & format_duplicates_report
# ===========================================================================


def test_duplicates_to_candidates_unprotected_tier_c_and_protected_tier_d(tmp_path):
    home = _make_home(tmp_path)
    dl_a = home / "Downloads/a.bin"
    dl_b = home / "Downloads/b.bin"
    doc_copy = home / "Documents/important.bin"
    dl_c = home / "Downloads/copy_of_important.bin"
    for p in (dl_a, dl_b, doc_copy, dl_c):
        p.write_bytes(b"D" * 2048)

    report = {
        "groups": [
            {
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "file_size_bytes": 2048,
                "count": 2,
                "wasted_bytes": 2048,
                "files": [
                    {"path": str(dl_a), "size_bytes": 2048, "mtime_ns": 1, "inode": 1},
                    {"path": str(dl_b), "size_bytes": 2048, "mtime_ns": 2, "inode": 2},
                ],
            },
            {
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "file_size_bytes": 2048,
                "count": 2,
                "wasted_bytes": 2048,
                "files": [
                    {"path": str(dl_c), "size_bytes": 2048, "mtime_ns": 3, "inode": 3},
                    {"path": str(doc_copy), "size_bytes": 2048, "mtime_ns": 4, "inode": 4},
                ],
            },
        ],
        "total_groups": 2,
        "total_duplicate_files": 4,
        "total_wasted_bytes": 4096,
        "stats": {},
    }

    candidates = duplicates_to_candidates(report, home_dir=str(home))
    assert len(candidates) == 2

    # Group 1: unprotected -> Tier C review with manual-review evidence
    c1 = candidates[0]
    assert c1.safety_tier == "C"
    assert c1.protected is False
    assert c1.disposition == "review"
    assert c1.recommended_action == "review"
    assert c1.reconstructible is False
    assert c1.estimated_reclaim_bytes == 2048
    assert any("manual review required" in e.lower() for e in c1.evidence)
    assert c1.blockers == []

    # Group 2: contains a copy in ~/Documents -> Tier D blocked
    c2 = candidates[1]
    assert c2.safety_tier == "D"
    assert c2.protected is True
    assert c2.disposition == "blocked"
    assert c2.recommended_action is None
    assert len(c2.blockers) >= 1
    assert any("Documents" in b for b in c2.blockers)


def test_format_duplicates_report_populated_and_empty(tmp_path):
    empty_text = format_duplicates_report({
        "groups": [],
        "total_groups": 0,
        "total_duplicate_files": 0,
        "total_wasted_bytes": 0,
        "stats": {
            "files_scanned": 5,
            "size_candidates": 0,
            "partial_hash_candidates": 0,
            "full_hashes_computed": 0,
            "skipped_symlinks": 1,
            "skipped_hardlinks": 0,
            "skipped_cloud_files": 0,
            "skipped_changed_files": 0,
            "skipped_permission_errors": 0,
        },
    })
    assert "=== Duplicate Files Report (Read-Only / Review Only) ===" in empty_text
    assert "No duplicate file groups found." in empty_text

    populated_text = format_duplicates_report({
        "groups": [
            {
                "sha256": "abcdef1234567890",
                "file_size_bytes": 1024 * 1024,
                "count": 2,
                "wasted_bytes": 1024 * 1024,
                "files": [
                    {"path": str(tmp_path / "a.bin")},
                    {"path": str(tmp_path / "b.bin")},
                ],
            }
        ],
        "total_groups": 1,
        "total_duplicate_files": 2,
        "total_wasted_bytes": 1024 * 1024,
        "stats": {"files_scanned": 2, "size_candidates": 2, "partial_hash_candidates": 2, "full_hashes_computed": 2},
    })
    assert "Groups: 1 | Duplicate files: 2" in populated_text
    assert "sha256=abcdef123456" in populated_text
    assert str(tmp_path / "a.bin") in populated_text
    assert str(tmp_path / "b.bin") in populated_text
    assert "manual review required" in populated_text.lower()
