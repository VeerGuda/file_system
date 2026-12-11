"""
tests/test_policy.py

Unit tests for Analysis.policy: DEFAULT_POLICY, category risk/tier mappings,
check_path_protection(), and strict home-subdir membership helpers.

All filesystem tests operate strictly inside pytest's tmp_path (never real user files).
"""

from dataclasses import FrozenInstanceError
import os
import pytest

from Analysis.policy import (
    CATEGORY_BASE_RISK,
    CATEGORY_DEFAULT_TIER,
    DEFAULT_POLICY,
    PERSISTENT_CATEGORIES,
    PROTECTED_CATEGORIES,
    PROTECTED_HOME_SUBDIRS,
    PROTECTED_SYSTEM_PREFIXES,
    PolicyConfig,
    check_path_protection,
    is_in_application_support,
    is_in_downloads,
    is_in_standard_cache_dir,
    is_in_trash,
)
from models.cleanup_candidate import VALID_CATEGORIES, VALID_SAFETY_TIERS


# ---------------------------------------------------------------------------
# DEFAULT_POLICY immutability & sanity
# ---------------------------------------------------------------------------


def test_default_policy_is_frozen():
    assert isinstance(DEFAULT_POLICY, PolicyConfig)
    with pytest.raises(FrozenInstanceError):
        DEFAULT_POLICY.w_confidence = 0.99  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        DEFAULT_POLICY.top_recommendations_limit = 99  # type: ignore[misc]


def test_default_policy_sane_weights_and_thresholds():
    p = DEFAULT_POLICY

    # Weights are positive and within (0, 1]; positive component weights sum to 1.0.
    for weight in (
        p.w_confidence,
        p.w_benefit,
        p.w_reversibility,
        p.w_native_support,
        p.w_risk_penalty,
    ):
        assert 0.0 < weight <= 1.0

    positive_sum = p.w_confidence + p.w_benefit + p.w_reversibility + p.w_native_support
    assert positive_sum == pytest.approx(1.0)

    # Disposition thresholds are well-ordered and within valid ranges.
    assert 0.0 < p.review_min_confidence <= p.actionable_min_confidence <= 1.0
    assert 0.0 <= p.actionable_max_risk < 1.0
    assert 0.0 < p.review_high_benefit <= 1.0
    assert p.actionable_min_reclaim_bytes > 0
    assert p.top_recommendations_limit > 0

    # Heuristic defaults are positive and ordered sensibly.
    assert 0 < p.trash_ignore_days < p.trash_strong_days
    assert 0 < p.unused_app_min_mb < p.unused_app_strong_mb
    assert 0 < p.unused_app_min_days < p.unused_app_strong_days
    assert p.cache_min_meaningful_bytes > 0
    assert p.large_file_review_mb > 0
    assert p.large_file_recent_days > 0


# ---------------------------------------------------------------------------
# Category base risk & default tier coverage
# ---------------------------------------------------------------------------


def test_category_base_risk_covers_all_valid_categories():
    assert set(CATEGORY_BASE_RISK.keys()) == VALID_CATEGORIES
    for category, risk in CATEGORY_BASE_RISK.items():
        assert isinstance(risk, float) and not isinstance(risk, bool), category
        assert 0.0 <= risk <= 1.0, f"{category} risk out of bounds: {risk}"


def test_category_default_tier_covers_all_valid_categories():
    assert set(CATEGORY_DEFAULT_TIER.keys()) == VALID_CATEGORIES
    for category, tier in CATEGORY_DEFAULT_TIER.items():
        assert tier in VALID_SAFETY_TIERS, f"{category} has invalid tier: {tier}"


def test_protected_and_persistent_categories_align_with_risk_and_tier():
    assert PROTECTED_CATEGORIES.issubset(VALID_CATEGORIES)
    assert PERSISTENT_CATEGORIES.issubset(VALID_CATEGORIES)

    for category in PROTECTED_CATEGORIES:
        assert CATEGORY_DEFAULT_TIER[category] == "D"
        assert CATEGORY_BASE_RISK[category] >= 0.80

    assert CATEGORY_BASE_RISK["temporary"] < CATEGORY_BASE_RISK["personal_file"]
    assert CATEGORY_BASE_RISK["cache"] < CATEGORY_BASE_RISK["app_support"]


# ---------------------------------------------------------------------------
# check_path_protection(): system prefixes & root
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sys_path",
    [
        "/",
        "/System",
        "/System/Library/CoreServices",
        "/bin",
        "/bin/sh",
        "/sbin",
        "/sbin/mount",
        "/usr",
        "/usr/bin/python3",
        "/private",
        "/private/etc",
        "/private/etc/hosts",
        "/etc",
        "/etc/hosts",
    ],
)
def test_check_path_protection_system_prefixes(tmp_path, sys_path):
    home = tmp_path / "home"
    home.mkdir()
    protected, reason = check_path_protection(sys_path, home_dir=str(home))
    assert protected is True
    assert isinstance(reason, str) and reason.strip()


def test_all_declared_system_prefixes_and_home_subdirs_are_protected(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    for prefix in PROTECTED_SYSTEM_PREFIXES:
        protected, reason = check_path_protection(prefix, home_dir=str(home))
        assert protected is True, f"Declared system prefix not protected: {prefix}"
        assert reason
    for subdir in PROTECTED_HOME_SUBDIRS:
        protected, reason = check_path_protection(str(home / subdir), home_dir=str(home))
        assert protected is True, f"Declared home subdir not protected: {subdir}"
        assert reason


def test_check_path_protection_home_dir_root_still_protects_system():
    for sys_path in ("/", "/System/Library", "/private/etc", "/private/etc/hosts"):
        protected, reason = check_path_protection(sys_path, home_dir="/")
        assert protected is True, f"Expected {sys_path} protected when home_dir='/'"
        assert reason


# ---------------------------------------------------------------------------
# check_path_protection(): protected home subdirs & password databases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel_subdir",
    [
        "Documents",
        "Documents/taxes/2025.pdf",
        "Desktop",
        "Desktop/screenshot.png",
        "Music",
        "Music/track.flac",
        "Pictures/Photos Library.photoslibrary",
        "Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
        "Library/Keychains",
        "Library/Keychains/login.keychain-db",
        "Library/Safari",
        "Library/Safari/Bookmarks.plist",
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Google/Chrome/Default/Cookies",
        "Library/Application Support/Firefox/Profiles",
        "Library/Application Support/Firefox/Profiles/abc.default/places.sqlite",
        "Library/Application Support/Arc",
        "Library/Application Support/Arc/User Data/Default",
        "Library/Application Support/BraveSoftware",
        "Library/Application Support/BraveSoftware/Brave-Browser/Default",
        "Library/Application Support/MobileSync/Backup",
        "Library/Application Support/MobileSync/Backup/device-udid",
        "Library/Mobile Documents",
        "Library/Mobile Documents/com~apple~CloudDocs/note.txt",
        "Library/CloudStorage",
        "Library/CloudStorage/GoogleDrive-user/file.docx",
    ],
)
def test_check_path_protection_protected_home_subdirs(tmp_path, rel_subdir):
    home = tmp_path / "home"
    home.mkdir()
    target = home / rel_subdir

    protected_abs, reason_abs = check_path_protection(str(target), home_dir=str(home))
    assert protected_abs is True
    assert reason_abs

    protected_tilde, reason_tilde = check_path_protection(f"~/{rel_subdir}", home_dir=str(home))
    assert protected_tilde is True
    assert reason_tilde


def test_check_path_protection_home_dir_itself(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    for candidate in (str(home), str(home) + "/", "~"):
        protected, reason = check_path_protection(candidate, home_dir=str(home))
        assert protected is True
        assert reason and "home" in reason.lower()


@pytest.mark.parametrize(
    "rel_path",
    [
        "Downloads/vault.kdbx",
        "Downloads/BACKUP.KDBX",
        "Library/Application Support/1Password/data.sqlite",
        "Downloads/1password-export.csv",
        "Library/Application Support/Bitwarden/data.json",
        "Downloads/bitwarden_vault.json",
    ],
)
def test_check_path_protection_password_databases(tmp_path, rel_path):
    home = tmp_path / "home"
    home.mkdir()
    protected, reason = check_path_protection(str(home / rel_path), home_dir=str(home))
    assert protected is True
    assert reason and "password" in reason.lower()


# ---------------------------------------------------------------------------
# check_path_protection(): symlinks, loops, casing, //, .., malformed paths
# ---------------------------------------------------------------------------


def test_check_path_protection_symlink_from_safe_dir_into_protected_home(tmp_path):
    home = tmp_path / "home"
    docs = home / "Documents"
    downloads = home / "Downloads"
    caches = home / "Library" / "Caches"
    docs.mkdir(parents=True)
    downloads.mkdir(parents=True)
    caches.mkdir(parents=True)

    secret = docs / "secret.txt"
    secret.write_text("top secret")

    # Leaf symlink inside Downloads -> Documents/secret.txt
    sneaky_file = downloads / "sneaky"
    os.symlink(secret, sneaky_file)
    protected, reason = check_path_protection(str(sneaky_file), home_dir=str(home))
    assert protected is True
    assert reason and "symlink" in reason.lower()

    # Directory symlink inside Library/Caches -> Documents, accessed via child path
    sneaky_dir = caches / "sneaky_dir"
    os.symlink(docs, sneaky_dir)
    protected_child, reason_child = check_path_protection(
        str(sneaky_dir / "secret.txt"), home_dir=str(home)
    )
    assert protected_child is True
    assert reason_child and "symlink" in reason_child.lower()


def test_check_path_protection_symlink_from_safe_dir_into_protected_system(tmp_path):
    home = tmp_path / "home"
    downloads = home / "Downloads"
    caches = home / "Library" / "Caches"
    downloads.mkdir(parents=True)
    caches.mkdir(parents=True)

    sys_link = downloads / "sys_link"
    os.symlink("/System/Library", sys_link)
    protected_sys, reason_sys = check_path_protection(str(sys_link), home_dir=str(home))
    assert protected_sys is True
    assert reason_sys and "symlink" in reason_sys.lower()

    etc_link = caches / "etc_link"
    os.symlink("/private/etc/hosts", etc_link)
    protected_etc, reason_etc = check_path_protection(str(etc_link), home_dir=str(home))
    assert protected_etc is True
    assert reason_etc and "symlink" in reason_etc.lower()


def test_check_path_protection_symlink_inside_protected_dir_pointing_out(tmp_path):
    home = tmp_path / "home"
    docs = home / "Documents"
    downloads = home / "Downloads"
    docs.mkdir(parents=True)
    downloads.mkdir(parents=True)

    ok_file = downloads / "ok.txt"
    ok_file.write_text("safe target")
    link_out = docs / "link_out"
    os.symlink(ok_file, link_out)

    protected, reason = check_path_protection(str(link_out), home_dir=str(home))
    assert protected is True
    assert reason and "Documents" in reason


def test_check_path_protection_symlink_loop_fails_closed(tmp_path):
    home = tmp_path / "home"
    downloads = home / "Downloads"
    downloads.mkdir(parents=True)

    link_a = downloads / "loop_a"
    link_b = downloads / "loop_b"
    os.symlink(link_b, link_a)
    os.symlink(link_a, link_b)

    protected, reason = check_path_protection(str(link_a), home_dir=str(home))
    assert protected is True
    assert reason


def test_check_path_protection_apfs_case_insensitive_match(tmp_path):
    home = tmp_path / "UserHome"
    home.mkdir()

    # Different casing on subdirectory
    protected_sub, reason_sub = check_path_protection(
        str(home / "documents" / "tax.pdf"), home_dir=str(home)
    )
    assert protected_sub is True
    assert reason_sub

    # Different casing on both home_dir prefix and subdirectory
    upper_path = str(home).upper() + "/DOCUMENTS/tax.pdf"
    protected_upper, reason_upper = check_path_protection(upper_path, home_dir=str(home))
    assert protected_upper is True
    assert reason_upper

    # Different casing on home_dir argument itself
    protected_swapped, reason_swapped = check_path_protection(
        str(home / "Library" / "Keychains" / "login.keychain-db"),
        home_dir=str(home).swapcase(),
    )
    assert protected_swapped is True
    assert reason_swapped


def test_check_path_protection_leading_double_slash_normalization(tmp_path):
    home = tmp_path / "home"
    home.mkdir()

    double_slash_home_doc = "//" + str(home).lstrip("/") + "/Documents/report.pdf"
    protected_doc, reason_doc = check_path_protection(double_slash_home_doc, home_dir=str(home))
    assert protected_doc is True
    assert reason_doc

    protected_sys, reason_sys = check_path_protection("//System/Library", home_dir=str(home))
    assert protected_sys is True
    assert reason_sys

    protected_priv, reason_priv = check_path_protection(
        "///private/etc/hosts", home_dir=str(home)
    )
    assert protected_priv is True
    assert reason_priv


@pytest.mark.parametrize(
    "traversal_tail",
    [
        "Downloads/../Documents/secret.txt",
        "Downloads/sub/../ok.txt",
        "Library/Caches/../../Documents/file.txt",
    ],
)
def test_check_path_protection_raw_parent_traversal(tmp_path, traversal_tail):
    home = tmp_path / "home"
    home.mkdir()

    protected_abs, reason_abs = check_path_protection(
        f"{home}/{traversal_tail}", home_dir=str(home)
    )
    assert protected_abs is True
    assert reason_abs and ".." in reason_abs

    protected_tilde, reason_tilde = check_path_protection(
        f"~/{traversal_tail}", home_dir=str(home)
    )
    assert protected_tilde is True
    assert reason_tilde and ".." in reason_tilde


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        None,
        123,
        "Downloads/relative.dmg",
        "/tmp/bad\x00path",
    ],
)
def test_check_path_protection_malformed_paths_fail_closed(tmp_path, bad_path):
    home = tmp_path / "home"
    home.mkdir()
    protected, reason = check_path_protection(bad_path, home_dir=str(home))  # type: ignore[arg-type]
    assert protected is True
    assert reason


# ---------------------------------------------------------------------------
# check_path_protection(): unprotected paths inside tmp_path home
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "safe_rel",
    [
        "Library/Caches/com.app",
        "Library/Caches/com.app/nested/blob.bin",
        "Downloads/app.dmg",
        ".Trash/old",
        "Library/Logs/app.log",
        "Library/Application Support/SomeBenignApp/cache.db",
        "Pictures/vacation.jpg",
        # Prefix-collision siblings of protected dirs must not false-positive
        "DocumentsBackup/note.txt",
        "DesktopArchive/item.txt",
    ],
)
def test_check_path_protection_unprotected_paths_inside_tmp_home(tmp_path, safe_rel):
    home = tmp_path / "home"
    target = home / safe_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("reclaimable")

    # Even though pytest tmp_path resides under /private/var/folders/... on macOS,
    # safe paths inside tmp_path home must not trip '/private'.
    assert check_path_protection(str(target), home_dir=str(home)) == (False, None)
    assert check_path_protection(f"~/{safe_rel}", home_dir=str(home)) == (False, None)


# ---------------------------------------------------------------------------
# Strict home-subdir helpers:
#   is_in_standard_cache_dir, is_in_application_support,
#   is_in_trash, is_in_downloads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("helper", "subdir", "sibling"),
    [
        (is_in_standard_cache_dir, "Library/Caches", "Library/Caches2"),
        (is_in_application_support, "Library/Application Support", "Library/Application Support2"),
        (is_in_trash, ".Trash", ".Trash2"),
        (is_in_downloads, "Downloads", "Downloads2"),
    ],
)
def test_home_subdir_helpers_membership_and_boundaries(tmp_path, helper, subdir, sibling):
    home = tmp_path / "home"
    root = home / subdir
    nested_dir = root / "com.example.app" / "sub"
    nested_dir.mkdir(parents=True)
    direct_item = root / "item.bin"
    direct_item.write_text("x")
    nested_item = nested_dir / "deep.bin"
    nested_item.write_text("y")

    # Direct and nested descendants -> True (absolute and ~/ forms)
    assert helper(str(direct_item), home_dir=str(home)) is True
    assert helper(str(nested_item), home_dir=str(home)) is True
    assert helper(f"~/{subdir}/item.bin", home_dir=str(home)) is True
    assert helper(f"~/{subdir}/com.example.app/sub/deep.bin", home_dir=str(home)) is True

    # Case-insensitive APFS match -> True
    assert helper(f"~/{subdir.lower()}/item.bin", home_dir=str(home)) is True

    # Symlink staying strictly inside the same root -> True
    internal_link = root / "internal_link"
    os.symlink(direct_item, internal_link)
    assert helper(str(internal_link), home_dir=str(home)) is True

    # Root directory itself -> False
    assert helper(str(root), home_dir=str(home)) is False
    assert helper(str(root) + "/", home_dir=str(home)) is False
    assert helper(f"~/{subdir}", home_dir=str(home)) is False

    # Prefix-collision sibling -> False
    sibling_item = home / sibling / "foo"
    sibling_item.parent.mkdir(parents=True, exist_ok=True)
    sibling_item.write_text("z")
    assert helper(str(sibling_item), home_dir=str(home)) is False
    assert helper(f"~/{sibling}/foo", home_dir=str(home)) is False

    # Raw '..' traversal (even when normalized path stays inside root) -> False
    assert helper(f"{root}/com.example.app/../item.bin", home_dir=str(home)) is False
    assert helper(f"~/{subdir}/../Documents/secret.txt", home_dir=str(home)) is False

    # Outside paths & malformed inputs -> False
    outside = home / "OtherDir" / "file.txt"
    outside.parent.mkdir(parents=True, exist_ok=True)
    outside.write_text("out")
    assert helper(str(outside), home_dir=str(home)) is False
    assert helper(str(home), home_dir=str(home)) is False
    assert helper("/tmp/outside", home_dir=str(home)) is False
    assert helper("", home_dir=str(home)) is False
    assert helper("   ", home_dir=str(home)) is False
    assert helper("relative/path", home_dir=str(home)) is False
    assert helper(f"{root}/bad\x00name", home_dir=str(home)) is False
    assert helper(str(direct_item), home_dir="/") is False

    # Leaf symlink escaping the root -> False
    escape_link = root / "escape_link"
    os.symlink(outside, escape_link)
    assert helper(str(escape_link), home_dir=str(home)) is False

    # Directory symlink escaping the root (accessed via child path) -> False
    escape_dir = root / "escape_dir"
    os.symlink(outside.parent, escape_dir)
    assert helper(str(escape_dir / "file.txt"), home_dir=str(home)) is False

    # Symlink loop inside root -> False
    loop_a = root / "loop_a"
    loop_b = root / "loop_b"
    os.symlink(loop_b, loop_a)
    os.symlink(loop_a, loop_b)
    assert helper(str(loop_a), home_dir=str(home)) is False
