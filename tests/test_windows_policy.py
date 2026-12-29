"""Unit tests for Analysis/windows_policy.py (strictly pure/read-only)."""

import pytest

from Analysis.windows_policy import (
    is_windows_protected_path,
    is_windows_temp_or_cache_path,
)


class TestWindowsProtectedPathInvalidAndSpecialInputs:
    @pytest.mark.parametrize("raw_path", ["", "   ", "\t\n", None, 123])
    def test_blocks_empty_whitespace_and_non_string(self, raw_path):
        protected, reason = is_windows_protected_path(raw_path)  # type: ignore[arg-type]
        assert protected is True
        assert reason

    def test_blocks_null_bytes(self):
        protected, reason = is_windows_protected_path(
            "C:\\Users\\Alice\\AppData\\Local\\Temp\\file\x00.tmp"
        )
        assert protected is True
        assert "null" in (reason or "").lower()

    @pytest.mark.parametrize(
        "unc_path",
        [
            r"\\server\share",
            r"\\server\share\folder\file.tmp",
            "//server/share",
            "//192.168.1.10/public/cache",
        ],
    )
    def test_blocks_unc_paths(self, unc_path):
        protected, reason = is_windows_protected_path(unc_path)
        assert protected is True
        assert "unc" in (reason or "").lower()

    @pytest.mark.parametrize(
        "device_path",
        [
            r"\\?\C:\Temp",
            r"\\?\C:\Users\Alice\AppData\Local\Temp\foo.tmp",
            r"\\.\PhysicalDrive0",
            "//?/C:/Temp",
            "//./PhysicalDrive0",
        ],
    )
    def test_blocks_win32_device_and_extended_paths(self, device_path):
        protected, reason = is_windows_protected_path(device_path)
        assert protected is True
        assert "device" in (reason or "").lower() or "extended" in (reason or "").lower()

    @pytest.mark.parametrize(
        "traversal_path",
        [
            r"C:\Users\Alice\AppData\Local\Temp\..\Documents\secret.docx",
            r"C:\Users\Alice\Downloads\..\..\Windows\System32",
            "C:/Users/Alice/AppData/Local/Temp/../Roaming",
        ],
    )
    def test_blocks_parent_traversal(self, traversal_path):
        protected, reason = is_windows_protected_path(traversal_path)
        assert protected is True
        assert "traversal" in (reason or "").lower()

    @pytest.mark.parametrize(
        "reserved_path",
        [
            r"C:\Users\Alice\AppData\Local\Temp\CON",
            r"C:\Users\Alice\AppData\Local\Temp\PRN",
            r"C:\Users\Alice\AppData\Local\Temp\AUX",
            r"C:\Users\Alice\AppData\Local\Temp\NUL",
            r"C:\Users\Alice\AppData\Local\Temp\COM1",
            r"C:\Users\Alice\AppData\Local\Temp\LPT1",
            r"C:\Users\Alice\AppData\Local\Temp\nul.txt",
            r"C:\Users\Alice\AppData\Local\Temp\con.log",
            r"C:\Users\Alice\AppData\Local\Temp\aux\file.tmp",
        ],
    )
    def test_blocks_reserved_device_names(self, reserved_path):
        protected, reason = is_windows_protected_path(reserved_path)
        assert protected is True
        assert "reserved" in (reason or "").lower()

    @pytest.mark.parametrize(
        "trailing_path",
        [
            r"C:\Windows. \foo",
            r"C:\Users\Alice\AppData\Local\Temp\file.",
            r"C:\Users\Alice\AppData\Local\Temp\folder \file.tmp",
        ],
    )
    def test_blocks_trailing_dots_and_spaces(self, trailing_path):
        protected, reason = is_windows_protected_path(trailing_path)
        assert protected is True
        assert "trailing" in (reason or "").lower()

    def test_blocks_relative_and_ads_paths(self):
        p_rel, _ = is_windows_protected_path(r"AppData\Local\Temp\foo.tmp")
        p_ads, _ = is_windows_protected_path(r"C:\Users\Alice\AppData\Local\Temp\foo.tmp:stream")
        assert p_rel is True
        assert p_ads is True


class TestWindowsProtectedRootsAndSubdirs:
    @pytest.mark.parametrize("drive_root", ["C:\\", "D:\\", "C:", "d:/"])
    def test_blocks_drive_roots(self, drive_root):
        protected, reason = is_windows_protected_path(drive_root)
        assert protected is True
        assert "drive root" in (reason or "").lower()

    @pytest.mark.parametrize(
        "sys_path",
        [
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Program Files",
            r"C:\Program Files\Common Files\app.dll",
            r"C:\Program Files (x86)",
            r"C:\Program Files (x86)\Vendor\app.exe",
            r"C:\ProgramData\Microsoft",
            r"C:\ProgramData\Microsoft\Windows Defender",
            r"C:\System Volume Information",
            r"C:\System Volume Information\data",
            r"C:\Recovery",
            r"C:\Boot",
            r"C:\$Recycle.Bin",
            r"C:\$Recycle.Bin\S-1-5-21-1234",
            r"D:\Windows\System32",
        ],
    )
    def test_blocks_system_roots(self, sys_path):
        protected, reason = is_windows_protected_path(sys_path)
        assert protected is True
        assert "system root" in (reason or "").lower()

    def test_blocks_users_root_and_profile_root(self):
        p_users, _ = is_windows_protected_path(r"C:\Users")
        p_prof, _ = is_windows_protected_path(r"C:\Users\Alice")
        p_custom_prof, _ = is_windows_protected_path(
            r"D:\Profiles\Bob", user_profile=r"D:\Profiles\Bob"
        )
        assert p_users is True
        assert p_prof is True
        assert p_custom_prof is True

    @pytest.mark.parametrize(
        "personal_path",
        [
            r"C:\Users\Alice\Documents",
            r"C:\Users\Alice\Documents\taxes.pdf",
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\Desktop\notes.txt",
            r"C:\Users\Alice\Pictures\vacation.jpg",
            r"C:\Users\Alice\Videos\clip.mp4",
            r"C:\Users\Alice\Music\song.mp3",
            r"C:\Users\Alice\OneDrive\work.docx",
            r"C:\Users\Alice\OneDrive - Contoso\deck.pptx",
        ],
    )
    def test_blocks_personal_directories(self, personal_path):
        protected, reason = is_windows_protected_path(personal_path)
        assert protected is True
        assert "protected" in (reason or "").lower()

    @pytest.mark.parametrize(
        "cred_path",
        [
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Protect",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Protect\S-1-5-21\key",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Credentials",
            r"C:\Users\Alice\AppData\Local\Microsoft\Credentials\cred.dat",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Crypto\RSA",
            r"C:\Users\Alice\.ssh",
            r"C:\Users\Alice\.ssh\id_ed25519",
            r"C:\Users\Alice\.gnupg",
            r"C:\Users\Alice\.gnupg\secring.gpg",
        ],
    )
    def test_blocks_credential_directories(self, cred_path):
        protected, reason = is_windows_protected_path(cred_path)
        assert protected is True
        assert "protected" in (reason or "").lower()

    @pytest.mark.parametrize(
        "browser_path",
        [
            r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data",
            r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data",
            r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Cookies",
            r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles",
            r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\places.sqlite",
        ],
    )
    def test_blocks_browser_profile_roots(self, browser_path):
        protected, reason = is_windows_protected_path(browser_path)
        assert protected is True
        assert "protected" in (reason or "").lower()

    @pytest.mark.parametrize(
        "appdata_root",
        [
            r"C:\Users\Alice\AppData",
            r"C:\Users\Alice\AppData\Local",
            r"C:\Users\Alice\AppData\LocalLow",
            r"C:\Users\Alice\AppData\Roaming",
        ],
    )
    def test_blocks_exact_appdata_container_roots(self, appdata_root):
        protected, _ = is_windows_protected_path(appdata_root)
        assert protected is True


class TestWindowsAllowedAndTempCacheClassification:
    @pytest.mark.parametrize(
        "safe_path",
        [
            r"C:\Users\Alice\AppData\Local\Temp\foo.tmp",
            r"C:\Users\Alice\Downloads\installer.msi",
            r"C:\Users\Alice\AppData\Local\pip\cache\wheels\pkg.whl",
            r"C:\Users\Alice\AppData\Local\CrashDumps\app.exe.1234.dmp",
        ],
    )
    def test_allows_safe_non_protected_paths(self, safe_path):
        protected, reason = is_windows_protected_path(safe_path)
        assert protected is False
        assert reason is None

    def test_case_insensitivity_and_slash_normalization(self):
        # Forward slashes and mixed case for protected paths
        p1, _ = is_windows_protected_path("c:/windows/system32/drivers")
        p2, _ = is_windows_protected_path("c:/users/alice/documents/report.docx")
        p3, _ = is_windows_protected_path("C:/USERS/ALICE/APPDATA/LOCAL/GOOGLE/CHROME/USER DATA")
        assert p1 is True
        assert p2 is True
        assert p3 is True

        # Forward slashes and mixed case for safe paths
        s1, r1 = is_windows_protected_path("c:/users/alice/appdata/local/temp/foo.tmp")
        s2, r2 = is_windows_protected_path("c:/users/alice/downloads/setup.msi")
        assert s1 is False and r1 is None
        assert s2 is False and r2 is None

        # Temp/cache classifier honors case and slash normalization
        assert is_windows_temp_or_cache_path("c:/users/alice/appdata/local/temp/foo.tmp") is True
        assert is_windows_temp_or_cache_path("C:/Users/Alice/AppData/Local/PIP/Cache/http") is True

    @pytest.mark.parametrize(
        "temp_cache_path",
        [
            r"C:\Users\Alice\AppData\Local\Temp\foo.tmp",
            r"C:\Users\Alice\AppData\Local\CrashDumps\crash.dmp",
            r"C:\Users\Alice\AppData\Local\Microsoft\Windows\INetCache\IE\item",
            r"C:\Users\Alice\AppData\Local\pip\cache\http\abc",
            r"C:\Users\Alice\AppData\Local\npm-cache\_cacache",
            r"C:\Users\Alice\AppData\Local\SomeVendor\SomeApp\Cache\data.bin",
            r"C:\Users\Alice\AppData\Local\SomeVendor\SomeApp\GPUCache\shader",
        ],
    )
    def test_is_windows_temp_or_cache_path_true_for_recognized_locations(self, temp_cache_path):
        assert is_windows_temp_or_cache_path(temp_cache_path) is True

    @pytest.mark.parametrize(
        "non_cache_path",
        [
            r"C:\Users\Alice\Downloads\installer.msi",
            r"C:\Users\Alice\Documents\Cache\notes.txt",
            r"C:\Users\Alice\Desktop\Temp\draft.docx",
            r"C:\Users\Alice\.ssh\cache",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Protect\cache",
            r"C:\Windows\Temp\sys.tmp",
            r"\\server\share\Temp\a.tmp",
            r"\\?\C:\Users\Alice\AppData\Local\Temp\a.tmp",
            r"C:\Users\Alice\AppData\Local\Temp\..\Documents\a.txt",
            r"C:\Users\Alice\AppData\Local\Temp\NUL",
            r"C:\Users\Alice",
            r"C:\\",
            "",
        ],
    )
    def test_is_windows_temp_or_cache_path_false_for_non_cache_or_protected(self, non_cache_path):
        assert is_windows_temp_or_cache_path(non_cache_path) is False
