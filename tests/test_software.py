import plistlib
import struct

import pytest

from System_Inspector import software as SW
import fixtures as F


def make_app(base, folder, info=None, macho_magic=None, cputype=None):
    app = base / f"{folder}.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    if info is not None:
        with open(app / "Contents" / "Info.plist", "wb") as f:
            plistlib.dump(info, f)
    if macho_magic is not None:
        exe_name = (info or {}).get("CFBundleExecutable", folder)
        data = macho_magic + (struct.pack("<I", cputype) if cputype is not None else b"")
        (app / "Contents" / "MacOS" / exe_name).write_bytes(data + b"\x00" * 64)
    return app


@pytest.fixture
def stub_system(monkeypatch):
    monkeypatch.setattr(SW, "index_library_directories", lambda: [])
    monkeypatch.setattr(SW, "get_app_developer", lambda p: "Example Corp")
    monkeypatch.setattr(SW, "get_last_used_dates", lambda paths: {p: "2026-01-01" for p in paths})


def test_metadata_normalization(tmp_path, stub_system):
    make_app(tmp_path, "Foo", {"CFBundleName": "Foo Pro", "CFBundleVersion": "42",
                               "CFBundleIdentifier": "com.foo", "CFBundleExecutable": "foo"},
             macho_magic=b"\xcf\xfa\xed\xfe", cputype=0x0100000C)
    make_app(tmp_path, "NoPlist")
    (tmp_path / "not_an_app").mkdir()

    apps = {a["name"]: a for a in SW.get_installed_software(scan_dirs=[str(tmp_path)])}
    assert set(apps) == {"Foo Pro", "NoPlist"}
    foo = apps["Foo Pro"]
    assert foo["version"] == "42"
    assert foo["bundle_id"] == "com.foo"
    assert foo["architecture"] == "Apple Silicon (arm64)"
    assert foo["last_used"] == "2026-01-01"
    bare = apps["NoPlist"]
    assert bare["version"] == "Unknown" and bare["bundle_id"] == "Unknown"
    assert bare["architecture"] == "Unknown"


def test_malformed_info_plist_falls_back(tmp_path, stub_system):
    app = make_app(tmp_path, "Broken")
    (app / "Contents" / "Info.plist").write_bytes(b"garbage")
    [a] = SW.get_installed_software(scan_dirs=[str(tmp_path)])
    assert a["name"] == "Broken" and a["version"] == "Unknown"


@pytest.mark.parametrize("magic,cpu,expected", [
    (b"\xca\xfe\xba\xbe", None, "Universal"),
    (b"\xcf\xfa\xed\xfe", 0x01000007, "Intel (x86_64)"),
    (b"\xcf\xfa\xed\xfe", 0x0100000C, "Apple Silicon (arm64)"),
    (b"\x7fELF", None, "Unknown"),
])
def test_binary_arch(tmp_path, magic, cpu, expected):
    app = make_app(tmp_path, "X", {"CFBundleExecutable": "x"}, macho_magic=magic, cputype=cpu)
    assert SW.get_binary_arch(str(app), "x") == expected


def test_binary_arch_missing():
    assert SW.get_binary_arch("/nope.app", "x") == "Unknown"
    assert SW.get_binary_arch("/nope.app", None) == "Unknown"


def test_app_type():
    assert SW.get_app_type("/System/Applications/Chess.app") == "system"
    assert SW.get_app_type("/System/Applications/Utilities/Terminal.app") == "system"
    assert SW.get_app_type("/Applications/Utilities/X.app") == "utility"
    assert SW.get_app_type("/Applications/X.app") == "user_app"
    assert SW.get_app_type("/opt/X.app") == "other"


def test_find_associated_data(tmp_path):
    d = tmp_path / "com.foo.helper"
    d.mkdir()
    (d / "f").write_bytes(b"x" * 10000)
    (tmp_path / "Foo").mkdir()  # empty => size 0, excluded
    entries = [("com.foo.helper", str(d)), ("Foo", str(tmp_path / "Foo")), ("com.foobar", "/x")]
    total, paths = SW.find_associated_data("Foo", "com.foo", "dev", entries)
    assert total > 0
    assert [p["path"] for p in paths] == [str(d)]


def test_last_used_parsing(monkeypatch):
    class R:
        stdout = ("kMDItemLastUsedDate = 2026-09-08 00:43:41 +0000\n"
                  "kMDItemLastUsedDate = (null)\n"
                  "garbage\n")
    monkeypatch.setattr(SW.subprocess, "run", lambda *a, **k: R())
    m = SW.get_last_used_dates(["/a", "/b", "/c"])
    assert m == {"/a": "2026-09-08", "/b": "Never", "/c": "Unknown"}


def test_find_unused_and_rosetta_and_unsigned():
    apps = [F.normal_app(), F.stale_app(), F.never_used_app(), F.system_app(),
            F.rosetta_app(), F.unsigned_app()]
    unused = {a["name"] for a in SW.find_unused_software(apps, days_threshold=90)}
    assert unused == {"Old Editor", "Big Suite"}
    assert {a["name"] for a in SW.find_intel_rosetta_software(apps)} == {"Legacy Intel", "Chess"}
    assert {a["name"] for a in SW.find_unsigned_software(apps)} == {"Homebrewed Tool", "Chess"}
