import shutil
from pathlib import Path

import pytest

from rpm2appimage.elf import NotELF, parse_elf


def test_parse_system_binary():
    p = Path(shutil.which("ls"))
    info = parse_elf(p.resolve())
    assert "libc.so.6" in info.needed
    assert info.interpreter and "ld-linux" in info.interpreter
    assert info.is_executable


def test_parse_shared_library():
    for cand in ("/usr/lib64/libz.so.1", "/lib/x86_64-linux-gnu/libz.so.1", "/usr/lib/x86_64-linux-gnu/libz.so.1"):
        if Path(cand).exists():
            info = parse_elf(Path(cand).resolve())
            assert info.soname == "libz.so.1" and info.is_shared_library
            return
    pytest.skip("libz not found")


def test_not_elf(tmp_path):
    f = tmp_path / "x"; f.write_text("#!/bin/sh\n")
    with pytest.raises(NotELF):
        parse_elf(f)
