"""Minimal static ELF64 inspector (no execution, no ldd).

Reads the ELF header, program headers and the dynamic section to obtain the interpreter,
DT_NEEDED, DT_SONAME, DT_RPATH and DT_RUNPATH. Only little-endian ELF64 (x86_64) is supported,
which matches the project's target architecture.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
ET = {1: "rel", 2: "exec", 3: "dyn", 4: "core"}
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME, DT_RPATH, DT_RUNPATH, DT_FLAGS_1 = 0, 1, 5, 10, 14, 15, 29, 0x6FFFFFFB
DF_1_PIE = 0x08000000
EM_X86_64 = 62


class NotELF(Exception):
    pass


@dataclass
class ElfInfo:
    path: str
    type: str                 # exec | dyn | ...
    machine: int
    interpreter: str | None
    needed: list[str] = field(default_factory=list)
    soname: str | None = None
    rpath: list[str] = field(default_factory=list)
    runpath: list[str] = field(default_factory=list)
    pie: bool = False
    static: bool = False

    @property
    def is_executable(self) -> bool:
        return self.type == "exec" or (self.type == "dyn" and (self.interpreter is not None or self.pie))

    @property
    def is_shared_library(self) -> bool:
        return self.type == "dyn" and not self.is_executable


def is_elf(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == ELF_MAGIC
    except OSError:
        return False


def parse_elf(path: Path) -> ElfInfo:
    data = Path(path).read_bytes()
    if data[:4] != ELF_MAGIC:
        raise NotELF(str(path))
    if data[4] != 2 or data[5] != 1:
        raise NotELF(f"{path}: only little-endian ELF64 is supported")
    (e_type, e_machine, _v, _entry, e_phoff, _shoff, _flags, _ehsize, e_phentsize, e_phnum) = struct.unpack_from(
        "<HHIQQQIHHH", data, 16)
    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = struct.unpack_from("<IIQQQQQQ", data, off)
        phdrs.append((p_type, p_offset, p_vaddr, p_filesz, p_memsz))
    info = ElfInfo(path=str(path), type=ET.get(e_type, str(e_type)), machine=e_machine, interpreter=None)
    loads = [p for p in phdrs if p[0] == PT_LOAD]

    def v2o(vaddr: int) -> int:
        for _t, off, va, filesz, _m in loads:
            if va <= vaddr < va + filesz:
                return off + (vaddr - va)
        raise ValueError(f"vaddr {vaddr:#x} not mapped")

    for p_type, off, _va, filesz, _m in phdrs:
        if p_type == PT_INTERP:
            info.interpreter = data[off:off + filesz].rstrip(b"\0").decode()
    dyn = [p for p in phdrs if p[0] == PT_DYNAMIC]
    if not dyn:
        info.static = True
        return info
    _t, doff, _va, dsz, _m = dyn[0]
    entries = []
    for i in range(dsz // 16):
        tag, val = struct.unpack_from("<qQ", data, doff + i * 16)
        if tag == DT_NULL:
            break
        entries.append((tag, val))
    strtab = next((v for t, v in entries if t == DT_STRTAB), None)
    if strtab is None:
        return info
    try:
        stroff = v2o(strtab)
    except ValueError:
        stroff = strtab  # some linkers store file offsets for prelinked objects

    def s(idx: int) -> str:
        end = data.index(b"\0", stroff + idx)
        return data[stroff + idx:end].decode("utf-8", "replace")

    for tag, val in entries:
        if tag == DT_NEEDED:
            info.needed.append(s(val))
        elif tag == DT_SONAME:
            info.soname = s(val)
        elif tag == DT_RPATH:
            info.rpath = [x for x in s(val).split(":") if x]
        elif tag == DT_RUNPATH:
            info.runpath = [x for x in s(val).split(":") if x]
        elif tag == DT_FLAGS_1:
            info.pie = bool(val & DF_1_PIE)
    return info


def contains_markers(path: Path, markers: list[bytes]) -> dict[str, bool]:
    """Search a binary for byte markers (used e.g. to detect statically linked Qt plugins)."""
    data = Path(path).read_bytes()
    return {m.decode(): m in data for m in markers}
