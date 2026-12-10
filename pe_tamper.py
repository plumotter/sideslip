import os
import random
import string
import sys

def _align_up(v, a):
    a = a or 0x1000
    return ((v + a - 1) // a) * a

def _random_base(rnd, is64, sect_align, avoid):
    a = 0x10000
    if sect_align and sect_align > a:
        a = sect_align
    fix = os.environ.get("tamper_fixbase")
    if fix:
        return _align_up(int(fix, 16), a)
    if is64:
        lo, hi = 0x100000000, 0x7FFFF0000000
    else:
        lo, hi = 0x100000, 0x7F000000
    for _ in range(4096):
        b = _align_up(rnd.randrange(lo, hi), a)
        if b and b != avoid:
            return b
    return _align_up(avoid + a, a)

def _random_section_name(rnd):
    body = "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(7))
    return ("." + body).encode("ascii")

def tamper(path: str, seed=None):
    import pefile

    rnd = random.Random(seed) if seed is not None else random.Random()
    pe = pefile.PE(path)
    is64 = pe.FILE_HEADER.Machine == 0x8664
    oh = pe.OPTIONAL_HEADER
    log = []

    has_reloc = any(b".reloc" in s.Name or b"reloc" in s.Name.rstrip(b"\x00").lower() for s in pe.sections)
    avoid = 0x140000000 if is64 else 0x400000

    old_ts = pe.FILE_HEADER.TimeDateStamp
    pe.FILE_HEADER.TimeDateStamp = rnd.randrange(0x3B000000, 0x64000000)
    log.append("timestamp 0x%08x->0x%08x" % (old_ts, pe.FILE_HEADER.TimeDateStamp))

    if has_reloc and os.environ.get("tamper_base", "0") == "1":
        old_base = oh.ImageBase
        oh.ImageBase = _random_base(rnd, is64, oh.SectionAlignment, avoid)
        log.append("imagebase 0x%x->0x%x" % (old_base, oh.ImageBase))
    else:
        log.append("imagebase kept (rebase disabled)")

    old_dll = oh.DllCharacteristics
    new_dll = old_dll | 0x0100
    oh.DllCharacteristics = new_dll
    log.append("dllchar 0x%04x->0x%04x" % (old_dll, new_dll))

    do_sect = os.environ.get("tamper_sect", "0") == "1"
    for s in pe.sections:
        old = s.Name.rstrip(b"\x00")
        if do_sect:
            s.Name = _random_section_name(rnd)
        log.append("section %r->%r" % (old, s.Name))

    pe.write(path)

    cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if cert.VirtualAddress and cert.Size:
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        start = cert.VirtualAddress
        end = min(start + cert.Size, len(data))
        for i in range(start, end):
            data[i] = 0
        cert.VirtualAddress = 0
        cert.Size = 0
        pe.write(path)
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        data[start:end] = b"\x00" * (end - start)
        with open(path, "wb") as fh:
            fh.write(data)
        log.append("cleared certificate")

    with open(path, "rb") as fh:
        data = bytearray(fh.read())
    n = 0
    i = data.find(b"GCC: ")
    while i != -1:
        j = data.find(b"\x00", i)
        if j == -1:
            j = len(data)
        for k in range(i, j):
            data[k] = 0
        n += 1
        i = data.find(b"GCC: ", j)
    if n:
        with open(path, "wb") as fh:
            fh.write(data)
        log.append("blanked %d compiler ident string(s)" % n)

    return log

def append_overlay(path: str, blob: bytes) -> int:
    off = os.path.getsize(path)
    with open(path, "ab") as fh:
        fh.write(blob)
    return off
