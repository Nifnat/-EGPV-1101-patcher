#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Emulate the GOP inside a built EGPV-1101 option ROM and check every video mode it offers, before you flash it.

Runs the driver's own x86-64 code under unicorn with fake UEFI boot services and a fake card that records register
writes. For each mode: QueryMode must report the mode, SetMode must program matching display timings, pitch and
framebuffer size, and a 1x1 Blt fill at the bottom-right pixel must land at the right framebuffer offset.
It checks the driver's logic, not the silicon (delays are skipped and register reads return 0).

usage: egpv_verify.py IMAGE.rom          needs: pip install unicorn uefi_firmware
"""
import struct, sys

try:
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RDI,
                                   UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP)
except ImportError:
    raise SystemExit('needs unicorn: pip install unicorn')

PE_OFF, TIMING_RVA, TIMING_SZ = 0x180, 0x4be0, 0x38
BASE, STUBS, RET, STACK, HEAP = 0x100000, 0x200000, 0x2FF000, 0x800000, 0x10000000


def load_pe(rom):
    comp = struct.unpack_from('<H', rom, 0xC)[0]
    isz = struct.unpack_from('<H', rom, 2)[0] * 512
    body = rom[PE_OFF:isz]
    if comp == 1:
        from uefi_firmware import efi_compressor as ec
        body = bytes(ec.EfiDecompress(body, len(body)))
    return body


def main():
    rom = open(sys.argv[1], 'rb').read()
    pe = load_pe(rom)
    nt = struct.unpack_from('<I', pe, 0x3c)[0]; opt = nt + 24
    size_img = struct.unpack_from('<I', pe, opt + 56)[0]
    mem = bytearray(max(size_img, 0x6400))
    mem[:0x2a0] = pe[:0x2a0]
    nsec, optsz = struct.unpack_from('<H', pe, nt + 6)[0], struct.unpack_from('<H', pe, nt + 20)[0]
    for i in range(nsec):
        _, vs, va, rs, ra = struct.unpack_from('<8sIIII', pe, opt + optsz + 40 * i); mem[va:va + rs] = pe[ra:ra + rs]
    ra, rs = struct.unpack_from('<II', pe, opt + 112 + 5 * 8); o = ra           # apply DIR64 relocations
    while o < ra + rs:
        page, blk = struct.unpack_from('<II', mem, o)
        for i in range((blk - 8) // 2):
            e = struct.unpack_from('<H', mem, o + 8 + 2 * i)[0]
            if e >> 12 == 10:
                a = page + (e & 0xfff); struct.pack_into('<Q', mem, a, struct.unpack_from('<Q', mem, a)[0] + BASE)
        o += blk
    patched = mem[0x2ff4] == 0xC3
    psize = struct.unpack_from('<I', mem, 0x67c)[0]

    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x10000); uc.mem_write(BASE, bytes(mem[:0x10000]))
    uc.mem_write(BASE + 0x194c, b'\xc3')                    # skip the busy-wait delay loop (emulation only)
    uc.mem_map(STUBS, 0x1000); uc.mem_write(STUBS, b'\xc3' * 0x1000)
    uc.mem_map(RET, 0x1000); uc.mem_write(RET, b'\xf4' * 0x1000)
    uc.mem_map(HEAP, 0x8000000); uc.mem_map(STACK - 0x10000, 0x10000)
    heap = [HEAP]
    def alloc(n):
        p = heap[0]; heap[0] += (n + 15) & ~15; uc.mem_write(p, b'\0' * n); return p
    rq = lambda a: struct.unpack('<Q', uc.mem_read(a, 8))[0]
    rd = lambda a: struct.unpack('<I', uc.mem_read(a, 4))[0]
    wq = lambda a, v: uc.mem_write(a, struct.pack('<Q', v))
    reg = uc.reg_read
    stack_arg = lambda n: rq(reg(UC_X86_REG_RSP) + 8 * n)
    regs, writes, fbw, handlers = {}, [], [], {}
    def service(off, fn): handlers[STUBS + off] = fn; return STUBS + off
    def AllocatePool():
        p = alloc(reg(UC_X86_REG_RDX)); wq(reg(UC_X86_REG_R8), p); return 0
    def MemRead():
        if reg(UC_X86_REG_R8) & 0xff == 1: uc.mem_write(stack_arg(6), struct.pack('<I', regs.get(reg(UC_X86_REG_R9), 0)))
        return 0
    def MemWrite():
        bar, off = reg(UC_X86_REG_R8) & 0xff, reg(UC_X86_REG_R9)
        if bar == 1: v = rd(stack_arg(6)); regs[off] = v; writes.append((off, v))
        else: fbw.append((reg(UC_X86_REG_RDX), off, stack_arg(5)))
        return 0
    def GetBarAttributes():
        d = alloc(0x40); uc.mem_write(d, b'\x8a'); wq(d + 0xe, 0xC0000000); wq(reg(UC_X86_REG_R9), d); return 0
    gbs = alloc(0x200)
    wq(gbs + 0x18, service(0x10, lambda: 4)); wq(gbs + 0x20, service(0x20, lambda: 0))
    wq(gbs + 0x40, service(0x30, AllocatePool)); wq(gbs + 0x48, service(0x40, lambda: 0))
    wq(BASE + 0x5d20, gbs)
    pci = alloc(0x100)
    wq(pci + 0x10, service(0x50, MemRead)); wq(pci + 0x18, service(0x60, MemWrite)); wq(pci + 0x80, service(0x70, GetBarAttributes))
    steps = [0]
    def hook(_, addr, size, __):
        steps[0] += 1
        if steps[0] > 30_000_000: raise RuntimeError(f'step limit at RVA {addr - BASE:#x}')
        if addr in handlers: uc.reg_write(UC_X86_REG_RAX, handlers[addr]() & (2 ** 64 - 1))
        elif not (BASE <= addr < BASE + 0x6400 or addr == RET): raise RuntimeError(f'jump outside the image to {addr:#x}')
    uc.hook_add(UC_HOOK_CODE, hook)
    def call(rva, *args, until=None):
        sp = STACK - 0x1000
        for i, v in enumerate(args[4:]): wq(sp + 0x28 + 8 * i, v)
        wq(sp, RET)
        for r, v in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args): uc.reg_write(r, v)
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.emu_start(BASE + rva, until or RET)
        return reg(UC_X86_REG_RAX)

    P = alloc(psize); wq(P, 0x38364d53); wq(P + 0x10, pci)
    uc.reg_write(UC_X86_REG_RDI, P)
    if patched: call(0x3000)                                            # mode-list builder
    else: uc.reg_write(UC_X86_REG_RBX, 0); call(0x82f, until=BASE + 0x867)   # stock single-mode setup
    nmodes = rq(P + 0x70)
    print(f'{"patched" if patched else "stock"} GOP, Private {psize:#x} bytes, {nmodes} mode(s)')
    st = call(0x2cfc, P)                                                # GOP constructor: hw init + SetMode(0)
    if st: raise SystemExit(f'FAIL: constructor returned {st:#x}')
    ctor = dict(writes)
    gop, mode = P + 0x38, rq(P + 0x50)
    qm, sm, blt = rq(gop), rq(gop + 8), rq(gop + 16)
    timings = {}
    o = TIMING_RVA
    while rd(BASE + o + 0x28):
        e = struct.unpack('<14I', uc.mem_read(BASE + o, 0x38)); timings[(e[1], e[6], e[12])] = e; o += TIMING_SZ
    ok = True
    for m in range(rd(mode)):
        out = alloc(16)
        s1 = call(qm - BASE, gop, m, out, out + 8)
        info = rq(out + 8); w, h = rd(info + 4), rd(info + 8); ppsl = rd(info + 0x20)
        writes.clear()
        s2 = call(sm - BASE, gop, m)
        r = dict(writes) or ctor
        fbsize = rq(mode + 0x20)
        hdisp, htot = (r[0x8000c] & 0xfff) + 1, (r[0x8000c] >> 16 & 0x1fff) + 1
        vdisp, vtot = (r[0x80014] & 0xfff) + 1, (r[0x80014] >> 16 & 0xfff) + 1
        pitch = r[0x80008] & 0x3fff
        px = alloc(4); fbw.clear()
        s3 = call(blt - BASE, gop, px, 0, 0, 0, w - 1, h - 1, 1, 1, 0)
        boff = fbw[-1][1] if fbw else None
        t = timings.get((w, h, 60))
        checks = {
            'QueryMode ok': s1 == 0, 'SetMode ok': s2 == 0 and rd(mode + 4) == m, 'Blt ok': s3 == 0,
            'timing exists': t is not None, 'H/V display': (hdisp, vdisp) == (w, h),
            'H/V total': t is not None and (htot, vtot) == (t[0], t[5]), 'scanline pitch': pitch == ppsl * 4,
            'FB size': fbsize == ppsl * h * 4,
            # the GOP's Blt steps rows by the horizontal resolution, the hardware by PixelsPerScanLine (rounded up to 16)
            'Blt row stride == scanline': boff == ((h - 1) * ppsl + (w - 1)) * 4,
        }
        bad = [k for k, v in checks.items() if not v]
        ok &= not bad
        print(f'  mode {m}: {w}x{h}  total {htot}x{vtot}  pitch {pitch}  FB {fbsize:#x}  ' + ('PASS' if not bad else 'FAIL: ' + ', '.join(bad)))
    print('ALL MODES PASS' if ok else 'FAILURES - do not flash this image')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
