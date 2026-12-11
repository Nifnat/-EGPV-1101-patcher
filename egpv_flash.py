#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read and write the SPI flash of an Innodisk EGPV-1101 (Silicon Motion SM768) through the card itself, over PCIe.

No clip, no desoldering, no vendor tool. Runs as root on Linux with the card installed (developed on a Raspberry Pi 5;
nothing here is Pi-specific). Standard library only.

  info                      identify the card, crystal strap, flash chip and the firmware currently on it
  dump OUT.bin              read the whole 16 MB flash (DMA engine, ~1 min) and cross-check the ROM area over SPI
  flash IMAGE --expect SHA  write an option ROM image (erases/rewrites only the ROM area, 0x0-0x13000)
  regs                      read-only dump of the display controller registers (which mode is the card showing?)
  selftest                  erase/program/verify the LAST 4 KB sector (must be blank) to prove the write path

Two independent paths to the flash:
  * DMA0 "serial ROM -> local DDR" engine (BAR1 0xD0000), read-only; data lands in VRAM (BAR0) and is read from there.
  * SSP0, a PL022-style SPI controller (BAR1 0x20000) wired to the flash, used for JEDEC/status/erase/program.
Every write is verified through both.
"""
import argparse, ctypes, glob, hashlib, mmap, os, struct, sys, time

VENDOR, DEVICE = '0x126f', '0x0768'
FLASH_SIZE = 16 << 20          # W25Q128JV
ROM_AREA = 0x13000             # covers the largest stock image (0x12400); the rest of the chip is blank on these cards
ROM_BAR = 0x10000              # what hosts can actually see
STAGE = 16 << 20               # DMA staging area in local DDR (above any boot framebuffer; the card's ARM core is stopped)
EXPECTED_JEDEC = bytes.fromhex('ef4018')

# BAR1 registers
STRAP_PINS, CLOCK_ENABLE = 0x12C, 0x068
DMA0_DST, DMA0_SRC, DMA0_CTL = 0xD0000, 0xD0004, 0xD0008
CR0, CR1, DR, SR, CPSR = 0x20000, 0x20004, 0x20008, 0x2000C, 0x20010

KNOWN_IMAGES = {   # sha256 of the trimmed ROM area -> description (hashes only; no firmware is distributed)
    'a6fd569ad9961983fc45fe4c73128dc4f5ed2351089c1829ea88aec4e37b4b88': 'Innodisk stock: GOP V1.00.10.00 + VBIOS 1.01.06.00 (truncated by the 64 KB ROM BAR)',
    'f67b4de74fd2c99762b505e1e8b2b2f01d3b9f0703fbb1400e83c3a3aac90125': 'Innodisk stock: legacy-only VBIOS 1.01.02.03 (no UEFI GOP)',
    '165735c989f8ed29471b0a73ee728eec0de16cfd1cc503315da5dc6729ef99cc': 'egpv_patch combo-1080',
    'ecfc6d5d97f4982a2080dc00ba3062fb2dda76a1df40775c3c588a26bc3f58fd': 'egpv_patch combo-multimode',
    '16692e288132daedb6bfc276e5e3477abad187ba4d02fbc3b05d513cf068fe9a': 'egpv_patch gop-1080',
    'da897c30893b971e2f28be1b7525e2066d882bcb2fa983ee53907b569a53351f': 'egpv_patch gop-multimode',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855': '(blank)',
}


# ---- PCI device -----------------------------------------------------------------------------------------------------
def find_device(bdf=None):
    devs = [d for d in glob.glob('/sys/bus/pci/devices/*')
            if open(d + '/vendor').read().strip() == VENDOR and open(d + '/device').read().strip() == DEVICE]
    if bdf: devs = [d for d in devs if os.path.basename(d).endswith(bdf)]
    if not devs: raise SystemExit('no SM768 (126f:0768) found')
    if len(devs) > 1: raise SystemExit('several SM768 cards found, pick one with --device: ' + ' '.join(map(os.path.basename, devs)))
    return devs[0]


def rescan(dev):
    bdf = os.path.basename(dev)
    print(f'removing and rescanning {bdf} so the kernel re-assigns its BARs')
    open(dev + '/remove', 'w').write('1'); time.sleep(1)
    open('/sys/bus/pci/rescan', 'w').write('1'); time.sleep(2)
    return find_device(bdf)


class Card:
    def __init__(self, dev, vram=32 << 20):
        self.dev = dev
        drv = os.path.join(dev, 'driver')
        if os.path.exists(drv):
            raise SystemExit(f'{os.path.basename(os.readlink(drv))} is bound to the card; unbind it first '
                             f'(echo {os.path.basename(dev)} > {drv}/unbind)')
        open(dev + '/enable', 'w').write('1')
        self.mmio = self._map('resource1')
        self.vram = self._map('resource0', vram)
        self._mbase = ctypes.addressof(ctypes.c_char.from_buffer(self.mmio))

    def _map(self, res, size=None):
        fd = os.open(f'{self.dev}/{res}', os.O_RDWR | os.O_SYNC)
        try:
            return mmap.mmap(fd, size or os.fstat(fd).st_size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        finally:
            os.close(fd)

    def rd(self, off): return ctypes.c_uint32.from_address(self._mbase + off).value
    def wr(self, off, v): ctypes.c_uint32.from_address(self._mbase + off).value = v & 0xffffffff
    def rd8(self, off): return ctypes.c_uint8.from_address(self._mbase + off).value

    def alive(self):
        return self.rd(STRAP_PINS) != 0xffffffff


def open_card(args):
    dev = find_device(args.device)
    c = Card(dev)
    if not c.alive():
        # Seen on a Pi 5 after moving the card between machines: config-space BARs read back 0, every MMIO read is
        # all-ones and DevSta shows UnsupReq. A PCI remove + rescan restores them.
        if not args.rescan:
            raise SystemExit('card registers read 0xFFFFFFFF (BARs lost?). Re-run with --rescan to re-enumerate the card.')
        c = Card(rescan(dev))
        if not c.alive(): raise SystemExit('card still not responding after rescan')
    return c


# ---- DMA0 (read-only) -----------------------------------------------------------------------------------------------
def dma0(c, src, dst, size, timeout=30.0):
    if c.rd(DMA0_CTL) >> 31: raise RuntimeError('DMA0 busy before start')
    c.wr(DMA0_DST, dst); c.wr(DMA0_SRC, src)
    t0 = time.monotonic()
    c.wr(DMA0_CTL, (1 << 31) | size)
    while c.rd(DMA0_CTL) >> 31:
        if time.monotonic() - t0 > timeout: raise RuntimeError(f'DMA0 timeout ctl={c.rd(DMA0_CTL):08x}')


def dma_read(c, addr, n, chunk=1 << 20, progress=False):
    out = bytearray()
    for x in range(addr, addr + n, chunk):
        k = min(chunk, addr + n - x)
        c.vram[STAGE:STAGE + k] = b'\xa5' * k           # poison, so a stalled DMA cannot pass silently
        dma0(c, x, STAGE, k)
        out += c.vram[STAGE:STAGE + k]
        if progress: print(f'\r  {(x + k - addr) >> 20:2d}/{n >> 20} MB', end='', flush=True)
    if progress: print()
    return bytes(out)


# ---- SSP0 / SPI flash -----------------------------------------------------------------------------------------------
READ_ONLY = {0x9F, 0x05, 0x35, 0x15, 0x4B, 0x5A, 0x48, 0x03}
WRITE_OPS = {0x06, 0x04, 0x20, 0x02}   # WREN, WRDI, 4K sector erase, page program


class Flash:
    """SPI commands through SSP0. Opcode/address/dummy bytes (<= 8) are preloaded into the 8-deep FIFO, then only zero
    bytes are streamed while reading. DR must be read 8 bits at a time (wider reads pop two entries). Every command is
    followed by a settle so /CS always rises between commands, and stalled transfers are retried."""

    def __init__(self, c, lo=0, hi=0, cpsr=254):
        self.c, self.cpsr = c, cpsr
        self.lo, self.hi = lo, hi                    # write fence; hi == 0 means read-only
        if c.rd(DMA0_CTL) >> 31: raise SystemExit('DMA0 busy')

    def _cmd(self, header, nread=0):
        c = self.c
        allowed = READ_ONLY | (WRITE_OPS if self.hi else set())
        assert header[0] in allowed, f'opcode {header[0]:#x} not allowed'
        assert len(header) <= 8
        c.wr(CR1, 0); c.wr(CPSR, self.cpsr); c.wr(CR0, 0xC7)          # SPI mode 3, 8-bit frames
        while c.rd(SR) & 0x4: c.rd8(DR)                                 # drain RX
        for b in header: c.wr(DR, b)
        c.wr(CR1, 1 << 4)                                               # SSE
        total, sent, rx = len(header) + nread, len(header), []
        t0 = time.monotonic()
        while len(rx) < total:
            s = c.rd(SR)
            if s & 0x4: rx.append(c.rd8(DR)); continue
            if sent < total and (s & 0x2) and sent - len(rx) < 7: c.wr(DR, 0); sent += 1; continue
            if time.monotonic() - t0 > 2: raise RuntimeError(f'SPI stall sent={sent} rx={len(rx)} SR={s:#x}')
        c.wr(CR1, 0)
        return bytes(rx[len(header):])

    def settle(self):
        self.c.rd(SR); time.sleep(0.0002)

    def xfer(self, header, nread=0, tries=5):
        # retrying is safe for every opcode used here: reads are idempotent, WREN is idempotent, and re-issuing the same
        # page program can only clear the same bits again
        for i in range(tries):
            try:
                r = self._cmd(header, nread); self.settle(); return r
            except RuntimeError as e:
                print(f'  retry {i + 1} op {header[0]:#04x}: {e}', flush=True); time.sleep(0.05)
        raise RuntimeError(f'op {header[0]:#x} failed {tries} times')

    def close(self):
        self.c.wr(CR1, 0); self.c.wr(CR0, 0); self.c.wr(CPSR, 0)

    def jedec(self): return self.xfer([0x9F], 3)
    def sr1(self): return self.xfer([0x05], 1)[0]

    def read(self, a, n):
        return b''.join(self.xfer([0x03, (x >> 16) & 0xff, (x >> 8) & 0xff, x & 0xff], min(256, a + n - x))
                        for x in range(a, a + n, 256))

    def wait(self, timeout=3.0):
        t0 = time.monotonic()
        while (s := self.sr1()) & 1:
            if time.monotonic() - t0 > timeout: raise RuntimeError(f'flash busy timeout SR1={s:#x}')
        return s

    def wren(self):
        for _ in range(3):
            self.xfer([0x06])
            for _ in range(3):
                if self.sr1() & 2: return
        raise RuntimeError('WEL not set after WREN')

    def _fence(self, a, n):
        if not (self.hi and self.lo <= a and a + n <= self.hi):
            raise RuntimeError(f'write to {a:#x}+{n:#x} outside fence {self.lo:#x}-{self.hi:#x}')

    def erase4k(self, a):
        assert a % 0x1000 == 0; self._fence(a, 0x1000)
        self.wait(); self.wren(); self.xfer([0x20, a >> 16, (a >> 8) & 0xff, a & 0xff]); self.wait()

    def program(self, a, data):
        """4 bytes per page-program (opcode + 3 address + 4 data = the 8-byte FIFO); skips all-FF groups."""
        self._fence(a, len(data)); assert a % 4 == 0
        n = 0
        for i in range(0, len(data), 4):
            chunk = data[i:i + 4]
            if chunk == b'\xff' * len(chunk): continue
            x = a + i
            for _ in range(5):
                self.wren()
                try:
                    self._cmd([0x02, x >> 16, (x >> 8) & 0xff, x & 0xff] + list(chunk)); self.settle(); break
                except RuntimeError as e:
                    print(f'  retry PP @{x:#x}: {e}', flush=True); self.wait()
            else:
                raise RuntimeError(f'page program @{x:#x} failed')
            self.wait(); n += 1
        return n


# ---- helpers --------------------------------------------------------------------------------------------------------
def trimmed(area):
    n = len(area.rstrip(b'\xff')); n = (n + 511) // 512 * 512
    return area[:n]


def describe(img):
    h = hashlib.sha256(img).hexdigest()
    return h, KNOWN_IMAGES.get(h, 'unknown image')


def strap_text(s):
    return f'crystal {"24.576" if s >> 12 & 1 else "24.000"} MHz, memory code {s & 3}'


# ---- commands -------------------------------------------------------------------------------------------------------
def cmd_info(a):
    c = open_card(a)
    print('device   ', os.path.basename(c.dev), '| boot_vga', open(c.dev + '/boot_vga').read().strip() if os.path.exists(c.dev + '/boot_vga') else '?')
    s = c.rd(STRAP_PINS); print(f'strap     {s:#06x} ({strap_text(s)})')
    f = Flash(c)
    try:
        j = f.jedec()
        print('flash    ', j.hex(), '(W25Q128JV)' if j == EXPECTED_JEDEC else '(UNEXPECTED - this tool assumes a W25Q128JV)')
        print(f'status    SR1/2/3 {f.sr1():02x} {f.xfer([0x35], 1)[0]:02x} {f.xfer([0x15], 1)[0]:02x}')
        area = f.read(0, ROM_AREA)
    finally:
        f.close()
    img = trimmed(area); h, what = describe(img)
    print(f'ROM area  {len(img):#x} bytes, sha256 {h[:16]}: {what}')
    if len(img) > ROM_BAR: print(f'          WARNING: larger than the {ROM_BAR >> 10} KB ROM BAR - hosts see a truncated copy')


def cmd_dump(a):
    c = open_card(a)
    t = time.monotonic()
    print('reading 16 MB via DMA0 ...')
    data = dma_read(c, 0, FLASH_SIZE, progress=True)
    f = Flash(c)
    try:
        ssp = f.read(0, ROM_AREA)
        if f.jedec() != EXPECTED_JEDEC: print('WARNING: unexpected JEDEC ID')
    finally:
        f.close()
    if ssp != data[:ROM_AREA]: raise SystemExit('ROM area differs between the DMA and SPI reads - not saving; retry')
    open(a.out, 'wb').write(data)
    img = trimmed(data[:ROM_AREA]); h, what = describe(img)
    blank_rest = data[ROM_AREA:] == b'\xff' * (FLASH_SIZE - ROM_AREA)
    print(f'saved {a.out} in {time.monotonic() - t:.0f}s, sha256 {hashlib.sha256(data).hexdigest()[:16]}')
    print(f'ROM area {len(img):#x} bytes, sha256 {h[:16]}: {what} (DMA and SPI agree); rest of chip blank: {blank_rest}')
    if not blank_rest: print('NOTE: data beyond the ROM area; `flash` never touches it, but keep this dump safe')


def cmd_flash(a):
    img = open(a.image, 'rb').read()
    if img[:2] != b'\x55\xaa' or len(img) % 512 or len(img) > ROM_AREA: raise SystemExit('not a plausible option ROM image')
    if len(img) > ROM_BAR and not a.allow_oversize:
        raise SystemExit(f'image is {len(img):#x} bytes, larger than the 64 KB ROM BAR (hosts would see it truncated). '
                         'Use --allow-oversize only to restore the stock image.')
    want = img + b'\xff' * (ROM_AREA - len(img))
    c = open_card(a)
    f = Flash(c, 0, ROM_AREA)
    try:
        if f.jedec() != EXPECTED_JEDEC: raise SystemExit('unexpected flash chip; not writing')
        cur = f.read(0, ROM_AREA)
        h, what = describe(trimmed(cur))
        print(f'current: sha256 {h[:16]} ({what})')
        print(f'new:     sha256 {hashlib.sha256(img).hexdigest()[:16]} ({describe(img)[1]}), {len(img):#x} bytes')
        if not h.startswith(a.expect.lower()):
            raise SystemExit(f'current image does not match --expect {a.expect}; not writing')
        if cur != dma_read(c, 0, ROM_AREA): raise SystemExit('DMA and SPI reads of the current image disagree; not writing')
        os.makedirs(a.backup_dir, exist_ok=True)
        bk = os.path.join(a.backup_dir, f'romarea_{time.strftime("%Y%m%d_%H%M%S")}_{h[:8]}.bin')
        open(bk, 'wb').write(cur); print('backup: ', bk)
        if cur == want: print('the flash already holds this image'); return
        for x in range(0, ROM_AREA, 0x1000):
            if cur[x:x + 0x1000] != b'\xff' * 0x1000: f.erase4k(x)
        if f.read(0, ROM_AREA) != b'\xff' * ROM_AREA: raise SystemExit(f'erase did not verify - restore from {bk}')
        t = time.monotonic(); n = f.program(0, img); print(f'programmed {n} x 4 bytes in {time.monotonic() - t:.0f}s')
        for p in range(3):          # repair pass: re-program groups that read back wrong but are still programmable
            got = f.read(0, len(img))
            bad = [x for x in range(0, len(img), 4) if got[x:x + 4] != img[x:x + 4]]
            if not bad: break
            fixable = [x for x in bad if all((g & w) == w for g, w in zip(got[x:x + 4], img[x:x + 4]))]
            print(f'repair pass {p + 1}: {len(bad)} bad groups, {len(fixable)} programmable')
            if len(fixable) != len(bad): break
            for x in fixable: f.program(x, img[x:x + 4])
        ok_spi = f.read(0, ROM_AREA) == want
    finally:
        f.close()
    ok_dma = dma_read(c, 0, ROM_AREA) == want
    print(f'verify: SPI {ok_spi}, DMA {ok_dma}')
    if not (ok_spi and ok_dma): raise SystemExit(f'VERIFY FAILED - the card is not bricked; re-run, or restore {bk}')
    print('done. Hosts will see the new image after their next boot.')


def cmd_regs(a):
    c = open_card(a)
    print('device', os.path.basename(c.dev))
    for ch, base in (('ch0', 0x80000), ('ch1', 0x88000)):
        ctrl, fb, width, htot, hsync, vtot = (c.rd(base + o) for o in (0, 4, 8, 0xC, 0x10, 0x14))
        print(f'{ch}: DISPLAY_CTRL {ctrl:#010x} FB_ADDRESS {fb:#010x} pitch {width & 0x3fff} | '
              f'H {(htot & 0xfff) + 1}/{(htot >> 16 & 0x1fff) + 1}  V {(vtot & 0xfff) + 1}/{(vtot >> 16 & 0xfff) + 1} (display/total)')
    s = c.rd(STRAP_PINS); print(f'STRAP {s:#06x} ({strap_text(s)})  CLOCK_ENABLE {c.rd(CLOCK_ENABLE):#x}')


def cmd_selftest(a):
    A = FLASH_SIZE - 0x1000
    c = open_card(a)
    f = Flash(c, A, FLASH_SIZE)
    try:
        if f.read(A, 0x1000) != b'\xff' * 0x1000: raise SystemExit('last sector is not blank on this card; not touching it')
        head = f.read(0, 64)
        f.erase4k(A)
        pat = bytes(((i * 7) ^ (i >> 8) ^ 0x5A) & 0xff for i in range(0x1000))
        f.program(A, pat)
        ok1 = f.read(A, 0x1000) == pat and dma_read(c, A, 0x1000) == pat
        f.erase4k(A)
        ok2 = f.read(A, 0x1000) == b'\xff' * 0x1000 and dma_read(c, A, 0x1000) == b'\xff' * 0x1000
        ok3 = f.read(0, 64) == head
    finally:
        f.close()
    print(f'program+verify {ok1}, erase+verify {ok2}, ROM untouched {ok3}')
    if not (ok1 and ok2 and ok3): sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description='EGPV-1101 / SM768 flash tool (run as root)')
    ap.add_argument('--device', help='PCI address if more than one SM768 is present')
    ap.add_argument('--rescan', action='store_true', help='if the card does not respond, remove+rescan it on the PCI bus')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('info')
    p = sub.add_parser('dump'); p.add_argument('out')
    p = sub.add_parser('flash'); p.add_argument('image')
    p.add_argument('--expect', required=True, help='sha256 (prefix, 8+ hex digits) of the image currently on the card, from `info`')
    p.add_argument('--backup-dir', default='backups')
    p.add_argument('--allow-oversize', action='store_true', help='allow images over 64 KB (only to restore the stock image)')
    sub.add_parser('regs')
    sub.add_parser('selftest')
    a = ap.parse_args()
    if a.cmd == 'flash' and len(a.expect) < 8: raise SystemExit('--expect needs at least 8 hex digits')
    if os.geteuid() != 0: raise SystemExit('run as root (sysfs BAR access)')
    {'info': cmd_info, 'dump': cmd_dump, 'flash': cmd_flash, 'regs': cmd_regs, 'selftest': cmd_selftest}[a.cmd](a)


if __name__ == '__main__':
    main()
