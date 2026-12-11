#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build fixed option ROM images for the Innodisk EGPV-1101 (Silicon Motion SM768) from YOUR OWN firmware dump.

No firmware is shipped with this tool. It accepts only the known Innodisk image (identified by SHA-256) and applies
documented patches to it. See README.md and docs/NOTES.md.

What the stock image gets wrong
  * It is 0x12400 bytes (EFI GOP 0x6400 + legacy VBIOS 0xC000) but the SM768 exposes only a 64 KB expansion ROM BAR,
    so every host sees the VBIOS cut short by 9 KB with a bad checksum. In practice: blank BIOS setup screens and odd
    console modes. The GOP (first image) is intact.
  * The GOP offers exactly ONE video mode (1920x1080@60) although it carries timings for eleven.

Variants
  combo-multimode  (default) GOP EFI-compressed + full VBIOS, fits in 64 KB; GOP offers several modes
  combo-1080       GOP EFI-compressed + full VBIOS, GOP unchanged (just fixes the truncation)
  gop-multimode    GOP only (no legacy VBIOS) with several modes - for UEFI-only/CSM-off systems
  gop-1080         GOP only, unchanged
  gop-WxH          GOP only, its single mode changed to WxH (e.g. gop-1024x768)
  stock            the original image extracted from your dump, unchanged (to restore it)

usage: egpv_patch.py DUMP [-o OUTDIR] [--variant NAME ...] [--modes 1920x1080,800x600,...]
       DUMP may be a full 16 MB flash dump (egpv_flash.py dump) or just the option ROM image.
Compressed (combo-*) variants need:  pip install uefi_firmware
"""
import argparse, hashlib, os, struct, sys

# ---- known inputs ---------------------------------------------------------------------------------------------------
KNOWN = {
    'a6fd569ad9961983fc45fe4c73128dc4f5ed2351089c1829ea88aec4e37b4b88':
        'Innodisk EGPV-1101: UEFI GOP "EFI768 V1.00.10.00" + VBIOS 1.01.06.00 (2024-03-14), 0x12400 bytes',
}
UNSUPPORTED = {
    'f67b4de74fd2c99762b505e1e8b2b2f01d3b9f0703fbb1400e83c3a3aac90125':
        'Innodisk EGPV-1101 legacy-only VBIOS 1.01.02.03 (2019-01-23, "(CRT)"): there is no UEFI GOP in this image, '
        'so there is nothing to patch. Cards shipped with it cannot display anything with CSM disabled; the newer '
        'Innodisk firmware (GOP + VBIOS, see README) is required.',
}
# images produced by this tool from the known input and tested on real hardware (Raspberry Pi 5 flash + AMD X570 host)
TESTED = {
    'combo-1080':      '165735c989f8ed29471b0a73ee728eec0de16cfd1cc503315da5dc6729ef99cc',
    'combo-multimode': 'ecfc6d5d97f4982a2080dc00ba3062fb2dda76a1df40775c3c588a26bc3f58fd',
}
# built and emulator-verified, not flashed (yet)
EMULATED = {
    'gop-1080':      '16692e288132daedb6bfc276e5e3477abad187ba4d02fbc3b05d513cf068fe9a',
    'gop-multimode': 'da897c30893b971e2f28be1b7525e2066d882bcb2fa983ee53907b569a53351f',
    'gop-1024x768':  'c13a39f3e053451f746cbd51f0c34573e2060ec0a8eb51ae96e8d539a47db9e9',
    'gop-800x600':   '74f3fe9a713debd72a3d8c89f28d6bf62f70202116699bbda8d8b236678d1e92',
    'combo-1024x768': '843b84cd56b33f1f93d1b70cb516b5e296b13c80a7388b75c9476b2921d7f74d',
}

# ---- image layout (all offsets for the known input) -------------------------------------------------------------------
PE_OFF = 0x180          # EfiImageHeaderOffset: the PE32+ GOP driver starts here inside the EFI ROM image
EFI_LEN = 0x6400        # EFI ROM image length (uncompressed)
LEGACY_LEN = 0xC000     # legacy VBIOS image length
ROM_BAR = 0x10000       # SM768 expansion ROM BAR size
MODE_RVA = 0x4a00       # .data: the single {w, h, bpp, Hz} mode the stock GOP offers
TIMING_RVA, TIMING_SZ = 0x4be0, 0x38    # .data: timing table, 0x38-byte entries, ends where pixel clock (+0x28) == 0
DEFAULT_MODES = [(1920, 1080), (800, 600), (1024, 768), (640, 480), (1280, 720), (1280, 1024)]   # mode 0 = boot mode

# SHA-256 of the original bytes at each code site we rewrite (RVA, length). Checked before patching so the tool can
# never write into the wrong place, without this repository having to contain any of the original firmware bytes.
REGION_SHA = {
    (0x067b, 0x05): '6acbdd83bd102e2e4ec70b14f62c44c6e2c8d606fb3e0263e7e45b000fc880c3',  # mov ebx, sizeof(Private)
    (0x082f, 0x38): '502c59445d08818e6071aef144379697e128177f6f40f5563a2537cc90fc178f',  # Start: single-mode setup
    (0x2705, 0x14): 'bf8d637270d4879c96fbb24d8589a3345e3f3801bfe271248fffc59cb46d55af',  # SetMode: &table[idx]
    (0x2ff4, 0x88): '681ffc780a99ff69cf6dd833547801a271293b504a32abd067cd61adb046d615',  # DebugPrint (serial)
}
# every instruction that touches Private->LineBuffer (+0x98), ->VirtualBuffer (+0xa0) or the not-started flag (+0xa8);
# all use a 32-bit displacement, so they can be retargeted in place
FIELD_SITES = [0x2568, 0x2679, 0x2696, 0x26b1, 0x26d5, 0x26df, 0x26f9, 0x27bd, 0x287a, 0x28fb,
               0x2d80, 0x2d88, 0x2d90, 0x2e13, 0x2e39, 0x2e43, 0x2e65]
CAVE = 0x3000           # inside DebugPrint's body (0x2ff5..0x307b), unreachable once DebugPrint starts with RET


def sha(b): return hashlib.sha256(b).hexdigest()


def extract_rom(data):
    """Return the option ROM image from a full flash dump or a bare ROM file (walks the PCI image chain from offset 0)."""
    off = 0
    while True:
        if data[off:off + 2] != b'\x55\xaa': raise SystemExit(f'no option ROM signature at {off:#x} - is this an SM768 dump?')
        pcir = off + struct.unpack_from('<H', data, off + 0x18)[0]
        if data[pcir:pcir + 4] != b'PCIR': raise SystemExit(f'bad PCIR structure for image at {off:#x}')
        off += struct.unpack_from('<H', data, pcir + 0x10)[0] * 512
        if data[pcir + 0x15] & 0x80: return data[:off]


def timings(img):
    out, o = [], PE_OFF + TIMING_RVA
    while True:
        e = struct.unpack_from('<14I', img, o)
        if e[10] == 0: return out
        out.append((e[1], e[6], e[12])); o += TIMING_SZ          # (hdisplay, vdisplay, refresh)


def check_regions(img):
    for (rva, n), want in REGION_SHA.items():
        if sha(img[PE_OFF + rva:PE_OFF + rva + n]) != want:
            raise SystemExit(f'code at RVA {rva:#x} is not what this patch expects - refusing')


def gop_only(stock):
    img = bytearray(stock[:EFI_LEN])
    pcir = struct.unpack_from('<H', img, 0x18)[0]
    img[pcir + 0x15] |= 0x80                                        # PCIR indicator: last image
    return img


def usable(img, w, h):
    """A mode needs a timing entry, and a width that is a multiple of 16: the GOP rounds the hardware scanline up to 16
    pixels but its Blt steps rows by the plain width, so e.g. 1366x768 would draw sheared (caught by egpv_verify)."""
    table = timings(img)
    if (w, h, 60) not in table:
        raise SystemExit(f'{w}x{h}@60 is not in the GOP timing table: {[t[:2] for t in table]}')
    if w % 16:
        raise SystemExit(f'{w}x{h}: width is not a multiple of 16, the GOP would draw it sheared')
    return table.index((w, h, 60))


def set_single_mode(img, w, h):
    usable(img, w, h)
    struct.pack_into('<4I', img, PE_OFF + MODE_RVA, w, h, 32, 60)
    return img


def multimode(img, modes):
    """Make the GOP offer `modes` (list of (w, h), mode 0 first). See docs/NOTES.md for the full description."""
    check_regions(img)
    n = len(modes)
    if not 1 <= n <= 8: raise SystemExit('between 1 and 8 modes are supported')
    idx = [usable(img, w, h) + 1 for w, h in modes]
    # Private layout: ModeData[n] at +0x78 (20 bytes each), then the three relocated fields, 8-byte aligned
    fields = (0x78 + 20 * n + 7) & ~7
    size = max(0xb0, (fields + 0x18 + 15) & ~15)
    pe = PE_OFF
    put = lambda rva, b: img.__setitem__(slice(pe + rva, pe + rva + len(b)), b)
    put(0x67b, b'\xbb' + struct.pack('<I', size))                                   # mov ebx, size
    call = b'\xe8' + struct.pack('<i', CAVE - (0x82f + 5))                          # call CAVE
    put(0x82f, call + b'\x90' * (0x38 - len(call)))
    put(0x2705, bytes.fromhex('488d54ae04' '4889f1') + b'\x90' * 12)                 # lea rdx,[rsi+rbp*4+4]; mov rcx,rsi
    cave = (bytes.fromhex('49b8') + bytes(idx).ljust(8, b'\0') +                   # mov r8, packed (index+1) list
            bytes.fromhex('4c8d0d') + struct.pack('<i', (TIMING_RVA - TIMING_SZ + 4) - (CAVE + 10 + 7)) +  # lea r9,[tbl-0x38+4]
            bytes.fromhex('488d577c'                                               # lea rdx, [rdi+0x7c]   &ModeData[0].w
                          '49bb200000003c000000'                                   # mov r11, {bpp 32, Hz 60}
                          '410fb6c0'                                               # L: movzx eax, r8b
                          '6bc038'                                                 #    imul eax, eax, 0x38
                          '458b1401'                                               #    mov r10d, [r9+rax]      hdisplay
                          '448912'                                                 #    mov [rdx], r10d
                          '458b540114'                                             #    mov r10d, [r9+rax+0x14] vdisplay
                          '44895204'                                               #    mov [rdx+4], r10d
                          '4c895a08'                                               #    mov [rdx+8], r11
                          '4883c214'                                               #    add rdx, 20
                          '49c1e808'                                               #    shr r8, 8
                          '75db'                                                   #    jnz L
                          '48c74770') + struct.pack('<I', n) +                    # mov qword [rdi+0x70], n  (MaxMode)
            b'\xc3')                                                               # ret
    img[pe + 0x2ff4] = 0xC3                                                         # DebugPrint: ret
    img[pe + 0x2ff5:pe + 0x307c] = (b'\xcc' * (CAVE - 0x2ff5) + cave).ljust(0x307c - 0x2ff5, b'\xcc')
    for rva in FIELD_SITES:
        o = pe + rva
        for old, new in ((0x98, fields), (0xa0, fields + 8), (0xa8, fields + 0x10)):
            k = img.find(struct.pack('<I', old), o, o + 8)
            if k != -1: img[k:k + 4] = struct.pack('<I', new); break
        else:
            raise SystemExit(f'expected a Private field access at RVA {rva:#x}')
    return img


def combo(stock, gop_img):
    """EFI-compress the GOP (CompressionType 1, as NVIDIA/AMD GOPs ship) and append the full VBIOS; fits the ROM BAR."""
    try:
        from uefi_firmware import efi_compressor as ec
    except ImportError:
        raise SystemExit('combo variants need the EDK2 compressor: pip install uefi_firmware')
    pe = bytes(gop_img[PE_OFF:EFI_LEN])
    z = bytes(ec.EfiCompress(pe, len(pe)))
    if bytes(ec.EfiDecompress(z, len(z)))[:len(pe)] != pe: raise SystemExit('compression roundtrip failed')
    efi = bytearray(gop_img[:PE_OFF]) + z
    efi += b'\0' * (-len(efi) % 512)
    pcir = struct.unpack_from('<H', efi, 0x18)[0]
    struct.pack_into('<H', efi, 0x02, len(efi) // 512)          # InitializationSize
    struct.pack_into('<H', efi, 0x0C, 1)                         # CompressionType: EFI compression
    struct.pack_into('<H', efi, pcir + 0x10, len(efi) // 512)   # PCIR image length
    efi[pcir + 0x15] &= 0x7f                                     # more images follow
    legacy = stock[EFI_LEN:EFI_LEN + LEGACY_LEN]
    if sum(legacy) & 0xff: raise SystemExit('legacy image checksum bad in input')
    return bytes(efi) + legacy


def build(stock, variant, modes):
    if variant == 'stock': return bytes(stock)          # the original image, unchanged - for restoring
    if variant == 'gop-1080': return bytes(gop_only(stock))
    if variant == 'combo-1080': return combo(stock, gop_only(stock))
    if variant == 'gop-multimode': return bytes(multimode(gop_only(stock), modes))
    if variant == 'combo-multimode': return combo(stock, multimode(gop_only(stock), modes))
    if variant.startswith(('gop-', 'combo-')):
        kind, res = variant.split('-', 1)
        try: w, h = map(int, res.lower().split('x'))
        except ValueError: raise SystemExit(f'unknown variant {variant}')
        g = set_single_mode(gop_only(stock), w, h)
        return bytes(g) if kind == 'gop' else combo(stock, g)
    raise SystemExit(f'unknown variant {variant}')


def walk(img):
    """Describe the image chain the way a PCI bus driver sees it."""
    out, off = [], 0
    while True:
        pcir = off + struct.unpack_from('<H', img, off + 0x18)[0]
        n = struct.unpack_from('<H', img, pcir + 0x10)[0] * 512; typ = img[pcir + 0x14]
        if typ == 3: out.append(f'EFI {n:#x} ({"compressed" if struct.unpack_from("<H", img, off + 0xC)[0] else "uncompressed"})')
        else: out.append(f'legacy {n:#x} (checksum {"ok" if sum(img[off:off + n]) & 0xff == 0 else "BAD"})')
        if img[pcir + 0x15] & 0x80: return ' + '.join(out), off + n
        off += n


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('dump', help='your firmware: full 16 MB flash dump or the option ROM image')
    ap.add_argument('-o', '--outdir', default='out')
    ap.add_argument('--variant', action='append', help='variant(s) to build (default: combo-multimode); "all" builds every standard one')
    ap.add_argument('--modes', help='comma-separated WxH list for *-multimode, mode 0 first (default: %s)' %
                    ','.join(f'{w}x{h}' for w, h in DEFAULT_MODES))
    a = ap.parse_args()
    rom = extract_rom(open(a.dump, 'rb').read())
    h = sha(rom)
    if h in UNSUPPORTED: raise SystemExit(UNSUPPORTED[h])
    if h not in KNOWN:
        raise SystemExit(f'unrecognised firmware (sha256 {h}, {len(rom):#x} bytes). This tool only patches images it '
                         f'has been verified against; please open an issue with the hash and the card label/revision.')
    print(f'input: {KNOWN[h]}')
    print(f'  as hosts see it today: the first {ROM_BAR:#x} of {len(rom):#x} bytes -> legacy VBIOS truncated')
    modes = DEFAULT_MODES
    if a.modes: modes = [tuple(map(int, m.lower().split('x'))) for m in a.modes.split(',')]
    variants = a.variant or ['combo-multimode']
    if variants == ['all']: variants = ['combo-multimode', 'combo-1080', 'gop-multimode', 'gop-1080', 'gop-1024x768', 'gop-800x600', 'combo-1024x768']
    os.makedirs(a.outdir, exist_ok=True)
    for v in variants:
        img = build(rom, v, modes)
        if len(img) > ROM_BAR and v != 'stock': raise SystemExit(f'{v}: {len(img):#x} bytes does not fit the 64 KB ROM BAR')
        chain, end = walk(img)
        assert end == len(img)
        p = os.path.join(a.outdir, f'egpv1101_{v}.rom')
        open(p, 'wb').write(img)
        d = sha(img)
        status = ('original image, for restoring (flash with --allow-oversize)' if v == 'stock'
                  else 'tested on hardware' if TESTED.get(v) == d else 'emulator-verified' if EMULATED.get(v) == d
                  else 'custom build (not tested) - run egpv_verify.py on it')
        print(f'{p}: {len(img):#x} bytes, {chain}, sha256 {d[:16]}  [{status}]')
    print('Do not redistribute the output: it is derived from Innodisk\'s firmware.')


if __name__ == '__main__':
    main()
