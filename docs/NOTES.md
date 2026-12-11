# Technical notes

These notes cover how the card's firmware and flash are organised, and why each patch is what it is. All offsets refer to the known Innodisk image (sha256 `a6fd569a…`).

## Hardware

- **Card:** Innodisk EGPV-1101-C3. An M.2 2280 B+M card with an HDMI output, PCI ID `126f:0768` rev 03. The link trains at Gen2 (5 GT/s), x1 on the test hosts.
- **GPU:** Silicon Motion SM768.
  - It contains an ARM Cortex-R5. In PCIe mode the R5 is held stopped (`ARM_STARTUP_CONFIG` 0x100, bit 0 = 0), so it never executes the flash contents.
  - **BAR0** is 256 MB of on-card DDR.
  - **BAR1** is 2 MB of MMIO registers. Register names follow SMI's GPL Linux driver (`smifb2`, `ddk768_reg.h`).
  - **The expansion ROM BAR is 64 KB.**
- **Flash:** Winbond W25Q128JVSQ, 16 MB, JEDEC `ef 40 18`. Status registers read SR1=00, SR2=02 (QE), SR3=60. The security registers were blank. Everything past the option ROM is erased (FF), so none of it is lost when reflashing.
- **Crystal strap:** `STRAP_PINS` (0x12C) bit 12 selects a 24.576 MHz crystal (set) or 24 MHz (clear). Two otherwise identical C3 cards differ here. Both the GOP and `smifb2` read this bit to program the pixel PLL, so one firmware image works on both.

### Flash access over PCIe

- **DMA0, "serial ROM → local DDR"** (BAR1 0xD0000 DST, 0xD0004 SRC, 0xD0008 CTL: bit 31 go/busy, bits 23:0 size).
  - Read-only.
  - Copy into a VRAM staging area (offset 16 MB), then read the data through BAR0. The staging area is pre-poisoned with 0xA5, so a stalled transfer can't pass silently.
  - About 300 KB/s.
- **SSP0, a PL022-style SPI controller** at BAR1 0x20000 (CR0, CR1, DR, SR, CPSR at +0/4/8/C/10).
  - It's wired to the flash when `GPIO_MUX` (0x10010) = `0x01F00000`, the power-on default.
  - Settings: SPI mode 3, 8-bit frames (CR0 = 0xC7), CPSR 254.
  - **DR must be read with 8-bit accesses:** 16- or 32-bit reads pop two FIFO entries.
  - The FIFO is 8 deep, so each command preloads at most 8 bytes (opcode + address + dummy, or a whole 4-byte page program), then streams zeros while reading. A page program is opcode + 3 address bytes + 4 data bytes; programming 0xF600 bytes takes about 20 s.
- **Gotchas found while flashing:**
  - **Merged /CS frames.** A WREN followed immediately by RDSR occasionally merged into one frame. The status read 0, and WEL latched afterwards, when /CS finally rose. Fixed by an MMIO read-back plus a 0.2 ms settle after every command, and by retrying WREN/status.
  - **SSP stalls.** The SSP can stall mid-transfer if the host is preempted. Every opcode used is safe to retry: re-issuing the same page program only clears the same bits again.
  - **Clock jumps.** Use `time.monotonic()`. On a Pi with no RTC, NTP stepped the clock forward 2h20m mid-erase and tripped a `time.time()` timeout.
  - **Lost BARs.** On a Pi 5, after the card had moved from another machine, config space read BAR0 and BAR1 = 0 (Region 1 shown `[virtual]`, DevSta `UnsupReq+`), and every MMIO read returned all-ones. PCI remove + rescan restored them.
- **In-circuit clip reading doesn't work.** The clip back-powers the card, and the SM768 then drives /CS and CLK high even with PERST# asserted.

## Option ROM layout (stock)

| Offset | Image | Size | Notes |
|---|---|---|---|
| 0x0000 | EFI, type 3, x64 boot-service driver, **uncompressed** | 0x6400 | PE32+ at 0x180, unsigned (no Authenticode). PCIR class code 0 |
| 0x6400 | Legacy x86 VBIOS, type 0 | 0xC000 | Last image; its checksum is valid in flash |

The total is 0x12400 bytes, but **hosts read only 0x10000 through the ROM BAR**. The verified host-side read (`card_rom == image[:64K]`) shows the VBIOS losing its last 0x2400 bytes, which hold real code and data, not padding.
- **BIOS setup:** on the AMI test board, setup was black with a backlit screen (a valid signal, but nothing drawn). It worked as soon as the complete VBIOS was visible, even though the GOP code was byte-identical.
- **Linux `efifb`:** reported 800x600 on the stock image, a mode the stock GOP cannot set. With the fixed image it reported 1920x1080 (single-mode GOP) or 800x600 (multi-mode, chosen by the firmware console).

**Fix:** EFI-compress the GOP. This is `CompressionType` 1, the standard EFI algorithm; EDK2 `EfiCompress` via the `uefi_firmware` package is used here. The EFI image shrinks to 0x3600, giving 0x3600 + 0xC000 = 0xF600, which fits with 0xA00 to spare. `InitializationSize`, the PCIR image length and the indicator bytes are updated to match. Decompressing reproduces the original PE byte for byte.

## The GOP

It's an EDK2 **DEBUG** build (`c:\mywork\OptionRomPkg\SiliconMotion768Gop\`). It has 49 ASSERT sites, and `DebugAssert` (RVA 0x307c) prints to the serial port and then **spins forever**. `DebugPrint` (0x2ff4) writes to the serial port. The driver never creates events or timers, so it only runs code when the firmware calls it.

Private context (pool, 0xB0 bytes, signature `SM68`):

| Offset | Field |
|---|---|
| +0x10 | `EFI_PCI_IO_PROTOCOL*` |
| +0x38 | `EFI_GRAPHICS_OUTPUT_PROTOCOL` (QueryMode 0x251c, SetMode 0x2618, Blt 0x2948, Mode*) |
| +0x70 | MaxMode (qword) |
| +0x78 | ModeData[], 20 bytes each: {table index, w, h, bpp, Hz}. **Room for one entry** |
| +0x98 | LineBuffer |
| +0xA0 | VirtualBuffer (full-screen shadow in system RAM) |
| +0xA8 | "not started" flag (QueryMode returns NOT_STARTED while it's set) |

- **Start (0x638)** copies a single `{1920, 1080, 32, 60}` from `.data` 0x4a00 into ModeData[0] and sets MaxMode = 1. The 16 bytes after that entry are the driver-binding protocol.
- **SetMode (0x2618)**:
  1. Allocates the line and shadow buffers.
  2. Calls the hardware mode set at 0xb34 with `&table[ModeData[m].index]`. The mode set looks the timings up by (w, h, Hz) in the table at 0x4be0 (0x38-byte entries, ending at pixel clock 0), programs the PLL from the crystal strap, and programs the display channels.
  3. Fills the first 32 MB of VRAM with zeros, then runs HDMI init.
  4. Reports a framebuffer at BAR0 offset 0, with `PixelsPerScanLine = (w + 15) & ~15`.
- **Blt (0x2948)** keeps a shadow buffer and writes rows to BAR0 through `PciIo.Mem.Write`. **It steps rows by `w`, not by PixelsPerScanLine.** That's harmless when w is a multiple of 16, but 1366x768 would draw sheared, so the patcher refuses such widths.
- **HDMI infoframe:** the VIC is looked up in a CEA table at 0x4e80. Modes that aren't in it fall through to VIC 0, which is harmless.

### Multi-mode patch

1. **Enlarge Private** from 0xB0 to `align16(fields + 0x18)`, where `fields = align8(0x78 + 20·n)`. Move LineBuffer, VirtualBuffer and the flag there. They're accessed at 17 sites, all with 32-bit displacements, so they can be changed in place. For n = 6 that's fields 0xF0/0xF8/0x100 and a size of 0x110.
2. **Make DebugPrint return immediately** (its first byte becomes RET). Its body (0x2ff5–0x307b) is then unreachable and hosts a 77-byte routine at 0x3000. The routine takes a packed list of timing-table indices from an immediate, fills ModeData[] with each entry's hdisplay and vdisplay plus {32 bpp, 60 Hz}, and sets MaxMode = n.
3. **Replace Start's single-mode copy** (0x82f, 0x38 bytes) with `call 0x3000` followed by NOPs.
4. **Change SetMode (0x2705)** to pass `&ModeData[m].w` instead of `&table[index]`. It has the same {w, h, bpp, Hz} layout, so the hardware path is unchanged.

The original bytes at each rewritten site are checked by SHA-256 (`REGION_SHA` in `egpv_patch.py`) before patching, so the repository contains none of them.

**Verification:**
- **In the emulator** (`egpv_verify.py`), the patched GOP's constructor makes exactly the same 576 register writes as stock. After switching to 1024x768 or 800x600, the full 290-register state is identical to a single-mode build of that resolution.
- **On hardware**, two cards (24.576 and 24 MHz crystals) were flashed, and BIOS setup came up at 1024x768.

## Not done / ideas

- **EDID:** the GOP doesn't read the monitor's EDID, so the mode list is static.
- **ASSERT behaviour:** ASSERTs still dead-loop. Making `DebugAssert` return would avoid hangs, but turns faults into undefined behaviour.
- **Testing gaps:** the `gop-*` (VBIOS-less) images are emulator-verified only, and no host other than the AMI X570 board has been tested.
