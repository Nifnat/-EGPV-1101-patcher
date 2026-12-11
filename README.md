# EGPV-1101-C3 firmware fix (Silicon Motion SM768)

Vibecode alert: Has been tested on actual hardware but could blow something up, use at your own risk.

Tools to dump, fix and reflash the firmware of the **Innodisk EGPV-1101** M.2 graphics card (EGPV-1101-C3, HDMI), **through the card itself over PCIe**. You don't need a clip programmer, desoldering or a vendor tool.

**This repository contains no firmware.** You dump your own card, the patcher builds a fixed image from that dump, and you flash it back. The patcher only accepts the known Innodisk image, identified by SHA-256, and only writes to code locations it has checked by hash. Don't share the dumps or the images built from them, because they are derived from Innodisk's firmware.

## What's wrong with the stock firmware

These problems apply to the image Innodisk ships with the UEFI GOP `EFI768 V1.00.10.00` and VBIOS `1.01.06.00` (2024-03-14).

1. **The image is larger than the window the card exposes.**
   - The option ROM is 0x12400 bytes: the UEFI GOP plus the legacy VBIOS.
   - The SM768 exposes only a **64 KB** expansion ROM BAR, so every PC sees the VBIOS with its last 9 KB missing and a bad checksum.
   - Symptoms seen on an AMD X570 board (AMI Aptio V): **the BIOS setup screen is black (backlit, no picture)**, and Linux's `efifb` gets an unexpected 800x600 mode.
2. **The UEFI GOP offers exactly one video mode, 1920x1080@60,** even though it contains timings for eleven. Firmware that wants 1024x768 or 800x600 for setup or the console can't get it.

The fixed image (`combo-multimode`, the default) does three things:
- EFI-compresses the GOP (25 KB → 13 KB), the way NVIDIA and AMD GOPs ship, so the GOP and the **complete** VBIOS fit in 64 KB.
- Patches the GOP to offer six modes: **1920x1080 (still the boot mode)**, 800x600, 1024x768, 640x480, 1280x720 and 1280x1024.
- Leaves all the actual mode-setting code (timings, PLL, HDMI init) as Innodisk wrote it.

**Results on the test system:** BIOS setup displays (at 1024x768), GRUB and the Linux console work, and the boot-time register writes are identical to stock.

Cards that still have the old legacy-only VBIOS (`1.01.02.03`, 2019) have no UEFI GOP at all and can't display anything with CSM disabled. The patcher recognises that image and tells you. Innodisk's newer firmware is needed for those cards. Once one card has it, `egpv_flash.py flash` can copy it to another card of the same model.

## Requirements

- A Linux machine with the card installed, plus root. Developed and tested on a **Raspberry Pi 5** with an M.2 adapter.
  - The card doesn't need to be working as a display there; nothing on the Pi ever runs the card's firmware.
  - Any Linux host should work, but don't flash a card that a kernel driver is using; the tool refuses if one is bound.
- Python 3.8+.
  - `egpv_flash.py` uses only the standard library.
  - `pip install uefi_firmware` for the compressed (`combo-*`) images.
  - `pip install unicorn` for `egpv_verify.py` (optional).
- The card's flash is a Winbond W25Q128JV (16 MB). The tool checks the JEDEC ID and stops on anything else.

## Usage

```sh
# 1. Identify the card and the firmware on it. Note the ROM area sha256: you'll pass it to `flash --expect`.
sudo python3 egpv_flash.py info

# 2. Dump the whole 16 MB flash (~1 min). KEEP THIS FILE: it's your backup.
sudo python3 egpv_flash.py dump my_egpv1101.bin

# 3. Build the fixed image from your dump (on any machine).
python3 egpv_patch.py my_egpv1101.bin                 # -> out/egpv1101_combo-multimode.rom

# 4. Optional: emulate the patched GOP and check every mode before flashing.
python3 egpv_verify.py out/egpv1101_combo-multimode.rom

# 5. Flash it. --expect must match what `info` reported, so you can't flash the wrong card or state.
sudo python3 egpv_flash.py flash out/egpv1101_combo-multimode.rom --expect a6fd569a
```

To **restore the original**, extract it from your dump and flash it back:

```sh
python3 egpv_patch.py my_egpv1101.bin --variant stock
sudo python3 egpv_flash.py flash out/egpv1101_stock.rom --expect <current sha from info> --allow-oversize
```

### Other variants

```sh
python3 egpv_patch.py dump.bin --variant combo-1080      # only fix the truncation; GOP unchanged
python3 egpv_patch.py dump.bin --variant gop-multimode   # GOP only, no VBIOS (UEFI/CSM-off systems)
python3 egpv_patch.py dump.bin --variant gop-1024x768    # GOP only, single mode 1024x768
python3 egpv_patch.py dump.bin --modes 1024x768,800x600,1920x1080   # your own list, mode 0 first (max 8)
python3 egpv_patch.py dump.bin --variant all
```

Usable modes come from the GOP's own timing table, all at 60 Hz: 640x480, 800x600, 1024x600, 1024x768, 1280x720, 1280x1024, 1440x900, 1920x1080, 1920x1200 and 1920x1440. 1366x768 is in the table but **refused**: the GOP's drawing code can't handle widths that aren't a multiple of 16 (`egpv_verify.py` shows why). There is no EDID support, so the GOP can't know which modes your monitor accepts. Keep the list to what your display handles.

The patcher labels each output by its hash:

| Label | Meaning |
|---|---|
| **tested on hardware** | Flashed to two cards and booted on the test system. Covers `combo-multimode` and `combo-1080`. |
| **emulator-verified** | Byte-identical to builds that passed `egpv_verify.py`. |
| **custom build** | Anything else. Run `egpv_verify.py` on it before flashing. |

### Other commands

- `sudo python3 egpv_flash.py regs` prints the display controller state. It's only meaningful on a PC whose firmware has initialised the card.
- `sudo python3 egpv_flash.py selftest` writes and erases the (blank) last 4 KB sector. Use it to prove the write path on a new host before touching the ROM area.

## How flashing works, and why it's safe to try

- **Two independent paths to the flash.**
  - A read-only DMA engine copies flash into the card's DDR.
  - The card's SPI controller is wired to the flash and handles ID, status, erase and program.
  - `flash` cross-checks both paths before writing, and verifies through both afterwards.
- **Guards on every write.**
  - Opcodes are restricted to a whitelist: read, status, write-enable, 4 KB erase and page program.
  - Writes are fenced to the ROM area (0x0–0x13000), so the rest of the chip is never touched.
  - Every write is preceded by a backup of the ROM area into `backups/`.
  - `--expect` must match the image currently on the card.
- **The card can't be bricked by bad ROM contents.** Its on-board ARM core doesn't run code from this flash in PCIe mode, and the tool works whatever the flash holds, even if it's blank. In a PC, a broken image at worst stops the display or hangs POST. To recover, remove the card, reflash it here, or disable that slot's option ROM.

## Troubleshooting

- **`card registers read 0xFFFFFFFF`:** on a Raspberry Pi 5, after the card had been moved from another machine, its BARs came up unassigned. Re-run with `--rescan`, which removes the card and rescans the PCI bus.
- **Wait for the clock to settle on hosts without an RTC.** On a Pi, give it a minute after boot: NTP can step the clock forward by hours. The tool uses monotonic timers, but it's still the safe habit.
- **If the PC freezes at boot or resets about a minute in, check the BIOS settings before blaming the card.** On the test system that symptom came from a **CMOS reset** caused by a weak RTC battery. The reset re-enabled Thunderbolt and fTPM, which caused intermittent hangs between GRUB and the kernel, after which the firmware's watchdog reset the machine. It wasn't the card.

## Files

| File | What it does |
|---|---|
| `egpv_flash.py` | Card access: `info`, `dump`, `flash`, `regs`, `selftest` (needs root, standard library only) |
| `egpv_patch.py` | Builds fixed images from your dump |
| `egpv_verify.py` | Emulates the GOP in a built image and checks every mode |
| `docs/NOTES.md` | Technical notes: ROM layout, GOP internals, patch details, hardware findings |

## License

The tools in this repository are licensed under the **GNU General Public License v3.0 only** (`GPL-3.0-only`); see [LICENSE](LICENSE).

The license covers this repository's code only. It does not cover Innodisk's or Silicon Motion's firmware, nor any image you build from your own dump: those remain the vendors' property and must not be redistributed.

No warranty. You are modifying the firmware of your own hardware.
