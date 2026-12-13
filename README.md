<div align="center">

<img src="assets/logo.jpg" width="180" alt="FitUnpacker" />

# FitUnpacker

**A clean, lightweight Rust replacement for FitGirl, Inno Setup, and FreeArc game installers.**

[![Latest Release](https://img.shields.io/github/v/release/furkan5665st/fitunpacker?style=flat-square&color=C8232C&label=Release)](https://github.com/furkan5665st/fitunpacker/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-232325?style=flat-square)](https://github.com/furkan5665st/fitunpacker/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-232325?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-232325?style=flat-square)](LICENSE)

</div>

---

## Why Use FitUnpacker?

If your **FitGirl** (or other Inno Setup / FreeArc) `setup.exe` crashes, freezes, refuses to launch without Admin rights, or throws cryptic `ISDone.dll` / `unarc.dll` errors, you can use **FitUnpacker** (`fitunpacker.exe`) instead.

FitUnpacker parses your original `setup.exe` directly in pure Rust, extracts and **SHA-1 verifies** only the actual decompression engines (`unarc.dll`, `arc.ini`, `CLS.ini`, `cls-*`, `razor*`), strips out unnecessary installer bloat, fixes common Windows permission bugs on the fly, and unpacks your `.bin` / `.arc` / `.doi` archives cleanly.

| Common `setup.exe` Issue | How FitUnpacker Solves It |
| --- | --- |
| **`Can't create read mapping!`** (`cls-magic2`, `cls-lollypop`, `cls-srep`) | Patches hardcoded `Global\` shared-memory prefixes to `Local\` so extraction succeeds without Administrator elevation |
| **`ISDone.dll` / `unarc.dll` errors (`-1`, `-5`, `-11`, `-12`)** | Runs isolated `x86`/`x64` worker processes with clean ASCII temp paths, optional RAM/CPU limits, and clear error reporting |
| **Installer bloat & unwanted system tweaks** | Skips Delphi skins, `bass.dll` / `music.mp3`, `hosts.exe` / `host.cmd`, and external `QuickSFV.EXE` completely |
| **Orphaned background processes on cancel** | Wraps every worker in a **Windows Job Object** — clicking **Stop** or closing the window immediately kills the entire child tree |
| **Missing `setup.exe` (raw `.bin` / `.arc` folders)** | Supports **Direct FreeArc Mode** by detecting `ArC\x01` archive headers alongside `unarc.dll` |
| **Post-install integrity checks** | Includes a built-in pure-Rust **MD5 & SFV (CRC32)** verifier reading embedded `fitgirl.md5` or standalone manifests |

---

## Quick Start (GUI)

1. Download **`fitunpacker.exe`** from the [**Latest Release**](https://github.com/furkan5665st/fitunpacker/releases/latest).
2. Drag and drop your `setup.exe` (or archive folder) onto the window, or click **Open**.
3. Choose a short destination path under **Output** (for example `D:\Games\MyGame`).
4. *(Optional)* Open the **Options** tab to cap **RAM limit** (e.g. `2 GB` / `4 GB` on tighter memory), throttle **CPU limit**, enter an archive password, or toggle checksum verification.
5. Click **Extract**.

> **Tip:** Avoid non-ASCII characters (such as accented, Cyrillic, or CJK characters) in the destination path, as legacy third-party CLS tools bundled inside game repacks can fail on Unicode paths.

---

## CLI Usage

`fitunpacker.exe` also runs headless from PowerShell or CMD when passed `--cli`:

```powershell
fitunpacker.exe --cli --setup "C:\Repack\setup.exe" --bins "C:\Repack" --dest "D:\Games\MyGame" --ram-limit 2048
```

### CLI Flags

| Flag | Description |
| --- | --- |
| `--cli` | Run in headless console mode without opening the GUI |
| `-s, --setup <PATH>` | Path to `setup.exe` (optional if `unarc.dll` is in `--bins`) |
| `-b, --bins <DIR>` | Directory containing `.bin` / `.arc` / `.doi` archives (defaults to `setup.exe` folder) |
| `-d, --dest <DIR>` | Output directory where the game will be extracted (required) |
| `--ram-limit <MB>` | Cap `CLS.ini` / `arc.ini` memory usage (e.g. `2048` or `4096`) |
| `--cpu <PERCENT>` | Limit worker thread percentage (`100`, `75`, `50`) |
| `--password <PASS>` | Archive password if encrypted |
| `--skip-verify` | Skip post-extraction MD5/SFV verification |
| `--no-cls-patch` | Disable automatic `Global\` to `Local\` CLS namespace patching |

---

## Architecture

FitUnpacker is organized as a 3-crate Cargo workspace:

```text
fitunpacker/
├── crates/
│   ├── core/     # Inno Setup 5.x/6.x parser (LZMA2/LZMA1/zlib + x86 E8/E9 filter + SHA-1),
│   │             # FreeArc ArC\x01 scanner, CLS Global->Local patcher, MD5/SFV verifier
│   ├── worker/   # Minimal FFI runner for unarc.dll, compiled for BOTH x86 (i686) & x64
│   │             # and embedded into the main executable
│   └── gui/      # Compact 420x420 matte-graphite egui app, Windows Job Object guard, CLI mode
└── .github/workflows/build.yml
```

Because `unarc.dll` inside older repacks is usually **32-bit (`i686`)** while modern setups may ship **64-bit (`x86_64`)**, FitUnpacker embeds both `fitunpacker-worker-x86.exe` and `fitunpacker-worker-x64.exe` inside a single standalone `fitunpacker.exe`, inspects `unarc.dll`'s PE header at runtime, and launches the matching worker automatically.

---

## Common FreeArc Error Codes

| Code | Meaning & Fix |
| --- | --- |
| **`-1`** | General compression error — check if your antivirus quarantined a `cls-*` file or rehash your torrent |
| **`-2`** | Unsupported compression method or missing plugin in `arc.ini` |
| **`-5`** | Out of memory — set **RAM limit** to `2 GB` (`--ram-limit 2048`) in **Options** |
| **`-6` / `-7`** | Read error or corrupt archive data — verify your `.bin` files before installing |
| **`-11`** | Write error — ensure enough free disk space, write permissions, and a short ASCII output path |
| **`-12`** | CRC mismatch — corrupt download or unstable RAM/XMP profile |

---

## Building from Source

Requires Rust (`stable` with both `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc` targets on Windows):

```powershell
# 1. Build both 32-bit and 64-bit embedded workers
cargo build --release --target i686-pc-windows-msvc -p fitunpacker-worker
cargo build --release --target x86_64-pc-windows-msvc -p fitunpacker-worker

New-Item -ItemType Directory -Force embedded | Out-Null
Copy-Item target\i686-pc-windows-msvc\release\fitunpacker-worker.exe embedded\fitunpacker-worker-x86.exe
Copy-Item target\x86_64-pc-windows-msvc\release\fitunpacker-worker.exe embedded\fitunpacker-worker-x64.exe

# 2. Run tests and build the standalone executable
cargo test --workspace
cargo build --release --target x86_64-pc-windows-msvc -p fitunpacker
```

The standalone binary is written to `target\x86_64-pc-windows-msvc\release\fitunpacker.exe`.

---

## License

Licensed under the [MIT License](LICENSE).
