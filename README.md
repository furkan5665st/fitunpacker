# Crimson Unpacker

Compact Rust unpacker for Inno Setup and FreeArc (`.bin`, `.arc`, `.doi`) game archives.

## Features

- **Inno Setup 5.x / 6.x Parser:** Extracts embedded decompression runtimes (`unarc.dll`, `arc.ini`, `CLS.ini`, `cls-*`, `razor*`, `.md5`) with SHA-1 verification, skipping unnecessary installer UI, music, and host tools.
- **CLS Namespace Patch:** Patches `Global\` to `Local\` in `cls-*` plugins so `CreateFileMappingA` succeeds without administrator elevation.
- **Dual-Arch Isolated Worker (`x86` & `x64`):** Detects `unarc.dll` PE architecture and spawns the matching embedded `crimson-worker` process with `CREATE_NO_WINDOW`.
- **Job Object Cleanup:** Terminates the full child worker tree (`cls-magic2`, `rpf.exe`, `xtool.exe`, etc.) on stop or window close.
- **Direct FreeArc Mode:** Extracts archives with `ArC\x01` headers directly when `unarc.dll` is present alongside them.
- **Built-in Checksum Verifier:** Verifies `.md5` and `.sfv` manifests in pure Rust.

## Usage

1. Download `crimson-unpacker.exe` from GitHub Releases.
2. Drop a `setup.exe` or archive folder onto the window and choose an output directory.
3. Click **Extract**.

### CLI

```powershell
crimson-unpacker.exe --cli --setup "C:\Game\setup.exe" --bins "C:\Game" --dest "D:\Games\Game" --ram-limit 2048
```
