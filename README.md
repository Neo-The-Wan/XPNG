<p align="center">
  <img src="XPNG.ico" width="120" alt="XPNG icon">
</p>

# XPNG

[![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4)](global.json)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D4)](XPNG.csproj)
[![Encryption: AES-256-GCM](https://img.shields.io/badge/Encryption-AES--256--GCM-orange)](XpngCrypto.cs)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

A lightweight Windows CLI and GUI utility that packs any file into a valid 8-bit RGBA PNG (`*.x.png`) using chunked **AES-256-GCM** authenticated encryption and restores it back to its original filename and metadata.

> **Security note:** Without `-k` / `--key`, XPNG generates a random per-file key and embeds it in the preamble — this provides obfuscation and tamper detection, **not confidentiality**. Supply `-k` / `--key` when you need real encryption.

## Features

| Feature                         | Details                                                                                                                                                                  |
|---------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Lossless PNG packing**        | Encodes files into roughly 4:3, 8-bit non-interlaced RGBA PNG images using uncompressed DEFLATE stored blocks (with random trailing padding when needed); decodes stored, Huffman, and mixed zlib streams losslessly. |
| **AES-256-GCM (XPNG v2)**       | Encrypts payload in 256 KiB chunks (parallelized with 2–8 workers at ≥ 1 MiB when > 1 CPU core) with unique per-chunk 96-bit nonces and 128-bit tags; metadata AAD binds the preamble while payload AAD binds `baseNonce`, chunk index, final flag, and length. |
| **Static key support (`-k`)**   | Derives a 256-bit key with PBKDF2-HMAC-SHA256 (`210,000` iterations on encode, `1,000`–`10,000,000` accepted on decode, random 16-byte salt per file). Keys are encoded as strict UTF-8 and never written to the PNG. |
| **Metadata preservation**       | Copies UTC timestamps, file attributes (including `ReadOnly`), and Windows DACLs (applied after move with automatic backup/rollback on failure).                         |
| **Safe collision handling**     | Appends numeric suffixes (`name (1).x.png`, …) on collisions with different extensions, directories, or different-key files; rejects exact duplicates (matching embedded filename case-insensitively and key) unless `-f` is passed. |
| **GUI & batch modes**           | Native `WinExe` with a DPI-aware Win32 progress dialog (with **Cancel**) and native message boxes by default; pass `-b` for headless logging to redirected stdout/stderr. |
| **Explorer context menu**       | Per-user registration for files and directories via `-r` / `-u` (optionally storing a Base64 key used automatically with `-x`).                                          |
| **SIMD-accelerated checksums**  | `VPCLMULQDQ`/`AVX2` or `PCLMULQDQ`/`SSE2` IEEE 802.3 CRC-32 (slicing-by-16 and single-table fallbacks) and `AVX2` RFC 1950 Adler-32 (scalar fallback), plus strict PNG/zlib end-of-stream verification. |

## Requirements

- **Windows x64** to run the published standalone binary, GUI progress dialog, Windows DACL preservation, and Explorer context menu integration.
- **.NET 10.0 SDK** (`global.json` pins `10.0.100`, `rollForward: latestFeature`) — only required when [building from source](#build--test).

## Usage

```text
XPNG [-b|--batch] [-d|--decode|-e|--encode] [-f|--force] [-k|--key <Key>|-x|--xxx] [--] <FileOrDirectoryPath> [...]
XPNG [-b|--batch] (-r|--register [-k|--key <Key>] | -u|--unregister)
XPNG [-b|--batch] [-h|--help]
```

| Input           | Output         |
|-----------------|----------------|
| `<Name>.<Ext>`  | `<Name>.x.png` |
| `<Name>.x.png`  | `<Name>.<Ext>` |

### Options

| Option              | Description                                                                                                       |
|---------------------|-------------------------------------------------------------------------------------------------------------------|
| `-b`, `--batch`     | Batch mode (no GUI progress/dialogs; redirect stdout/stderr to capture logs).                                     |
| `-d`, `--decode`    | Decode only (skips non-`.x.png` on directory/wildcard scans; error if passed explicitly).                         |
| `-e`, `--encode`    | Encode only (skips `.x.png` on directory/wildcard scans; error if passed explicitly).                             |
| `-f`, `--force`     | Overwrite existing target files (including `ReadOnly`) and exact encoded duplicates in place.                     |
| `-h`, `--help`      | Show usage help.                                                                                                  |
| `-k`, `--key <Key>` | Encrypt/decrypt with a static key (AES-256-GCM + PBKDF2-SHA256); with `-r`, stored as Base64 in the registry.     |
| `-r`, `--register`  | Register Explorer context menu for files and directories (current user).                                          |
| `-u`, `--unregister`| Unregister Explorer context menu for files and directories (current user).                                        |
| `-x`, `--xxx`       | Use the static key registered in the registry with `-r -k`.                                                       |
| `--`                | End of options separator (treats all subsequent arguments as literal paths).                                      |

Short flags can be bundled (e.g., `-bf`, `-be`, `-brk <Key>`); `k` must be the final flag in a bundle. Directories are scanned non-recursively and skip hidden/system entries and leftover `*.xpng.tmp` files. Equivalent standard, `\\?\`, and `\\?\UNC\` paths are deduplicated automatically.

### Examples

```powershell
# Encode or decode automatically
XPNG -b report.pdf
XPNG -b report.x.png

# Encrypt a directory with a static key, overwriting existing duplicates
XPNG -befk "my-secret" .\folder

# Register Explorer context menu with a stored key, then unregister
XPNG -r -k "my-secret"
XPNG -u
```

## How it works

XPNG writes the encrypted stream directly into the raw scanline bytes of a valid 8-bit non-interlaced RGBA PNG (`IDAT` chunks of 256 KiB wrapping uncompressed DEFLATE stored blocks, with random trailing padding when needed to fill the image rectangle). On decode, it uses a stored-block fast path (falling back to `ZLibStream` for Huffman or mixed stored/Huffman blocks) and verifies PNG `IHDR`/CRCs, consecutive `IDAT` chunks, trailing bytes after `IEND`, the Adler-32 trailer, the masked XPNG v2 header, and every AES-GCM authentication tag before committing the restored file and its metadata (with backup/rollback on failure on Windows).

```text
┌──────────────┐   SHA-256-masked header + AES-256-GCM chunks   ┌──────────────────┐
│  Input file  │ ─────────────────────────────────────────────► │  *.x.png (RGBA)  │
│  + metadata  │ ◄───────────────────────────────────────────── │  valid ~4:3 PNG  │
└──────────────┘   verify CRC-32, Adler-32 & GCM tags on read   └──────────────────┘
```

### XPNG v2 binary layout (inside raw RGBA pixel bytes)

```text
anchor (16 B random)
│ maskedHeader (6 B)  = ("XPNG" | version=0x02 | mode=0x00|0x01) XOR SHA-256(anchor)[..6]
│ mode 0x00 (embedded): embeddedKey (32 B) | baseNonce (12 B)
│ mode 0x01 (static):   salt (16 B) | pbkdf2Iterations (4 B LE) | baseNonce (12 B)
│ metaPlaintextLen (4 B LE)
│ AES-GCM(payloadLen (8 B LE) | nameLen (2 B LE) | UTF-16LE filename) | tag (16 B)
│   [chunk 0; AAD = preamble | 0 (8 B LE) | 0 (1 B) | metaPlaintextLen (4 B LE)]
│ payload chunks (0 chunks if empty; each ≤ 256 KiB ciphertext + 16 B tag)
│   [chunk 1..N; AAD = baseNonce | i (8 B LE) | isFinal (1 B) | chunkLen (4 B LE)]
└ random padding (if needed to fill width × height × 4 bytes)
```

## Security Notes

- **Without `-k` / `--key`**: a random 256-bit key is generated per file and embedded in the preamble (obfuscation and tamper detection only, **not confidentiality**).
- **With `-k` / `--key`**: the key is never written to the PNG. Static keys are encoded as strict UTF-8 (empty keys and unpaired UTF-16 surrogates are rejected).
- **With `-r -k`**: the key is stored as **Base64** (not encrypted) under `HKCU\Software\Classes\*\shell\XPNG\Key` and `HKCU\Software\Classes\Directory\shell\XPNG\Key`.
- **Safe decoding**: restored filenames are validated against path traversal, separators, invalid characters, trailing dots/spaces, Windows reserved device names, and excessive PNG padding.

## Exit Codes

| Code | Meaning                                                                                                                              |
|------|--------------------------------------------------------------------------------------------------------------------------------------|
| `0`  | Success (or existing directories contained no matching direct files).                                                                |
| `1`  | Help/usage shown (no arguments or `-h`/`--help`).                                                                                    |
| `2`  | Cancelled via the GUI progress dialog.                                                                                               |
| `3`  | Unknown, invalid, or conflicting option; invalid key (`-k`) or missing/invalid registered key (`-x`); explicit `-d`/`-e` conflict; or invalid/missing path or directory. |
| `4`  | Unexpected error during input resolution.                                                                                            |
| `5`  | File processing error, registry failure, or Windows-only feature invoked on another OS.                                              |

## Build & Test

### Prerequisites

- **.NET 10.0 SDK** (`global.json` pins `10.0.100`, `rollForward: latestFeature`).
- Targets `net10.0` / `win-x64`.

### Commands

```powershell
# Debug build (use -m:1 to avoid parallel build contention on XPNG.csproj)
dotnet build XPNG.slnx -m:1

# Release build (auto-publishes a trimmed, compressed, single-file self-contained exe to bin\Release\net10.0\publish\)
dotnet build XPNG.csproj -c Release

# Run unit & integration tests (xUnit)
dotnet test XPNG.slnx
```

### Project layout

```text
├── Program.cs                  ← CLI entry point, argument parsing, batch/GUI dispatch & message boxes
├── InputResolver.cs            ← path, directory & wildcard resolution with deduplication and safety checks
├── XpngProcessor.cs            ← XPNG v2 encode/decode pipeline, duplicate detection, safe paths & metadata/ACL copy
├── XpngCrypto.cs               ← masked header, PBKDF2-HMAC-SHA256 & chunked AES-256-GCM helpers
├── PngCodec.cs                 ← low-level PNG chunk I/O, stored DEFLATE & streaming scanline codecs
├── Checksums.cs                ← VPCLMULQDQ/PCLMULQDQ CRC-32 & AVX2 Adler-32 checksums (with portable fallbacks)
├── ProgressReporter.cs         ← progress formatting & DPI-aware Win32 progress dialog with Cancel
├── ShellRegistration.cs        ← per-user Windows Explorer context menu registration & rollback
├── XPNG.csproj                 ← net10.0/win-x64 WinExe single-file trimmed Release auto-publish config
├── XPNG.slnx                   ← solution file referencing XPNG and XPNG.Tests
├── XPNG.ico                    ← application icon
├── app.manifest                ← Windows application manifest
├── global.json                 ← pinned .NET 10.0 SDK configuration
├── LICENSE                     ← MIT License
└── XPNG.Tests/                 ← xUnit test suite
    ├── XPNG.Tests.csproj
    ├── XpngTests.cs
    ├── XpngTests.Cli.cs
    ├── XpngTests.Crypto.cs
    ├── XpngTests.FileIo.cs
    ├── XpngTests.PngCodec.cs
    ├── XpngTests.Progress.cs
    └── XpngTests.ShellRegistration.cs
```

## License

Licensed under the [MIT License](LICENSE).
