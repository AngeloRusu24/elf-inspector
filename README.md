# elf-inspector

A command-line tool written in Rust that parses and displays information from ELF (Executable and Linkable Format) binary files — the standard binary format used on Linux and other Unix-like systems.

## What it does

Given any ELF binary (executables, shared libraries, object files), `elf-inspector` reads and displays:

- **ELF Header** — architecture, class (32/64-bit), endianness, OS/ABI, file type, and entry point address
- **Section table** — lists all sections with their name, type, and size in bytes, with color-coded highlights for the most important ones (`.text`, `.data`, `.rodata`, `.bss`, `.symtab`, `.dynamic`)

## Installation

Make sure you have [Rust](https://rustup.rs) installed, then:

```bash
git clone https://github.com/YOUR_USERNAME/elf-inspector
cd elf-inspector
cargo install --path .
```

## Usage

```bash
elf-inspector <file>
```

### Examples

```bash
elf-inspector /usr/bin/ls
elf-inspector /bin/bash
elf-inspector /usr/lib/libz.so
```

### Example output

```
╔══════════════════════════════════════╗
║       elf-inspector  v0.2.0          ║
╚══════════════════════════════════════╝

  File: /usr/bin/ls

  ── Header ELF ──────────────────────

  Classe:              64-bit
  Endianness:          Little-endian (LSB)
  Versione ELF:        1
  OS/ABI:              System V / Linux
  Tipo file:           Shared object / PIE executable
  Architettura:        x86-64
  Entry point:         0x0000000000005610
  Dimensione file:     199408 bytes

  ── Sezioni ELF ─────────────────────

  NOME                      TIPO                 DIMENSIONE
  ───────────────────────────────────────────────────────
  .text                     PROGBITS             133283 bytes
  .rodata                   PROGBITS             23336 bytes
  .data                     PROGBITS             608 bytes
  .bss                      NOBITS               4952 bytes
  .dynamic                  DYNAMIC              496 bytes
  ...

  ✓ Parsing completato.
```

## Supported architectures

Correctly parses ELF files for: x86, x86-64, ARM (32-bit), ARM64/AArch64, RISC-V, MIPS — with proper handling of both little-endian and big-endian binaries.

## Built with

- [Rust](https://www.rust-lang.org/)
- [colored](https://crates.io/crates/colored) — terminal colors

## License

MIT