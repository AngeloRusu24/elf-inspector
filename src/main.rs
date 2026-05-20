// ============================================================
// elf-inspector — ELF binary file parser
// ============================================================
// Legge un file ELF byte per byte ed estrae le informazioni
// principali dall'header: architettura, tipo, endianness ecc.
// ============================================================

use colored::Colorize;
use std::fs;

// ============================================================
// SEZIONE COLORI — modifica qui per cambiare i colori
// ============================================================

fn print_banner() {
    println!("{}", "╔══════════════════════════════════════╗".cyan());
    println!("{}", "║       elf-inspector  v0.1.0          ║".cyan());
    println!("{}", "╚══════════════════════════════════════╝".cyan());
}

fn print_field(label: &str, value: &str) {
    println!("  {:<20} {}", label.bold(), value.green());
}

fn print_error(msg: &str) {
    println!("{}", format!("  ✗ {}", msg).red().bold());
}

// ============================================================
// SEZIONE PARSER — legge i byte dell'header ELF
// ============================================================
// La struttura di un header ELF inizia sempre con 16 byte
// chiamati "magic number" che identificano il file:
//
// Byte 0-3  : 0x7F 'E' 'L' 'F'  — firma del file
// Byte 4    : classe (32 o 64 bit)
// Byte 5    : endianness (little o big endian)
// Byte 6    : versione ELF
// Byte 7    : OS/ABI target
// Byte 8-15 : padding (non usati)
// Byte 16-17: tipo di file (executable, shared, ecc.)
// Byte 18-19: architettura (x86, ARM, RISC-V, ecc.)
// ============================================================

fn parse_elf(data: &[u8]) {
    // Controlla che il file sia abbastanza grande
    if data.len() < 64 {
        print_error("File troppo piccolo per essere un ELF valido.");
        return;
    }

    // Controlla la firma magica: ogni ELF inizia con 0x7F E L F
    if &data[0..4] != b"\x7fELF" {
        print_error("Firma ELF non trovata — questo non è un file ELF.");
        return;
    }

    println!("\n  {}\n", "── Header ELF ──────────────────────".dimmed());

    // Byte 4: classe (32 o 64 bit)
    let class = match data[4] {
        1 => "32-bit",
        2 => "64-bit",
        _ => "sconosciuta",
    };
    print_field("Classe:", class);

    // Byte 5: endianness
    let endian = match data[5] {
        1 => "Little-endian (LSB)",
        2 => "Big-endian (MSB)",
        _ => "sconosciuta",
    };
    print_field("Endianness:", endian);

    // Byte 6: versione ELF (sempre 1)
    print_field("Versione ELF:", &data[6].to_string());

    // Byte 7: OS/ABI
    let abi = match data[7] {
        0x00 => "System V / Linux",
        0x03 => "Linux",
        0x09 => "FreeBSD",
        0x0C => "Solaris",
        _ => "altro",
    };
    print_field("OS/ABI:", abi);

    // Byte 16-17: tipo di file (little-endian u16)
    let e_type = u16::from_le_bytes([data[16], data[17]]);
    let file_type = match e_type {
        1 => "Relocatable (.o)",
        2 => "Executable (programma)",
        3 => "Shared object (.so)",
        4 => "Core dump",
        _ => "sconosciuto",
    };
    print_field("Tipo file:", file_type);

    // Byte 18-19: architettura
    let e_machine = u16::from_le_bytes([data[18], data[19]]);
    let arch = match e_machine {
        0x03 => "x86 (32-bit)",
        0x3E => "x86-64",
        0xB7 => "ARM64 / AArch64",
        0x28 => "ARM (32-bit)",
        0xF3 => "RISC-V",
        0x08 => "MIPS",
        _ => "altra architettura",
    };
    print_field("Architettura:", arch);

    // Byte 24-31: entry point (dove inizia l'esecuzione)
    let entry = u64::from_le_bytes([
        data[24], data[25], data[26], data[27],
        data[28], data[29], data[30], data[31],
    ]);
    print_field("Entry point:", &format!("0x{:016x}", entry));

    // Dimensione del file
    print_field("Dimensione file:", &format!("{} bytes", data.len()));

    println!("\n  {}", "✓ Parsing completato.".green().bold());
}

// ============================================================
// MAIN
// ============================================================

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let path = if args.len() > 1 {
        args[1].clone()
    } else {
        println!("{}", "Uso: elf-inspector <file>".yellow());
        println!("{}", "Esempio: elf-inspector /usr/bin/ls".yellow());
        std::process::exit(1);
    };

    print_banner();
    println!("  {} {}", "File:".bold(), path.cyan());

    // Leggi il file in memoria come sequenza di byte
    match fs::read(&path) {
        Ok(data) => parse_elf(&data),
        Err(e) => print_error(&format!("Impossibile leggere il file: {}", e)),
    }
}