// ============================================================
// elf-inspector — ELF binary file parser
// ============================================================

use colored::Colorize;
use std::fs;

// ============================================================
// SEZIONE COLORI
// ============================================================

fn print_banner() {
    println!("{}", "╔══════════════════════════════════════╗".cyan());
    println!("{}", "║       elf-inspector  v0.2.0          ║".cyan());
    println!("{}", "╚══════════════════════════════════════╝".cyan());
}

fn print_field(label: &str, value: &str) {
    println!("  {:<20} {}", label.bold(), value.green());
}

fn print_error(msg: &str) {
    println!("{}", format!("  ✗ {}", msg).red().bold());
}

// ============================================================
// SEZIONE PARSER HEADER
// ============================================================

fn parse_header(data: &[u8]) {
    if data.len() < 64 {
        print_error("File troppo piccolo per essere un ELF valido.");
        return;
    }

    if &data[0..4] != b"\x7fELF" {
        print_error("Firma ELF non trovata — questo non è un file ELF.");
        return;
    }

    println!("\n  {}\n", "── Header ELF ──────────────────────".dimmed());

    let class = match data[4] {
        1 => "32-bit",
        2 => "64-bit",
        _ => "sconosciuta",
    };
    print_field("Classe:", class);

    let endian = match data[5] {
        1 => "Little-endian (LSB)",
        2 => "Big-endian (MSB)",
        _ => "sconosciuta",
    };
    print_field("Endianness:", endian);

    print_field("Versione ELF:", &data[6].to_string());

    let abi = match data[7] {
        0x00 => "System V / Linux",
        0x03 => "Linux",
        0x09 => "FreeBSD",
        0x0C => "Solaris",
        _ => "altro",
    };
    print_field("OS/ABI:", abi);

    let e_type = u16::from_le_bytes([data[16], data[17]]);
    let file_type = match e_type {
        1 => "Relocatable (.o)",
        2 => "Executable (programma)",
        3 => "Shared object / PIE executable",
        4 => "Core dump",
        _ => "sconosciuto",
    };
    print_field("Tipo file:", file_type);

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

    let entry = u64::from_le_bytes([
        data[24], data[25], data[26], data[27],
        data[28], data[29], data[30], data[31],
    ]);
    print_field("Entry point:", &format!("0x{:016x}", entry));
    print_field("Dimensione file:", &format!("{} bytes", data.len()));
}

// ============================================================
// SEZIONE PARSER SEZIONI ELF
// ============================================================
// La section header table inizia all'offset e_shoff (byte 40-47)
// Ogni entry è e_shentsize byte (byte 58-59), di solito 64 byte
// Il numero di sezioni è e_shnum (byte 60-61)
// L'indice della string table è e_shstrndx (byte 62-63)
//
// Struttura di ogni section header (64-bit):
// Offset 0  (4 byte): sh_name     — indice nella string table
// Offset 8  (8 byte): sh_type     — tipo di sezione
// Offset 24 (8 byte): sh_offset   — offset nel file
// Offset 32 (8 byte): sh_size     — dimensione in byte
// ============================================================

fn parse_sections(data: &[u8]) {
    // Leggi i metadati della section header table dall'header
    let shoff = u64::from_le_bytes([
        data[40], data[41], data[42], data[43],
        data[44], data[45], data[46], data[47],
    ]) as usize;

    let shentsize = u16::from_le_bytes([data[58], data[59]]) as usize;
    let shnum     = u16::from_le_bytes([data[60], data[61]]) as usize;
    let shstrndx  = u16::from_le_bytes([data[62], data[63]]) as usize;

    if shoff == 0 || shnum == 0 {
        println!("  {}", "Nessuna sezione trovata.".dimmed());
        return;
    }

    // Trova la string table per leggere i nomi delle sezioni
    let strtab_offset = {
        let sh_start = shoff + shstrndx * shentsize;
        u64::from_le_bytes([
            data[sh_start + 24], data[sh_start + 25],
            data[sh_start + 26], data[sh_start + 27],
            data[sh_start + 28], data[sh_start + 29],
            data[sh_start + 30], data[sh_start + 31],
        ]) as usize
    };

    println!("\n  {}\n", "── Sezioni ELF ─────────────────────".dimmed());
    println!(
        "  {:<25} {:<20} {}",
        "NOME".bold(),
        "TIPO".bold(),
        "DIMENSIONE".bold()
    );
    println!("  {}", "─".repeat(55).dimmed());

    // Itera su tutte le sezioni
    for i in 0..shnum {
        let sh_start = shoff + i * shentsize;

        if sh_start + shentsize > data.len() {
            break;
        }

        // Leggi il nome dalla string table
        let name_offset = u32::from_le_bytes([
            data[sh_start],     data[sh_start + 1],
            data[sh_start + 2], data[sh_start + 3],
        ]) as usize;

        let name = read_string(data, strtab_offset + name_offset);

        // Leggi il tipo della sezione
        let sh_type = u32::from_le_bytes([
            data[sh_start + 4], data[sh_start + 5],
            data[sh_start + 6], data[sh_start + 7],
        ]);

        let type_name = match sh_type {
            0  => "NULL",
            1  => "PROGBITS",
            2  => "SYMTAB",
            3  => "STRTAB",
            4  => "RELA",
            6  => "DYNAMIC",
            7  => "NOTE",
            8  => "NOBITS",
            11 => "DYNSYM",
            _  => "OTHER",
        };

        // Leggi la dimensione della sezione
        let sh_size = u64::from_le_bytes([
            data[sh_start + 32], data[sh_start + 33],
            data[sh_start + 34], data[sh_start + 35],
            data[sh_start + 36], data[sh_start + 37],
            data[sh_start + 38], data[sh_start + 39],
        ]);

        if name.is_empty() && sh_type == 0 {
            continue; // salta la sezione NULL iniziale
        }

        // Colora le sezioni più importanti
        let name_colored = match name.as_str() {
            ".text"    => name.cyan().bold().to_string(),   // codice
            ".data"    => name.yellow().bold().to_string(), // dati
            ".rodata"  => name.green().bold().to_string(),  // stringhe
            ".bss"     => name.magenta().bold().to_string(),// variabili
            ".symtab"  => name.blue().bold().to_string(),   // simboli
            ".dynamic" => name.red().bold().to_string(),    // librerie
            _          => name.normal().to_string(),
        };

        println!(
            "  {:<25} {:<20} {} bytes",
            name_colored,
            type_name.dimmed(),
            sh_size
        );
    }

    println!("\n  {}", "✓ Parsing completato.".green().bold());
}

// ============================================================
// UTILITY — legge una stringa null-terminated dal binario
// ============================================================

fn read_string(data: &[u8], offset: usize) -> String {
    if offset >= data.len() {
        return String::new();
    }
    let end = data[offset..]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(0);
    String::from_utf8_lossy(&data[offset..offset + end]).to_string()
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

    match fs::read(&path) {
        Ok(data) => {
            parse_header(&data);
            parse_sections(&data);
        }
        Err(e) => print_error(&format!("Impossibile leggere il file: {}", e)),
    }
}