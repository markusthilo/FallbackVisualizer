// MAC address hits. This module is a native Rust binary with the same
// --info / --export / --work contract as the C modules.

use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn info() {
    println!(
        "{{\"name\":\"mac-hit\",\"main_category\":\"Analysis\",\"sub_category\":\"Keyword\",\"artefact_type\":\"mac-hit\",\"description\":\"MAC address found in a text file.\",\"version\":\"1\",\"view\":\"text\"}}"
    );
}

fn json_escape(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn looks_text(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let printable = buf
        .iter()
        .filter(|b| **b == b'\n' || **b == b'\r' || **b == b'\t' || (**b >= 32 && **b < 127))
        .count();
    printable * 10 >= buf.len() * 8
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn find_macs(buf: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    let mut i = 0;
    while i + 17 <= buf.len() {
        let slice = &buf[i..i + 17];
        let sep = slice[2];
        if (sep == b':' || sep == b'-')
            && slice.chunks(3).take(5).all(|c| c.len() == 3 && is_hex(c[0]) && is_hex(c[1]) && c[2] == sep)
            && is_hex(slice[15])
            && is_hex(slice[16])
            && (i == 0 || !buf[i - 1].is_ascii_hexdigit())
            && (i + 17 == buf.len() || !buf[i + 17].is_ascii_hexdigit())
        {
            hits.push(String::from_utf8_lossy(slice).to_ascii_lowercase());
            i += 17;
            continue;
        }
        i += 1;
    }
    hits
}

fn write_hit(work: &Path, seq: u32, source: &str, name: &str, mac: &str, content: &Path) -> std::io::Result<()> {
    let dir = work.join("mac-hit").join(format!("{:06}", seq));
    fs::create_dir_all(&dir)?;
    let line = format!(
        "{{\"main_category\":\"Analysis\",\"sub_category\":\"Keyword\",\"artefact_type\":\"mac-hit\",\"volume\":null,\"source_path\":{},\"name\":{},\"meta_path\":null,\"content_path\":null,\"size\":null,\"md5\":null,\"sha1\":null,\"mtime\":null,\"attributes\":{{\"source\":\"rust\",\"keyword_kind\":\"mac\",\"keyword\":{}}}}}\n",
        json_escape(source),
        json_escape(name),
        json_escape(mac)
    );
    fs::write(dir.join("artefact.json"), line.as_bytes())?;
    fs::write(
        dir.join("view.json"),
        "{\n  \"kind\": \"text\",\n  \"module\": \"mac-hit\",\n  \"preview\": null,\n  \"hex\": \"hex.txt\",\n  \"text\": \"preview.txt\"\n}\n",
    )?;
    let mut preview = Vec::new();
    if let Ok(mut fp) = File::open(content) {
        let mut buf = [0u8; 256];
        if let Ok(n) = fp.read(&mut buf) {
            preview.extend_from_slice(&buf[..n]);
        }
    }
    let mut hex = File::create(dir.join("hex.txt"))?;
    for (i, chunk) in preview.chunks(16).enumerate() {
        write!(hex, "{:08x}  ", i * 16)?;
        for b in chunk {
            write!(hex, "{:02x} ", b)?;
        }
        writeln!(hex)?;
    }
    fs::write(dir.join("preview.txt"), &preview)?;
    let _ = std::os::unix::fs::symlink(content, dir.join("content"));
    print!("{}", String::from_utf8_lossy(&fs::read(dir.join("artefact.json"))?));
    Ok(())
}

fn walk_content(root: &Path, work: Option<&Path>, seq: &mut u32) -> std::io::Result<()> {
    let entries = match fs::read_dir(root) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if name.contains("_content_") || name.starts_with("content-") || name.contains("_content") {
                walk_files(&path, &path, work, seq)?;
            } else {
                walk_content(&path, work, seq)?;
            }
        }
    }
    Ok(())
}

fn walk_files(root: &Path, dir: &Path, work: Option<&Path>, seq: &mut u32) -> std::io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_files(root, &path, work, seq)?;
            continue;
        }
        let mut buf = Vec::new();
        if File::open(&path).and_then(|mut f| f.read_to_end(&mut buf)).is_err() {
            continue;
        }
        if buf.len() > 256 * 1024 {
            buf.truncate(256 * 1024);
        }
        if !looks_text(&buf) {
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let source = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        for mac in find_macs(&buf) {
            *seq += 1;
            if let Some(work) = work {
                write_hit(work, *seq, &source, &name, &mac, &path)?;
            } else {
                println!(
                    "{{\"main_category\":\"Analysis\",\"sub_category\":\"Keyword\",\"artefact_type\":\"mac-hit\",\"source_path\":{},\"name\":{},\"attributes\":{{\"keyword_kind\":\"mac\",\"keyword\":{}}}}}",
                    json_escape(&source),
                    json_escape(&name),
                    json_escape(&mac)
                );
            }
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && args[1] == "--info" {
        info();
        return;
    }
    let mut export = None;
    let mut work = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--export" && i + 1 < args.len() {
            export = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--work" && i + 1 < args.len() {
            work = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("usage: fv-mod-mac-hit --info | --export DIRECTORY [--work WORKDIR]");
            std::process::exit(2);
        }
    }
    let export = match export {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("usage: fv-mod-mac-hit --info | --export DIRECTORY [--work WORKDIR]");
            std::process::exit(2);
        }
    };
    let work_path = work.as_ref().map(PathBuf::from);
    let mut seq = 0;
    if let Err(err) = walk_content(&export, work_path.as_deref(), &mut seq) {
        eprintln!("mac-hit: {}", err);
        std::process::exit(1);
    }
    eprintln!("mac-hit: {}", seq);
}
