//! Spec shaking for contracts built without `stellar contract build`.
//!
//!   shake-spec <contract.wasm> [--out <shaken.wasm>]
//!
//! Since soroban-sdk 28 a contract's Wasm is built with a spec entry (in the `contractspecv0`
//! custom section) for every type the SDK knows, the ones the contract never uses included, and
//! the build tool is expected to remove those afterwards: `stellar contract build` does. The
//! contracts here are built with cargo directly (they need -Zbuild-std), so nothing removes them
//! and each Wasm carries about 3.3 KB of entries for SDK types it does not use.
//!
//! This does that step with the SDK's own code (`soroban_spec::shaking`): it keeps every function
//! and the types and events whose 14-byte marker is in the data section, drops the rest and exact
//! duplicates, and writes the section back. Code and data are untouched, so the contract runs the
//! same. Without --out it only reports what would go.
use std::collections::HashSet;
use std::process::ExitCode;

use soroban_spec::shaking;
use stellar_xdr::{Limits, ScSpecEntry, WriteXdr};

const SPEC_SECTION: &str = "contractspecv0";

fn leb(bytes: &[u8], at: &mut usize) -> Result<usize, String> {
    let (mut value, mut shift) = (0usize, 0u32);
    loop {
        let byte = *bytes.get(*at).ok_or("truncated Wasm")?;
        *at += 1;
        value |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 28 {
            return Err("bad section size".into());
        }
    }
}

fn push_leb(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// The Wasm with its `contractspecv0` section's contents replaced, every other byte as it was.
fn replace_spec(wasm: &[u8], spec: &[u8]) -> Result<Vec<u8>, String> {
    if wasm.len() < 8 || &wasm[..4] != b"\0asm" {
        return Err("not a Wasm module".into());
    }
    let mut out = wasm[..8].to_vec();
    let (mut at, mut replaced) = (8, 0);
    while at < wasm.len() {
        let start = at;
        let id = wasm[at];
        at += 1;
        let size = leb(wasm, &mut at)?;
        let end = at.checked_add(size).filter(|&e| e <= wasm.len()).ok_or("truncated section")?;
        let mut name_at = at;
        let is_spec = id == 0 && {
            let len = leb(wasm, &mut name_at)?;
            wasm.get(name_at..name_at + len) == Some(SPEC_SECTION.as_bytes())
        };
        if is_spec {
            let mut body = Vec::new();
            push_leb(&mut body, SPEC_SECTION.len());
            body.extend_from_slice(SPEC_SECTION.as_bytes());
            body.extend_from_slice(spec);
            out.push(0);
            push_leb(&mut out, body.len());
            out.extend_from_slice(&body);
            replaced += 1;
        } else {
            out.extend_from_slice(&wasm[start..end]);
        }
        at = end;
    }
    if replaced != 1 {
        return Err(format!("expected one {SPEC_SECTION} section, found {replaced}"));
    }
    Ok(out)
}

fn name(entry: &ScSpecEntry) -> String {
    let (kind, name) = match entry {
        ScSpecEntry::FunctionV0(f) => ("fn", f.name.to_utf8_string_lossy()),
        ScSpecEntry::UdtStructV0(t) => ("struct", t.name.to_utf8_string_lossy()),
        ScSpecEntry::UdtUnionV0(t) => ("union", t.name.to_utf8_string_lossy()),
        ScSpecEntry::UdtEnumV0(t) => ("enum", t.name.to_utf8_string_lossy()),
        ScSpecEntry::UdtErrorEnumV0(t) => ("error", t.name.to_utf8_string_lossy()),
        ScSpecEntry::EventV0(t) => ("event", t.name.to_utf8_string_lossy()),
    };
    format!("{kind} {name}")
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (input, out) = match args.as_slice() {
        [input] => (input, None),
        [input, flag, out] if flag == "--out" => (input, Some(out)),
        _ => return Err("usage: shake-spec <contract.wasm> [--out <shaken.wasm>]".into()),
    };
    let wasm = std::fs::read(input).map_err(|e| format!("cannot read {input}: {e}"))?;
    let entries = soroban_spec::read::from_wasm(&wasm).map_err(|e| format!("{input}: {e}"))?;
    let markers = shaking::find_all(&wasm);
    let total = entries.len();
    let all: Vec<String> = entries.iter().map(name).collect();

    let (mut seen, mut kept, mut spec) = (HashSet::new(), Vec::new(), Vec::new());
    for entry in shaking::filter(entries, &markers) {
        let xdr = entry.to_xdr(Limits::none()).map_err(|e| e.to_string())?;
        if seen.insert(xdr.clone()) {
            kept.push(name(&entry));
            spec.extend_from_slice(&xdr);
        }
    }
    let shaken = replace_spec(&wasm, &spec)?;
    // What comes out must still be a spec the SDK reads, with the entries kept and nothing else.
    let reread = soroban_spec::read::from_wasm(&shaken).map_err(|e| format!("shaken spec: {e}"))?;
    if reread.iter().map(name).collect::<Vec<_>>() != kept {
        return Err("the shaken spec does not read back".into());
    }

    let dropped: Vec<&String> = all.iter().filter(|n| !kept.contains(n)).collect();
    println!("{input}: {} bytes, {total} spec entries, {} markers", wasm.len(), markers.len());
    println!("  kept {}: {}", kept.len(), kept.join(", "));
    println!("  dropped {}: {}", total - kept.len(), dropped.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "));
    println!("  shaken: {} bytes ({} fewer)", shaken.len(), wasm.len() - shaken.len());
    if let Some(out) = out {
        std::fs::write(out, &shaken).map_err(|e| format!("cannot write {out}: {e}"))?;
        println!("  written to {out}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
