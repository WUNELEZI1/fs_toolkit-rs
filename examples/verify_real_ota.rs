//! One-off verification: parse metadata and certificate from a real device MIUI OTA zip.
//! Usage: cargo run --example verify_real_ota -- <metadata> <otacert.pem>
use fs_toolkit::crypto::rsa::{extract_spki_from_cert, parse_rsa_public_key_der};
use std::io::Write;

fn pem_to_der(pem: &str) -> Vec<u8> {
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let mut out = Vec::new();
    // hand-written base64 decode (for verification, no external dependency)
    let tbl = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc = 0u32;
    let mut bits = 0;
    for c in b64.bytes() {
        if c == b'=' {
            break;
        }
        let v = tbl.iter().position(|&x| x == c).unwrap_or(0) as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn main() -> Result<(), fs_toolkit::Error> {
    let args: Vec<String> = std::env::args().collect();
    let meta = std::fs::read_to_string(&args[1]).unwrap();
    for line in meta.lines().take(6) {
        println!("META: {line}");
    }
    let pem = std::fs::read_to_string(&args[2]).unwrap();
    let der = pem_to_der(&pem);
    println!("cert DER size = {}", der.len());
    match extract_spki_from_cert(&der) {
        Ok(spki) => {
            println!("SPKI extracted from cert: {} bytes", spki.len());
            match parse_rsa_public_key_der(&spki) {
                Ok((n, e)) => {
                    println!("RSA pubkey: n={} bytes, e={} bytes", n.len(), e.len());
                    println!("  n[0..8]={:02X?}", &n[..8.min(n.len())]);
                    println!("  e={:02X?}", e);
                }
                Err(err) => println!("parse_rsa_public_key_der: {err}"),
            }
        }
        Err(err) => println!("extract_spki_from_cert: {err}"),
    }
    let _ = std::io::stdout().flush();
    Ok(())
}
