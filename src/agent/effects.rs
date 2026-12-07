use std::io::{self, Read};

use sha2::{Digest, Sha256};

use crate::model::{HexBytes, Sha256 as DigestId};

use super::CapturedOutput;

pub fn capture_bounded<R: Read>(reader: &mut R, limit: usize) -> io::Result<CapturedOutput> {
    if limit == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "capture limit must be positive",
        ));
    }
    let mut prefix = Vec::with_capacity(limit.min(4096));
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
        total = total.checked_add(read as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "captured byte count overflow")
        })?;
        let remaining = limit.saturating_sub(prefix.len());
        let copy = remaining.min(read);
        prefix.extend_from_slice(&buffer[..copy]);
    }
    let digest = hash.finalize();
    let mut encoded = String::from("sha256:");
    for byte in digest {
        use std::fmt::Write;
        write!(encoded, "{byte:02x}").expect("String write");
    }
    Ok(CapturedOutput {
        data_hex: HexBytes::from(prefix),
        digest: encoded.parse::<DigestId>().expect("valid SHA-256 encoding"),
        total_bytes: total,
        truncated: total > limit as u64,
        complete: true,
        error: None,
    })
}
