use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use ring::digest;
use tempfile::NamedTempFile;

use crate::release::VerifiedArtifact;

pub const MAX_ARTIFACT_BYTES: u64 = 150 * 1024 * 1024;
const BUFFER_BYTES: usize = 32 * 1024;

/// Stage verified bytes only in a caller-owned private directory.
/// The temporary file is removed on failure or drop. It is never executed.
pub fn stage(
    artifact: &VerifiedArtifact,
    source: impl Read,
    directory: &Path,
) -> io::Result<NamedTempFile> {
    let mut staged = NamedTempFile::new_in(directory)?;
    copy_verified(source, staged.as_file_mut(), artifact.sha256(), MAX_ARTIFACT_BYTES)?;
    staged.as_file().sync_all()?;
    Ok(staged)
}

pub(crate) fn copy_verified(
    mut source: impl Read,
    mut destination: impl Write,
    expected: &str,
    limit: u64,
) -> io::Result<()> {
    let mut buffer = [0u8; BUFFER_BYTES];
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut total = 0u64;
    loop {
        let read = match source.read(&mut buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            result => result?,
        };
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(io::Error::new(ErrorKind::InvalidData, "artifact exceeds limit"));
        }
        hash.update(&buffer[..read]);
        destination.write_all(&buffer[..read])?;
    }
    if total == 0 || hex::encode(hash.finish().as_ref()) != expected {
        return Err(io::Error::new(ErrorKind::InvalidData, "artifact checksum mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::sha256;

    #[test]
    fn bounded_copy() {
        let mut output = Vec::new();
        copy_verified(&b"abc"[..], &mut output, &sha256(b"abc"), 3).unwrap();
        assert_eq!(output, b"abc");
        assert!(copy_verified(&b"abcd"[..], io::sink(), &sha256(b"abcd"), 3).is_err());
        assert!(copy_verified(&b"bad"[..], io::sink(), &sha256(b"abc"), 3).is_err());
        assert!(copy_verified(&b""[..], io::sink(), &sha256(b""), 3).is_err());
    }
}
