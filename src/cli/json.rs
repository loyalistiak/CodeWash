//! NDJSON output contains presentation messages only.
use crate::domain::{cli::CliMessage, identity::IdentityError};
use std::io::Write;
pub fn write(message: &CliMessage, mut output: impl Write) -> Result<(), IdentityError> {
    message.validate()?;
    let bytes = serde_json::to_vec(message)?;
    output
        .write_all(&bytes)
        .and_then(|_| output.write_all(b"\n"))
        .and_then(|_| output.flush())
        .map_err(|_| IdentityError::InvalidDocument("owner output stream closed"))
}
#[cfg(test)]
pub fn read(bytes: &[u8]) -> Result<CliMessage, IdentityError> {
    let m: CliMessage = crate::domain::identity::decode_json(bytes)?;
    m.validate()?;
    Ok(m)
}
