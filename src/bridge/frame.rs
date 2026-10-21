//! One bounded big-endian length-prefixed JSON object per bridge process.
use crate::domain::{
    identity::{IdentityError, decode_json},
    model::MAX_FRAME,
};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{Read, Write};
fn bad() -> IdentityError {
    IdentityError::InvalidDocument("invalid or oversized bridge frame")
}
pub(crate) fn read<T: DeserializeOwned>(mut input: impl Read) -> Result<T, IdentityError> {
    let mut header = [0u8; 4];
    input.read_exact(&mut header).map_err(|_| bad())?;
    let n = u32::from_be_bytes(header) as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(bad());
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes).map_err(|_| bad())?;
    let mut extra = [0];
    if input.read(&mut extra).map_err(|_| bad())? != 0 {
        return Err(bad());
    }
    let object: serde_json::Value = decode_json(&bytes)?;
    if !object.is_object() {
        return Err(bad());
    }
    decode_json(&bytes)
}
pub(crate) fn write(value: &impl Serialize, mut output: impl Write) -> Result<(), IdentityError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(bad());
    }
    output
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(|_| bad())?;
    output.write_all(&bytes).map_err(|_| bad())?;
    output.flush().map_err(|_| bad())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framed_object_roundtrips_but_extra_truncation_oversize_and_duplicate_keys_fail() {
        let v = serde_json::json!({"operation":"VERSION"});
        let mut wire = vec![];
        write(&v, &mut wire).unwrap();
        assert_eq!(read::<serde_json::Value>(&wire[..]).unwrap(), v);
        for n in 0..wire.len() {
            assert!(read::<serde_json::Value>(&wire[..n]).is_err());
        }
        let mut extra = wire.clone();
        extra.push(0);
        assert!(read::<serde_json::Value>(&extra[..]).is_err());
        for b in [b"{}{}".as_slice(), b"[]", br#"{"a":1,"a":2}"#] {
            let mut f = (b.len() as u32).to_be_bytes().to_vec();
            f.extend(b);
            assert!(read::<serde_json::Value>(&f[..]).is_err());
        }
        assert!(read::<serde_json::Value>(&((MAX_FRAME + 1) as u32).to_be_bytes()[..]).is_err());
    }
}
