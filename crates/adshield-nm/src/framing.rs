//! Chrome / Firefox / Edge Native Messaging 4-byte native-endian length-prefixed JSON framing.
//!
//! Specification:
//! - Each message is prefixed with a 32-bit unsigned integer in **native byte order**
//!   representing the UTF-8 JSON byte length.
//! - Maximum permitted message size is 1 MiB (`1_048_576` bytes), matching Chrome's hard limit
//!   and preventing memory exhaustion from malformed streams.

use std::io::{self, Read, Write};

use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Hard maximum Native Messaging frame payload size (1 MiB).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Errors returned while reading or writing Native Messaging stdio frames.
#[derive(Debug, Error)]
pub enum FramingError {
    #[error("I/O error during native messaging framing: {0}")]
    Io(#[from] io::Error),
    #[error("native messaging frame size {size} exceeds hard limit {max}")]
    MessageTooLarge { size: usize, max: usize },
    #[error("native messaging frame cannot be empty")]
    EmptyMessage,
    #[error("JSON serialization/deserialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

/// Reads one length-prefixed frame from `reader`.
///
/// Returns `Ok(None)` when `reader` reaches clean EOF before the 4-byte header starts.
///
/// # Errors
///
/// Returns [`FramingError`] on truncated headers/bodies, oversized payloads, or I/O failures.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, FramingError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(FramingError::Io(err)),
    }

    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 {
        return Err(FramingError::EmptyMessage);
    }
    if len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(FramingError::MessageTooLarge {
            size: len,
            max: MAX_NATIVE_MESSAGE_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes one length-prefixed frame to `writer` and flushes immediately.
///
/// # Errors
///
/// Returns [`FramingError`] if `payload` is empty, exceeds [`MAX_NATIVE_MESSAGE_BYTES`], or writing fails.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FramingError> {
    if payload.is_empty() {
        return Err(FramingError::EmptyMessage);
    }
    if payload.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(FramingError::MessageTooLarge {
            size: payload.len(),
            max: MAX_NATIVE_MESSAGE_BYTES,
        });
    }

    let len = u32::try_from(payload.len()).map_err(|_| FramingError::MessageTooLarge {
        size: payload.len(),
        max: MAX_NATIVE_MESSAGE_BYTES,
    })?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads and deserializes one JSON message from `reader`.
///
/// # Errors
///
/// Returns [`FramingError`] on framing or JSON parse errors.
pub fn read_json_message<R: Read, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>, FramingError> {
    let Some(bytes) = read_frame(reader)? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes)?;
    Ok(Some(value))
}

/// Serializes and writes one JSON message to `writer`.
///
/// # Errors
///
/// Returns [`FramingError`] on JSON encoding, size limit, or I/O errors.
pub fn write_json_message<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), FramingError> {
    let bytes = serde_json::to_vec(value)?;
    write_frame(writer, &bytes)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn round_trips_length_prefixed_json_frames() {
        let mut wire = Vec::new();
        let msg = serde_json::json!({ "type": "get_status" });
        write_json_message(&mut wire, &msg).expect("write frame");

        let mut cursor = Cursor::new(wire);
        let decoded: serde_json::Value = read_json_message(&mut cursor)
            .expect("read frame")
            .expect("some frame");
        assert_eq!(decoded, msg);

        let eof: Option<serde_json::Value> = read_json_message(&mut cursor).expect("clean eof");
        assert!(eof.is_none());
    }

    #[test]
    fn rejects_empty_and_oversized_frames() {
        let zero_len = 0u32.to_ne_bytes();
        let err = read_frame(&mut Cursor::new(zero_len)).expect_err("empty must fail");
        assert!(matches!(err, FramingError::EmptyMessage));

        let too_big = ((MAX_NATIVE_MESSAGE_BYTES + 1) as u32).to_ne_bytes();
        let err = read_frame(&mut Cursor::new(too_big)).expect_err("oversized must fail");
        assert!(matches!(err, FramingError::MessageTooLarge { .. }));

        let mut out = Vec::new();
        assert!(matches!(
            write_frame(&mut out, &[]),
            Err(FramingError::EmptyMessage)
        ));
    }
}
