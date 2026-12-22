//! Exact Debug Adapter Protocol (DAP) `Content-Length: <N>\r\n\r\n<UTF-8 JSON>` wire framing
//! (`seq`, `type: "request" | "response" | "event"`, `command`, `event`) with pre-allocation
//! frame size enforcement.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::DapError;

/// Default maximum DAP header block bytes before `\r\n\r\n` (16 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum DAP payload bytes (16 MiB), checked BEFORE allocation.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Exact DAP base protocol message (`seq` + `type: "request" | "response" | "event"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum DapWireMessage {
    Request {
        seq: u64,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<Value>,
    },
    Response {
        seq: u64,
        request_seq: u64,
        success: bool,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<Value>,
    },
    Event {
        seq: u64,
        event: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<Value>,
    },
}

/// Encode a [`DapWireMessage`] as `Content-Length: <N>\r\n\r\n<UTF-8 JSON>`.
pub fn encode_dap_frame(msg: &DapWireMessage, max_frame_bytes: usize) -> Result<Vec<u8>, DapError> {
    let body = serde_json::to_vec(msg)
        .map_err(|error| DapError::Framing(format!("failed serializing DAP message: {error}")))?;
    if body.len() > max_frame_bytes {
        return Err(DapError::FrameTooLarge {
            content_length: body.len() as u64,
            max_frame_bytes,
        });
    }
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Write and flush a single `Content-Length`-framed [`DapWireMessage`].
pub async fn write_dap_frame<W>(
    writer: &mut W,
    msg: &DapWireMessage,
    max_frame_bytes: usize,
) -> Result<(), DapError>
where
    W: AsyncWrite + Unpin,
{
    let frame = encode_dap_frame(msg, max_frame_bytes)?;
    write_encoded_frame(writer, &frame).await
}

/// Write and flush a frame from [`encode_dap_frame`].
pub(crate) async fn write_encoded_frame<W>(writer: &mut W, frame: &[u8]) -> Result<(), DapError>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(frame)
        .await
        .map_err(|error| DapError::Io(format!("failed writing DAP frame: {error}")))?;
    writer
        .flush()
        .await
        .map_err(|error| DapError::Io(format!("failed flushing DAP frame: {error}")))?;
    Ok(())
}

/// Read a single `Content-Length`-framed [`DapWireMessage`], validating `max_header_bytes`
/// and `max_frame_bytes` **before** allocating the body buffer.
pub async fn read_dap_frame<R>(
    reader: &mut R,
    max_header_bytes: usize,
    max_frame_bytes: usize,
) -> Result<Option<DapWireMessage>, DapError>
where
    R: AsyncBufRead + Unpin,
{
    let Some(header_bytes) = read_header_block(reader, max_header_bytes).await? else {
        return Ok(None);
    };

    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|error| DapError::Framing(format!("non-UTF-8 DAP header block: {error}")))?;
    let content_length = parse_content_length(header_str)?;

    // Enforce frame cap BEFORE allocating any payload buffer!
    if content_length > max_frame_bytes as u64 {
        return Err(DapError::FrameTooLarge {
            content_length,
            max_frame_bytes,
        });
    }
    let body_len = usize::try_from(content_length).map_err(|_| DapError::FrameTooLarge {
        content_length,
        max_frame_bytes,
    })?;

    let mut body = vec![0u8; body_len];
    reader.read_exact(&mut body).await.map_err(|error| {
        DapError::TransportClosed(format!(
            "EOF or I/O error while reading {body_len}-byte DAP body: {error}"
        ))
    })?;

    let msg: DapWireMessage = serde_json::from_slice(&body)
        .map_err(|error| DapError::Framing(format!("invalid DAP JSON message: {error}")))?;
    Ok(Some(msg))
}

async fn read_header_block<R>(
    reader: &mut R,
    max_header_bytes: usize,
) -> Result<Option<Vec<u8>>, DapError>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|error| DapError::Io(format!("failed reading DAP stdout: {error}")))?;

        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(DapError::TransportClosed(
                "unexpected EOF inside incomplete DAP frame header".to_owned(),
            ));
        }

        for (idx, &byte) in available.iter().enumerate() {
            if buf.len() >= max_header_bytes {
                reader.consume(idx + 1);
                return Err(DapError::HeaderTooLarge { max_header_bytes });
            }
            buf.push(byte);
            if buf.ends_with(b"\r\n\r\n") {
                reader.consume(idx + 1);
                buf.truncate(buf.len() - 4);
                return Ok(Some(buf));
            }
        }

        let consumed = available.len();
        reader.consume(consumed);
    }
}

/// Parse `Content-Length` from a `\r\n`-delimited DAP header block.
pub fn parse_content_length(header_block: &str) -> Result<u64, DapError> {
    let mut found: Option<u64> = None;
    for raw_line in header_block.split("\r\n") {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(DapError::Framing(format!(
                "malformed DAP header line `{line}`"
            )));
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            if found.is_some() {
                return Err(DapError::Framing(
                    "duplicate Content-Length header in DAP frame".to_owned(),
                ));
            }
            let digits = val.trim();
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(DapError::Framing(format!(
                    "invalid Content-Length value `{digits}`"
                )));
            }
            let parsed = digits.parse::<u64>().unwrap_or(u64::MAX);
            found = Some(parsed);
        }
    }
    found.ok_or_else(|| DapError::Framing("missing Content-Length header in DAP frame".to_owned()))
}
