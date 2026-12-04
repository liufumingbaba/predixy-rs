use std::fmt;

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::ProxyError;

/// Default maximum nesting depth for RESP aggregate frames (`*`, `~`, `%`, `>`, `|`).
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Default maximum bulk payload size (512 MiB, matching Redis proto-max-bulk-len).
pub const DEFAULT_MAX_BULK_LEN: usize = 512 * 1024 * 1024;

/// Default maximum number of elements in a single aggregate container.
pub const DEFAULT_MAX_ARRAY_LEN: usize = 1_048_576;

/// Default maximum line length for inline commands and single-line headers (64 KiB).
pub const DEFAULT_MAX_INLINE_LEN: usize = 64 * 1024;

/// RESP protocol version negotiated with a client or backend connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RespVersion {
    /// Classic Redis Serialization Protocol v2.
    #[default]
    Resp2,
    /// Redis 6/7 Serialization Protocol v3.
    Resp3,
}

impl RespVersion {
    /// Convert a numeric protocol version (such as from `HELLO 2` / `HELLO 3`).
    pub fn from_proto_num(ver: i64) -> Result<Self, ProxyError> {
        match ver {
            2 => Ok(Self::Resp2),
            3 => Ok(Self::Resp3),
            other => Err(ProxyError::Protocol(format!(
                "NOPROTO unsupported protocol version: {}",
                other
            ))),
        }
    }

    /// Return the numeric protocol version (`2` or `3`).
    pub const fn as_u8(&self) -> u8 {
        match self {
            Self::Resp2 => 2,
            Self::Resp3 => 3,
        }
    }
}

impl fmt::Display for RespVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resp2 => f.write_str("RESP2"),
            Self::Resp3 => f.write_str("RESP3"),
        }
    }
}

/// Zero-copy representation of a RESP2, RESP3, or inline command value.
#[derive(Debug, Clone, PartialEq)]
pub enum RespValue {
    /// `+...` Simple String (RESP2/RESP3).
    SimpleString(Bytes),
    /// `-...` Simple Error (RESP2/RESP3).
    SimpleError(Bytes),
    /// `:...` Signed 64-bit integer (RESP2/RESP3).
    Integer(i64),
    /// `$<len>\r\n...` Bulk String (RESP2/RESP3).
    BulkString(Bytes),
    /// `$-1\r\n` (RESP2) or `_\r\n` (RESP3) Null value.
    Null,
    /// `*-1\r\n` Null Array (RESP2 legacy null array).
    NullArray,
    /// `*<n>\r\n...` Array of values (RESP2/RESP3).
    Array(Vec<RespValue>),
    /// Inline whitespace-delimited client command (e.g., `PING\r\n`, `AUTH pwd\r\n`).
    Inline(Vec<Bytes>),
    /// `#t\r\n` or `#f\r\n` Boolean (RESP3).
    Boolean(bool),
    /// `,<float>\r\n` IEEE-754 double including `inf`, `-inf`, `nan` (RESP3).
    Double(f64),
    /// `(<digits>\r\n` Arbitrary-precision integer string (RESP3).
    BigNumber(Bytes),
    /// `!<len>\r\n...` Bulk/Blob Error (RESP3).
    BlobError(Bytes),
    /// `=<len>\r\n<fmt>:<data>\r\n` Verbatim String with 3-byte encoding tag (RESP3).
    VerbatimString {
        format: [u8; 3],
        data: Bytes,
    },
    /// `~<n>\r\n...` Unordered Set of values (RESP3).
    Set(Vec<RespValue>),
    /// `%<n>\r\n...` Key-Value Map preserving wire order (RESP3).
    Map(Vec<(RespValue, RespValue)>),
    /// `><n>\r\n<kind>...` Out-of-band Push message (RESP3).
    Push {
        kind: Bytes,
        items: Vec<RespValue>,
    },
    /// `|<n>\r\n<attrs...><value>` Attribute-annotated RESP3 value.
    Attributed {
        value: Box<RespValue>,
        attrs: Vec<(RespValue, RespValue)>,
    },
}

impl RespValue {
    /// Construct `+OK\r\n`.
    pub fn ok() -> Self {
        Self::SimpleString(Bytes::from_static(b"OK"))
    }

    /// Construct `+PONG\r\n`.
    pub fn pong() -> Self {
        Self::SimpleString(Bytes::from_static(b"PONG"))
    }

    /// Construct a Simple Error (`-...`).
    pub fn error(msg: impl AsRef<[u8]>) -> Self {
        Self::SimpleError(Bytes::copy_from_slice(msg.as_ref()))
    }

    /// Construct a Simple String (`+...`).
    pub fn simple(s: impl AsRef<[u8]>) -> Self {
        Self::SimpleString(Bytes::copy_from_slice(s.as_ref()))
    }

    /// Construct a Bulk String (`$...`).
    pub fn bulk(s: impl AsRef<[u8]>) -> Self {
        Self::BulkString(Bytes::copy_from_slice(s.as_ref()))
    }

    /// Construct an Array (`*...`).
    pub fn array(items: Vec<RespValue>) -> Self {
        Self::Array(items)
    }

    /// Construct a Redis command array from raw argument byte slices.
    pub fn command(args: &[&[u8]]) -> Self {
        Self::Array(
            args.iter()
                .map(|arg| Self::BulkString(Bytes::copy_from_slice(arg)))
                .collect(),
        )
    }

    /// Return the underlying byte slice for string/error/bignumber variants.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::BulkString(b)
            | Self::SimpleString(b)
            | Self::SimpleError(b)
            | Self::BlobError(b)
            | Self::BigNumber(b) => Some(b.as_ref()),
            Self::VerbatimString { data, .. } => Some(data.as_ref()),
            Self::Attributed { value, .. } => value.as_bytes(),
            _ => None,
        }
    }

    /// Return UTF-8 string slice if this value holds valid UTF-8 bytes.
    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes()
            .and_then(|b| std::str::from_utf8(b).ok())
    }

    /// Return the integer value if this is `RespValue::Integer`.
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(n) => Some(*n),
            Self::Attributed { value, .. } => value.as_integer(),
            _ => None,
        }
    }

    /// Return `true` if this value is a RESP3 Push frame.
    pub fn is_push(&self) -> bool {
        match self {
            Self::Push { .. } => true,
            Self::Attributed { value, .. } => value.is_push(),
            _ => false,
        }
    }

    /// Return `true` if this value is an Error (`SimpleError` or `BlobError`).
    pub fn is_error(&self) -> bool {
        match self {
            Self::SimpleError(_) | Self::BlobError(_) => true,
            Self::Attributed { value, .. } => value.is_error(),
            _ => false,
        }
    }

    /// Return `true` if this value represents Null (`Null` or `NullArray`).
    pub fn is_null(&self) -> bool {
        match self {
            Self::Null | Self::NullArray => true,
            Self::Attributed { value, .. } => value.is_null(),
            _ => false,
        }
    }

    /// Strip any `Attributed` wrapper and return the inner value.
    pub fn into_inner(self) -> Self {
        match self {
            Self::Attributed { value, .. } => value.into_inner(),
            other => other,
        }
    }

    /// Extract command arguments uniformly from either a RESP Array (`*...`) or Inline command.
    pub fn extract_command_args(&self) -> Result<Vec<Bytes>, ProxyError> {
        match self {
            Self::Inline(args) => {
                if args.is_empty() {
                    return Err(ProxyError::Protocol("empty inline command".to_string()));
                }
                Ok(args.clone())
            }
            Self::Array(items) => {
                if items.is_empty() {
                    return Err(ProxyError::Protocol("empty command array".to_string()));
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Self::BulkString(b) | Self::SimpleString(b) => out.push(b.clone()),
                        Self::VerbatimString { data, .. } => out.push(data.clone()),
                        _ => {
                            return Err(ProxyError::Protocol(
                                "command array elements must be bulk strings".to_string(),
                            ));
                        }
                    }
                }
                Ok(out)
            }
            Self::Attributed { value, .. } => value.extract_command_args(),
            _ => Err(ProxyError::Protocol(
                "expected command array or inline command".to_string(),
            )),
        }
    }

    /// Encode this value into `dst` using the target `RespVersion`.
    pub fn encode(&self, version: RespVersion, dst: &mut BytesMut) {
        encode_value(self, version, dst);
    }
}

/// Internal parse outcome distinguishing incomplete frames from protocol violations.
#[derive(Debug)]
enum ParseOutcome {
    Incomplete,
    Error(String),
}

/// Result of inspecting a single frame in pass 1 before consuming from `BytesMut`.
#[derive(Debug, Clone, Copy)]
enum FrameKind {
    Resp { start: usize, end: usize },
    Inline { start: usize, end: usize },
}

/// Zero-copy, security-hardened RESP2 / RESP3 + inline command codec.
///
/// Decoding strictly validates headers, CRLF terminators, maximum nesting depth,
/// maximum bulk payload size, and maximum aggregate element count *before* consuming
/// any bytes from the input buffer. Partial frames always return `Ok(None)` without
/// advancing or mutating `src`.
#[derive(Debug, Clone)]
pub struct RespCodec {
    max_depth: usize,
    max_bulk_len: usize,
    max_array_len: usize,
    max_inline_len: usize,
}

impl Default for RespCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl RespCodec {
    /// Create a codec with safe Redis-compatible default limits.
    pub fn new() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_bulk_len: DEFAULT_MAX_BULK_LEN,
            max_array_len: DEFAULT_MAX_ARRAY_LEN,
            max_inline_len: DEFAULT_MAX_INLINE_LEN,
        }
    }

    /// Create a codec with explicit security limits.
    pub fn with_limits(max_depth: usize, max_bulk_len: usize, max_array_len: usize) -> Self {
        Self {
            max_depth,
            max_bulk_len,
            max_array_len,
            max_inline_len: DEFAULT_MAX_INLINE_LEN,
        }
    }

    /// Override the maximum allowed inline command / header line length.
    pub fn with_max_inline_len(mut self, max_inline_len: usize) -> Self {
        self.max_inline_len = max_inline_len;
        self
    }

    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    pub const fn max_bulk_len(&self) -> usize {
        self.max_bulk_len
    }

    pub const fn max_array_len(&self) -> usize {
        self.max_array_len
    }

    pub const fn max_inline_len(&self) -> usize {
        self.max_inline_len
    }

    /// Decode one RESP2, RESP3, or inline command frame from `src`.
    ///
    /// Returns:
    /// - `Ok(Some(val))` when a full frame was decoded (`src` advances past the frame).
    /// - `Ok(None)` when `src` contains an incomplete frame (`src` is NOT modified unless
    ///   leading blank inline CRLF/LF lines are skipped before an incomplete/empty tail).
    /// - `Err(ProxyError::Protocol(..))` on malformed syntax or limit violation (`src` is untouched).
    pub fn decode(&self, src: &mut BytesMut) -> Result<Option<RespValue>, ProxyError> {
        self.decode_inner(src, true)
    }

    /// Strictly decode one RESP2 or RESP3 frame from `src` (rejecting inline commands).
    ///
    /// Suitable for parsing backend Redis server responses where inline commands are invalid.
    pub fn decode_resp(&self, src: &mut BytesMut) -> Result<Option<RespValue>, ProxyError> {
        self.decode_inner(src, false)
    }

    /// Encode `val` into `dst` according to `version` (downgrading RESP3 types when `Resp2`).
    pub fn encode(&self, val: &RespValue, version: RespVersion, dst: &mut BytesMut) {
        encode_value(val, version, dst);
    }

    fn decode_inner(
        &self,
        src: &mut BytesMut,
        allow_inline: bool,
    ) -> Result<Option<RespValue>, ProxyError> {
        if src.is_empty() {
            return Ok(None);
        }

        let outcome = if allow_inline {
            self.inspect_top_level(src)
        } else {
            let mut pos = 0;
            self.validate_resp(src, &mut pos, 0)
                .map(|()| FrameKind::Resp { start: 0, end: pos })
        };

        match outcome {
            Ok(FrameKind::Resp { start, end }) => {
                let frame = src.split_to(end).freeze();
                let resp_frame = if start == 0 { frame } else { frame.slice(start..end) };
                let mut pos = 0;
                let val = Self::materialize_resp(&resp_frame, &mut pos)?;
                Ok(Some(val))
            }
            Ok(FrameKind::Inline { start, end }) => {
                // Only advance `src` after verifying we have a complete inline command line.
                let frame = src.split_to(end).freeze();
                let line_frame = frame.slice(start..end);
                let args = parse_inline_args(&line_frame)?;
                Ok(Some(RespValue::Inline(args)))
            }
            Err(ParseOutcome::Incomplete) => Ok(None),
            Err(ParseOutcome::Error(msg)) => Err(ProxyError::Protocol(msg)),
        }
    }

    fn inspect_top_level(&self, buf: &[u8]) -> Result<FrameKind, ParseOutcome> {
        let mut pos = 0;
        loop {
            if pos >= buf.len() {
                return Err(ParseOutcome::Incomplete);
            }
            let b = buf[pos];
            if is_resp_prefix(b) {
                let start = pos;
                self.validate_resp(buf, &mut pos, 0)?;
                return Ok(FrameKind::Resp { start, end: pos });
            }

            // Inline command candidate: scan up to '\n'.
            let mut scan = pos;
            let mut line_end = None;
            while scan < buf.len() {
                if scan - pos >= self.max_inline_len {
                    return Err(ParseOutcome::Error(format!(
                        "inline command exceeds max length ({})",
                        self.max_inline_len
                    )));
                }
                if buf[scan] == b'\0' {
                    return Err(ParseOutcome::Error(
                        "unexpected NUL byte in inline command".to_string(),
                    ));
                }
                if buf[scan] == b'\n' {
                    line_end = Some(scan + 1);
                    break;
                }
                scan += 1;
            }

            let Some(end) = line_end else {
                return Err(ParseOutcome::Incomplete);
            };

            // Check if this complete line has any non-whitespace tokens (also catches unbalanced quotes).
            let line = &buf[pos..end];
            if is_blank_inline_line(line) {
                // Only advance past blank line inside inspection; if another complete command
                // doesn't follow yet, return Incomplete without touching `src`.
                pos = end;
                continue;
            }

            // Validate inline tokenization before mutating `src` so malformed inline never consumes.
            validate_inline_line(line)?;
            return Ok(FrameKind::Inline { start: pos, end });
        }
    }

    fn validate_resp(&self, buf: &[u8], pos: &mut usize, depth: usize) -> Result<(), ParseOutcome> {
        if *pos >= buf.len() {
            return Err(ParseOutcome::Incomplete);
        }
        let prefix = buf[*pos];
        *pos += 1;

        match prefix {
            b'+' | b'-' => {
                let _line = read_crlf_line(buf, pos, self.max_inline_len.max(self.max_bulk_len))?;
                Ok(())
            }
            b':' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let _ = parse_resp_i64(line, true)?;
                Ok(())
            }
            b'_' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                if !line.is_empty() {
                    return Err(ParseOutcome::Error(
                        "RESP3 null frame must be empty before CRLF".to_string(),
                    ));
                }
                Ok(())
            }
            b'#' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                if line != b"t" && line != b"f" {
                    return Err(ParseOutcome::Error(
                        "RESP3 boolean must be '#t' or '#f'".to_string(),
                    ));
                }
                Ok(())
            }
            b',' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let _ = parse_resp_double(line)?;
                Ok(())
            }
            b'(' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                validate_bignum(line)?;
                Ok(())
            }
            b'$' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let len = parse_resp_length_or_null(line, true)?;
                if let Some(n) = len {
                    self.validate_bulk_body(buf, pos, n)?;
                }
                Ok(())
            }
            b'!' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let n = parse_resp_length_or_null(line, false)?
                    .ok_or_else(|| ParseOutcome::Error("blob error cannot be null".to_string()))?;
                self.validate_bulk_body(buf, pos, n)?;
                Ok(())
            }
            b'=' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let n = parse_resp_length_or_null(line, false)?.ok_or_else(|| {
                    ParseOutcome::Error("verbatim string cannot be null".to_string())
                })?;
                if n < 4 {
                    return Err(ParseOutcome::Error(
                        "verbatim string length must be >= 4".to_string(),
                    ));
                }
                let start = *pos;
                self.validate_bulk_body(buf, pos, n)?;
                if buf[start + 3] != b':' {
                    return Err(ParseOutcome::Error(
                        "verbatim string missing ':' after 3-byte format".to_string(),
                    ));
                }
                Ok(())
            }
            b'*' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let count = parse_resp_length_or_null(line, true)?;
                if let Some(n) = count {
                    self.validate_aggregate(buf, pos, depth, n, false)?;
                }
                Ok(())
            }
            b'~' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let n = parse_resp_length_or_null(line, false)?
                    .ok_or_else(|| ParseOutcome::Error("RESP3 set cannot be null".to_string()))?;
                self.validate_aggregate(buf, pos, depth, n, false)?;
                Ok(())
            }
            b'%' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let n = parse_resp_length_or_null(line, false)?
                    .ok_or_else(|| ParseOutcome::Error("RESP3 map cannot be null".to_string()))?;
                let elem_count = n.checked_mul(2).ok_or_else(|| {
                    ParseOutcome::Error("RESP3 map element count overflow".to_string())
                })?;
                self.validate_aggregate(buf, pos, depth, elem_count, false)?;
                Ok(())
            }
            b'>' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let n = parse_resp_length_or_null(line, false)?
                    .ok_or_else(|| ParseOutcome::Error("RESP3 push cannot be null".to_string()))?;
                if n == 0 {
                    return Err(ParseOutcome::Error(
                        "RESP3 push must have at least a kind element".to_string(),
                    ));
                }
                if n > self.max_array_len {
                    return Err(ParseOutcome::Error(format!(
                        "RESP aggregate count {} exceeds max {}",
                        n, self.max_array_len
                    )));
                }
                if depth >= self.max_depth {
                    return Err(ParseOutcome::Error(format!(
                        "RESP nesting depth exceeds max {}",
                        self.max_depth
                    )));
                }
                // First element of Push must be a string kind (`$` or `+` or `=`).
                if *pos >= buf.len() {
                    return Err(ParseOutcome::Incomplete);
                }
                match buf[*pos] {
                    b'$' | b'+' | b'=' => {}
                    other => {
                        return Err(ParseOutcome::Error(format!(
                            "RESP3 push kind must be string, got prefix 0x{:02x}",
                            other
                        )));
                    }
                }
                for _ in 0..n {
                    self.validate_resp(buf, pos, depth + 1)?;
                }
                Ok(())
            }
            b'|' => {
                let line = read_crlf_line(buf, pos, self.max_inline_len)?;
                let n = parse_resp_length_or_null(line, false)?.ok_or_else(|| {
                    ParseOutcome::Error("RESP3 attribute cannot be null".to_string())
                })?;
                let pair_elems = n.checked_mul(2).ok_or_else(|| {
                    ParseOutcome::Error("RESP3 attribute element count overflow".to_string())
                })?;
                // Attributes attach to one trailing value.
                self.validate_aggregate(buf, pos, depth, pair_elems, true)?;
                Ok(())
            }
            other => Err(ParseOutcome::Error(format!(
                "invalid RESP prefix byte: 0x{:02x}",
                other
            ))),
        }
    }

    fn validate_bulk_body(
        &self,
        buf: &[u8],
        pos: &mut usize,
        len: usize,
    ) -> Result<(), ParseOutcome> {
        if len > self.max_bulk_len {
            return Err(ParseOutcome::Error(format!(
                "bulk string length {} exceeds max {}",
                len, self.max_bulk_len
            )));
        }
        let body_end = pos
            .checked_add(len)
            .ok_or_else(|| ParseOutcome::Error("bulk length overflow".to_string()))?;
        if buf.len() <= body_end {
            return Err(ParseOutcome::Incomplete);
        }
        if buf[body_end] != b'\r' {
            return Err(ParseOutcome::Error(
                "bulk payload missing '\\r' before terminator".to_string(),
            ));
        }
        if buf.len() <= body_end + 1 {
            return Err(ParseOutcome::Incomplete);
        }
        if buf[body_end + 1] != b'\n' {
            return Err(ParseOutcome::Error(
                "bulk payload missing '\\n' after '\\r'".to_string(),
            ));
        }
        *pos = body_end + 2;
        Ok(())
    }

    fn validate_aggregate(
        &self,
        buf: &[u8],
        pos: &mut usize,
        depth: usize,
        elem_count: usize,
        plus_one_trailing: bool,
    ) -> Result<(), ParseOutcome> {
        if elem_count > self.max_array_len {
            return Err(ParseOutcome::Error(format!(
                "RESP aggregate element count {} exceeds max {}",
                elem_count, self.max_array_len
            )));
        }
        if depth >= self.max_depth {
            return Err(ParseOutcome::Error(format!(
                "RESP nesting depth exceeds max {}",
                self.max_depth
            )));
        }
        let total = if plus_one_trailing {
            elem_count.checked_add(1).ok_or_else(|| {
                ParseOutcome::Error("RESP aggregate element count overflow".to_string())
            })?
        } else {
            elem_count
        };
        for _ in 0..total {
            self.validate_resp(buf, pos, depth + 1)?;
        }
        Ok(())
    }

    fn materialize_resp(frame: &Bytes, pos: &mut usize) -> Result<RespValue, ProxyError> {
        if *pos >= frame.len() {
            return Err(ProxyError::Protocol("unexpected end of RESP frame".to_string()));
        }
        let prefix = frame[*pos];
        *pos += 1;

        match prefix {
            b'+' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                Ok(RespValue::SimpleString(frame.slice(s..e)))
            }
            b'-' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                Ok(RespValue::SimpleError(frame.slice(s..e)))
            }
            b':' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let val = parse_resp_i64(&frame[s..e], true).map_err(outcome_to_err)?;
                Ok(RespValue::Integer(val))
            }
            b'_' => {
                let _ = read_crlf_span(frame, pos)?;
                Ok(RespValue::Null)
            }
            b'#' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                Ok(RespValue::Boolean(&frame[s..e] == b"t"))
            }
            b',' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let val = parse_resp_double(&frame[s..e]).map_err(outcome_to_err)?;
                Ok(RespValue::Double(val))
            }
            b'(' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                Ok(RespValue::BigNumber(frame.slice(s..e)))
            }
            b'$' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let len = parse_resp_length_or_null(&frame[s..e], true).map_err(outcome_to_err)?;
                match len {
                    None => Ok(RespValue::Null),
                    Some(n) => {
                        let start = *pos;
                        let end = start + n;
                        *pos = end + 2;
                        Ok(RespValue::BulkString(frame.slice(start..end)))
                    }
                }
            }
            b'!' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let n = parse_resp_length_or_null(&frame[s..e], false)
                    .map_err(outcome_to_err)?
                    .ok_or_else(|| ProxyError::Protocol("null blob error".to_string()))?;
                let start = *pos;
                let end = start + n;
                *pos = end + 2;
                Ok(RespValue::BlobError(frame.slice(start..end)))
            }
            b'=' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let n = parse_resp_length_or_null(&frame[s..e], false)
                    .map_err(outcome_to_err)?
                    .ok_or_else(|| ProxyError::Protocol("null verbatim string".to_string()))?;
                let start = *pos;
                let end = start + n;
                *pos = end + 2;
                let format = [frame[start], frame[start + 1], frame[start + 2]];
                let data = frame.slice((start + 4)..end);
                Ok(RespValue::VerbatimString { format, data })
            }
            b'*' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let count = parse_resp_length_or_null(&frame[s..e], true).map_err(outcome_to_err)?;
                match count {
                    None => Ok(RespValue::NullArray),
                    Some(n) => {
                        let mut items = Vec::with_capacity(n.min(1024));
                        for _ in 0..n {
                            items.push(Self::materialize_resp(frame, pos)?);
                        }
                        Ok(RespValue::Array(items))
                    }
                }
            }
            b'~' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let n = parse_resp_length_or_null(&frame[s..e], false)
                    .map_err(outcome_to_err)?
                    .ok_or_else(|| ProxyError::Protocol("null set".to_string()))?;
                let mut items = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    items.push(Self::materialize_resp(frame, pos)?);
                }
                Ok(RespValue::Set(items))
            }
            b'%' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let n = parse_resp_length_or_null(&frame[s..e], false)
                    .map_err(outcome_to_err)?
                    .ok_or_else(|| ProxyError::Protocol("null map".to_string()))?;
                let mut pairs = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let k = Self::materialize_resp(frame, pos)?;
                    let v = Self::materialize_resp(frame, pos)?;
                    pairs.push((k, v));
                }
                Ok(RespValue::Map(pairs))
            }
            b'>' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let n = parse_resp_length_or_null(&frame[s..e], false)
                    .map_err(outcome_to_err)?
                    .ok_or_else(|| ProxyError::Protocol("null push".to_string()))?;
                let first = Self::materialize_resp(frame, pos)?;
                let kind = match first {
                    RespValue::BulkString(b) | RespValue::SimpleString(b) => b,
                    RespValue::VerbatimString { data, .. } => data,
                    _ => {
                        return Err(ProxyError::Protocol(
                            "RESP3 push kind must be string".to_string(),
                        ));
                    }
                };
                let mut items = Vec::with_capacity(n.saturating_sub(1).min(1024));
                for _ in 1..n {
                    items.push(Self::materialize_resp(frame, pos)?);
                }
                Ok(RespValue::Push { kind, items })
            }
            b'|' => {
                let (s, e) = read_crlf_span(frame, pos)?;
                let n = parse_resp_length_or_null(&frame[s..e], false)
                    .map_err(outcome_to_err)?
                    .ok_or_else(|| ProxyError::Protocol("null attribute".to_string()))?;
                let mut attrs = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    let k = Self::materialize_resp(frame, pos)?;
                    let v = Self::materialize_resp(frame, pos)?;
                    attrs.push((k, v));
                }
                let value = Box::new(Self::materialize_resp(frame, pos)?);
                Ok(RespValue::Attributed { value, attrs })
            }
            other => Err(ProxyError::Protocol(format!(
                "invalid RESP prefix byte: 0x{:02x}",
                other
            ))),
        }
    }
}

#[inline]
const fn is_resp_prefix(b: u8) -> bool {
    matches!(
        b,
        b'+' | b'-'
            | b':'
            | b'$'
            | b'*'
            | b'_'
            | b'#'
            | b','
            | b'('
            | b'!'
            | b'='
            | b'~'
            | b'%'
            | b'>'
            | b'|'
    )
}

fn outcome_to_err(o: ParseOutcome) -> ProxyError {
    match o {
        ParseOutcome::Incomplete => ProxyError::Protocol("incomplete frame".to_string()),
        ParseOutcome::Error(msg) => ProxyError::Protocol(msg),
    }
}

/// Read up to `\r\n` strictly. Rejects bare `\r` followed by non-`\n` and bare `\n`.
fn read_crlf_line<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    max_len: usize,
) -> Result<&'a [u8], ParseOutcome> {
    let start = *pos;
    let mut i = start;
    while i < buf.len() {
        if i - start > max_len {
            return Err(ParseOutcome::Error(format!(
                "RESP header line exceeds max length ({})",
                max_len
            )));
        }
        match buf[i] {
            b'\r' => {
                if i + 1 >= buf.len() {
                    return Err(ParseOutcome::Incomplete);
                }
                if buf[i + 1] != b'\n' {
                    return Err(ParseOutcome::Error(
                        "expected '\\n' after '\\r' in RESP line".to_string(),
                    ));
                }
                *pos = i + 2;
                return Ok(&buf[start..i]);
            }
            b'\n' => {
                return Err(ParseOutcome::Error(
                    "unexpected bare '\\n' without '\\r' in RESP line".to_string(),
                ));
            }
            _ => i += 1,
        }
    }
    Err(ParseOutcome::Incomplete)
}

/// Locate `(start, end)` of an already-validated `\r\n`-terminated line.
fn read_crlf_span(frame: &[u8], pos: &mut usize) -> Result<(usize, usize), ProxyError> {
    let start = *pos;
    let mut i = start;
    while i + 1 < frame.len() {
        if frame[i] == b'\r' && frame[i + 1] == b'\n' {
            *pos = i + 2;
            return Ok((start, i));
        }
        i += 1;
    }
    Err(ProxyError::Protocol("missing CRLF in frame".to_string()))
}

/// Parse an integer header (`:` values may carry leading `-` or `+`; rejects empty, mid-sign, or overflow).
fn parse_resp_i64(slice: &[u8], allow_plus: bool) -> Result<i64, ParseOutcome> {
    if slice.is_empty() {
        return Err(ParseOutcome::Error("empty integer header".to_string()));
    }
    let (negative, digits) = match slice[0] {
        b'-' => (true, &slice[1..]),
        b'+' if allow_plus => (false, &slice[1..]),
        b'+' => {
            return Err(ParseOutcome::Error(
                "unexpected '+' in integer header".to_string(),
            ));
        }
        _ => (false, slice),
    };
    if digits.is_empty() {
        return Err(ParseOutcome::Error(
            "integer header missing digits".to_string(),
        ));
    }

    let mut acc: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return Err(ParseOutcome::Error(format!(
                "invalid character 0x{:02x} in integer header",
                b
            )));
        }
        let d = (b - b'0') as i64;
        acc = if negative {
            acc.checked_mul(10)
                .and_then(|v| v.checked_sub(d))
                .ok_or_else(|| ParseOutcome::Error("i64 underflow in RESP integer".to_string()))?
        } else {
            acc.checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .ok_or_else(|| ParseOutcome::Error("i64 overflow in RESP integer".to_string()))?
        };
    }
    Ok(acc)
}

/// Parse a length prefix (`$`, `*`, `!`, `=`, `~`, `%`, `>`, `|`).
/// Rejects empty, `+` prefix, mid-number signs, overflow, and negative values other than `-1` when `allow_minus_one` is true.
fn parse_resp_length_or_null(
    slice: &[u8],
    allow_minus_one: bool,
) -> Result<Option<usize>, ParseOutcome> {
    if slice.is_empty() {
        return Err(ParseOutcome::Error("empty length header".to_string()));
    }
    if slice[0] == b'-' {
        if allow_minus_one && slice == b"-1" {
            return Ok(None);
        }
        return Err(ParseOutcome::Error(
            "invalid negative length in RESP header".to_string(),
        ));
    }
    let val = parse_resp_i64(slice, false)?;
    if val < 0 {
        return Err(ParseOutcome::Error(
            "negative length in RESP header".to_string(),
        ));
    }
    usize::try_from(val)
        .map(Some)
        .map_err(|_| ParseOutcome::Error("length exceeds platform usize".to_string()))
}

fn parse_resp_double(slice: &[u8]) -> Result<f64, ParseOutcome> {
    if slice.is_empty() {
        return Err(ParseOutcome::Error("empty RESP3 double".to_string()));
    }
    let s = std::str::from_utf8(slice)
        .map_err(|_| ParseOutcome::Error("non-UTF8 RESP3 double".to_string()))?;
    if s.eq_ignore_ascii_case("inf") || s.eq_ignore_ascii_case("+inf") {
        return Ok(f64::INFINITY);
    }
    if s.eq_ignore_ascii_case("-inf") {
        return Ok(f64::NEG_INFINITY);
    }
    if s.eq_ignore_ascii_case("nan") {
        return Ok(f64::NAN);
    }
    if s.eq_ignore_ascii_case("infinity")
        || s.eq_ignore_ascii_case("+infinity")
        || s.eq_ignore_ascii_case("-infinity")
    {
        return Err(ParseOutcome::Error(
            "invalid RESP3 double literal (expected 'inf' or '-inf')".to_string(),
        ));
    }
    let val = s
        .parse::<f64>()
        .map_err(|_| ParseOutcome::Error(format!("invalid RESP3 double: {}", s)))?;
    if !val.is_finite() {
        return Err(ParseOutcome::Error(format!(
            "RESP3 double out of finite range: {}",
            s
        )));
    }
    Ok(val)
}

fn validate_bignum(slice: &[u8]) -> Result<(), ParseOutcome> {
    if slice.is_empty() {
        return Err(ParseOutcome::Error("empty RESP3 big number".to_string()));
    }
    let digits = if slice[0] == b'-' || slice[0] == b'+' {
        &slice[1..]
    } else {
        slice
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(ParseOutcome::Error(
            "invalid RESP3 big number digits".to_string(),
        ));
    }
    Ok(())
}

fn is_inline_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_blank_inline_line(line: &[u8]) -> bool {
    line.iter().all(|&b| is_inline_ws(b))
}

fn validate_inline_line(line: &[u8]) -> Result<(), ParseOutcome> {
    parse_inline_impl(line, None).map_err(|e| match e {
        ProxyError::Protocol(msg) => ParseOutcome::Error(msg),
        other => ParseOutcome::Error(other.to_string()),
    })?;
    Ok(())
}

fn parse_inline_args(frame: &Bytes) -> Result<Vec<Bytes>, ProxyError> {
    let mut out = Vec::new();
    parse_inline_impl(frame.as_ref(), Some((frame, &mut out)))?;
    Ok(out)
}

fn parse_inline_impl(
    line: &[u8],
    mut sink: Option<(&Bytes, &mut Vec<Bytes>)>,
) -> Result<(), ProxyError> {
    let len = line.len();
    let mut i = 0;

    while i < len {
        while i < len && is_inline_ws(line[i]) {
            i += 1;
        }
        if i >= len {
            break;
        }

        let start = i;
        let quote = match line[i] {
            b'"' | b'\'' => {
                let q = line[i];
                i += 1;
                Some(q)
            }
            _ => None,
        };

        if let Some(q) = quote {
            let mut decoded = Vec::new();
            let mut closed = false;
            while i < len {
                let c = line[i];
                if q == b'"' && c == b'\\' {
                    if i + 1 >= len {
                        return Err(ProxyError::Protocol(
                            "unbalanced escape in inline command".to_string(),
                        ));
                    }
                    let esc = line[i + 1];
                    if esc == b'x' && i + 3 < len {
                        if let (Some(hi), Some(lo)) = (hex_val(line[i + 2]), hex_val(line[i + 3])) {
                            decoded.push((hi << 4) | lo);
                            i += 4;
                            continue;
                        }
                    }
                    let mapped = match esc {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'b' => 0x08,
                        b'a' => 0x07,
                        other => other,
                    };
                    decoded.push(mapped);
                    i += 2;
                } else if q == b'\'' && c == b'\\' && i + 1 < len && (line[i + 1] == b'\'' || line[i + 1] == b'\\') {
                    decoded.push(line[i + 1]);
                    i += 2;
                } else if c == q {
                    i += 1;
                    closed = true;
                    break;
                } else if c == b'\n' || c == b'\r' {
                    return Err(ProxyError::Protocol(
                        "unbalanced quotes in inline command".to_string(),
                    ));
                } else {
                    decoded.push(c);
                    i += 1;
                }
            }
            if !closed {
                return Err(ProxyError::Protocol(
                    "unbalanced quotes in inline command".to_string(),
                ));
            }
            if i < len && !is_inline_ws(line[i]) {
                return Err(ProxyError::Protocol(
                    "unexpected trailing character after closing quote in inline command"
                        .to_string(),
                ));
            }
            if let Some((_, out)) = sink.as_mut() {
                out.push(Bytes::from(decoded));
            }
        } else {
            while i < len && !is_inline_ws(line[i]) {
                if line[i] == b'"' || line[i] == b'\'' {
                    return Err(ProxyError::Protocol(
                        "unexpected quote in unquoted inline token".to_string(),
                    ));
                }
                i += 1;
            }
            if let Some((frame, out)) = sink.as_mut() {
                out.push(frame.slice(start..i));
            }
        }
    }

    Ok(())
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encode any `RespValue` into `dst` according to `version`.
pub fn encode_value(val: &RespValue, version: RespVersion, dst: &mut BytesMut) {
    match val {
        RespValue::SimpleString(b) => {
            dst.put_u8(b'+');
            dst.extend_from_slice(b);
            dst.extend_from_slice(b"\r\n");
        }
        RespValue::SimpleError(b) => {
            dst.put_u8(b'-');
            dst.extend_from_slice(b);
            dst.extend_from_slice(b"\r\n");
        }
        RespValue::Integer(n) => {
            dst.put_u8(b':');
            push_i64(*n, dst);
            dst.extend_from_slice(b"\r\n");
        }
        RespValue::BulkString(b) => {
            encode_bulk_bytes(b, dst);
        }
        RespValue::Null => match version {
            RespVersion::Resp2 => dst.extend_from_slice(b"$-1\r\n"),
            RespVersion::Resp3 => dst.extend_from_slice(b"_\r\n"),
        },
        RespValue::NullArray => {
            dst.extend_from_slice(b"*-1\r\n");
        }
        RespValue::Array(items) => {
            dst.put_u8(b'*');
            push_usize(items.len(), dst);
            dst.extend_from_slice(b"\r\n");
            for item in items {
                encode_value(item, version, dst);
            }
        }
        RespValue::Inline(args) => {
            dst.put_u8(b'*');
            push_usize(args.len(), dst);
            dst.extend_from_slice(b"\r\n");
            for arg in args {
                encode_bulk_bytes(arg, dst);
            }
        }
        RespValue::Boolean(b) => match version {
            RespVersion::Resp2 => {
                dst.extend_from_slice(if *b { b":1\r\n" } else { b":0\r\n" });
            }
            RespVersion::Resp3 => {
                dst.extend_from_slice(if *b { b"#t\r\n" } else { b"#f\r\n" });
            }
        },
        RespValue::Double(d) => {
            let formatted = format_double(*d);
            match version {
                RespVersion::Resp2 => {
                    encode_bulk_bytes(formatted.as_bytes(), dst);
                }
                RespVersion::Resp3 => {
                    dst.put_u8(b',');
                    dst.extend_from_slice(formatted.as_bytes());
                    dst.extend_from_slice(b"\r\n");
                }
            }
        }
        RespValue::BigNumber(b) => match version {
            RespVersion::Resp2 => encode_bulk_bytes(b, dst),
            RespVersion::Resp3 => {
                dst.put_u8(b'(');
                dst.extend_from_slice(b);
                dst.extend_from_slice(b"\r\n");
            }
        },
        RespValue::BlobError(b) => match version {
            RespVersion::Resp2 => {
                let first_line = match b.iter().position(|&c| c == b'\r' || c == b'\n') {
                    Some(idx) => &b[..idx],
                    None => b.as_ref(),
                };
                dst.put_u8(b'-');
                dst.extend_from_slice(first_line);
                dst.extend_from_slice(b"\r\n");
            }
            RespVersion::Resp3 => {
                dst.put_u8(b'!');
                push_usize(b.len(), dst);
                dst.extend_from_slice(b"\r\n");
                dst.extend_from_slice(b);
                dst.extend_from_slice(b"\r\n");
            }
        },
        RespValue::VerbatimString { format, data } => match version {
            RespVersion::Resp2 => encode_bulk_bytes(data, dst),
            RespVersion::Resp3 => {
                dst.put_u8(b'=');
                push_usize(4 + data.len(), dst);
                dst.extend_from_slice(b"\r\n");
                dst.extend_from_slice(format);
                dst.put_u8(b':');
                dst.extend_from_slice(data);
                dst.extend_from_slice(b"\r\n");
            }
        },
        RespValue::Set(items) => {
            dst.put_u8(match version {
                RespVersion::Resp2 => b'*',
                RespVersion::Resp3 => b'~',
            });
            push_usize(items.len(), dst);
            dst.extend_from_slice(b"\r\n");
            for item in items {
                encode_value(item, version, dst);
            }
        }
        RespValue::Map(pairs) => match version {
            RespVersion::Resp2 => {
                dst.put_u8(b'*');
                push_usize(pairs.len() * 2, dst);
                dst.extend_from_slice(b"\r\n");
                for (k, v) in pairs {
                    encode_value(k, version, dst);
                    encode_value(v, version, dst);
                }
            }
            RespVersion::Resp3 => {
                dst.put_u8(b'%');
                push_usize(pairs.len(), dst);
                dst.extend_from_slice(b"\r\n");
                for (k, v) in pairs {
                    encode_value(k, version, dst);
                    encode_value(v, version, dst);
                }
            }
        },
        RespValue::Push { kind, items } => {
            dst.put_u8(match version {
                RespVersion::Resp2 => b'*',
                RespVersion::Resp3 => b'>',
            });
            push_usize(1 + items.len(), dst);
            dst.extend_from_slice(b"\r\n");
            encode_bulk_bytes(kind, dst);
            for item in items {
                encode_value(item, version, dst);
            }
        }
        RespValue::Attributed { value, attrs } => match version {
            RespVersion::Resp2 => {
                encode_value(value, RespVersion::Resp2, dst);
            }
            RespVersion::Resp3 => {
                dst.put_u8(b'|');
                push_usize(attrs.len(), dst);
                dst.extend_from_slice(b"\r\n");
                for (k, v) in attrs {
                    encode_value(k, version, dst);
                    encode_value(v, version, dst);
                }
                encode_value(value, version, dst);
            }
        },
    }
}

#[inline]
fn encode_bulk_bytes(data: &[u8], dst: &mut BytesMut) {
    dst.put_u8(b'$');
    push_usize(data.len(), dst);
    dst.extend_from_slice(b"\r\n");
    dst.extend_from_slice(data);
    dst.extend_from_slice(b"\r\n");
}

#[inline]
fn push_i64(n: i64, dst: &mut BytesMut) {
    let mut buf = itoa::Buffer::new();
    dst.extend_from_slice(buf.format(n).as_bytes());
}

#[inline]
fn push_usize(n: usize, dst: &mut BytesMut) {
    let mut buf = itoa::Buffer::new();
    dst.extend_from_slice(buf.format(n).as_bytes());
}

fn format_double(d: f64) -> String {
    if d.is_nan() {
        "nan".to_string()
    } else if d == f64::INFINITY {
        "inf".to_string()
    } else if d == f64::NEG_INFINITY {
        "-inf".to_string()
    } else {
        d.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resp2_decode_and_encode_roundtrip() {
        let codec = RespCodec::new();
        let cases = vec![
            RespValue::ok(),
            RespValue::pong(),
            RespValue::error("ERR syntax error"),
            RespValue::Integer(0),
            RespValue::Integer(-1),
            RespValue::Integer(i64::MAX),
            RespValue::Integer(i64::MIN),
            RespValue::bulk(""),
            RespValue::bulk("hello\r\nworld\0binary"),
            RespValue::Null,
            RespValue::NullArray,
            RespValue::array(vec![]),
            RespValue::command(&[b"SET", b"key", b"value"]),
            RespValue::array(vec![
                RespValue::bulk("nested"),
                RespValue::array(vec![RespValue::Integer(42), RespValue::Null]),
            ]),
        ];

        for orig in cases {
            let mut buf = BytesMut::new();
            codec.encode(&orig, RespVersion::Resp2, &mut buf);
            let decoded = codec.decode(&mut buf).unwrap().unwrap();
            assert_eq!(decoded, orig);
            assert!(buf.is_empty());
        }
    }

    #[test]
    fn test_resp3_all_types_decode_and_encode() {
        let codec = RespCodec::new();

        let cases = vec![
            RespValue::Null,
            RespValue::Boolean(true),
            RespValue::Boolean(false),
            RespValue::Double(12.345),
            RespValue::Double(f64::INFINITY),
            RespValue::Double(f64::NEG_INFINITY),
            RespValue::BigNumber(Bytes::from_static(b"3492890328409238509324850943850943825024385")),
            RespValue::BlobError(Bytes::from_static(b"SYNTAX invalid syntax\nsecond line")),
            RespValue::VerbatimString {
                format: *b"txt",
                data: Bytes::from_static(b"Some string"),
            },
            RespValue::Set(vec![
                RespValue::bulk("apple"),
                RespValue::Integer(2),
                RespValue::Boolean(true),
            ]),
            RespValue::Map(vec![
                (RespValue::simple("first"), RespValue::Integer(1)),
                (RespValue::bulk("second"), RespValue::Double(2.5)),
            ]),
            RespValue::Push {
                kind: Bytes::from_static(b"message"),
                items: vec![RespValue::bulk("news"), RespValue::bulk("breaking")],
            },
            RespValue::Attributed {
                attrs: vec![(
                    RespValue::simple("key-popularity"),
                    RespValue::Map(vec![(RespValue::bulk("a"), RespValue::Double(0.5))]),
                )],
                value: Box::new(RespValue::array(vec![
                    RespValue::Integer(100),
                    RespValue::Integer(200),
                ])),
            },
        ];

        for orig in cases {
            let mut buf = BytesMut::new();
            codec.encode(&orig, RespVersion::Resp3, &mut buf);
            let decoded = codec.decode(&mut buf).unwrap().unwrap();
            assert_eq!(decoded, orig);
            assert!(buf.is_empty());
        }

        // NaN tested separately because NaN != NaN
        let nan_val = RespValue::Double(f64::NAN);
        let mut buf = BytesMut::new();
        codec.encode(&nan_val, RespVersion::Resp3, &mut buf);
        assert_eq!(&buf[..], b",nan\r\n");
        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        assert!(matches!(decoded, RespValue::Double(d) if d.is_nan()));
    }

    #[test]
    fn test_resp3_to_resp2_downgrade() {
        let codec = RespCodec::new();

        let check = |val: RespValue, expected: &[u8]| {
            let mut dst = BytesMut::new();
            codec.encode(&val, RespVersion::Resp2, &mut dst);
            assert_eq!(&dst[..], expected);
        };

        check(RespValue::Null, b"$-1\r\n");
        check(RespValue::NullArray, b"*-1\r\n");
        check(RespValue::Boolean(true), b":1\r\n");
        check(RespValue::Boolean(false), b":0\r\n");
        check(RespValue::Double(1.5), b"$3\r\n1.5\r\n");
        check(RespValue::Double(f64::INFINITY), b"$3\r\ninf\r\n");
        check(
            RespValue::BigNumber(Bytes::from_static(b"12345678901234567890")),
            b"$20\r\n12345678901234567890\r\n",
        );
        check(
            RespValue::VerbatimString {
                format: *b"mkd",
                data: Bytes::from_static(b"# Hi"),
            },
            b"$4\r\n# Hi\r\n",
        );
        check(
            RespValue::BlobError(Bytes::from_static(b"ERR boom\r\nstack trace")),
            b"-ERR boom\r\n",
        );
        check(
            RespValue::Set(vec![RespValue::Integer(1), RespValue::Integer(2)]),
            b"*2\r\n:1\r\n:2\r\n",
        );
        check(
            RespValue::Map(vec![
                (RespValue::bulk("k1"), RespValue::Integer(10)),
                (RespValue::bulk("k2"), RespValue::Integer(20)),
            ]),
            b"*4\r\n$2\r\nk1\r\n:10\r\n$2\r\nk2\r\n:20\r\n",
        );
        check(
            RespValue::Push {
                kind: Bytes::from_static(b"pubsub"),
                items: vec![RespValue::bulk("ch"), RespValue::bulk("msg")],
            },
            b"*3\r\n$6\r\npubsub\r\n$2\r\nch\r\n$3\r\nmsg\r\n",
        );
        check(
            RespValue::Attributed {
                attrs: vec![(RespValue::simple("ttl"), RespValue::Integer(10))],
                value: Box::new(RespValue::ok()),
            },
            b"+OK\r\n",
        );
    }

    #[test]
    fn test_partial_frames_never_consume_buffer() {
        let codec = RespCodec::new();
        let full = b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$5\r\nhello\r\n";

        for split in 0..full.len() {
            let mut buf = BytesMut::from(&full[..split]);
            let len_before = buf.len();
            let res = codec.decode(&mut buf).unwrap();
            assert!(res.is_none(), "split={} should be incomplete", split);
            assert_eq!(buf.len(), len_before, "incomplete decode modified buf at split={}", split);
            assert_eq!(&buf[..], &full[..split]);
        }

        let mut buf = BytesMut::from(&full[..]);
        let val = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(
            val.extract_command_args().unwrap(),
            vec![
                Bytes::from_static(b"SET"),
                Bytes::from_static(b"foo"),
                Bytes::from_static(b"hello"),
            ]
        );
        assert!(buf.is_empty());

        // Also test partial RESP3 attributed and inline frames
        for partial in [
            &b"|1\r\n+a\r\n:1\r\n"[..], // missing inner value
            &b"PING"[..],
            &b"AUTH secret\r"[..],
            &b"$5\r\nhello\r"[..],
        ] {
            let mut pbuf = BytesMut::from(partial);
            let orig_len = pbuf.len();
            assert!(codec.decode(&mut pbuf).unwrap().is_none());
            assert_eq!(pbuf.len(), orig_len);
        }
    }

    #[test]
    fn test_sticky_frames() {
        let codec = RespCodec::new();
        let mut buf = BytesMut::from(&b"+OK\r\n:42\r\nPING\r\n*1\r\n$4\r\nINFO\r\n"[..]);

        assert_eq!(codec.decode(&mut buf).unwrap(), Some(RespValue::ok()));
        assert_eq!(codec.decode(&mut buf).unwrap(), Some(RespValue::Integer(42)));
        let inline_cmd = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(
            inline_cmd.extract_command_args().unwrap(),
            vec![Bytes::from_static(b"PING")]
        );
        let arr_cmd = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(
            arr_cmd.extract_command_args().unwrap(),
            vec![Bytes::from_static(b"INFO")]
        );
        assert!(buf.is_empty());
        assert_eq!(codec.decode(&mut buf).unwrap(), None);
    }

    #[test]
    fn test_inline_commands() {
        let codec = RespCodec::new();

        let mut b1 = BytesMut::from(&b"PING\r\n"[..]);
        let v1 = codec.decode(&mut b1).unwrap().unwrap();
        assert_eq!(v1, RespValue::Inline(vec![Bytes::from_static(b"PING")]));
        assert_eq!(v1.extract_command_args().unwrap(), vec![Bytes::from_static(b"PING")]);

        let mut b2 = BytesMut::from(&b"AUTH mypass\r\n"[..]);
        let v2 = codec.decode(&mut b2).unwrap().unwrap();
        assert_eq!(
            v2.extract_command_args().unwrap(),
            vec![Bytes::from_static(b"AUTH"), Bytes::from_static(b"mypass")]
        );

        let mut b3 = BytesMut::from(&b"  INFO  server  \n"[..]);
        let v3 = codec.decode(&mut b3).unwrap().unwrap();
        assert_eq!(
            v3.extract_command_args().unwrap(),
            vec![Bytes::from_static(b"INFO"), Bytes::from_static(b"server")]
        );

        let mut b4 = BytesMut::from(&b"SET \"my key\" 'val\\n'\r\n"[..]);
        let v4 = codec.decode(&mut b4).unwrap().unwrap();
        assert_eq!(
            v4.extract_command_args().unwrap(),
            vec![
                Bytes::from_static(b"SET"),
                Bytes::from_static(b"my key"),
                Bytes::from_static(b"val\\n"),
            ]
        );

        // Unbalanced quotes must error
        let mut bad = BytesMut::from(&b"SET \"unclosed\r\n"[..]);
        assert!(codec.decode(&mut bad).is_err());

        // Strict RESP decoder must reject inline
        let mut strict = BytesMut::from(&b"PING\r\n"[..]);
        assert!(codec.decode_resp(&mut strict).is_err());
    }

    #[test]
    fn test_malformed_numbers_and_security_limits() {
        let codec = RespCodec::with_limits(4, 16, 8);

        let invalid_inputs: &[&[u8]] = &[
            b":\r\n",                         // empty integer
            b":-\r\n",                        // minus only
            b":+\r\n",                        // plus only
            b":1-2\r\n",                      // sign in middle
            b":1+2\r\n",                      // plus in middle
            b":--1\r\n",                      // double sign
            b":9223372036854775808\r\n",      // i64::MAX + 1 overflow
            b":-9223372036854775809\r\n",     // i64::MIN - 1 underflow
            b"$-2\r\n",                       // invalid negative bulk len
            b"*-2\r\n",                       // invalid negative array len
            b"$-0\r\n",                       // invalid -0 bulk len
            b"$+3\r\nabc\r\n",                // '+' in bulk length
            b"!-1\r\n",                       // null blob error
            b"~-1\r\n",                       // null set
            b"%-1\r\n",                       // null map
            b">0\r\n",                        // empty push
            b">1\r\n:123\r\n",                // non-string push kind
            b"=3\r\ntxt\r\n",                 // verbatim len < 4
            b"=5\r\ntxt!a\r\n",               // verbatim missing ':'
            b"_foo\r\n",                      // non-empty RESP3 null
            b"#yes\r\n",                      // invalid boolean
            b",\r\n",                         // empty double
            b",1.2.3\r\n",                    // invalid double
            b"(\r\n",                         // empty bignum
            b"(12a3\r\n",                     // invalid bignum
            b"$3\r\nabcXY",                   // bad bulk CRLF terminator
            b"+OK\n",                         // bare LF in RESP header
            b"$17\r\n",                       // > max_bulk_len (16)
            b"*9\r\n",                        // > max_array_len (8)
            b"%5\r\n",                        // 5 pairs = 10 > max_array_len (8)
            b"*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n", // depth > max_depth (4)
        ];

        for raw in invalid_inputs {
            let mut buf = BytesMut::from(*raw);
            let res = codec.decode(&mut buf);
            assert!(
                matches!(res, Err(ProxyError::Protocol(_))),
                "expected protocol error for {:?}, got {:?}",
                String::from_utf8_lossy(raw),
                res
            );
            // Error should leave buffer untouched
            assert_eq!(&buf[..], *raw);
        }
    }

    #[test]
    fn test_helper_methods() {
        assert!(RespValue::error("ERR x").is_error());
        assert!(RespValue::BlobError(Bytes::from_static(b"ERR x")).is_error());
        assert!(!RespValue::ok().is_error());

        let push = RespValue::Push {
            kind: Bytes::from_static(b"invalidate"),
            items: vec![RespValue::Null],
        };
        assert!(push.is_push());
        assert!(!RespValue::ok().is_push());

        let attr = RespValue::Attributed {
            attrs: vec![(RespValue::simple("k"), RespValue::Integer(1))],
            value: Box::new(RespValue::bulk("hello")),
        };
        assert_eq!(attr.as_str(), Some("hello"));
        assert_eq!(attr.as_bytes(), Some(&b"hello"[..]));
    }
}
