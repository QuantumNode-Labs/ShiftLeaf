//! @title Canonical Big-Endian Length-Prefixed Binary Framing
//! @author QuantumNode-Labs
//! @notice Provides injective, delimiter-free binary encoding and zero-overread decoding for tokens, leaf preimages, and `SignedTreeHead` signatures.
//! @dev Rejects oversized length headers prior to heap allocation and enforces `ensure_exhausted()` against trailing garbage bytes.
//! @custom:security Uses checked `usize` arithmetic (`checked_add`, `u16::try_from`, `u32::try_from`) to prevent integer wraparound on 32-bit WebAssembly targets.

use crate::error::ShiftLeafError;

/// @notice Writes big-endian primitives and length-prefixed slices into a byte buffer.
/// @dev Guarantees injective serialization: two distinct field tuples never collide.
pub struct FrameWriter {
    buf: Vec<u8>,
}

impl FrameWriter {
    /// @notice Allocates a new `FrameWriter` with a pre-sized byte capacity.
    /// @param capacity Initial vector capacity hint in bytes.
    /// @return Initialized `FrameWriter`.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// @notice Appends a single raw `u8` byte.
    /// @param val Byte value to append.
    pub fn write_u8(&mut self, val: u8) {
        self.buf.push(val);
    }

    /// @notice Appends a big-endian `u16`.
    /// @param val Unsigned 16-bit integer.
    pub fn write_u16(&mut self, val: u16) {
        self.buf.extend_from_slice(&val.to_be_bytes());
    }

    /// @notice Appends a big-endian `u32`.
    /// @param val Unsigned 32-bit integer.
    pub fn write_u32(&mut self, val: u32) {
        self.buf.extend_from_slice(&val.to_be_bytes());
    }

    /// @notice Appends a big-endian `u64`.
    /// @param val Unsigned 64-bit integer.
    pub fn write_u64(&mut self, val: u64) {
        self.buf.extend_from_slice(&val.to_be_bytes());
    }

    /// @notice Appends raw fixed-size bytes without a length prefix.
    /// @param raw Exact byte slice to write.
    pub fn write_fixed(&mut self, raw: &[u8]) {
        self.buf.extend_from_slice(raw);
    }

    /// @notice Appends a `u16`-length-prefixed byte slice (`<= 65,535` bytes).
    /// @param data Byte slice to frame.
    /// @return `Ok(())` or `ShiftLeafError::CapacityExceeded` if `data.len() > u16::MAX`.
    pub fn write_lp_u16(&mut self, data: &[u8]) -> Result<(), ShiftLeafError> {
        let len = u16::try_from(data.len())
            .map_err(|_| ShiftLeafError::CapacityExceeded("field exceeds u16::MAX bytes"))?;
        self.write_u16(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// @notice Appends a `u32`-length-prefixed tagged field (`tag || u32_be(len) || data`) for canonical signing preimages.
    /// @param tag Short ASCII field identifier (must not contain `:` to keep visual transcripts unambiguous).
    /// @param data Field value bytes.
    /// @return `Ok(())` or `ShiftLeafError::CapacityExceeded` if `data.len() > u32::MAX`.
    pub fn write_canonical_field(&mut self, tag: &str, data: &[u8]) -> Result<(), ShiftLeafError> {
        let tag_len = u16::try_from(tag.len())
            .map_err(|_| ShiftLeafError::CapacityExceeded("canonical tag exceeds u16::MAX"))?;
        let val_len = u32::try_from(data.len())
            .map_err(|_| ShiftLeafError::CapacityExceeded("canonical field exceeds u32::MAX"))?;
        self.write_u16(tag_len);
        self.buf.extend_from_slice(tag.as_bytes());
        self.write_u32(val_len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// @notice Consumes the writer and returns the serialized byte vector.
    /// @return Owned `Vec<u8>`.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// @notice Bounds-checked zero-copy cursor over an untrusted binary slice.
/// @dev Enforces explicit maximum field lengths before copying or allocating UTF-8 strings.
pub struct FrameReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> FrameReader<'a> {
    /// @notice Wraps an untrusted byte slice for sequential bounds-checked decoding.
    /// @param input Raw wire bytes.
    /// @return Initialized `FrameReader`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// @notice Returns the number of unread bytes remaining in the slice.
    /// @return Remaining byte count.
    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// @notice Reads an exact `len`-byte subslice using checked offset arithmetic.
    /// @param len Number of bytes required.
    /// @return Subslice `&'a [u8]` or `ShiftLeafError::MalformedWireToken` on truncation.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ShiftLeafError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ShiftLeafError::MalformedWireToken("cursor offset overflow"))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or(ShiftLeafError::MalformedWireToken("unexpected end of wire frame"))?;
        self.pos = end;
        Ok(slice)
    }

    /// @notice Reads a single `u8` byte.
    /// @return Decoded `u8`.
    pub fn read_u8(&mut self) -> Result<u8, ShiftLeafError> {
        let b = self.read_exact(1)?;
        b.first()
            .copied()
            .ok_or(ShiftLeafError::MalformedWireToken("missing u8"))
    }

    /// @notice Reads a big-endian `u16`.
    /// @return Decoded `u16`.
    pub fn read_u16(&mut self) -> Result<u16, ShiftLeafError> {
        let b = self.read_exact(2)?;
        let arr: [u8; 2] = b
            .try_into()
            .map_err(|_| ShiftLeafError::MalformedWireToken("u16 slice mismatch"))?;
        Ok(u16::from_be_bytes(arr))
    }

    /// @notice Reads a big-endian `u64`.
    /// @return Decoded `u64`.
    pub fn read_u64(&mut self) -> Result<u64, ShiftLeafError> {
        let b = self.read_exact(8)?;
        let arr: [u8; 8] = b
            .try_into()
            .map_err(|_| ShiftLeafError::MalformedWireToken("u64 slice mismatch"))?;
        Ok(u64::from_be_bytes(arr))
    }

    /// @notice Reads a `u16`-length-prefixed byte slice capped at `max_len` bytes.
    /// @param max_len Hard upper bound checked BEFORE reading payload bytes.
    /// @return Borrowed payload slice `&'a [u8]`.
    pub fn read_lp_u16(&mut self, max_len: usize) -> Result<&'a [u8], ShiftLeafError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(ShiftLeafError::CapacityExceeded(
                "wire field length exceeds maximum allowed cap",
            ));
        }
        self.read_exact(len)
    }

    /// @notice Reads a `u16`-length-prefixed UTF-8 string without ASCII control characters (`< 0x20` or `0x7F`).
    /// @param max_len Maximum allowed UTF-8 byte length.
    /// @return Validated `String`.
    pub fn read_clean_utf8(&mut self, max_len: usize) -> Result<String, ShiftLeafError> {
        let raw = self.read_lp_u16(max_len)?;
        let s = core::str::from_utf8(raw)
            .map_err(|_| ShiftLeafError::MalformedWireToken("invalid utf-8 in wire field"))?;
        if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ShiftLeafError::MalformedWireToken(
                "control character forbidden in string claim",
            ));
        }
        Ok(s.to_owned())
    }

    /// @notice Verifies that zero trailing unparsed bytes remain in the frame.
    /// @return `Ok(())` if cursor reached exact end of slice, else `MalformedWireToken`.
    pub fn ensure_exhausted(&self) -> Result<(), ShiftLeafError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(ShiftLeafError::MalformedWireToken(
                "trailing unauthenticated bytes after wire frame",
            ))
        }
    }
}

/// @notice Encodes a byte slice as lowercase hexadecimal.
/// @param bytes Input bytes.
/// @return Lowercase hex `String` of length `2 * bytes.len()`.
pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(LUT[usize::from(b >> 4)]);
        out.push(LUT[usize::from(b & 0x0f)]);
    }
    out
}

/// @notice Decodes a hexadecimal string into raw bytes, rejecting odd lengths or non-hex ASCII.
/// @param s Hexadecimal input string.
/// @return Decoded `Vec<u8>` or `ShiftLeafError::MalformedWireToken`.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, ShiftLeafError> {
    let trimmed = s.trim();
    if (trimmed.len() & 1) != 0 {
        return Err(ShiftLeafError::MalformedWireToken("odd hex string length"));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let raw = trimmed.as_bytes();
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi = decode_nibble(*raw.get(idx).ok_or(ShiftLeafError::MalformedWireToken("hex bounds"))?)
            .ok_or(ShiftLeafError::MalformedWireToken("invalid hex digit"))?;
        let lo = decode_nibble(
            *raw.get(idx.saturating_add(1))
                .ok_or(ShiftLeafError::MalformedWireToken("hex bounds"))?,
        )
        .ok_or(ShiftLeafError::MalformedWireToken("invalid hex digit"))?;
        out.push((hi << 4) | lo);
        idx = idx.saturating_add(2);
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// @notice Decodes a strictly canonical lowercase hexadecimal string of exact `expected_bytes` decoded length (`2 * expected_bytes` ASCII chars, zero whitespace, zero uppercase).
/// @param s Candidate lowercase hexadecimal string.
/// @param expected_bytes Required decoded byte length.
/// @return Decoded `Vec<u8>` or `ShiftLeafError::MalformedWireToken`.
/// @custom:security Eliminates JSON representation malleability (`"0a"` vs `"0A"` vs `" 0a "`) in signed structures.
pub fn hex_decode_canonical_lower(
    s: &str,
    expected_bytes: usize,
) -> Result<Vec<u8>, ShiftLeafError> {
    let expected_chars = expected_bytes
        .checked_mul(2)
        .ok_or(ShiftLeafError::CapacityExceeded("hex length overflow"))?;
    let raw = s.as_bytes();
    if raw.len() != expected_chars {
        return Err(ShiftLeafError::MalformedWireToken(
            "non-canonical hex length or surrounding whitespace",
        ));
    }
    let mut out = Vec::with_capacity(expected_bytes);
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi = decode_lower_nibble(
            *raw.get(idx)
                .ok_or(ShiftLeafError::MalformedWireToken("hex bounds"))?,
        )
        .ok_or(ShiftLeafError::MalformedWireToken(
            "non-lowercase or invalid hex digit",
        ))?;
        let lo = decode_lower_nibble(
            *raw.get(idx.saturating_add(1))
                .ok_or(ShiftLeafError::MalformedWireToken("hex bounds"))?,
        )
        .ok_or(ShiftLeafError::MalformedWireToken(
            "non-lowercase or invalid hex digit",
        ))?;
        out.push((hi << 4) | lo);
        idx = idx.saturating_add(2);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies primitive and length-prefixed framing roundtrips cleanly and rejects trailing bytes.
    #[test]
    fn frame_writer_and_reader_roundtrip_and_trailing_byte_rejection() {
        let mut w = FrameWriter::with_capacity(64);
        w.write_u8(0x01);
        w.write_u16(0x1234);
        w.write_u64(0x0102_0304_0506_0708);
        w.write_lp_u16(b"alice").expect("lp");
        let mut wire = w.into_bytes();

        let mut r = FrameReader::new(&wire);
        assert_eq!(r.read_u8().expect("u8"), 0x01);
        assert_eq!(r.read_u16().expect("u16"), 0x1234);
        assert_eq!(r.read_u64().expect("u64"), 0x0102_0304_0506_0708);
        assert_eq!(r.read_clean_utf8(32).expect("utf8"), "alice");
        r.ensure_exhausted().expect("exhausted");

        wire.push(0x00);
        let mut r_extra = FrameReader::new(&wire);
        let _ = r_extra.read_u8();
        let _ = r_extra.read_u16();
        let _ = r_extra.read_u64();
        let _ = r_extra.read_clean_utf8(32);
        assert_eq!(
            r_extra.ensure_exhausted(),
            Err(ShiftLeafError::MalformedWireToken(
                "trailing unauthenticated bytes after wire frame"
            ))
        );
    }

    /// @notice Verifies `FrameReader` rejects control characters, truncation, and cap violations prior to allocation.
    #[test]
    fn frame_reader_rejects_control_chars_and_oversized_fields() {
        let mut w = FrameWriter::with_capacity(16);
        w.write_lp_u16(b"bad\0claim").expect("write");
        let bytes = w.into_bytes();

        let mut r1 = FrameReader::new(&bytes);
        assert!(matches!(
            r1.read_clean_utf8(32),
            Err(ShiftLeafError::MalformedWireToken(_))
        ));

        let mut r2 = FrameReader::new(&bytes);
        assert!(matches!(
            r2.read_lp_u16(4),
            Err(ShiftLeafError::CapacityExceeded(_))
        ));

        let mut r3 = FrameReader::new(&bytes[..3]);
        assert!(matches!(
            r3.read_lp_u16(32),
            Err(ShiftLeafError::MalformedWireToken(_))
        ));
    }

    /// @notice Verifies canonical tagged fields prevent delimiter collisions when field contents embed colons or newlines.
    #[test]
    fn canonical_field_encoding_is_collision_free() {
        let mut w1 = FrameWriter::with_capacity(32);
        w1.write_canonical_field("sub", b"admin\nrole:root").expect("f1");
        w1.write_canonical_field("role", b"viewer").expect("f2");

        let mut w2 = FrameWriter::with_capacity(32);
        w2.write_canonical_field("sub", b"admin").expect("f1");
        w2.write_canonical_field("role", b"root\nrole:viewer").expect("f2");

        assert_ne!(w1.into_bytes(), w2.into_bytes());
    }

    /// @notice Verifies hex encoding, flexible hex decoding, and strict canonical lowercase hex enforcement.
    #[test]
    fn hex_codec_roundtrips_and_rejects_invalid_or_non_canonical_inputs() {
        let sample = [0x00, 0x5a, 0xff, 0x10];
        let h = hex_encode(&sample);
        assert_eq!(h, "005aff10");
        assert_eq!(hex_decode("005AFF10").expect("upper"), sample);
        assert!(hex_decode("005").is_err());
        assert!(hex_decode("00zz").is_err());

        assert_eq!(
            hex_decode_canonical_lower("005aff10", 4).expect("canonical"),
            sample
        );
        assert!(hex_decode_canonical_lower("005AFF10", 4).is_err());
        assert!(hex_decode_canonical_lower(" 005aff10 ", 4).is_err());
        assert!(hex_decode_canonical_lower("005aff10", 5).is_err());
    }
}

