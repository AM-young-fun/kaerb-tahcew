//! Minimal protobuf primitives.
//!
//! WeChat's "mm protobuf" is ordinary protobuf without a schema: every message
//! is a bag of numbered fields. Encoding is therefore just tag+value, and
//! decoding must keep unknown fields so they can be re-emitted untouched.

use crate::MAX_MESSAGE_BYTES;
use anyhow::{bail, ensure, Result};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Value {
    Varint(u64),
    Fixed64([u8; 8]),
    Bytes(Vec<u8>),
    Fixed32([u8; 4]),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Field {
    pub number: u32,
    pub value: Value,
}

pub fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let b = (value & 0x7f) as u8;
        value >>= 7;
        out.push(b | if value > 0 { 0x80 } else { 0 });
        if value == 0 {
            return out;
        }
    }
}

pub fn read_varint(input: &[u8], offset: &mut usize) -> Result<u64> {
    let mut out = 0u64;
    for i in 0..10 {
        let b = *input
            .get(*offset)
            .ok_or_else(|| anyhow::anyhow!("truncated varint"))?;
        *offset += 1;
        ensure!(i != 9 || b <= 1, "varint overflow");
        out |= u64::from(b & 0x7f) << (i * 7);
        if b & 0x80 == 0 {
            return Ok(out);
        }
    }
    bail!("unterminated varint")
}

fn tag(number: u32, wire: u64) -> Vec<u8> {
    assert!(number > 0 && number < (1 << 29));
    varint(u64::from(number) * 8 + wire)
}

/// A varint field (`uint32`, `uint64`, `int32`, `bool`, `enum`).
pub fn uint(number: u32, value: u64) -> Vec<u8> {
    [tag(number, 0), varint(value)].concat()
}

/// A signed 32-bit field, written as the matching unsigned width.
pub fn int32(number: u32, value: i32) -> Vec<u8> {
    uint(number, value as i64 as u64)
}

/// A length-delimited field: bytes, string, or an embedded message.
pub fn bytes(number: u32, value: &[u8]) -> Vec<u8> {
    [tag(number, 2), varint(value.len() as u64), value.to_vec()].concat()
}

/// Concatenate already-encoded fields into one message.
pub fn message(parts: &[Vec<u8>]) -> Result<Vec<u8>> {
    let size = parts.iter().try_fold(0usize, |n, p| {
        n.checked_add(p.len())
            .ok_or_else(|| anyhow::anyhow!("message length overflow"))
    })?;
    ensure!(size <= MAX_MESSAGE_BYTES, "message too large");
    Ok(parts.concat())
}

/// WeChat's `SKBuffer` shape: `{1: length, 2: raw}`.
pub fn buffer(value: &[u8]) -> Vec<u8> {
    [uint(1, value.len() as u64), bytes(2, value)].concat()
}

/// Undo [`buffer`], rejecting a length that disagrees with the payload.
pub fn unbuffer(input: &[u8]) -> Result<Vec<u8>> {
    let f = decode(input)?;
    let raw = optional_data(&f, 2)?.unwrap_or_default();
    ensure!(scalar(&f, 1)? == raw.len() as u64, "buffer length mismatch");
    Ok(raw.to_vec())
}

pub fn decode(input: &[u8]) -> Result<Vec<Field>> {
    ensure!(input.len() <= MAX_MESSAGE_BYTES, "message too large");
    let mut offset = 0usize;
    let mut out = Vec::new();
    while offset < input.len() {
        ensure!(out.len() < 65536, "too many fields");
        let key = read_varint(input, &mut offset)?;
        let number = (key >> 3) as u32;
        ensure!(
            number > 0 && number < (1 << 29),
            "invalid field tag {number}"
        );
        let value = match key & 7 {
            0 => Value::Varint(read_varint(input, &mut offset)?),
            wire @ (1 | 2 | 5) => {
                let n = match wire {
                    1 => 8,
                    5 => 4,
                    _ => usize::try_from(read_varint(input, &mut offset)?)?,
                };
                ensure!(
                    n <= MAX_MESSAGE_BYTES && n <= input.len() - offset,
                    "truncated field {number}"
                );
                let raw = &input[offset..offset + n];
                offset += n;
                match wire {
                    1 => Value::Fixed64(raw.try_into()?),
                    5 => Value::Fixed32(raw.try_into()?),
                    _ => Value::Bytes(raw.to_vec()),
                }
            }
            other => bail!("unsupported wire type {other}"),
        };
        out.push(Field { number, value });
    }
    Ok(out)
}

/// The single occurrence of `number`, if present.
pub fn optional(fields: &[Field], number: u32) -> Result<Option<&Value>> {
    let mut found = fields.iter().filter(|f| f.number == number);
    let first = found.next();
    ensure!(found.next().is_none(), "ambiguous field {number}");
    Ok(first.map(|f| &f.value))
}

pub fn scalar(fields: &[Field], number: u32) -> Result<u64> {
    match optional(fields, number)? {
        Some(Value::Varint(v)) => Ok(*v),
        Some(_) => bail!("field {number} is not a varint"),
        None => bail!("missing scalar field {number}"),
    }
}

pub fn optional_scalar(fields: &[Field], number: u32) -> Result<Option<u64>> {
    match optional(fields, number)? {
        Some(Value::Varint(v)) => Ok(Some(*v)),
        Some(_) => bail!("field {number} is not a varint"),
        None => Ok(None),
    }
}

pub fn data(fields: &[Field], number: u32) -> Result<&[u8]> {
    match optional(fields, number)? {
        Some(Value::Bytes(v)) => Ok(v),
        Some(_) => bail!("field {number} is not length-delimited"),
        None => bail!("missing bytes field {number}"),
    }
}

pub fn optional_data(fields: &[Field], number: u32) -> Result<Option<&[u8]>> {
    match optional(fields, number)? {
        Some(Value::Bytes(v)) => Ok(Some(v)),
        Some(_) => bail!("field {number} is not length-delimited"),
        None => Ok(None),
    }
}

/// Read `{1: BaseResponse}` — every WeChat CGI reply starts with one.
/// The `Ret` of a reply, given a message whose field 1 is the `BaseResponse`.
///
/// Two shapes are in use. The spec, and the mock, put `Ret` straight into field
/// 1; the live service wraps it one level deeper as `{1: BaseResponse{1: Ret}}`.
/// Accepting either turned up three separate decoders that only handled one of
/// them - a send that had already gone out, a LAN token, a sync page - so every
/// caller goes through here now instead of assuming.
pub fn base_code(fields: &[Field]) -> Result<i32> {
    match optional(fields, 1)? {
        Some(Value::Bytes(raw)) => {
            let base = decode(raw)?;
            Ok(scalar(&base, 1)? as u32 as i32)
        }
        Some(Value::Varint(value)) => Ok(*value as u32 as i32),
        Some(other) => bail!("base response has an unexpected shape: {other:?}"),
        None => bail!("reply has no base response"),
    }
}

/// Read a length-delimited string in either wrapper the service uses.
///
/// `Buffer` is `{1: length, 2: bytes}`; `SKString` is `{1: text}`. They are easy
/// to confuse - a live LAN token turned out to be the second while the code
/// assumed the first, which returned the wrapper bytes glued to the token. The
/// two are distinguishable by field 1's wire type, so both can be accepted where
/// a field is known to be a string and the shape is not pinned down.
/// Read something that may be a string wrapper or may just be bytes.
///
/// If it parses as a wrapper, the text is unwrapped; otherwise the input is
/// returned unchanged. Falling back rather than failing matters because a genuinely
/// random value - a notify key, say - can start with a byte whose low three bits
/// are an unsupported wire type, and a live `pushloginurl` reply would then be
/// rejected for looking like a message it is not.
pub fn stringish(input: &[u8]) -> Result<Vec<u8>> {
    let Ok(fields) = decode(input) else {
        return Ok(input.to_vec());
    };
    match optional(&fields, 1)? {
        Some(Value::Bytes(raw)) => Ok(raw.to_vec()),
        Some(Value::Varint(length)) => {
            let raw = optional_data(&fields, 2)?.unwrap_or_default();
            ensure!(
                *length == raw.len() as u64,
                "string wrapper length mismatch"
            );
            Ok(raw.to_vec())
        }
        // Decoded, but not wrapper-shaped: treat it as plain bytes.
        Some(_) | None => Ok(input.to_vec()),
    }
}

/// Read `{2: BaseResponse}` — the second reply slot used by some CGIs.
pub fn secondary_code(fields: &[Field]) -> Result<i32> {
    let base = decode(data(fields, 2)?)?;
    Ok(scalar(&base, 1)? as u32 as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_nested() {
        let inner = message(&[uint(1, 7), bytes(2, b"hi")]).unwrap();
        let outer = message(&[uint(1, 1), bytes(2, &inner), uint(9, 2)]).unwrap();
        let f = decode(&outer).unwrap();
        assert_eq!(f.len(), 3);
        assert_eq!(scalar(&f, 1).unwrap(), 1);
        assert_eq!(scalar(&f, 9).unwrap(), 2);
        let g = decode(data(&f, 2).unwrap()).unwrap();
        assert_eq!(scalar(&g, 1).unwrap(), 7);
        assert_eq!(data(&g, 2).unwrap(), b"hi");
    }

    #[test]
    fn varint_bounds() {
        assert_eq!(varint(0), vec![0]);
        assert_eq!(varint(127), vec![127]);
        assert_eq!(varint(128), vec![0x80, 1]);
        assert_eq!(varint(u64::MAX), vec![0xff; 9].into_iter().chain([1]).collect::<Vec<u8>>());
        for v in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut off = 0;
            assert_eq!(read_varint(&varint(v), &mut off).unwrap(), v);
        }
    }

    #[test]
    fn buffer_round_trip_and_rejects_mismatch() {
        let b = buffer(b"payload");
        assert_eq!(unbuffer(&b).unwrap(), b"payload");
        let bad = message(&[uint(1, 99), bytes(2, b"payload")]).unwrap();
        assert!(unbuffer(&bad).is_err());
    }

    #[test]
    fn stringish_falls_back_to_raw_bytes() {
        // a wrapper still unwraps
        let wrapped = message(&[bytes(1, b"inside")]).unwrap();
        assert_eq!(stringish(&wrapped).unwrap(), b"inside");
        // random-looking bytes are returned as they are, even when the first byte
        // looks like a group tag
        for raw in [vec![0x33u8; 16], vec![0x0b], vec![0xff, 0x01, 0x02]] {
            assert_eq!(stringish(&raw).unwrap(), raw, "{raw:?}");
        }
    }

    #[test]
    fn malformed_inputs_error() {
        for bad in [
            vec![],
            vec![8],             // tag without value
            vec![8, 0x80],       // unterminated varint
            vec![0x0a, 5, 1],    // declared length past end
            vec![0x0b],          // unsupported wire type 3
        ] {
            if bad.is_empty() {
                assert!(decode(&bad).unwrap().is_empty());
            } else {
                assert!(decode(&bad).is_err(), "{bad:?}");
            }
        }
    }
}
