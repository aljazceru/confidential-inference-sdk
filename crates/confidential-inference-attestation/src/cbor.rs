//! Strict CBOR decoder for AWS Nitro attestation documents.
//!
//! Indefinite-length items, floats, and trailing bytes are refused. Maps keep
//! insertion order and reject duplicate keys.

use crate::{AttestationError, Result};

const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 4_096;
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Null,
    Bool(bool),
}

impl CborValue {
    pub fn as_unsigned(&self) -> Option<u64> {
        match self {
            Self::Unsigned(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(value) => Some(value),
            _ => None,
        }
    }

    pub fn map_get(&self, key: &CborValue) -> Option<&CborValue> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn map_get_text(&self, key: &str) -> Option<&CborValue> {
        self.map_get(&CborValue::Text(key.to_owned()))
    }

    pub fn map_get_uint(&self, key: u64) -> Option<&CborValue> {
        self.map_get(&CborValue::Unsigned(key))
    }

    pub fn untagged(self) -> CborValue {
        match self {
            Self::Tag(_, inner) => inner.untagged(),
            other => other,
        }
    }
}

pub fn decode_cbor(input: &[u8]) -> Result<CborValue> {
    if input.len() > MAX_BYTES {
        return Err(invalid("CBOR input exceeds the Nitro document size limit"));
    }
    let mut decoder = Decoder {
        input,
        offset: 0,
        items: 0,
    };
    let value = decoder.value(0)?;
    if decoder.offset != input.len() {
        return Err(invalid("CBOR input has trailing bytes"));
    }
    Ok(value)
}

pub fn encode_cbor_signature1(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_type_len(&mut out, 4, 4);
    write_type_len(&mut out, 3, 10);
    out.extend_from_slice(b"Signature1");
    write_type_len(&mut out, 2, protected.len() as u64);
    out.extend_from_slice(protected);
    write_type_len(&mut out, 2, 0);
    write_type_len(&mut out, 2, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
    items: usize,
}

impl<'a> Decoder<'a> {
    fn value(&mut self, depth: usize) -> Result<CborValue> {
        if depth > MAX_DEPTH {
            return Err(invalid("CBOR nesting exceeds the Nitro document limit"));
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(invalid("CBOR item count exceeds the Nitro document limit"));
        }
        let initial = self.byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(CborValue::Unsigned(self.length(additional)?)),
            1 => {
                let value = self.length(additional)?;
                let signed = i64::try_from(value)
                    .ok()
                    .and_then(|n| n.checked_add(1))
                    .and_then(|n| n.checked_neg())
                    .ok_or_else(|| invalid("CBOR negative integer is out of range"))?;
                Ok(CborValue::Negative(signed))
            }
            2 => Ok(CborValue::Bytes(self.bytes_or_indefinite(additional, 2)?)),
            3 => {
                let bytes = self.bytes_or_indefinite(additional, 3)?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|_| invalid("CBOR text is not UTF-8"))?
                    .to_owned();
                Ok(CborValue::Text(text))
            }
            4 => {
                if additional == 31 {
                    let mut items = Vec::new();
                    while !self.eat_break()? {
                        items.push(self.value(depth + 1)?);
                    }
                    Ok(CborValue::Array(items))
                } else {
                    let len = self.length(additional)? as usize;
                    let mut items = Vec::with_capacity(len.min(64));
                    for _ in 0..len {
                        items.push(self.value(depth + 1)?);
                    }
                    Ok(CborValue::Array(items))
                }
            }
            5 => {
                let mut entries = Vec::new();
                if additional == 31 {
                    while !self.eat_break()? {
                        self.push_map_entry(&mut entries, depth)?;
                    }
                } else {
                    let len = self.length(additional)? as usize;
                    entries.reserve(len.min(64));
                    for _ in 0..len {
                        self.push_map_entry(&mut entries, depth)?;
                    }
                }
                Ok(CborValue::Map(entries))
            }
            6 => {
                let tag = self.length(additional)?;
                let inner = self.value(depth + 1)?;
                Ok(CborValue::Tag(tag, Box::new(inner)))
            }
            7 => match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                _ => Err(invalid("CBOR simple or floating-point value is refused")),
            },
            _ => Err(invalid("CBOR major type is unsupported")),
        }
    }

    fn bytes_or_indefinite(&mut self, additional: u8, major: u8) -> Result<Vec<u8>> {
        if additional != 31 {
            let len = self.length(additional)? as usize;
            return Ok(self.take(len)?.to_vec());
        }
        let mut out = Vec::new();
        while !self.eat_break()? {
            let initial = self.byte()?;
            if initial >> 5 != major || initial & 0x1f == 31 {
                return Err(invalid(
                    "CBOR indefinite string chunk is not a definite chunk of the same type",
                ));
            }
            let len = self.length(initial & 0x1f)? as usize;
            out.extend_from_slice(self.take(len)?);
            if out.len() > MAX_BYTES {
                return Err(invalid("CBOR input exceeds the Nitro document size limit"));
            }
        }
        Ok(out)
    }

    fn push_map_entry(
        &mut self,
        entries: &mut Vec<(CborValue, CborValue)>,
        depth: usize,
    ) -> Result<()> {
        let key = self.value(depth + 1)?;
        if !matches!(key, CborValue::Unsigned(_) | CborValue::Text(_)) {
            return Err(invalid("CBOR map key is not an integer or text string"));
        }
        if entries.iter().any(|(existing, _)| existing == &key) {
            return Err(invalid("CBOR map has a duplicate key"));
        }
        let value = self.value(depth + 1)?;
        entries.push((key, value));
        Ok(())
    }

    fn eat_break(&mut self) -> Result<bool> {
        let next = *self
            .input
            .get(self.offset)
            .ok_or_else(|| invalid("CBOR indefinite item is truncated"))?;
        if next == 0xff {
            self.offset += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn length(&mut self, additional: u8) -> Result<u64> {
        match additional {
            n @ 0..=23 => Ok(u64::from(n)),
            24 => {
                let value = u64::from(self.byte()?);
                if value < 24 {
                    return Err(invalid("CBOR integer is not minimally encoded"));
                }
                Ok(value)
            }
            25 => {
                let bytes = self.take(2)?;
                let value = u64::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                if value <= u64::from(u8::MAX) {
                    return Err(invalid("CBOR integer is not minimally encoded"));
                }
                Ok(value)
            }
            26 => {
                let bytes = self.take(4)?;
                let value = u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                if value <= u64::from(u16::MAX) {
                    return Err(invalid("CBOR integer is not minimally encoded"));
                }
                Ok(value)
            }
            27 => {
                let bytes = self.take(8)?;
                let value = u64::from_be_bytes(bytes.try_into().expect("8-byte CBOR length"));
                if value <= u64::from(u32::MAX) {
                    return Err(invalid("CBOR integer is not minimally encoded"));
                }
                Ok(value)
            }
            31 => Err(invalid("CBOR indefinite-length items are refused")),
            _ => Err(invalid("CBOR additional information is reserved")),
        }
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = *self
            .input
            .get(self.offset)
            .ok_or_else(|| invalid("CBOR input is truncated"))?;
        self.offset += 1;
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| invalid("CBOR length overflows"))?;
        let slice = self
            .input
            .get(self.offset..end)
            .ok_or_else(|| invalid("CBOR input is truncated"))?;
        self.offset = end;
        Ok(slice)
    }
}

fn write_type_len(out: &mut Vec<u8>, major: u8, len: u64) {
    let prefix = major << 5;
    if len < 24 {
        out.push(prefix | len as u8);
    } else if len <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(len as u8);
    } else if len <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&len.to_be_bytes());
    }
}

fn invalid(message: impl Into<String>) -> AttestationError {
    AttestationError::InvalidEvidence(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_indefinite_and_trailing_bytes() {
        assert_eq!(
            decode_cbor(&[0x9f, 0x01, 0xff]).unwrap(),
            CborValue::Array(vec![CborValue::Unsigned(1)])
        );
        assert!(decode_cbor(&[0x9f, 0x01]).is_err());
        assert!(decode_cbor(&[0x01, 0x00]).is_err());
        assert!(decode_cbor(&[0x18, 0x01]).is_err());
    }

    #[test]
    fn encodes_signature1_structure() {
        let encoded = encode_cbor_signature1(b"prot", b"pay");
        let decoded = decode_cbor(&encoded).unwrap();
        let items = decoded.as_array().unwrap();
        assert_eq!(items[0].as_text(), Some("Signature1"));
        assert_eq!(items[1].as_bytes(), Some(&b"prot"[..]));
        assert_eq!(items[2].as_bytes(), Some(&b""[..]));
        assert_eq!(items[3].as_bytes(), Some(&b"pay"[..]));
    }
}
