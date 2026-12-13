//! Shared CRC32C binary encoding/decoding primitives for `index/` files.

use std::io::Write;

use ads_sink::SinkError;

pub(crate) fn write_crc<W: Write>(
    writer: &mut W,
    crc: &mut u32,
    bytes: &[u8],
) -> Result<(), SinkError> {
    writer.write_all(bytes)?;
    *crc = crc32c::crc32c_append(*crc, bytes);
    Ok(())
}

pub(crate) struct PayloadCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PayloadCursor<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], SinkError> {
        if self.remaining() < n {
            return Err(SinkError::Io(String::from(
                "unexpected EOF decoding binary index payload",
            )));
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, SinkError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, SinkError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, SinkError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, SinkError> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
}
