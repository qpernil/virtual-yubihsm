//! CBOR buffers for snapshots and wrapped-object plaintext.
use crate::{DeviceError, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, Cursor, Write};
use zeroize::Zeroizing;

struct Writer(Zeroizing<Vec<u8>>);

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // Vec growth may free the previous allocation without clearing it.
        // Copy into a fresh buffer so the old owner's Drop wipes it first.
        let needed = self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::OutOfMemory)?;
        if needed > self.0.capacity() {
            let mut next = Zeroizing::new(Vec::new());
            next.try_reserve_exact(needed.max(self.0.capacity().saturating_mul(2)))
                .map_err(io::Error::other)?;
            next.extend_from_slice(&self.0);
            self.0 = next;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn encode(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let mut output = Writer(Zeroizing::new(Vec::with_capacity(1024)));
    ciborium::into_writer(value, &mut output).map_err(|_| DeviceError::StorageFailed)?;
    Ok(output.0)
}

pub(super) fn decode<T: DeserializeOwned>(bytes: &[u8], scratch: &mut [u8]) -> Result<T> {
    let mut input = Cursor::new(bytes);
    let value = ciborium::de::from_reader_with_buffer(&mut input, scratch)
        .map_err(|_| DeviceError::InvalidData)?;
    if input.position() != bytes.len() as u64 {
        return Err(DeviceError::InvalidData);
    }
    Ok(value)
}
