//! Adapt the shared supervisor channel to worker I/O files.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use usb_gadget_worker::control::{self, WorkerEndpoint};
pub(crate) use usb_gadget_worker::control::{Kind, STATE_DIRECTORY_ENV};
use usb_gadget_worker_io::File;

pub(crate) struct Record {
    pub(crate) kind: Kind,
    pub(crate) generation: u32,
    pub(crate) request_id: u32,
    pub(crate) body: Vec<u8>,
    pub(crate) files: Vec<File>,
}

impl Record {
    pub(crate) fn new(kind: Kind, generation: u32, request_id: u32, body: Vec<u8>) -> Self {
        Self {
            kind,
            generation,
            request_id,
            body,
            files: Vec::new(),
        }
    }
}

pub(crate) struct Channel<'descriptor> {
    descriptor: WorkerEndpoint<'descriptor>,
}

impl Channel<'static> {
    pub(crate) fn from_fixed_descriptor() -> Self {
        Self {
            descriptor: WorkerEndpoint::Inherited,
        }
    }
}

impl Channel<'_> {
    pub(crate) fn as_raw_fd(&self) -> i32 {
        self.descriptor.as_raw_fd()
    }

    pub(crate) fn send(&self, record: &Record) -> io::Result<()> {
        if !record.files.is_empty() {
            return invalid("unexpected outbound worker files");
        }
        let wire = control::Record::new(
            record.kind,
            record.generation,
            record.request_id,
            record.body.clone(),
        );
        control::send(&self.descriptor, &wire, &[] as &[BorrowedFd<'_>])
    }

    pub(crate) fn receive(&self) -> io::Result<Record> {
        let wire = control::receive(&self.descriptor)?;
        if wire.descriptors.len() > 32 {
            return invalid("too many worker descriptors");
        }
        Ok(Record {
            kind: wire.kind,
            generation: wire.generation,
            request_id: wire.request_id,
            body: wire.body,
            files: wire.descriptors.into_iter().map(File::from).collect(),
        })
    }
}

pub(crate) fn validate_initial_resources(record: Record) -> io::Result<Vec<(String, File)>> {
    if record.kind != Kind::InitialResources || record.generation != 0 || record.request_id != 0 {
        return invalid("expected initial worker resources");
    }
    if record.body.len() < 2 {
        return invalid("invalid initial resource-name table");
    }
    let count = u16::from_be_bytes(record.body[..2].try_into().unwrap()) as usize;
    if count != record.files.len() {
        return invalid("initial resource names and descriptors differ");
    }
    let mut offset = 2;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let length = record
            .body
            .get(offset..offset + 2)
            .ok_or_else(|| data_error("truncated initial resource name"))?;
        offset += 2;
        let length = u16::from_be_bytes(length.try_into().unwrap()) as usize;
        let bytes = record
            .body
            .get(offset..offset + length)
            .ok_or_else(|| data_error("truncated initial resource name"))?;
        offset += length;
        names.push(
            std::str::from_utf8(bytes)
                .map_err(|_| data_error("initial resource name is not UTF-8"))?
                .to_owned(),
        );
    }
    if offset != record.body.len() {
        return invalid("initial resource-name table has trailing data");
    }
    Ok(names.into_iter().zip(record.files).collect())
}

fn invalid<T>(message: impl Into<String>) -> io::Result<T> {
    Err(data_error(message))
}

fn data_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
