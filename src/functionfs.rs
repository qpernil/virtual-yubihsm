//! Supervisor-facing FunctionFS runtime for the YubiHSM bulk endpoints.
#![cfg_attr(not(unix), allow(dead_code))]

use crate::usb_identity::{BULK_IN, BULK_OUT, MAX_PACKET_SIZE};
use std::{
    io::{self, Read, Write},
    sync::{
        Arc,
        atomic::Ordering,
        mpsc::{self, Receiver, SyncSender},
    },
};
use usb_gadget_worker::{EndpointLifecycle, UsbBusEvent};
use usb_gadget_worker::{
    control::{Record, STATE_DIRECTORY_ENV},
    runtime::{self, Worker, required_path, stopping},
    unix::STOP_REQUESTED,
};
use usb_gadget_worker_io::File;
use virtual_yubihsm_core::{
    CommandCode, DeviceConfig, DeviceError, Frame, MAX_FRAME_LENGTH, PersistenceMode,
    PersistentDevice, PersistentDeviceHandle, SessionAuthorization,
};

const RECEIVE_BUFFER_SIZE: usize = MAX_FRAME_LENGTH + MAX_PACKET_SIZE as usize;
pub(crate) fn run_worker(
    serial: u32,
    display_kind: crate::DisplayKind,
    persistence_mode: PersistenceMode,
    unlimited_storage: bool,
) -> io::Result<()> {
    let [display_bus, display_control, reconnect_button] = runtime::initial_resources([
        &["display-spi", "display-i2c"],
        &["display-control"],
        &["reconnect-button"],
    ])?
    .map(File::from);
    let state_directory = required_path(STATE_DIRECTORY_ENV)?;
    let config = DeviceConfig {
        unlimited_storage,
        serial,
        ..DeviceConfig::default()
    };
    let persistent_device =
        PersistentDevice::open(config, &state_directory, persistence_mode, move || {
            STOP_REQUESTED.store(true, Ordering::Relaxed)
        })?;
    let personality = crate::usb_identity::personality(serial).to_cbor()?;
    let display = crate::display::Controller::start(display_bus, display_control, display_kind)?;
    let result = runtime::run(
        &HsmWorker {
            device: &persistent_device,
            display: &display,
        },
        &personality,
        reconnect_button,
        usb_gadget_worker_io::reconnect_pressed,
    );
    result
        .and(persistent_device.shutdown())
        .and(display.shutdown())
}

struct HsmWorker<'a> {
    device: &'a PersistentDevice,
    display: &'a crate::display::Controller,
}

impl Worker for HsmWorker<'_> {
    type Runtime = [runtime::EndpointThread; 2];
    fn start(
        &self,
        record: Record,
        lifecycle: Arc<EndpointLifecycle>,
    ) -> io::Result<Self::Runtime> {
        let [output, input] = runtime::endpoint_files(
            record,
            [
                (BULK_OUT, 2, MAX_PACKET_SIZE),
                (BULK_IN, 2, MAX_PACKET_SIZE),
            ],
        )?
        .map(File::from);
        let device = self.device.handle();
        let activity = self.display.activity();
        let (responses, receiver) = mpsc::sync_channel(1);
        Ok([
            runtime::spawn_endpoint("yubihsm-in", move || serve_responses(input, receiver))?,
            runtime::spawn_endpoint("yubihsm-usb", move || {
                serve_endpoint(output, responses, device, activity, lifecycle)
            })?,
        ])
    }

    fn published(&self, present: bool) -> io::Result<()> {
        if present {
            self.display.personality_present()
        } else {
            self.display.personality_absent()
        }
    }

    fn stop(&self, runtime: Self::Runtime) -> io::Result<()> {
        self.display
            .unbind()
            .and(runtime::join_endpoints(runtime))
            .and(self.device.flush())
    }

    fn bus_event(
        &self,
        _runtime: &Self::Runtime,
        event: UsbBusEvent,
        activation: u64,
    ) -> io::Result<()> {
        eprintln!("virtual-yubihsm-worker: USB bus event {event:?} activation={activation}");
        if matches!(
            event,
            UsbBusEvent::Bind | UsbBusEvent::Unbind | UsbBusEvent::Disable
        ) {
            self.device.handle().clear_sessions()?;
        }
        match event {
            UsbBusEvent::Bind => self.display.bind(),
            UsbBusEvent::Unbind => self.display.unbind(),
            UsbBusEvent::Suspend => self.display.suspend(),
            UsbBusEvent::Resume => self.display.resume(),
            _ => Ok(()),
        }
    }
}

fn serve_endpoint(
    mut output: File,
    responses: SyncSender<Vec<u8>>,
    device: PersistentDeviceHandle,
    display_activity: crate::display::Activity,
    lifecycle: Arc<EndpointLifecycle>,
) -> io::Result<()> {
    // The extra packet lets the protocol layer reject a frame with trailing
    // bytes instead of silently accepting a full-length prefix.
    let mut request = vec![0_u8; RECEIVE_BUFFER_SIZE];
    let mut activation = 0;
    while let Some(next_activation) = lifecycle.wait_for_activation_after(activation) {
        activation = next_activation;
        loop {
            if stopping() {
                return Ok(());
            }
            match output.read(&mut request) {
                Ok(0) => {}
                Ok(length) => {
                    let activity = display_activity.begin();
                    let outer_request = Frame::parse(&request[..length]);
                    let session_id = outer_request.as_ref().ok().and_then(session_id);
                    let response = device.execute_observing(
                        &request[..length],
                        |authorization, request, response| {
                            log_authenticated_failure(session_id, authorization, request, response);
                            if request.command == CommandCode::BlinkDevice as u8
                                && response.command == (CommandCode::BlinkDevice as u8 | 0x80)
                            {
                                display_activity.identify(request.data[0]);
                            }
                        },
                    )?;
                    log_outer_failure(outer_request.as_ref(), &response, length);
                    responses
                        .send(response)
                        .map_err(|_| io::Error::other("YubiHSM response writer stopped"))?;
                    drop(activity);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if endpoint_is_unavailable(&error) => break,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn session_id(request: &Frame) -> Option<u8> {
    matches!(
        CommandCode::from_byte(request.command),
        Some(CommandCode::AuthenticateSession | CommandCode::SessionMessage)
    )
    .then(|| request.data.first().copied())
    .flatten()
}

fn log_authenticated_failure(
    session_id: Option<u8>,
    authorization: SessionAuthorization,
    request: &Frame,
    response: &Frame,
) {
    let Some((error_code, error)) = response_error(response) else {
        return;
    };
    eprintln!(
        "virtual-yubihsm-worker: authenticated command {} ({:#04x}) failed: {} ({:#04x}); session={} authentication-key={:#06x}",
        command_name(request.command),
        request.command,
        error,
        error_code,
        session_id.map_or_else(|| "unknown".to_owned(), |sid| sid.to_string()),
        authorization.authentication_key_id,
    );
}

fn log_outer_failure(
    request: Result<&Frame, &DeviceError>,
    encoded_response: &[u8],
    length: usize,
) {
    let Ok(response) = Frame::parse(encoded_response) else {
        eprintln!(
            "virtual-yubihsm-worker: internal protocol response could not be parsed; transfer-length={length}"
        );
        return;
    };
    let Some((error_code, error)) = response_error(&response) else {
        return;
    };
    match request {
        Ok(request) => {
            let context =
                session_id(request).map_or_else(String::new, |sid| format!("; session={sid}"));
            if request.command == CommandCode::SessionMessage as u8 {
                eprintln!(
                    "virtual-yubihsm-worker: secure session envelope failed before inner command dispatch: {} ({:#04x}){}",
                    error, error_code, context,
                );
            } else {
                eprintln!(
                    "virtual-yubihsm-worker: plain command {} ({:#04x}) failed: {} ({:#04x}){}",
                    command_name(request.command),
                    request.command,
                    error,
                    error_code,
                    context,
                );
            }
        }
        Err(parse_error) => eprintln!(
            "virtual-yubihsm-worker: protocol transfer failed before command dispatch: {parse_error} ({:#04x}); transfer-length={length}",
            *parse_error as u8,
        ),
    }
}

fn response_error(response: &Frame) -> Option<(u8, String)> {
    if response.command != 0x7f {
        return None;
    }
    let code = response.data.first().copied().unwrap_or(0xff);
    let description = DeviceError::from_byte(code).map_or_else(
        || "unknown device error".to_owned(),
        |error| error.to_string(),
    );
    Some((code, description))
}

fn command_name(command: u8) -> String {
    CommandCode::from_byte(command)
        .map_or_else(|| "Unknown".to_owned(), |command| format!("{command:?}"))
}

fn serve_responses(mut input: impl Write, responses: Receiver<Vec<u8>>) -> io::Result<()> {
    while let Ok(response) = responses.recv() {
        write_response(&mut input, &response)?;
    }
    Ok(())
}

fn write_response(file: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    write_transfer(file, bytes)?;
    // Both official HSM transports read into a larger buffer and expect a
    // short packet to terminate responses that end on a USB packet boundary.
    if !bytes.is_empty() && bytes.len().is_multiple_of(MAX_PACKET_SIZE as usize) {
        write_transfer(file, &[])?;
    }
    Ok(())
}

fn write_transfer(file: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    loop {
        match file.write(bytes) {
            Ok(length) if length == bytes.len() => return Ok(()),
            Ok(length) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("FunctionFS accepted {length} of {} bytes", bytes.len()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if endpoint_is_unavailable(&error) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

fn endpoint_is_unavailable(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(11 | 19 | 32 | 108))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn bulk_response_lengths_include_the_header_when_terminating_packets() {
        #[derive(Default)]
        struct Writes(Vec<usize>);
        impl Write for Writes {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.push(bytes.len());
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for (length, expected) in [
            (63, vec![63]),
            (64, vec![64, 0]),
            (65, vec![65]),
            (127, vec![127]),
            (128, vec![128, 0]),
            (129, vec![129]),
            (8191, vec![8191]),
            (8192, vec![8192, 0]),
        ] {
            let frame = Frame::response(CommandCode::Echo as u8, vec![0; length - 3]).encode();
            let mut writes = Writes::default();
            write_response(&mut writes, &frame).unwrap();
            assert_eq!(writes.0, expected);
        }
    }

    #[test]
    fn pending_response_zlp_preserves_the_next_response_order() {
        use std::time::Duration;
        struct Endpoint {
            written: mpsc::Sender<usize>,
            release_zlp: Receiver<()>,
        }
        impl Write for Endpoint {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.written.send(bytes.len()).unwrap();
                if bytes.is_empty() {
                    self.release_zlp.recv().unwrap();
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (written, observed) = mpsc::channel();
        let (release, release_zlp) = mpsc::channel();
        let (sender, receiver) = mpsc::sync_channel(1);
        let writer = thread::spawn(move || {
            serve_responses(
                Endpoint {
                    written,
                    release_zlp,
                },
                receiver,
            )
        });
        sender.send(vec![0; 64]).unwrap();
        assert_eq!(observed.recv_timeout(Duration::from_secs(1)).unwrap(), 64);
        assert_eq!(observed.recv_timeout(Duration::from_secs(1)).unwrap(), 0);
        sender.try_send(vec![0; 65]).unwrap();
        release.send(()).unwrap();
        assert_eq!(observed.recv_timeout(Duration::from_secs(1)).unwrap(), 65);
        drop(sender);
        writer.join().unwrap().unwrap();
    }
}
