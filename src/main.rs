//! Unprivileged YubiHSM 2 protocol worker for `usb-gadget-supervisor`.

// Cargo's unused-dependency lint checks normal targets separately from
// integration tests. The worker_harness test uses this optional dependency.
#[cfg(all(unix, feature = "worker-harness"))]
use usb_gadget_harness as _;

#[cfg(any(unix, test))]
mod display;
#[cfg(unix)]
mod functionfs;
#[cfg(any(unix, test))]
mod usb_identity;

#[cfg(test)]
use std::time::Duration;
use std::{env, io};
#[cfg(unix)]
use usb_gadget_worker::unix::install_worker_signal_handlers;
use usb_gadget_worker_io::options::{DisplayKind, WorkerOptions};
use virtual_yubihsm_core::PersistenceMode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Options {
    unlimited_storage: bool,
    serial: u32,
    display: DisplayKind,
    persistence: PersistenceMode,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("virtual-yubihsm-worker: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let Some(options) = parse_arguments(env::args().skip(1))? else {
        return Ok(());
    };

    #[cfg(unix)]
    {
        install_worker_signal_handlers()?;
        functionfs::run_worker(
            options.serial,
            options.display,
            options.persistence,
            options.unlimited_storage,
        )
    }

    #[cfg(not(unix))]
    {
        let _ = options;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the virtual YubiHSM worker requires Unix handles",
        ))
    }
}

fn parse_arguments(arguments: impl IntoIterator<Item = String>) -> io::Result<Option<Options>> {
    let mut common = WorkerOptions::default();
    let mut unlimited_storage = false;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--unlimited-storage" => unlimited_storage = true,
            "-h" | "--help" => {
                println!(
                    "Usage: virtual-yubihsm-worker [--serial DECIMAL] [--display BACKEND] [--persistence MODE] [--unlimited-storage]\n\n\
                     Unprivileged YubiHSM 2 FunctionFS worker for usb-gadget-supervisor.\n\
                     Persistent state is stored in STATE_DIRECTORY.\n\
                     BACKEND is st7789-spi (default), sh1106-spi, or sh1106-i2c.\n\
                     MODE is batched (default, 500 ms) or immediate.\n\
                     --unlimited-storage disables the default simulated hardware capacity limits."
                );
                return Ok(None);
            }
            _ => {
                common.parse_option(&argument, &mut arguments)?;
                if common.serial == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "serial number must be nonzero",
                    ));
                }
            }
        }
    }
    Ok(Some(Options {
        unlimited_storage,
        serial: common.serial,
        display: common.display,
        persistence: common
            .batch_interval
            .map_or(PersistenceMode::Immediate, PersistenceMode::Batched),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_storage_is_explicit() {
        let options = parse_arguments(["--unlimited-storage".to_owned()])
            .unwrap()
            .unwrap();
        assert!(options.unlimited_storage);
    }

    const OLED_PROFILE: &str = include_str!("../profiles/virtual-yubihsm-sh1106-spi.toml");
    const I2C_PROFILE: &str = include_str!("../profiles/virtual-yubihsm-sh1106-i2c.toml");

    #[test]
    fn parses_serial_and_rejects_unknown_arguments() {
        assert_eq!(
            parse_arguments(["--serial".to_owned(), "42".to_owned()]).unwrap(),
            Some(Options {
                unlimited_storage: false,
                serial: 42,
                display: DisplayKind::St7789Spi,
                persistence: PersistenceMode::Batched(Duration::from_millis(500)),
            })
        );
        assert!(parse_arguments(["--unknown".to_owned()]).is_err());
    }

    #[test]
    fn parses_oled_display() {
        assert_eq!(
            parse_arguments(["--display=sh1106-spi".to_owned()]).unwrap(),
            Some(Options {
                unlimited_storage: false,
                serial: 12_345_678,
                display: DisplayKind::Sh1106Spi,
                persistence: PersistenceMode::Batched(Duration::from_millis(500)),
            })
        );

        assert_eq!(
            parse_arguments(["--display=sh1106-i2c".to_owned()]).unwrap(),
            Some(Options {
                unlimited_storage: false,
                serial: 12_345_678,
                display: DisplayKind::Sh1106I2c,
                persistence: PersistenceMode::Batched(Duration::from_millis(500)),
            })
        );
    }

    #[test]
    fn parses_immediate_persistence() {
        assert_eq!(
            parse_arguments(["--persistence=immediate".to_owned()]).unwrap(),
            Some(Options {
                unlimited_storage: false,
                serial: 12_345_678,
                display: DisplayKind::St7789Spi,
                persistence: PersistenceMode::Immediate,
            })
        );
    }

    #[test]
    fn oled_profile_selects_sh1106_and_its_two_control_lines() {
        assert!(OLED_PROFILE.contains("--display=sh1106-spi"));
        assert!(OLED_PROFILE.contains("offsets = [24, 25]"));
    }

    #[test]
    fn i2c_profile_selects_sh1106_and_remote_reconnect() {
        assert!(I2C_PROFILE.contains("--display=sh1106-i2c"));
        assert!(I2C_PROFILE.contains("name = \"display-i2c\""));
        assert!(I2C_PROFILE.contains("path = \"/dev/i2c-1\""));
        assert!(I2C_PROFILE.contains("offsets = [25]"));
        assert!(I2C_PROFILE.contains("offsets = [26]"));
    }
}
