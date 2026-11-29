# picobootx

picobootx is an open source device-side implementation of the PICOBOOT protocol, in C and in Rust.  The protocol and original device-side PICOBOOT implementation was developed by Raspberry Pi and is included in the RP2040 and RP2350 boot ROMs.

picobootx extends picoboot, hence the "x", by allowing:
- picoboot to be supported within a device's application code, not just the bootloader
- the picoboot protocol to be supported on devices other than the RP2040 and RP2350
- the specific firmware using picobootx to customise which picoboot commands are supported, and how 
- the protocol to be extended arbitrarily and, effectively, infinitely.

picobootx is compatible with picotool, Raspberry Pi's command line tool for flashing and managing RP2040 and RP2350 based devices in BOOTSEL mode.  However, picotool can _also_ manage any device running picobootx, which opens up management of the device by picotool when _not_ in BOOTSEL mode. 

picobootx also interoperates with third-party host tools that support picoboot, including:
- [pico⚡flash](https://picoflash.org) - A picoboot implementation that runs in a WebUSB capable browser, allowing you to drive the picoboot protocol from a web page.  No host software installation required, and works on macOS, Linux, Windows and Android using Chrome.
- [Rust picoboot](https://docs.rs/picoboot/latest/picoboot/) - A Rust library for implementing picoboot host tooling, which can be used to build custom host applications that interact with picoboot devices.

picobootx is used by [One ROM](https://onerom.org), the most flexible replacement ROM for your retro system, for live reprogramming and control of One ROM.  One ROM is from the same author as picobootx.

## C and Rust

- **C:** [src](src) and [include](include), used from a `git clone` of a
  release tag.  A tinyusb transport is included.
- **Rust:** crates on crates.io, in [rust](rust):
  - `picobootx`, the protocol
  - `picobootx-rp2350`, the RP2350 operations
  - `picobootx-embassy`, a device class for embassy-usb

Both pass the same conformance suites.  The C and the Rust have separate
versions and changelogs, [CHANGELOG.md](CHANGELOG.md) and
[rust/CHANGELOG.md](rust/CHANGELOG.md).

## Getting started

- **C:** [INTEGRATION.md](INTEGRATION.md) is the integration guide.
  [examples/tinyusb](examples/tinyusb/README.md) is a complete bare-metal
  device using tinyusb and
  [pico-sdkless](https://github.com/piersfinlayson/pico-sdkless).  Use
  `make example` to build it.
- **Rust:** the crates' documentation is on
  [docs.rs](https://docs.rs/picobootx).
  [examples/embassy](examples/embassy/README.md) is the same device built on
  [embassy](https://embassy.dev).  Use `make example-embassy` to build it.

## Features

- No allocator.  The application allocates picobootx's state.
- The 256-byte flash write buffer is optional.  Without it, flash can't be
  written.
- Other USB interfaces can be served alongside PICOBOOT.
- One device can serve PICOBOOT over more than one connection, for example USB
  and I2C.  One command runs at a time.
- Custom commands use PICOBOOT's command format with their own magic value.  A
  custom command can return any amount of data to the host.
- The Pico SDK isn't required.
- The conformance suites cover every line and function of the C.

## Protocol

PICOBOOT is described in the RP2040 and RP2350 datasheets.  picobootx follows
the RP2350 datasheet.

## tinyusb

picobootx's tinyusb transport replaces tinyusb's vendor class.  The vendor
class can't stall an endpoint or send a zero length packet when the protocol
requires one.  picobootx builds against a
[fork of tinyusb](https://github.com/piersfinlayson/tinyusb) that adds endpoint
stalls.

The C core doesn't depend on tinyusb.  A transport is a table of functions,
`picoboot_transport_t`, so picobootx can be served over another USB stack or
another connection.

## Testing

```bash
make test
make test LIB=rust
```

## Limitations

- The RP2040 isn't fully supported.
- The tinyusb transport serves one PICOBOOT interface.
- A custom command can't receive data from the host.  One with a host to device
  data phase fails with `PB_STATUS_UNKNOWN_CMD` in C and `Status::UnknownCmd` in
  Rust.

## License

picobootx is licensed under the MIT License.  See [LICENSE](LICENSE) for details.

## picotool/tinyusb Quirks

Some notable quirks were discovered in picotool and tinyusb during picobootx's development, which are documented here.  picobootx works around all of these quirks, providing a fully compatible implementation.  The PICOBOOT specification itself leaves some behaviour undefined, and those gaps are recorded here too, alongside what picobootx does about each.

### PICOBOOT Specification Deficiencies

- The specification does not say what a device does when dTransferLength is too small to hold the answer a GET_INFO command has for the flags requested.  The spec states:

  "The transfer length indicates the maximum number of bytes to be retrieved. The fist word returned indicates the number of significant words of data that follow. A full "transfer length" is always returned, padding with zeroes as necessary."

  That admits two readings, and does not choose between them.  The device could truncate and let the count word describe what it managed to send, or truncate and let the count word state the full size, so the host learns its buffer was short.

  The bootrom API the command draws on points elsewhere again.  get_sys_info takes an out_buffer_word_size and has BOOTROM_ERROR_BUFFER_TOO_SMALL for a buffer that cannot hold the result, and the PICOBOOT status codes include BUFFER_TOO_SMALL, "The provided buffer was too small to hold the result", which no other command in the interface plausibly produces.  picobootx refuses the command with that status rather than sending a partial answer, on the grounds that a host cannot tell a truncated response from a complete one.

### picotool Specification Deficiencies

- picotool requests a dTransferLength of 256 bytes on GET_INFO command.  The spec states:

  "dTransferLength the size of data to be received. Note this must be a multiple of 4, and less than 256"

  This is a clear bug, either in picotool or the specification as 256 is not less than 256.

- picotool expects the picoboot vendor interface to be interface 0 (if the descriptor contains a single interface) or 1 (if the descriptor contains two interfaces).  The spec states:

  "Don’t rely on the interface number, because that is dependent on whether the device is currently exposing the Mass Storage Interface."

  It seems clear that picotool has assumed there will only be two interfaces, and it could be argued that picotool is strictly followed the spec, albeit unhelpfully.  However, it is hard to correlate what the spec says ("don't rely on the interface number") with its behaviour (relying on the interface number being 0 or 1).  If the interface will always be 0 or 1, the spec should say so, so other tools and implementations can rely on the same assumption.

- Even though, in a multi-interface configuration, picotool uses interface 1, it still insists the interface 0 has bInterfaceClass of 0xFF (vendor specific), bInterfaceSubClass of 0x00, and bInterfaceProtocol of 0x00, or it will not recognise the device as a RP2040/2350.

### tinyusb Wrinkles

- tinyusb appears not to provide any easy/proper/supported way for devices to stall/unstall their own endpoints.  tinyusb has been forked and picobootx builds against that fork.
