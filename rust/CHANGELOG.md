# Changelog

The Rust crates in this directory, each versioned separately.  The C library
has its own changelog, [CHANGELOG.md](../CHANGELOG.md).

They follow [semantic versioning](https://semver.org).  Before 1.0.0 a minor
version may break the API.

A new minor version of `picobootx` comes with new versions of
`picobootx-rp2350` and `picobootx-embassy`, because their APIs use its types.

## picobootx

### 0.6.0 - 2026-11-29

One device can serve PICOBOOT over more than one connection at once, for
example USB and I2C.

To upgrade:
- Create a `Shared` holding the flash page, and pass `Some(&shared)` to
  `Picoboot::new` in place of the flash page and the endpoints.
- Replace `Picoboot::on_control` with `Picoboot::reset` and `Picoboot::status`,
  and decode the `INTERFACE_RESET` and `GET_COMMAND_STATUS` requests in your USB
  code.  `Control`, `Request`, `RequestType`, `Recipient` and `Stage` are
  removed.
- In your `Transport`, replace `set_rx_paused` with `phase`.
- Remove the `Direction` argument from `is_stalled` and `set_stalled`.  They act
  on both endpoints, and `Direction` is removed.

Also:
- `Transport::acks` and `Transport::halts` default to true.  Return false for a
  connection without acknowledgements or halts.
- Instances passed the same `Shared` run one command at a time.  A second
  command fails with `Status::InvalidState` until the first finishes.
- Added `Picoboot::abort`, to end a command when the host has stopped part way
  through.
- `Ops::flash_erase` is called once per 64KB block or 4KB sector, so the
  connection is served during a long erase.
- `INTERFACE_RESET` clears the token and command ID in the status, as the
  RP2350 boot ROM does.

### 0.5.0 - 2026-10-27

`REBOOT2` is fixed to mirror the RP2350 boot ROM implementation.  Its two
methods are collapsed into one, so this is not backwards compatible.

- The reboot used to start once the host had read the acknowledgement.  It now
  starts when `REBOOT2` arrives.
- `Ops::reboot` replaces `Ops::reboot_prepare` and `Ops::reboot_execute`.
- If `Ops::reboot` returns an error, `REBOOT2` fails.
- `REBOOT2_FLAG_NO_RETURN_ON_SUCCESS` is cleared before `Ops::reboot` is called.

### 0.4.0 - 2026-09-01

`Transport` gains two required methods and `Picoboot::on_tx` takes the
transport, so neither is backwards compatible.

- `Transport::set_rx_paused` stops the transport taking packets from the host.
  A command sent inside an unfinished device-to-host phase is then refused
  rather than answered by the packets it interrupted, as the boot ROM does.
- `Transport::tx_pending` says whether anything queued for the host has still to
  reach it.  A device-to-host phase ends on that rather than on the queue
  emptying.
- `Picoboot::on_tx` takes a transport, the way `Picoboot::on_rx` already did.
- Commands are taken one at a time, the way the boot ROM takes them.

### 0.3.0 - 2026-08-28

`Transport` gains a required associated const, so every implementor has to
declare its transmit buffer's size.  That is not backwards compatible.

- `Transport::TX_CAPACITY` is how many bytes the transmit FIFO holds.  It has
  no default, so an implementor cannot skip it.
- `Ops::MIN_TX_CAPACITY` is the room an `Ops` needs offered in a single call,
  defaulting to none.
- `Picoboot::poll` fails the build where the transport cannot hold what the
  operations answer whole, rather than leaving the transfer to make no
  progress.
- The buffer a data-in fill is handed is word aligned.
- `Ops::get_info` documents serving an answer in pieces from `&mut self`.

### 0.2.0 - 2026-08-28

`GET_INFO` answers did not match the RP2350 datasheet, so a host reading them as
specified read them wrong.  Fixing it replaced `Ops`'s `GET_INFO` methods with a
pair, which is not backwards compatible.

- `GET_INFO` for system information sends the flags word, and the leading count
  includes it.  Neither was sent before.
- A flag the device cannot answer is dropped, rather than the command being
  refused.
- `Ops` carries `get_info_prepare` and `get_info` in place of `get_info_sys`
  and `get_info_sys_prepare`.
- The partition table, UF2 target partition and UF2 download status can be
  served.  The partition table used to answer five hardcoded words.
- A device-to-host transfer no longer sends more bytes than the host asked for.
- `GET_INFO` is refused with `Status::BufferTooSmall` where the transfer length
  cannot hold the whole answer.
- An information type the library does not serve is refused with
  `Status::InvalidArg` rather than `Status::UnknownCmd`.
- `Info` names the four information types the protocol defines.
- `wire::GET_INFO_MAX_LEN` and `wire::INFO_MAX_ANSWER_WORDS` say how long a
  `GET_INFO` transfer and its answer may be.  `wire::INFO_MAX_WORDS` is gone.
- A data-in callback that declines the largest `buf` the library hands over
  halts the command with `Status::BufferTooSmall`, where the transfer
  previously went unfinished.

### 0.1.0 - 2026-08-26

The device side of the PICOBOOT protocol, knowing nothing about a part, a USB
stack or an executor.

## picobootx-rp2350

### 0.6.0 - 2026-11-29

- Added `usb::set_nak`.
- Updated for `picobootx` 0.6.0.

### 0.5.0 - 2026-10-27

- `reboot` replaces `reboot_prepare` and `reboot_execute`.
- If the boot ROM can't reboot, `REBOOT2` now fails.  It used to succeed and the
  device didn't reboot.
- A delay of 0 is passed to the boot ROM as 1ms.  The boot ROM doesn't reboot at
  all for 0.
- Moves with `picobootx` 0.5.0.

### 0.4.0 - 2026-09-01

- The flash page program and erase connect the flash inside the RAM routine,
  with interrupts already down.  Connecting it leaves execute-in-place no longer
  guaranteed, and what ran between there and the RAM routine was still fetched
  from flash.  On the C, which had the same order, that hung the part about one
  run in nine.
- Moves with `picobootx` 0.4.0.

### 0.3.1 - 2026-08-30

- `flash_page_write` no longer refuses a page buffer outside SRAM.  Where that
  buffer lives is the caller's — the USB controller's RAM and the boot RAM are
  both legitimate and both were refused — and the requirement is documented
  instead.

### 0.3.0 - 2026-08-28

`Info::Partition` and `Info::Uf2Target` no longer read the partition table, and
system information is answered whole, so a device that has a partition table or
a small transmit FIFO serves those types itself.

- `get_info_prepare` and `get_info` use 32 bytes of stack at most, where they
  each used 252.
- `Info::Partition` is answered with a constant — the flags asked for echoed
  back, no partitions, no partition table loaded, and all of flash
  unpartitioned and readable and writable by everyone.  A device with a real
  partition table must serve the type itself.
- `SYS_INFO_MAX_BYTES` is the longest system information answer, which
  `get_info` produces in one call.  A device whose transmit FIFO holds less
  must serve `Info::Sys` itself.
- `Rp2350` declares `Ops::MIN_TX_CAPACITY`, so a transport too small for that
  answer fails the build.
- `Info::Uf2Target` takes the two words behind its target from the same constant
  `Info::Partition` uses, so the unpartitioned space reads the same way
  whichever question a host asks.  It reads no partition table, and both types
  are answered on a part that publishes no bootrom routine.

### 0.2.0 - 2026-08-28

- `get_info_prepare` and `get_info` replace `get_info_sys`.  They answer system
  and partition table information by passing the ROM's routines through.
- They answer the UF2 target partition as nowhere, and refuse the UF2 download
  status.
- `Rp2350` serves `GET_INFO` for the partition table, through
  `get_partition_table_info`.

### 0.1.0 - 2026-08-26

## picobootx-embassy

### 0.6.0 - 2026-11-29

To upgrade:
- Pass `Some(&shared)` or `None` to `PicobootClass::new` in place of the flash
  page.
- If you implement `EndpointControl` yourself, implement `set_nak`.

Also:
- A command sent before the host has collected the whole reply to the last
  one is NAKed, as the RP2350 boot ROM does.  It used to be accepted, and the
  rest of the old reply was sent as its answer.
- Added `PicobootClass::abort`.
- A detach resets the instance, as a bus reset does.
- A host that recovers from an error with `INTERFACE_RESET` alone no longer
  loses its next packet.
- Updated for `picobootx` 0.6.0.

### 0.5.0 - 2026-10-27

- Moves with `picobootx` 0.5.0.

### 0.4.0 - 2026-09-01

- `Transport::set_rx_paused` and `Transport::tx_pending` are implemented.  The
  device task already refused to read the host-to-device endpoint while a phase
  was unfinished, so what the device does is unchanged.
- Moves with `picobootx` 0.4.0.

### 0.3.0 - 2026-08-28

- `Xport` declares `Transport::TX_CAPACITY`, which its transmit queue's 64
  bytes answer.

### 0.2.0 - 2026-08-28

- Tracks `picobootx`'s `GET_INFO` operations change.  A device handing
  `PicobootClass::new` an `Ops` of its own writes the new pair.

### 0.1.0 - 2026-08-26

picobootx for a device whose USB stack is embassy-usb.
