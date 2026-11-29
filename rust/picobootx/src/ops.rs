// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

//! What a device does when a host asks it something.

use crate::wire::Command;
use crate::{Result, Status};

/// What `EXCLUSIVE_ACCESS` is asking for.
///
/// `Other` carries a value the protocol does not define, because a host may
/// send one and the device has to be able to answer for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exclusive {
    /// Share the device with whatever else is using it.
    NotExclusive,
    /// Take the device.
    Exclusive,
    /// Take the device and eject the mass storage interface.
    ExclusiveAndEject,
    /// Something the protocol does not define.
    Other(u8),
}

impl From<u8> for Exclusive {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::NotExclusive,
            1 => Self::Exclusive,
            2 => Self::ExclusiveAndEject,
            other => Self::Other(other),
        }
    }
}

impl From<Exclusive> for u8 {
    fn from(v: Exclusive) -> Self {
        match v {
            Exclusive::NotExclusive => 0,
            Exclusive::Exclusive => 1,
            Exclusive::ExclusiveAndEject => 2,
            Exclusive::Other(other) => other,
        }
    }
}

/// How OTP rows are addressed: as raw words, or through the error-correcting
/// view that carries two bytes per row instead of four.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ecc {
    /// Four bytes per row.
    Raw = 0,
    /// Two bytes per row.
    Ecc = 1,
}

impl From<u8> for Ecc {
    /// Any non-zero value selects the error-correcting view, which is what the
    /// protocol says and what a host relies on.
    fn from(v: u8) -> Self {
        if v == 0 { Self::Raw } else { Self::Ecc }
    }
}

impl Ecc {
    /// How many bytes one row carries in this view.
    #[must_use]
    pub const fn row_size(self) -> u32 {
        match self {
            Self::Raw => 4,
            Self::Ecc => 2,
        }
    }
}

/// What a `GET_INFO` is asking for, and what shape its answer takes.
///
/// Every type's reply is a word saying how many significant words follow, then
/// those words, then padding.  The count word and the padding are the library's.
/// Everything between them is the device's answer, and its shape is the type's:
///
/// - [`Info::Sys`] — what `get_sys_info` produces: a first word carrying the
///   subset of `param0` the device answered, then the data for each of those
///   flags in flag order.
/// - [`Info::Partition`] — what `get_partition_table_info` produces, in the same
///   shape, from `param0` as `flags_and_partition`.
/// - [`Info::Uf2Target`] — the three words the protocol defines for it, from
///   `param0` as a UF2 family id.  No leading flags word.
/// - [`Info::Uf2Status`] — the words the protocol defines for it.  No leading
///   flags word, and no parameter.
///
/// The values are the protocol's `bType`, and a type outside them never reaches
/// an [`Ops`] — the library refuses it with [`Status::InvalidArg`].
///
/// A type added by a later protocol revision is not a break for anyone matching
/// on this, so it is `non_exhaustive`.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Info {
    /// System information.
    Sys = 0x01,
    /// Partition table information.
    Partition = 0x02,
    /// Which partition a UF2 of a given family downloads into.
    Uf2Target = 0x03,
    /// How a UF2 download is going.
    Uf2Status = 0x04,
}

impl Info {
    /// The protocol's `bType` back to the type, for a reader that took it off
    /// the wire.
    #[must_use]
    pub const fn from_wire(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Sys),
            0x02 => Some(Self::Partition),
            0x03 => Some(Self::Uf2Target),
            0x04 => Some(Self::Uf2Status),
            _ => None,
        }
    }
}

/// Where a `WRITE` is going, as `Ops::write_prepare` reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// Ordinary memory, written as the packets arrive.
    Memory,
    /// Flash, accumulated a page at a time before being programmed.
    Flash,
}

/// The arguments `REBOOT2` carries.
#[derive(Clone, Copy, Debug)]
pub struct Reboot {
    /// What kind of reboot, per the protocol.
    pub flags: u32,
    /// How long to wait first.
    pub delay_ms: u32,
    /// First parameter, meaning set by `flags`.
    pub p0: u32,
    /// Second parameter, meaning set by `flags`.
    pub p1: u32,
}

/// What this device does.
///
/// Every method has a default, so `impl Ops for MyDevice {}` is a complete
/// implementation — of a device that agrees to the three advisory commands and
/// refuses everything else.  Write a method and that command starts working.
///
/// **A `_prepare` method promises the operation beside it.**  The library calls
/// the prepare before any data moves, and takes what it returns as the answer
/// to "does this device serve this command".  Writing `read_prepare` and
/// leaving `read` to its default is a device that accepts a transfer it then
/// abandons partway.
///
/// # Refusing
///
/// A method refuses by returning a [`Status`], which the library puts in the
/// block the host reads back with `GET_COMMAND_STATUS` before halting both bulk
/// endpoints.  Which one to return is yours, and the protocol uses them like
/// this:
///
/// - [`Status::UnknownCmd`] — this device does not serve the command at all.
///   Every default returns it, which is what makes an unwritten method a
///   command the device does not have.
/// - [`Status::NotPermitted`] — the command is served, and not here.  A range
///   this device keeps a host out of, an OTP row it will not blow.
/// - [`Status::InvalidAddress`] — outside anything this device answers for.
/// - [`Status::InvalidArg`] — an argument out of range or not one this command
///   accepts.
/// - [`Status::BadAlignment`] — the right address, on the wrong boundary.
/// - [`Status::PreconditionNotMet`] — something the operation relies on does
///   not hold.
/// - [`Status::UnknownError`] — a failure with nothing more specific to say.
///
/// The library answers three of them itself, before any method here is reached:
/// [`Status::InvalidCmdLength`] and [`Status::InvalidTransferLen`] for a
/// command whose header disagrees with what that command carries, and
/// [`Status::UnknownCmd`] for an identifier or a magic it does not know.  It
/// also answers [`Status::NotPermitted`] for a flash `WRITE` when its
/// `Shared` has no page buffer, [`Status::InvalidState`] for a command that
/// arrives while another instance on the same `Shared` has one in progress,
/// and [`Status::UnknownError`] when the transport refuses a write it accepted
/// room for.
pub trait Ops {
    /// The smallest transmit FIFO this `Ops` can be served by — the most room
    /// it needs offered in a single call.
    ///
    /// Zero for an `Ops` that can always serve what it is offered, in as many
    /// calls as it takes — which is what the methods below do, `get_info`
    /// refusing outright.  An `Ops` that produces an answer whole and declines
    /// room too short for it says how much room that is here, and
    /// `Picoboot::poll` fails the build against a `Transport::TX_CAPACITY`
    /// that falls short.
    ///
    /// This one defaults, where `TX_CAPACITY` does not.  Zero is the true
    /// value for the behaviour this trait already has, rather than a guess
    /// about the implementor.
    const MIN_TX_CAPACITY: usize = 0;

    /// Take or release the device.  Absent means the device simply agrees.
    fn exclusive_access(&mut self, mode: Exclusive) -> Result {
        let _ = mode;
        Ok(())
    }

    /// Leave execute-in-place.  Absent means the device simply agrees.
    fn exit_xip(&mut self) -> Result {
        Ok(())
    }

    /// Re-enter execute-in-place.  Absent means the device simply agrees.
    fn enter_xip(&mut self) -> Result {
        Ok(())
    }

    /// Whether this range may be read, before any of it is.
    fn read_prepare(&mut self, addr: u32, size: u32) -> Result {
        let _ = (addr, size);
        Err(Status::UnknownCmd)
    }

    /// Fill `buf` from `addr`.  Called once per packet's worth.
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result {
        let _ = (addr, buf);
        Err(Status::UnknownCmd)
    }

    /// Whether this range may be written, and what kind of storage it is.
    fn write_prepare(&mut self, addr: u32, size: u32) -> Result<Target> {
        let _ = (addr, size);
        Err(Status::UnknownCmd)
    }

    /// Write `buf` at `addr`.  Serves a range `write_prepare` called
    /// `Target::Memory`.
    fn write(&mut self, addr: u32, buf: &[u8]) -> Result {
        let _ = (addr, buf);
        Err(Status::UnknownCmd)
    }

    /// Program one flash page at `addr`.  Serves a range `write_prepare`
    /// called `Target::Flash`, and is given a whole page, zero-padded if the
    /// host's data ran out inside it.
    fn flash_page_write(&mut self, addr: u32, page: &[u8; crate::wire::FLASH_PAGE_SIZE]) -> Result {
        let _ = (addr, page);
        Err(Status::NotPermitted)
    }

    /// Whether this range may be erased, before any of it is.  Called once per
    /// `FLASH_ERASE`, with the whole range it asks for.
    fn flash_erase_prepare(&mut self, addr: u32, size: u32) -> Result {
        let _ = (addr, size);
        Err(Status::UnknownCmd)
    }

    /// Erase one block of the range `flash_erase_prepare` accepted.
    ///
    /// Called once per block, in ascending order, until the range is erased.
    /// The block is a [`FLASH_BLOCK_SIZE`](crate::wire::FLASH_BLOCK_SIZE)
    /// block aligned to `FLASH_BLOCK_SIZE`, or a part of one
    /// [`FLASH_SECTOR_SIZE`](crate::wire::FLASH_SECTOR_SIZE) sector.  The
    /// command is in progress until the last block is erased, and a reset
    /// between blocks ends it with the rest of the range unerased.  An error
    /// fails the command and no further block is erased.  For a range of no
    /// bytes this isn't called.
    fn flash_erase(&mut self, addr: u32, size: u32) -> Result {
        let _ = (addr, size);
        Err(Status::UnknownCmd)
    }

    /// Whether these OTP rows may be read, before any are.
    fn otp_read_prepare(&mut self, row: u16, count: u16, ecc: Ecc) -> Result {
        let _ = (row, count, ecc);
        Err(Status::UnknownCmd)
    }

    /// Fill `buf` from consecutive OTP rows starting at `row`.
    fn otp_read(&mut self, row: u16, ecc: Ecc, buf: &mut [u8]) -> Result {
        let _ = (row, ecc, buf);
        Err(Status::UnknownCmd)
    }

    /// Whether these OTP rows may be written, before any are.
    fn otp_write_prepare(&mut self, row: u16, count: u16, ecc: Ecc) -> Result {
        let _ = (row, count, ecc);
        Err(Status::UnknownCmd)
    }

    /// Write consecutive OTP rows starting at `row`.
    fn otp_write(&mut self, row: u16, ecc: Ecc, buf: &[u8]) -> Result {
        let _ = (row, ecc, buf);
        Err(Status::UnknownCmd)
    }

    /// How many words the answer to this information request will be.
    ///
    /// The library puts that count on the wire ahead of the answer, and judges
    /// the host's transfer length against it — a transfer too short for the
    /// answer this device says it will give is refused with
    /// [`Status::BufferTooSmall`], before any of it goes.
    ///
    /// A device says which types it serves by refusing the rest here.  A type
    /// outside [`Info`] never arrives: the library refuses that itself.
    ///
    /// # Errors
    ///
    /// [`Status::InvalidArg`] for a type this device does not serve, or
    /// whatever it refuses this particular request with.  Defaulted to
    /// [`Status::UnknownCmd`], which is a device that does not serve `GET_INFO`
    /// at all.
    fn get_info_prepare(&mut self, info: Info, param0: u32) -> Result<u32> {
        let _ = (info, param0);
        Err(Status::UnknownCmd)
    }

    /// Produce the answer, from `at_word` onwards, and say how many bytes of
    /// `buf` were written.
    ///
    /// `info` and `param0` are handed back every time, so nothing need be kept
    /// between calls.  `buf` is always a whole number of words, and never longer
    /// than the answer has left to give, so the last call offers exactly the
    /// bytes still owed.  Returning `Ok(0)` says there was not room for the next
    /// piece and asks to be called again with more.
    ///
    /// `buf` is word aligned, so a producer that writes words can write them
    /// straight into it rather than into a buffer of its own.  The RP2350 ROM
    /// information routines write words, and `picobootx-rp2350` does exactly
    /// that.
    ///
    /// A decline has to be one a later call can satisfy.  The largest `buf`
    /// this ever hands over is 64 bytes, so declining that much is asking for
    /// room that does not exist, and the command is halted with
    /// [`Status::BufferTooSmall`] rather than called again.  `buf` is also no
    /// larger than the transmit FIFO has room for, so an implementation that can
    /// only answer whole needs a FIFO that holds a whole answer.
    ///
    /// This takes `&mut self`, so an implementation that wants to produce its
    /// answer once and hand out the window `at_word` names keeps it there — the
    /// library keeps no cursor and no buffer on its behalf, and `&mut self` is
    /// the whole of what an implementation needs to serve an answer in pieces.
    /// `picobootx-rp2350`'s defaults are free functions with no state of their
    /// own, which is why they answer system information whole.
    ///
    /// The shape of what is written belongs to the type, not to the library —
    /// see [`Info`].
    ///
    /// # Errors
    ///
    /// As [`Ops::get_info_prepare`].  Writing more than `buf` holds, or a count
    /// that is not a whole number of words, halts the command with
    /// [`Status::UnknownError`] and none of those bytes reaches the host.
    fn get_info(&mut self, info: Info, param0: u32, at_word: u32, buf: &mut [u8]) -> Result<usize> {
        let _ = (info, param0, at_word, buf);
        Err(Status::UnknownCmd)
    }

    /// Set the part to reboot `delay_ms` from now, then return.  The
    /// acknowledgement is sent after this returns, so rebooting sooner can lose
    /// it.  An error fails the command and nothing reboots.
    ///
    /// `flags` never has `REBOOT2_FLAG_NO_RETURN_ON_SUCCESS` set.  The library
    /// clears it, as the RP2350 boot ROM does, so that this returns and the
    /// acknowledgement can be sent.
    fn reboot(&mut self, args: &Reboot) -> Result {
        let _ = args;
        Err(Status::UnknownCmd)
    }
}

/// What `Custom::fill` produced on one call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Filled {
    /// This many bytes, and the transfer is complete.
    Done(usize),
    /// This many bytes, and there may be more.
    More(usize),
    /// Nothing, because what comes next did not fit.  Call again with room.
    NoRoom,
}

/// Commands of the integrator's own, carrying the integrator's own magic.
///
/// The command identifiers are entirely yours: the library reads only the
/// magic, `transfer_len` and the direction bit.
pub trait Custom {
    /// The magic these commands carry, which must not be `wire::MAGIC`.
    ///
    /// `None` means the device has no commands of its own, and a command
    /// carrying anything but the standard magic is refused.
    fn magic(&self) -> Option<u32> {
        None
    }

    /// Serve a command.  For one with a data phase this is where the arguments
    /// are checked and whatever `fill` needs is set up.
    ///
    /// The command's `transfer_len` is the whole of what the device may send,
    /// and an answer that does not fit it is yours to refuse here, with
    /// [`Status::BufferTooSmall`].  A transfer that reaches `fill` with an
    /// answer too large for it is refused there instead, with the same status
    /// and once part of the answer may already have gone to the host.
    fn dispatch(&mut self, cmd: &Command) -> Result;

    /// Produce the device-to-host payload, over as many calls as it takes.
    ///
    /// The command is handed back every time, and the position between calls
    /// is yours to keep — the library holds no cursor on your behalf.
    ///
    /// `buf` is never longer than the transfer has left to send, so the last
    /// call of a transfer offers exactly the bytes still owed to the host.
    /// Reporting more bytes than `buf` holds halts the command with
    /// [`Status::UnknownError`], and none of them reaches the host.
    ///
    /// A decline has to be one a later call can satisfy.  The largest `buf`
    /// this ever hands over is 64 bytes, so declining that much is asking for
    /// room that does not exist, and the command is halted with
    /// [`Status::BufferTooSmall`] rather than called again.
    ///
    /// Defaulted, so a device with no data-carrying commands need not write it.
    /// Returning data from `dispatch` without writing this is the same
    /// half-implementation the `Ops` documentation warns about.
    fn fill(&mut self, cmd: &Command, buf: &mut [u8]) -> Result<Filled> {
        let _ = (cmd, buf);
        Err(Status::UnknownCmd)
    }
}

/// A device with no commands of its own.  The default for `Picoboot`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCustom;

impl Custom for NoCustom {
    fn dispatch(&mut self, cmd: &Command) -> Result {
        let _ = cmd;
        Err(Status::UnknownCmd)
    }
}
