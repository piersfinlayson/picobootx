// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

//! How the protocol reaches the wire.

/// What the host may do next.  The protocol passes it to its transport on every
/// change of state.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// Send a command.
    Command = 0,
    /// Send data, or the acknowledgement of a device-to-host transfer.
    Out = 1,
    /// Read data.
    In = 2,
    /// Nothing.  A command has been taken and not yet run.
    Closed = 3,
}

/// A queue of bytes from the host and a queue of bytes to it, and the halt
/// state of a USB transport's two bulk endpoints.
///
/// A queue in each direction rather than one packet at a time, because that is
/// what the protocol needs: a command arrives whole or not at all, a data phase
/// is written until the queue has no more room, and an acknowledgement has to
/// be queued behind whatever is already there.
///
/// A transport that doesn't acknowledge, or doesn't halt, returns false from
/// [`acks`](Self::acks) or [`halts`](Self::halts), and the methods behind each
/// are then never called.
pub trait Transport {
    /// How many bytes the transmit FIFO holds when it is empty — the most
    /// `tx_available` can ever report.
    ///
    /// The protocol offers a data-in fill no more room than this, so a fill
    /// that can only answer whole needs a transmit FIFO that holds a whole
    /// answer.  `Picoboot::poll` compares this against `Ops::MIN_TX_CAPACITY`
    /// and fails the build where it falls short, rather than leaving a device
    /// to make no progress on the request.
    ///
    /// This has no default on purpose.  Every transport has a buffer, and a
    /// default would be the library claiming a size it has no way of knowing —
    /// wrongly passing the check for the implementor whose buffer is too small,
    /// which is the one the check exists for.
    const TX_CAPACITY: usize;

    /// How many bytes the receive FIFO is holding.
    fn rx_available(&self) -> u32;

    /// Take up to `buf.len()` bytes out of the receive FIFO, and say how many.
    fn rx_read(&mut self, buf: &mut [u8]) -> u32;

    /// Drop whatever the receive FIFO is holding and be ready for more.
    fn rx_clear(&mut self);

    /// How much room the transmit FIFO has.
    fn tx_available(&self) -> u32;

    /// Put bytes in the transmit FIFO, and say how many were taken.
    fn tx_write(&mut self, buf: &[u8]) -> u32;

    /// Send what the transmit FIFO is holding.
    fn tx_flush(&mut self);

    /// Drop whatever the transmit FIFO is holding.
    fn tx_clear(&mut self);

    /// Whether anything queued for the host has still to reach it - bytes in
    /// the transmit FIFO, or a packet armed and not yet taken.
    ///
    /// A device-to-host phase is over when the host has the bytes, not when the
    /// queue has them.
    fn tx_pending(&self) -> bool;

    /// Whether this transport acknowledges a command with the packet the
    /// protocol calls a zero-length packet.
    ///
    /// Without one a command completes as soon as it has run, and a
    /// device-to-host transfer as soon as the host has the last byte.
    fn acks(&self) -> bool {
        true
    }

    /// Acknowledge a command with the short packet the protocol calls a
    /// zero-length packet.  False if it could not be queued.
    ///
    /// A packet of one zero byte does this job as well as a packet of no bytes,
    /// and some endpoint streams cannot produce the latter — a host's read ends
    /// on any packet shorter than the endpoint's, and one byte is shorter.
    fn send_ack(&mut self) -> bool;

    /// Whether this transport halts its endpoints on a failure.
    ///
    /// Without halting, a failure sets the status, both queues are dropped,
    /// and the next command is taken.
    fn halts(&self) -> bool {
        true
    }

    /// Whether either endpoint is halted.
    fn is_stalled(&self) -> bool;

    /// Halt or unhalt both endpoints.
    fn set_stalled(&mut self, stalled: bool);

    /// What the host may do next.
    fn phase(&mut self, phase: Phase);
}
