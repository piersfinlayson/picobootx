// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

//! `Transport` over a C `picoboot_transport_t`.
//!
//! Stateless: the C side owns the queues and the endpoints, so this holds only
//! the context the C table is called with.

use core::ffi::c_void;

use picobootx::{Phase, Transport};

use crate::cabi::{CTctx, CTransport};

pub struct CTransportRef {
    t: CTctx,
}

impl CTransportRef {
    pub fn new(t: CTctx) -> Self {
        Self { t }
    }

    fn table(&self) -> &CTransport {
        // picobootx.h requires the first word of the context to hold the
        // table's address, and the table to outlive the state block.
        unsafe { &**self.t }
    }
}

// Every function picobootx.h requires is present, so each is called through
// unwrap rather than checked.  send_ack and the stall pair may be absent, and
// the library checks acks and halts before calling either.
impl Transport for CTransportRef {
    // Both of the suite's transports, like the C driver, queue at most this.
    const TX_CAPACITY: usize = 64;

    fn rx_available(&self) -> u32 {
        unsafe { self.table().rx_available.unwrap()(self.t) }
    }

    fn rx_read(&mut self, buf: &mut [u8]) -> u32 {
        let f = self.table().rx_read.unwrap();
        unsafe { f(self.t, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) }
    }

    fn rx_clear(&mut self) {
        unsafe { self.table().rx_clear.unwrap()(self.t) };
    }

    fn tx_available(&self) -> u32 {
        unsafe { self.table().tx_available.unwrap()(self.t) }
    }

    fn tx_write(&mut self, buf: &[u8]) -> u32 {
        let f = self.table().tx_write.unwrap();
        unsafe { f(self.t, buf.as_ptr().cast::<c_void>(), buf.len() as u32) }
    }

    fn tx_flush(&mut self) {
        unsafe { self.table().tx_flush.unwrap()(self.t) };
    }

    fn tx_clear(&mut self) {
        unsafe { self.table().tx_clear.unwrap()(self.t) };
    }

    fn tx_pending(&self) -> bool {
        unsafe { self.table().tx_pending.unwrap()(self.t) }
    }

    fn acks(&self) -> bool {
        self.table().send_ack.is_some()
    }

    fn send_ack(&mut self) -> bool {
        unsafe { self.table().send_ack.unwrap()(self.t) }
    }

    fn halts(&self) -> bool {
        self.table().set_stalled.is_some()
    }

    fn is_stalled(&self) -> bool {
        unsafe { self.table().is_stalled.unwrap()(self.t) }
    }

    fn set_stalled(&mut self, stalled: bool) {
        unsafe { self.table().set_stalled.unwrap()(self.t, stalled) };
    }

    fn phase(&mut self, phase: Phase) {
        unsafe { self.table().phase.unwrap()(self.t, phase as u8) };
    }
}
