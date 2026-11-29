// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

//! The control requests a USB host sends picoboot.  A USB transport decodes
//! them and calls [`Picoboot::reset`](crate::Picoboot::reset) or
//! [`Picoboot::status`](crate::Picoboot::status).

/// `bRequest` for INTERFACE RESET.
pub const REQUEST_INTERFACE_RESET: u8 = 0x41;

/// `bRequest` for GET COMMAND STATUS.
pub const REQUEST_GET_CMD_STATUS: u8 = 0x42;
