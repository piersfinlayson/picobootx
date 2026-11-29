// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

//! The C declarations this shim sits behind, mirrored from the headers.
//!
//! Layouts must match `include/picobootx.h` exactly, including that the suite
//! builds with `-fshort-enums`, so every status crossing the boundary is one
//! byte.  Nothing checks this at link time — `picobootx_ffi_layout` exists so
//! the suite can.

use core::ffi::c_void;

/// `pb_status_t`, one byte under `-fshort-enums`.
pub type CStatus = u8;

/// `picoboot_cmd_t`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct CCommand {
    pub magic: u32,
    pub token: u32,
    pub cmd_id: u8,
    pub cmd_size: u8,
    pub reserved: u16,
    pub transfer_len: u32,
    pub args: [u8; 16],
}

/// `pb_exclusive_access_args_t`.
#[repr(C, packed)]
pub struct CExclusiveArgs {
    pub ea_type: u8,
}

/// `pb_addr_size_args_t`.
#[repr(C, packed)]
pub struct CAddrSizeArgs {
    pub addr: u32,
    pub size: u32,
}

/// `pb_reboot2_args_t`.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct CRebootArgs {
    pub flags: u32,
    pub delay_ms: u32,
    pub p0: u32,
    pub p1: u32,
}

type FnExclusive = unsafe extern "C" fn(*const CExclusiveArgs, *mut c_void) -> CStatus;
type FnVoidCtx = unsafe extern "C" fn(*mut c_void) -> CStatus;
type FnReboot = unsafe extern "C" fn(*const CRebootArgs, *mut c_void) -> CStatus;
/// `pb_info_type_t`, one byte under `-fshort-enums`.
pub type CInfoType = u8;

type FnGetInfoPrepare = unsafe extern "C" fn(CInfoType, u32, *mut u32, *mut c_void) -> CStatus;
type FnGetInfo =
    unsafe extern "C" fn(CInfoType, u32, u32, *mut u8, u32, *mut u32, *mut c_void) -> CStatus;
type FnReadPrepare = unsafe extern "C" fn(u32, u32, *mut c_void) -> CStatus;
type FnRead = unsafe extern "C" fn(u32, *mut u8, u32, *mut c_void) -> CStatus;
type FnOtpPrepare = unsafe extern "C" fn(u16, u16, u8, *mut c_void) -> CStatus;
type FnOtpRead = unsafe extern "C" fn(u16, u8, *mut u8, u32, *mut c_void) -> CStatus;
type FnWritePrepare = unsafe extern "C" fn(u32, u32, *mut bool, *mut c_void) -> CStatus;
type FnFlashPageWrite = unsafe extern "C" fn(u32, *const u8, *mut c_void) -> CStatus;
type FnEraseArgs = unsafe extern "C" fn(*const CAddrSizeArgs, *mut c_void) -> CStatus;
type FnWrite = unsafe extern "C" fn(u32, *const u8, u32, *mut c_void) -> CStatus;
type FnOtpWrite = unsafe extern "C" fn(u16, u8, *const u8, u32, *mut c_void) -> CStatus;

/// `picoboot_ops_t`, in the order the header declares it.
#[repr(C)]
pub struct COps {
    pub exclusive_access: Option<FnExclusive>,
    pub exit_xip: Option<FnVoidCtx>,
    pub enter_xip: Option<FnVoidCtx>,
    pub reboot2: Option<FnReboot>,
    pub get_info_prepare: Option<FnGetInfoPrepare>,
    pub get_info: Option<FnGetInfo>,
    pub read_prepare: Option<FnReadPrepare>,
    pub read: Option<FnRead>,
    pub otp_read_prepare: Option<FnOtpPrepare>,
    pub otp_read: Option<FnOtpRead>,
    pub write_prepare: Option<FnWritePrepare>,
    pub flash_page_write: Option<FnFlashPageWrite>,
    pub flash_erase_prepare: Option<FnEraseArgs>,
    pub flash_erase: Option<FnEraseArgs>,
    pub write: Option<FnWrite>,
    pub otp_write_prepare: Option<FnOtpPrepare>,
    pub otp_write: Option<FnOtpWrite>,
}

type FnDispatch =
    unsafe extern "C" fn(*const CCommand, *mut u8, u32, *mut u32, *mut c_void) -> CStatus;
type FnFill = unsafe extern "C" fn(
    *const CCommand,
    *mut u8,
    u32,
    *mut u32,
    *mut bool,
    *mut c_void,
) -> CStatus;

/// `picoboot_custom_ops_t`.
#[repr(C)]
pub struct CCustomOps {
    pub magic: u32,
    pub dispatch: Option<FnDispatch>,
    pub fill: Option<FnFill>,
}

/// `pb_tctx_t`: the address of the first word of a transport's context, which
/// holds the address of its table.
pub type CTctx = *const *const CTransport;

type FnU32 = unsafe extern "C" fn(CTctx) -> u32;
type FnVoid = unsafe extern "C" fn(CTctx);
type FnBool = unsafe extern "C" fn(CTctx) -> bool;

/// `picoboot_transport_t`.
#[repr(C)]
pub struct CTransport {
    pub rx_available: Option<FnU32>,
    pub rx_read: Option<unsafe extern "C" fn(CTctx, *mut c_void, u32) -> u32>,
    pub rx_clear: Option<FnVoid>,
    pub phase: Option<unsafe extern "C" fn(CTctx, u8)>,
    pub tx_available: Option<FnU32>,
    pub tx_write: Option<unsafe extern "C" fn(CTctx, *const c_void, u32) -> u32>,
    pub tx_flush: Option<FnVoid>,
    pub tx_clear: Option<FnVoid>,
    pub tx_pending: Option<FnBool>,
    pub send_ack: Option<FnBool>,
    pub is_stalled: Option<FnBool>,
    pub set_stalled: Option<unsafe extern "C" fn(CTctx, bool)>,
}
