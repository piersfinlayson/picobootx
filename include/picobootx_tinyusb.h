// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// Based on TinyUSB's vendor_device.c, with modifications to handle the
// picoboot protocol, spefically around ZLP handling:
//
// - The stock vendor device sends a ZLP automatically after a transfer
//   completes if the transfer size is a multiple of the endpoint size.  This
//   is contrary to the picoboot protocol.
//
// - The stock vendor device does not allow a ZLP to be sent on demand, which
//   is required by the picoboot protocol.

/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2019 Ha Thach (tinyusb.org)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#ifndef PICOBOOTX_TINYUSB_H
#define PICOBOOTX_TINYUSB_H

#include "tusb.h"
#include "picobootx.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// tinyusb configuration checks
//
// This section consists of static asserts to verify the tinyusb configuration
// is correctly configured for use as a picoboot backend.
//
// Items which cannot be asserted:
// - The picoboot interface must be Class 0xFF, SubClass 0x00, Protocol, 0x00
// - If you have a single interface, the picoboot interface must be interface
//   0.
// - If you have multiple interfaces, the picoboot interface must be interface
//   1.  Strictly, this is not required by the spec, but is required by the
//   current picotool implementation.  If you require a pair of CDC
//   interfaces, it is recommended you add a dummy/unused/other interface as
//   interface 0, then picoboot as interface 1, then CDC as interfaces 2/3.
// ---------------------------------------------------------------------------
_Static_assert(CFG_TUD_ENDPOINT0_SIZE == 64, "The picoboot protocol requires bMaxPacketSize0 of 64 in the device descriptor");

//--------------------------------------------------------------------+
// Configuration
//--------------------------------------------------------------------+
#define CFG_TUD_PICOBOOT_EPSIZE 64
#define CFG_TUD_PICOBOOT_RX_BUFSIZE 64
#define CFG_TUD_PICOBOOT_TX_BUFSIZE 64

//--------------------------------------------------------------------+
// Application API
//--------------------------------------------------------------------+

// The transport context to pass to picoboot_init.  The driver serves one
// picoboot interface.
extern const picoboot_transport_t *const picoboot_tinyusb;

// Wire into tud_vendor_control_xfer_cb() — return its result directly.
bool picoboot_control_xfer_cb(
    pb_state_block_t *state,
    uint8_t rhport,
    uint8_t stage,
    tusb_control_request_t const *req
);

// Callbacks the application provides.  The driver holds no state block, so it
// reaches the instance through these, and each calls the function named with
// the state block passed to picoboot_init.
//
//   app_picoboot_rx_cb     picoboot_rx_cb, when bytes arrive from the host
//   app_picoboot_tx_cb     picoboot_tx_cb, when a transfer to the host ends
//   app_picoboot_reset_cb  picoboot_reset, on a bus reset, a detach, or a
//                          change of configuration.  tinyusb calls this only
//                          after tusb_init, so picoboot_init must come first.
extern void app_picoboot_rx_cb(uint32_t available_bytes);
extern void app_picoboot_tx_cb(uint32_t sent_bytes);
extern void app_picoboot_reset_cb(void);

//--------------------------------------------------------------------+
// Internal API, used by usbd.c and by picoboot_control_xfer_cb
//--------------------------------------------------------------------+

// The bulk endpoint addresses, from the descriptor.  0 while the
// interface is not open.
uint8_t  picoboot_tinyusb_ep_out(void);
uint8_t  picoboot_tinyusb_ep_in(void);

void     vendord_init(void);
bool     vendord_deinit(void);
void     vendord_reset(uint8_t rhport);
uint16_t vendord_open(uint8_t rhport, const tusb_desc_interface_t *idx_desc, uint16_t max_len);
bool     vendord_xfer_cb(uint8_t rhport, uint8_t ep_addr, xfer_result_t event, uint32_t xferred_bytes);

#ifdef __cplusplus
}
#endif

#endif /* PICOBOOTX_TINYUSB_H */
