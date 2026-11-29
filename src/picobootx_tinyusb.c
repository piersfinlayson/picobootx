// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// picobootx's tinyusb vendor device implementation.
//
// This handles all USB interactions for the picoboot interface.
//
// It is based on the tinyusb vendor device implementation, with some
// significant modifications:
// - Only a single vendor interface is supported for simplicity.
// - Handles the protocol controlling stalling and unstalling of its
//   endpoints.
// - Provides n API for sending true zero length ZLPs.

/*
 * tinyusb License and Copyright Notice
 *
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
 *
 * This file is part of the TinyUSB stack.
 */

#include "tusb_option.h"

// Some compile time checking
#if !defined(CFG_TUD_ENABLED) || !defined(CFG_TUD_VENDOR)
#error "picoboot requires CFG_TUD_ENABLED and CFG_TUD_VENDOR to be both set to 1"
#endif
#if CFG_TUD_VENDOR > 1
#error "picoboot supports only a single vendor instance"
#endif

#include "device/usbd.h"
#include "device/usbd_pvt.h"
#include "picobootx_private.h"
#include "picobootx_impl.h"
#include "picobootx_tinyusb.h"

// picoboot_default_get_info produces a system information answer whole, in one
// call, so the room the library can offer it has to reach the longest such
// answer.  That room is bounded by the transmit FIFO, and a FIFO too small for
// the answer never offers enough.  The default declines every call, the
// transfer makes no progress, and the host waits on a reply that never comes.
//
// Failing the build says so where an integrator sizing the FIFO down would
// otherwise meet it on the wire.  An integrator who needs a smaller FIFO than
// this writes get_info themselves and serves the answer in pieces — see
// picoboot_default_get_info in picobootx_impl.h.
_Static_assert(CFG_TUD_PICOBOOT_TX_BUFSIZE >= PICOBOOT_SYS_INFO_MAX_BYTES,
               "CFG_TUD_PICOBOOT_TX_BUFSIZE cannot hold the longest system "
               "information answer, which picoboot_default_get_info produces "
               "in a single call");


// The vendor device's interface configuration.
typedef struct {
  uint8_t rhport;
  uint8_t itf_num;

  // Whether the device is taking anything from the host.  Every path that could
  // arm the receive endpoint checks it.  A pause doesn't take back a buffer
  // already armed.
  bool rx_paused;

  // From this point, data is not cleared by bus reset
  tu_edpt_stream_t tx_stream;
  tu_edpt_stream_t rx_stream;
  uint8_t          tx_ff_buf[CFG_TUD_PICOBOOT_TX_BUFSIZE];
  uint8_t          rx_ff_buf[CFG_TUD_PICOBOOT_RX_BUFSIZE];
} picoboot_interface_t;

// Some magic so TUD can reset bits of our interface structure
#define ITF_MEM_RESET_SIZE (offsetof(picoboot_interface_t, rx_paused) + TU_FIELD_SIZE(picoboot_interface_t, rx_paused))

// Global picoboot vendor interface instances.
static picoboot_interface_t p_itf;

//
// Read API
//
static uint32_t picoboot_vendor_available(void) {
    return tu_edpt_stream_read_available(&p_itf.rx_stream);
}

static uint32_t picoboot_vendor_read(void *buffer, uint32_t bufsize) {
    // tu_edpt_stream_read arms the endpoint as soon as the FIFO has room, which
    // is the one thing a pause has to stop.
    uint32_t n = tu_fifo_read_n(&p_itf.rx_stream.ff, buffer, (uint16_t)bufsize);
    if (!p_itf.rx_paused) {
        tu_edpt_stream_read_xfer(&p_itf.rx_stream);
    }
    return n;
}

static void picoboot_vendor_read_clear(void) {
    tu_edpt_stream_clear(&p_itf.rx_stream);
    if (!p_itf.rx_paused) {
        tu_edpt_stream_read_xfer(&p_itf.rx_stream);
    }
}

static bool picoboot_vendor_read_xfer(void) {
    if (p_itf.rx_paused) {
        return false;
    }
    return tu_edpt_stream_read_xfer(&p_itf.rx_stream);
}

// Paused, the endpoint refuses what the host offers rather than halting, so
// there is nothing for the host to clear.
static void picoboot_vendor_read_pause(void) {
    DEBUG("Pausing reads on endpoint %02X", p_itf.rx_stream.ep_addr);
    p_itf.rx_paused = true;
}

static void picoboot_vendor_read_resume(void) {
    DEBUG("Resuming reads on endpoint %02X", p_itf.rx_stream.ep_addr);
    p_itf.rx_paused = false;
    tu_edpt_stream_read_xfer(&p_itf.rx_stream);
}

//
// Write API
//
static uint32_t picoboot_vendor_write(const void *buffer, uint32_t bufsize) {
    return tu_edpt_stream_write(&p_itf.tx_stream, buffer, (uint16_t)bufsize);
}

static uint32_t picoboot_vendor_write_available(void) {
  return tu_edpt_stream_write_available(&p_itf.tx_stream);
}

static uint32_t picoboot_vendor_write_flush(void) {
  return tu_edpt_stream_write_xfer(&p_itf.tx_stream);
}

// Clear the transmit FIFO, and discard any packet already armed for the host.
// A packet left armed is served to the next command, which then answers the
// question before it.
static void picoboot_vendor_write_clear(void) {
  tu_edpt_stream_clear(&p_itf.tx_stream);

  // Clearing the FIFO leaves a packet the controller has already armed, and
  // that one is served to the next command.  The abort takes it back and puts
  // the data toggle back with it, since arming moved it.  A halted endpoint
  // needs none of this - halting took back what it was carrying.  A closed
  // endpoint has nothing armed.
  uint8_t ep_addr = p_itf.tx_stream.ep_addr;
  if (ep_addr != 0 &&
      usbd_edpt_busy(p_itf.rhport, ep_addr) &&
      !usbd_edpt_stalled(p_itf.rhport, ep_addr)) {
    DEBUG("Retracting the armed reply on endpoint %02X", ep_addr);
    usbd_edpt_abort_xfer(p_itf.rhport, ep_addr);
  }
}

// Whether anything queued for the host has still to reach it - bytes in the
// transmit FIFO, or a packet armed and not yet taken.
static bool picoboot_vendor_write_pending(void) {
    return (tu_edpt_stream_write_available(&p_itf.tx_stream) <
            CFG_TUD_PICOBOOT_TX_BUFSIZE) ||
           usbd_edpt_busy(p_itf.rhport, p_itf.tx_stream.ep_addr);
}

//
// Endpoint management
//
static bool picoboot_vendor_is_endpoint_stalled(uint8_t ep_addr) {
    return usbd_edpt_stalled(p_itf.rhport, ep_addr);
}

static void picoboot_vendor_stall_endpoint(uint8_t ep_addr) {
    if (usbd_edpt_stalled(p_itf.rhport, ep_addr)) {
        // Already stalled
        DEBUG("Endpoint %02X already stalled", ep_addr);
        return;
    }

    // A buffer armed on the endpoint and not yet used, a reply packet the host
    // hasn't taken or room for one it hasn't sent, moved the endpoint's data
    // toggle when it was armed.  A halt drops the buffer and leaves the toggle
    // where arming put it, and INTERFACE_RESET releases a halt without touching
    // the toggle.  A host that recovers with INTERFACE_RESET alone would then be
    // a packet out of step in this direction.  The abort takes the buffer back
    // and the toggle with it, so either recovery a host chooses leaves both ends
    // in step.
    if (usbd_edpt_busy(p_itf.rhport, ep_addr)) {
        DEBUG("Retracting the armed buffer on endpoint %02X before halting", ep_addr);
        usbd_edpt_abort_xfer(p_itf.rhport, ep_addr);
    }

    // tinyusb stalling is a bit broken.  I had to add stall_unclaimed in
    // order to allow an unstalled endpoint to then be re-armed.
    DEBUG("Stalling endpoint %02X", ep_addr);
    usbd_edpt_stall_unclaim(p_itf.rhport, ep_addr);
}

static void picoboot_vendor_unstall_endpoint(uint8_t ep_addr, bool is_out) {
    bool was_stalled = usbd_edpt_stalled(p_itf.rhport, ep_addr);
    if (was_stalled) {
        // Again tinyusb unstalling is a bit broken.  It only provides an API
        // to unstall that resets the data toggle, which breaks data pid sync
        // between the host and device when used outside of the scope of
        // SET/CLEAR_FEATURE(ENDPOINT_HALT) requests - which is what picoboot
        // uses (INTERFACE_RESET requests) to re-arm endpoints after a stall.
        // So I added the clear_stall_soft API to allow unstalling without
        // resetting the data toggle.
        DEBUG("Unstalling endpoint %02X", ep_addr);
        usbd_edpt_clear_stall_soft(p_itf.rhport, ep_addr);
    }
    if (is_out) {
        // A stall killed the armed read transfer, so it has to be started
        // again.  Without a stall it is armed already, or closed because the
        // protocol owes the host packets, and the state change that follows
        // this request opens it.
        if (was_stalled) {
            DEBUG("Re-arm OUT endpoint");
            picoboot_vendor_read_clear();
        } else {
            DEBUG("Endpoint %02X was not stalled, just clearing", ep_addr);
            tu_edpt_stream_clear(&p_itf.rx_stream);
        }
    } else {
        DEBUG("Re-arm IN endpoint");
        picoboot_vendor_write_clear();
    }
}

// The acknowledgement the picoboot protocol describes as a zero-length packet.
// Returns false if it could not be queued.
//
// What reaches the wire is a single zero byte rather than a packet of no bytes,
// and the two do the same job.  The endpoint streams this driver is built on
// will not begin a transfer from an empty FIFO, so a packet of no bytes cannot
// be produced through them.  It does not need to be: a host's IN transfer ends
// when it receives a packet shorter than the endpoint's 64 bytes, and one byte
// is short.  The host's read therefore completes exactly as it would on a
// packet of no bytes, returning one byte where the specification describes
// none.
//
// picoboot_rx_cb accepts both forms as the host's acknowledgement in the other
// direction, for the same reason.
//
// The write and the flush are checked separately because each can be refused on
// its own: the write when the transmit FIFO has no room, and the flush when the
// endpoint is already claimed by a transfer that has not completed.
static bool picoboot_vendor_send_zlp(void) {
    uint8_t buf[1] = {0};
    uint8_t sent = picoboot_vendor_write(buf, 1);
    if (sent != 1) {
        LOG("Failed to send ZLP: sent %u bytes", sent);
        return false;
    }
    sent = picoboot_vendor_write_flush();
    if (sent != 1) {
        LOG("Failed to flush ZLP: sent %u bytes", sent);
        return false;
    }
    return true;
}

//
// The transport picobootx's core drives.  There is one interface, so the
// context is only the table's address.
//
static uint32_t tusb_rx_available(pb_tctx_t t) {
    (void)t;
    return picoboot_vendor_available();
}

static uint32_t tusb_rx_read(pb_tctx_t t, void *buf, uint32_t len) {
    (void)t;
    return picoboot_vendor_read(buf, len);
}

static void tusb_rx_clear(pb_tctx_t t) {
    (void)t;
    picoboot_vendor_read_clear();
}

// A phase that owes the host packets, or that has a command to run, takes
// nothing from the host.  Every other phase does.
static void tusb_phase(pb_tctx_t t, pb_phase_t phase) {
    (void)t;
    if (phase == PB_PHASE_IN || phase == PB_PHASE_CLOSED) {
        picoboot_vendor_read_pause();
    } else {
        picoboot_vendor_read_resume();
    }
}

static uint32_t tusb_tx_available(pb_tctx_t t) {
    (void)t;
    return picoboot_vendor_write_available();
}

static uint32_t tusb_tx_write(pb_tctx_t t, const void *buf, uint32_t len) {
    (void)t;
    return picoboot_vendor_write(buf, len);
}

static void tusb_tx_flush(pb_tctx_t t) {
    (void)t;
    picoboot_vendor_write_flush();
}

static void tusb_tx_clear(pb_tctx_t t) {
    (void)t;
    picoboot_vendor_write_clear();
}

static bool tusb_tx_pending(pb_tctx_t t) {
    (void)t;
    return picoboot_vendor_write_pending();
}

static bool tusb_send_ack(pb_tctx_t t) {
    (void)t;
    return picoboot_vendor_send_zlp();
}

static bool tusb_is_stalled(pb_tctx_t t) {
    (void)t;
    return picoboot_vendor_is_endpoint_stalled(p_itf.rx_stream.ep_addr) ||
           picoboot_vendor_is_endpoint_stalled(p_itf.tx_stream.ep_addr);
}

// A closed interface has no endpoints to halt or release, and its queues are
// all there is to clear.
static void tusb_set_stalled(pb_tctx_t t, bool stalled) {
    (void)t;
    uint8_t ep_out = p_itf.rx_stream.ep_addr;
    uint8_t ep_in  = p_itf.tx_stream.ep_addr;
    if (ep_out == 0 || ep_in == 0) {
        tu_edpt_stream_clear(&p_itf.rx_stream);
        tu_edpt_stream_clear(&p_itf.tx_stream);
        return;
    }
    if (stalled) {
        picoboot_vendor_stall_endpoint(ep_out);
        picoboot_vendor_stall_endpoint(ep_in);
    } else {
        picoboot_vendor_unstall_endpoint(ep_out, true);
        picoboot_vendor_unstall_endpoint(ep_in, false);
    }
}

static const picoboot_transport_t k_tinyusb_transport = {
    .rx_available    = tusb_rx_available,
    .rx_read         = tusb_rx_read,
    .rx_clear        = tusb_rx_clear,
    .phase           = tusb_phase,
    .tx_available    = tusb_tx_available,
    .tx_write        = tusb_tx_write,
    .tx_flush        = tusb_tx_flush,
    .tx_clear        = tusb_tx_clear,
    .tx_pending      = tusb_tx_pending,
    .send_ack        = tusb_send_ack,
    .is_stalled      = tusb_is_stalled,
    .set_stalled     = tusb_set_stalled,
};

const picoboot_transport_t *const picoboot_tinyusb = &k_tinyusb_transport;

uint8_t picoboot_tinyusb_ep_out(void) {
    return p_itf.rx_stream.ep_addr;
}

uint8_t picoboot_tinyusb_ep_in(void) {
    return p_itf.tx_stream.ep_addr;
}

//
// USBD Driver API, used by usbd.c
//
void vendord_init(void) {
    tu_memclr(&p_itf, sizeof(p_itf));

    tu_edpt_stream_init(
        &p_itf.rx_stream,
        false,
        false,
        false,
        p_itf.rx_ff_buf,
        CFG_TUD_PICOBOOT_RX_BUFSIZE,
        NULL,
        CFG_TUD_PICOBOOT_EPSIZE
    );

    tu_edpt_stream_init(
        &p_itf.tx_stream,
        false,
        true,
        false,
        p_itf.tx_ff_buf,
        CFG_TUD_PICOBOOT_TX_BUFSIZE,
        NULL,
        CFG_TUD_PICOBOOT_EPSIZE
    );
}

bool vendord_deinit(void) {
    tu_edpt_stream_deinit(&p_itf.rx_stream);
    tu_edpt_stream_deinit(&p_itf.tx_stream);
    return true;
}

// A bus reset, a detach and a change of configuration all end whatever the
// host was doing, and a host that has gone can't send INTERFACE_RESET.  So the
// application is asked to reset the instance, which also releases the lock
// across instances.
void vendord_reset(uint8_t rhport) {
    (void)rhport;

    tu_memclr(&p_itf, ITF_MEM_RESET_SIZE);

    tu_edpt_stream_clear(&p_itf.rx_stream);
    tu_edpt_stream_close(&p_itf.rx_stream);
    tu_edpt_stream_clear(&p_itf.tx_stream);
    tu_edpt_stream_close(&p_itf.tx_stream);

    app_picoboot_reset_cb();
}

uint16_t vendord_open(
    uint8_t rhport,
    const tusb_desc_interface_t *desc_itf,
    uint16_t max_len
) {
    TU_VERIFY(TUSB_CLASS_VENDOR_SPECIFIC == desc_itf->bInterfaceClass, 0);
    const uint8_t* desc_end = (const uint8_t*)desc_itf + max_len;
    const uint8_t* p_desc = tu_desc_next(desc_itf);

    p_itf.rhport  = rhport;
    p_itf.itf_num = desc_itf->bInterfaceNumber;

    while (tu_desc_in_bounds(p_desc, desc_end)) {
        const uint8_t desc_type = tu_desc_type(p_desc);
        if (desc_type == TUSB_DESC_INTERFACE || desc_type == TUSB_DESC_INTERFACE_ASSOCIATION) {
            break; // end of this interface
        } else if (desc_type == TUSB_DESC_ENDPOINT) {
            const tusb_desc_endpoint_t* desc_ep = (const tusb_desc_endpoint_t*) p_desc;
            TU_ASSERT(usbd_edpt_open(rhport, desc_ep));

            // open endpoint stream
            if (tu_edpt_dir(desc_ep->bEndpointAddress) == TUSB_DIR_IN) {
                tu_edpt_stream_t *tx_stream = &p_itf.tx_stream;
                tu_edpt_stream_open(tx_stream, rhport, desc_ep);
                tu_edpt_stream_write_xfer(tx_stream); // flush pending data
            } else {
                tu_edpt_stream_t *rx_stream = &p_itf.rx_stream;
                tu_edpt_stream_open(rx_stream, rhport, desc_ep);
                TU_ASSERT(tu_edpt_stream_read_xfer(rx_stream) > 0, 0); // prepare for incoming data
            }
        }

        p_desc = tu_desc_next(p_desc);
    }

    return (uint16_t)((uintptr_t)p_desc - (uintptr_t)desc_itf);
}

bool vendord_xfer_cb(uint8_t rhport, uint8_t ep_addr, xfer_result_t result, uint32_t xferred_bytes) {
    (void)rhport;
    (void)result;

    if (ep_addr == p_itf.rx_stream.ep_addr) {
        // Put received data to FIFO
        tu_edpt_stream_read_xfer_complete(&p_itf.rx_stream, xferred_bytes);

        // Let the picoboot protocol handler know - this has to go via the
        // application, so it can provide picoboot its state
        app_picoboot_rx_cb(picoboot_vendor_available());

        // Prepare for the next data, unless the protocol has closed the
        // endpoint - the callback above is where it decides.
        picoboot_vendor_read_xfer();
    } else if (ep_addr == p_itf.tx_stream.ep_addr) {
        // Let the picoboot protocol handler know - this has to go via the
        // application, so it can provide picoboot its state
        app_picoboot_tx_cb((uint16_t)xferred_bytes);

        // Try to send more if possible
        tu_edpt_stream_write_xfer(&p_itf.tx_stream);

        // Standard vendor driver sends a ZLP if the last packet is exactly the
        // endpoint size, but for picoboot we want to suppress it ZLPs have a
        // special meaning in the protocol.
    }

    return true;
}
