// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// picobootx's control requests under tinyusb.
//
// Apart from the driver in picobootx_tinyusb.c so that a build without tinyusb
// - the core conformance suite - can compile it against its own stand-in for
// the driver.

#include "picobootx_private.h"
#include "picobootx_tinyusb.h"

bool picoboot_control_xfer_cb(
    pb_state_block_t *state,
    uint8_t rhport,
    uint8_t stage,
    tusb_control_request_t const *req
) {
    // Handle CLEAR_FEATURE(ENDPOINT_HALT) requests from the host to unstall our endpoints.
    if ((req->bmRequestType_bit.type == TUSB_REQ_TYPE_STANDARD) &&
        (req->bRequest == TUSB_REQ_CLEAR_FEATURE) &&
        (req->wValue == TUSB_REQ_FEATURE_EDPT_HALT)) {
        uint8_t ep = (uint8_t)(req->wIndex & 0xFFu);
        uint8_t ep_out = picoboot_tinyusb_ep_out();
        if (ep == ep_out || ep == picoboot_tinyusb_ep_in()) {
            if (stage == CONTROL_STAGE_SETUP) {
                DEBUG("CTRL: CLEAR_FEATURE(ENDPOINT_HALT) for EP%02x", ep);
                // tinyusb will have unstalled the endpoint by the time we get
                // here - we need to re-arm the endpoint
                if (ep == ep_out) {
                    DEBUG("Re-arming OUT endpoint");
                    picoboot_tinyusb->rx_clear(&picoboot_tinyusb);
                } else {
                    DEBUG("Re-arming IN endpoint");
                    picoboot_tinyusb->tx_clear(&picoboot_tinyusb);
                }
                // Do not touch the state machine, this is how the bootrom
                // implementation handles it.
                return tud_control_status(rhport, req);
            }
            return true;
        }
    }

    if ((req->bmRequestType_bit.type != TUSB_REQ_TYPE_CLASS &&
         req->bmRequestType_bit.type != TUSB_REQ_TYPE_VENDOR) ||
        req->bmRequestType_bit.recipient != TUSB_REQ_RCPT_INTERFACE) {
        DEBUG("CTRL: ignore type=%u recipient=%u",
            req->bmRequestType_bit.type, req->bmRequestType_bit.recipient);
        return false;
    }

    switch (req->bRequest) {
        case PICOBOOT_BREQUEST_INTERFACE_RESET:
            if (stage == CONTROL_STAGE_SETUP) {
                DEBUG("CTRL: IR");
                picoboot_reset(state);
                return tud_control_status(rhport, req);
            }
            return true;

        case PICOBOOT_BREQUEST_GET_CMD_STATUS:
            if (stage == CONTROL_STAGE_SETUP) {
                DEBUG("CTRL: GCS");
                // tinyusb sends from this pointer during the data stage, and
                // the status block stays put for as long as the state block.
                return tud_control_xfer(rhport, req,
                                        (void *)picoboot_status(state),
                                        sizeof(picoboot_status_t));
            }
            return true;

        default:
            DEBUG("CTRL: unknown request 0x%02x", req->bRequest);
            return false;
    }
}
