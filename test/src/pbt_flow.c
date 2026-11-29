// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// Setting a core-suite scenario up, and the two helpers that drive one.
//
// Split from pbt_core.c so the runner and the assertions there can be shared
// with the usb suite, which reaches the library through real tinyusb and has no
// use for the transport fake these depend on.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pbt.h"
#include "pbt_lib.h"


// The 256-byte page buffer WRITE accumulates into.
static uint8_t s_flash_write_buf[256] __attribute__((aligned(4)));

// The library's state and shared blocks, allocated to exactly the size and
// alignment the implementation under test asks for.  Exact rather than a fixed
// buffer with room to spare, because the slack in a buffer is somewhere a write
// past the end of the block lands without the sanitiser seeing it.
static pb_state_block_t *s_state;
static pb_shared_t      *s_shared;

// Whether pbt_start has run this scenario.  A scenario may use only the second
// instance, and an uninitialised state block is not one to run.
static bool s_started;

bool pbt_started(void) {
    return s_started;
}

pb_state_block_t *pbt_state(void) {
    if (!s_state) {
        s_state = pbt_alloc_block(pbt_lib_state_size(), pbt_lib_state_align());
    }
    return s_state;
}

pb_shared_t *pbt_shared(void) {
    if (!s_shared) {
        s_shared = pbt_alloc_block(pbt_lib_shared_size(),
                                   pbt_lib_shared_align());
    }
    return s_shared;
}

pb_state_t pbt_cur_state(void) {
    return pbt_lib_state_of(pbt_state());
}

// Defined in their own translation units.
void pbt_wire_reset(void);
void pbt_ops_reset(void);
void pbt_custom_ops_reset(void);
void pbt_token_reset(void);

void pbt_begin(void) {
    pbt_log_reset();

    pbt_device_reset();
    pbt_wire_reset();
    pbt_plain_reset();
    pbt_ops_reset();
    pbt_custom_ops_reset();
    pbt_token_reset();

    memset(s_flash_write_buf, 0, sizeof(s_flash_write_buf));

    pbt_use_custom    = false;
    pbt_use_flash_buf = true;
    pbt_use_shared    = true;
    pbt_ctx           = NULL;

    s_started = false;
    picoboot_shared_init(pbt_shared(), s_flash_write_buf);
}

void pbt_start(void) {
    picoboot_shared_init(pbt_shared(),
                         pbt_use_flash_buf ? s_flash_write_buf : NULL);
    picoboot_init(
        pbt_state(),
        &picoboot_tinyusb,
        pbt_use_shared ? pbt_shared() : NULL,
        &pbt_ops,
        pbt_use_custom ? &pbt_custom_ops : NULL,
        pbt_ctx
    );
    s_started = true;
}

void pbt_recover(void) {
    if (!pbt_ctrl_interface_reset()) {
        pbt_fail(__FILE__, __LINE__,
                 "the library declined INTERFACE RESET");
        return;
    }
    pbt_pump();

    if (pbt_ep_stalled(PBT_EP_OUT) || pbt_ep_stalled(PBT_EP_IN) ||
        pbt_cur_state() != PB_STATE_IDLE) {
        pbt_fail(__FILE__, __LINE__,
                 "INTERFACE RESET left the device in %s with OUT %s and IN %s",
                 pbt_state_name(pbt_cur_state()),
                 pbt_ep_stalled(PBT_EP_OUT) ? "halted" : "running",
                 pbt_ep_stalled(PBT_EP_IN) ? "halted" : "running");
    }
}

void pbt_plain_start_shared(void) {
    pbt_plain_start(pbt_use_shared ? pbt_shared() : NULL);
}

pb_status_t pbt_plain_run_cmd(const picoboot_cmd_t *cmd) {
    pbt_plain_send_cmd(cmd);
    pbt_pump();
    return (pb_status_t)pbt_plain_status().status_code;
}

pb_status_t pbt_run_cmd(const picoboot_cmd_t *cmd) {
    pbt_host_send_cmd(cmd);
    pbt_pump();

    // A device-to-host command leaves the device waiting for the host's
    // completion packet, and the status block is not updated for the command
    // until that arrives.  A host sends it, so the harness does too.
    if (pbt_cur_state() == PB_STATE_AWAIT_ACK) {
        pbt_host_ack();
        pbt_pump();
    }

    picoboot_status_t status;
    if (!pbt_ctrl_get_status(&status)) {
        pbt_fail(__FILE__, __LINE__,
                 "the library declined GET_COMMAND_STATUS");
        return PB_STATUS_UNKNOWN_ERROR;
    }
    return (pb_status_t)status.status_code;
}
