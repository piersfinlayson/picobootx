// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// The application carrying picobootx.
//
// picobootx does not own its state block, and its vendor driver calls the
// application when the wire moves, exactly as it does on a device.  This file is
// that application: the state block, the shared block and its flash write
// buffer, the callbacks the driver reaches for, and the task the main loop
// turns.  A scenario may start a second instance on the shared block too, as
// a device can run an I2C one beside USB.
//
// It is apart from the host driving the bus because there are two such hosts and
// only one application.  usbt_host.c models a host inside the process, and the
// usbip bridge lets a real one drive it from outside the process.  Both link
// this, unchanged.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tusb.h"
#include "usbt.h"
#include "pbt_lib.h"
#include "usbt_dcd.h"


static uint8_t s_flash_write_buf[256] __attribute__((aligned(4)));

// Whether picoboot_init has been called.  Before it has, the state block holds
// nothing, and handing it to the library would be worse than declining.
static bool s_started;

// Whether usbt_app_task turns picobootx's task.  See usbt_run_picoboot_task.
static bool s_run_task = true;

// Whether app_picoboot_rx_cb turns it too.  See usbt_run_task_in_rx_cb.
static bool s_task_in_rx_cb;

// The library's state and shared blocks, allocated to exactly the size and
// alignment the implementation under test asks for.  See pbt_alloc_block.
static pb_state_block_t *s_state;
static pb_shared_t      *s_shared;

pb_state_block_t *usbt_state(void) {
    if (!s_state) {
        s_state = pbt_alloc_block(pbt_lib_state_size(), pbt_lib_state_align());
    }
    return s_state;
}

pb_shared_t *usbt_shared(void) {
    if (!s_shared) {
        s_shared = pbt_alloc_block(pbt_lib_shared_size(),
                                   pbt_lib_shared_align());
    }
    return s_shared;
}

pb_state_t usbt_cur_state(void) {
    return pbt_lib_state_of(usbt_state());
}

// Put the application back to before picoboot_init, which is where a device is
// when it powers up.  Whatever brings the stack up calls this first.
void usbt_app_reset(void) {
    s_started       = false;
    s_run_task      = true;
    s_task_in_rx_cb = false;
    pbt_plain_reset();
}

void app_picoboot_rx_cb(uint32_t available_bytes) {
    picoboot_rx_cb(usbt_state(), available_bytes);
    if (s_task_in_rx_cb) {
        picoboot_task(usbt_state());
    }
}

void app_picoboot_tx_cb(uint32_t sent_bytes) {
    picoboot_tx_cb(usbt_state(), sent_bytes);
}

// A bus reset, a detach and a change of configuration.  tinyusb resets the
// driver on every enumeration, which comes before picoboot_init in some
// scenarios, and an uninitialised state block is not the library's to reset.
void app_picoboot_reset_cb(void) {
    if (s_started) {
        pbt_log("app_reset", 0, 0, 0, 0);
        picoboot_reset(usbt_state());
    }
}

// Defined in pbt_ops.c, which every suite shares.
void pbt_ops_reset(void);

// picobootx's state machine runs from the application's loop, exactly as it does
// on a device, so whatever pumps tud_task pumps this alongside it.
void usbt_app_task(void) {
    if (s_started && s_run_task) {
        picoboot_task(usbt_state());
    }
    pbt_plain_task();
}

void usbt_run_picoboot_task(bool run) {
    s_run_task = run;
}

void usbt_run_task_in_rx_cb(bool run) {
    s_task_in_rx_cb = run;
}

// A control transfer on the vendor interface belongs to picobootx.  tinyusb
// hands it to the application, and the application passes it on — this is what
// carries INTERFACE RESET and GET_COMMAND_STATUS.
bool tud_vendor_control_xfer_cb(uint8_t rhport, uint8_t stage,
                                tusb_control_request_t const *request) {
    if (!s_started) {
        return false;
    }
    return picoboot_control_xfer_cb(usbt_state(), rhport, stage, request);
}

void usbt_start_picoboot(void) {
    pbt_ops_reset();

    picoboot_shared_init(usbt_shared(), s_flash_write_buf);
    picoboot_init(usbt_state(), &picoboot_tinyusb, usbt_shared(), &pbt_ops,
                  NULL, NULL);
    s_started = true;
}
