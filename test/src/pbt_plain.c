// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// A second instance, on a transport that neither acknowledges nor halts.
//
// This is the shape of an I2C register interface: a command is a 32-byte
// write, data moves as bytes in either direction, and the status is read rather
// than signalled.  The host side here follows the same rules - a write is taken
// only in the phase it belongs to, and a read returns bytes only in IN - so a
// scenario can run the protocol over it as an I2C host would.
//
// It shares pbt_ops, the custom ops, pbt_ctx and the shared block with the
// first instance, which is what lets a scenario show the lock between the two.

#include <string.h>

#include "pbt.h"
#include "pbt_lib.h"

#define PBT_PLAIN_RX 256u
#define PBT_PLAIN_TX 64u

// The context word the library is handed.  Its first word is the table's
// address, as picobootx.h requires, and there is one instance so nothing else
// is needed.
static const picoboot_transport_t *s_table;

static uint8_t  s_rx[PBT_PLAIN_RX];
static uint32_t s_rx_len;
static uint32_t s_rx_pos;

static uint8_t  s_tx[PBT_PLAIN_TX];
static uint32_t s_tx_len;

static pb_phase_t s_phase;
static bool       s_started;

static pb_state_block_t *s_state;

static uint32_t plain_rx_available(pb_tctx_t t) {
    (void)t;
    return s_rx_len - s_rx_pos;
}

static uint32_t plain_rx_read(pb_tctx_t t, void *buf, uint32_t len) {
    uint32_t avail = plain_rx_available(t);
    uint32_t n     = len < avail ? len : avail;
    memcpy(buf, s_rx + s_rx_pos, n);
    s_rx_pos += n;
    return n;
}

static void plain_rx_clear(pb_tctx_t t) {
    pbt_log("plain_rx_clear", plain_rx_available(t), 0, 0, 0);
    s_rx_len = 0;
    s_rx_pos = 0;
}

static void plain_phase(pb_tctx_t t, pb_phase_t phase) {
    (void)t;
    pbt_log("plain_phase", (uint32_t)phase, 0, 0, 0);
    s_phase = phase;
}

static uint32_t plain_tx_available(pb_tctx_t t) {
    (void)t;
    return PBT_PLAIN_TX - s_tx_len;
}

static uint32_t plain_tx_write(pb_tctx_t t, const void *buf, uint32_t len) {
    uint32_t space = plain_tx_available(t);
    uint32_t n     = len < space ? len : space;
    memcpy(s_tx + s_tx_len, buf, n);
    s_tx_len += n;
    return n;
}

// Bytes are served as the host reads them, so there is nothing to start.
static void plain_tx_flush(pb_tctx_t t) {
    (void)t;
}

static void plain_tx_clear(pb_tctx_t t) {
    (void)t;
    pbt_log("plain_tx_clear", s_tx_len, 0, 0, 0);
    s_tx_len = 0;
}

static bool plain_tx_pending(pb_tctx_t t) {
    (void)t;
    return s_tx_len > 0u;
}

static const picoboot_transport_t k_plain = {
    .rx_available = plain_rx_available,
    .rx_read      = plain_rx_read,
    .rx_clear     = plain_rx_clear,
    .phase        = plain_phase,
    .tx_available = plain_tx_available,
    .tx_write     = plain_tx_write,
    .tx_flush     = plain_tx_flush,
    .tx_clear     = plain_tx_clear,
    .tx_pending   = plain_tx_pending,
    .send_ack     = NULL,
    .is_stalled   = NULL,
    .set_stalled  = NULL,
};

void pbt_plain_reset(void) {
    s_table   = &k_plain;
    s_rx_len  = 0;
    s_rx_pos  = 0;
    s_tx_len  = 0;
    s_phase   = PB_PHASE_COMMAND;
    s_started = false;
}

pb_state_block_t *pbt_plain_state(void) {
    if (!s_state) {
        s_state = pbt_alloc_block(pbt_lib_state_size(), pbt_lib_state_align());
    }
    return s_state;
}

pb_state_t pbt_plain_cur_state(void) {
    return pbt_lib_state_of(pbt_plain_state());
}

void pbt_plain_start(pb_shared_t *shared) {
    picoboot_init(
        pbt_plain_state(),
        &s_table,
        shared,
        &pbt_ops,
        pbt_use_custom ? &pbt_custom_ops : NULL,
        pbt_ctx
    );
    s_started = true;
}

void pbt_plain_task(void) {
    if (s_started) {
        picoboot_task(pbt_plain_state());
    }
}

void pbt_plain_send(const void *data, uint32_t len) {
    bool command = s_phase == PB_PHASE_COMMAND && len == PICOBOOT_CMD_LEN;
    if (!command && s_phase != PB_PHASE_OUT) {
        pbt_log("plain_discarded", len, (uint32_t)s_phase, 0, 0);
        return;
    }
    if (s_rx_pos > 0u) {
        memmove(s_rx, s_rx + s_rx_pos, s_rx_len - s_rx_pos);
        s_rx_len -= s_rx_pos;
        s_rx_pos = 0;
    }
    if (s_rx_len + len > PBT_PLAIN_RX) {
        pbt_fail(__FILE__, __LINE__,
                 "a host write of %u bytes overruns the plain receive queue, "
                 "which holds %u", len, s_rx_len);
        return;
    }
    memcpy(s_rx + s_rx_len, data, len);
    s_rx_len += len;
    pbt_log("plain_write", len, 0, 0, 0);
}

void pbt_plain_send_cmd(const picoboot_cmd_t *cmd) {
    pbt_plain_send(cmd, (uint32_t)sizeof(*cmd));
}

uint32_t pbt_plain_read(void *buf, uint32_t len) {
    uint32_t n = 0;
    if (s_phase == PB_PHASE_IN) {
        n = len < s_tx_len ? len : s_tx_len;
        memcpy(buf, s_tx, n);
        memmove(s_tx, s_tx + n, s_tx_len - n);
        s_tx_len -= n;
    }
    pbt_log("plain_read", len, n, 0, 0);
    return n;
}

picoboot_status_t pbt_plain_status(void) {
    picoboot_status_t status;
    memcpy(&status, picoboot_status(pbt_plain_state()), sizeof(status));
    return status;
}

pb_phase_t pbt_plain_phase(void) {
    return s_phase;
}
