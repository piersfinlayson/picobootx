// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

#ifndef PICOBOOTX_PRIVATE_H
#define PICOBOOTX_PRIVATE_H

#include <stddef.h>
#include "picobootx.h"

#ifdef __cplusplus
extern "C" {
#endif

// Logging macros
#if defined(PICOBOOT_LOGGING) && (PICOBOOT_LOGGING == 1)
#if !defined(DEBUG)
extern void picoboot_debug(const char *fmt, ...);
#define DEBUG(...) picoboot_debug(__VA_ARGS__)
#endif // DEBUG
#if !defined(LOG)
extern void picoboot_log(const char *fmt, ...);
#define LOG(...) picoboot_log(__VA_ARGS__)
#endif // LOG
#if !defined(ERROR)
extern void picoboot_error(const char *msg, ...);
#define ERR(...) picoboot_error(__VA_ARGS__)
#endif // ERROR
#else // !PICOBOOT_LOGGING
#if !defined(DEBUG)
#define DEBUG(...) do {} while(0)
#endif // DEBUG
#if !defined(LOG)
#define LOG(...) do {} while(0)
#endif // LOG
#if !defined(ERR)
#define ERR(...) do {} while(0)
#endif // ERR
#endif // PICOBOOT_LOGGING

// How much of a device to host answer the pump can hold at once, and so the most
// room it can offer a fill however large the transmit FIFO is.  This is
// internal to the library.  An integrator's fill is told the room it is given,
// on every call.
#define PB_DATA_IN_BUF_SIZE 64u

// ---------------------------------------------------------------------------
// Command IDs — internal to the library
// ---------------------------------------------------------------------------

typedef enum {
    PB_CMD_EXCLUSIVE_ACCESS = 0x01,
    PB_CMD_REBOOT           = 0x02,   // RP2040 only, stub on RP2350
    PB_CMD_FLASH_ERASE      = 0x03,
    PB_CMD_WRITE            = 0x05,
    PB_CMD_EXIT_XIP         = 0x06,   // no-op on RP2350
    PB_CMD_ENTER_XIP        = 0x07,   // no-op on RP2350
    PB_CMD_EXEC             = 0x08,   // not supported on RP2350 bootrom; repurposed here
    PB_CMD_VECTORIZE_FLASH  = 0x09,   // not supported on RP2350
    PB_CMD_REBOOT2          = 0x0a,
    PB_CMD_OTP_WRITE        = 0x0d,
    PB_CMD_READ             = 0x84,   // bit 7 set: IN direction
    PB_CMD_GET_INFO         = 0x8b,   // bit 7 set: IN direction
    PB_CMD_OTP_READ         = 0x8c,   // bit 7 set: IN direction
} pb_cmd_id_t;

// REBOOT2 flag that stops the reboot routine returning.  See reboot2 in
// picobootx.h.
#define PB_REBOOT2_FLAG_NO_RETURN_ON_SUCCESS 0x100u

// ---------------------------------------------------------------------------
// Control request codes
// ---------------------------------------------------------------------------

#define PICOBOOT_BREQUEST_INTERFACE_RESET  0x41u
#define PICOBOOT_BREQUEST_GET_CMD_STATUS   0x42u

// ---------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------

typedef enum {
    PB_STATE_IDLE,        // waiting for a 32-byte command on BULK_OUT
    PB_STATE_DATA_OUT,    // accumulating host->device data (WRITE, OTP_WRITE)
    PB_STATE_DATA_IN,     // streaming device->host data (READ, GET_INFO, OTP_READ)
    PB_STATE_CUSTOM_IN,   // streaming device->host data for a custom (alternative
                          // magic) command, via picoboot_custom_ops_t.fill
    PB_STATE_AWAIT_ZLP,   // ZLP sent on IN; waiting for tx completion callback
    PB_STATE_AWAIT_ACK,   // IN data transfer complete; waiting for host's
                          // completion packet on OUT (IN-direction commands only)
    PB_STATE_STALLED,     // bulk endpoints stalled; awaiting GET_COMMAND_STATUS
    PB_STATE_ERASE,       // FLASH_ERASE in progress, one block per task pass
} pb_state_t;
extern const char * const pb_state_to_str[];

// ---------------------------------------------------------------------------
// Per-command dispatch table
// ---------------------------------------------------------------------------

// Returns the expected transfer_len from the command args for commands where
// it is not statically zero.  NULL means transfer_len is always 0.
typedef uint32_t (*pb_get_transfer_len_fn)(const picoboot_cmd_t *cmd);

// Prepares for data in and data out transfers.
typedef pb_status_t (*pb_data_prepare_fn)(
    pb_state_block_t *s,
    const picoboot_cmd_t *cmd,
    void *ctx
);

// Convention:
//   *done = true                          : transfer complete
//   *done = false, *bytes_written > 0     : data produced, more may follow
//   *done = false, *bytes_written == 0    : insufficient space for next item, retry
typedef pb_status_t (*pb_data_in_fill_fn)(
    pb_state_block_t *s,
    uint8_t *buf,
    uint32_t max_len,
    uint32_t *bytes_written,
    bool *done,
    void *ctx
);

typedef pb_status_t (*pb_data_out_consume_fn)(
    pb_state_block_t *s,
    const uint8_t *buf,
    uint32_t len,
    bool *done,
    void *ctx
);

typedef struct {
    uint8_t                  cmd_id;
    pb_cmd_category_t        category;
    uint8_t                  cmd_size;
    pb_get_transfer_len_fn   get_transfer_len;
    bool                     skip_tlen_check;
    pb_data_prepare_fn       prepare;
    union {
        pb_data_in_fill_fn    fill;
        pb_data_out_consume_fn consume;
    };
} pb_cmd_table_entry_t;

// ---------------------------------------------------------------------------
// Per-command in-progress state (union — only one active at a time)
// ---------------------------------------------------------------------------

typedef struct {
    uint32_t addr;               // current read address
    uint32_t remaining;          // bytes left to send
} pb_in_read_t;

typedef struct {
    uint32_t param0;             // dParam0, handed back to every get_info call
    uint32_t transfer_remaining; // bytes still owed to host
    uint8_t  answer_words;       // words the answer is, as get_info_prepare said
    uint8_t  answer_sent;        // words of it already sent
    uint8_t  type;               // pb_info_type_t, one of the four the library gates to
    bool     count_sent;         // whether the leading count word has gone
} pb_in_get_info_t;
_Static_assert(PICOBOOT_INFO_MAX_ANSWER_WORDS <= 255u,
               "answer_words and answer_sent must hold an answer's word count");

typedef struct {
    uint16_t current_row;        // next row to access
    uint16_t rows_remaining;     // rows not yet transferred
    uint8_t  ecc;                // 0=raw (4 bytes/row), 1=ECC (2 bytes/row)
} pb_otp_access_t;

typedef struct {
    uint32_t addr;               // next address to erase
    uint32_t remaining;          // bytes left to erase
} pb_erase_t;

typedef struct {
    uint32_t addr;              // current write address, advances as data consumed
    uint32_t expected;          // total bytes expected from host
    uint32_t received;          // bytes received so far
    bool     is_flash;          // true if destination is flash
    uint16_t page_offset;       // bytes accumulated in flash_write_buf (flash only)
} pb_out_write_t;

// ---------------------------------------------------------------------------
// State block definition
// ---------------------------------------------------------------------------

struct pb_shared {
    uint8_t                     *flash_write_buf; // NULL = WRITE to flash disabled
    bool                         busy;            // an instance holds the lock
    uint8_t                      reserved[3];
};

struct pb_state_block {
    // Configuration — set once at init, never modified
    pb_tctx_t                    transport;       // 4 bytes
    const picoboot_ops_t        *ops;             // 4 bytes
    const picoboot_custom_ops_t *custom;          // 4 bytes
    void                        *ctx;             // 4 bytes
    pb_shared_t                 *shared;          // 4 bytes.  NULL = no lock,
                                                  // no flash write buffer

    // State machine
    uint8_t                      state;           // pb_state_t

    // Whether the fill has produced everything the transfer asked for.  The
    // bytes are queued rather than taken then, so the pump waits on the wire
    // instead of asking a finished fill for more.
    bool                         data_in_filled;

    // Whether this instance holds the shared block's lock.
    bool                         holds_lock;
    uint8_t                      reserved;

    // Status returned by GET_COMMAND_STATUS.  Its token and cmd_id are the
    // current command's, and are read from here while the command runs.
    picoboot_status_t            status;          // 16 bytes (packed struct)

    // Bytes of the current device->host transfer the host has still to be
    // sent, counting down from dTransferLength.  The pump offers a fill no
    // more than this, so no fill can put more on the bulk pipe than the host
    // asked for.
    uint32_t                     data_in_remaining; // 4 bytes

    // Per-command state — only one member is ever live at a time.  These are
    // mutually exclusive by command category: read/get_info/otp/write belong
    // to a data phase, and custom_cmd to a custom-magic command (which is never
    // a built-in).
    union {
        pb_in_read_t      read;         //  8 bytes
        pb_in_get_info_t  get_info;     // 12 bytes
        pb_otp_access_t   otp;          //  8 bytes
        pb_out_write_t    write;        // 16 bytes
        pb_erase_t        erase;        //  8 bytes
        picoboot_cmd_t    custom_cmd;   // 32 bytes (largest); the command being
                                        // served by picoboot_custom_ops_t.fill
    } xfer;                             // 32 bytes

};

// Verify PICOBOOT_STATE_SIZE and PICOBOOT_SHARED_SIZE match the structs.
// If either fires, update the constant in picobootx.h.
//
// The constants state how much an integrator allocates on the device, where a
// pointer is four bytes.  A host test build has wider pointers, so the blocks
// are larger there and the constants cannot describe them.  The constants are
// the device's, so the checks are the device's.  A host build sizes its own
// allocation from sizeof instead.
#if !defined(PICOBOOTX_HOST_TEST)
_Static_assert(sizeof(struct pb_state_block) == PICOBOOT_STATE_SIZE,
               "PICOBOOT_STATE_SIZE in picobootx.h does not match sizeof(pb_state_block)");
_Static_assert(sizeof(struct pb_shared) == PICOBOOT_SHARED_SIZE,
               "PICOBOOT_SHARED_SIZE in picobootx.h does not match sizeof(pb_shared)");
#endif

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

static inline bool pb_cmd_is_in(uint8_t cmd_id) {
    return (cmd_id & PICOBOOT_DIR_IN) != 0u;
}

void pb_set_status(pb_state_block_t *s, pb_status_t code, bool in_progress);
void pb_stall(pb_state_block_t *s, pb_status_t code);
void pb_send_zlp(pb_state_block_t *s);

#ifdef __cplusplus
}
#endif

#endif // PICOBOOTX_PRIVATE_H
