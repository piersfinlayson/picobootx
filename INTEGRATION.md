# Integration Guide - the C library

This is the C picobootx in [src](src) and [include](include).  The Rust crates in [rust](rust) are integrated by adding them to a `Cargo.toml`, and each carries its own documentation on [docs.rs](https://docs.rs/picobootx), with [examples/embassy](examples/embassy) a complete device built on them.

picobootx is designed to be integrated in a larger embedded application, that includes USB.  picobootx was developed specifically to work with the tinyusb USB stack.  The guidance that follows assumes you are using tinyusb, but the general principles should apply to other USB stacks as well.

There is a complete, working, bare-metal, picobootx tinyusb example in the [examples/tinyusb](examples/tinyusb) directory which acts as a reference implementation for the steps outlined below.  You can build and run this example as-is, and then modify it as needed to integrate picobootx into your own application.

Steps:

1. Include the picobootx header file
2. Implement picoboot protocol handling - or select the defaults
3. Allocate memory for picoboot
4. Initialise picobootx
5. Call the picoboot task function regularly in your main loop
6. Call picobootx's USB event callbacks from the appropriate places in your application
6a. Serve another transport as well (optional)
7. Add picobootx's files to your build system
8. Place the `.ramfunc` section in RAM, and copy it at startup
9. Build and run

## 1. Include the Header

Include the picobootx header, and the tinyusb transport's, in your code:

```c
#include "picobootx.h"
#include "picobootx_tinyusb.h"
```

`picobootx.h` doesn't include anything from tinyusb.  `picobootx_tinyusb.h` includes `tusb.h`.

## 2. Protocol Handling

picobootx allows you to customize most aspects of how picobootx actually responds to the protocol, including whether to support specific commands or not.

This guide will cover using the default implemenations.  To implement custom handling, use the default implementations in [picobootx_impl.c](src/picobootx_impl.c) as a basis.

To use the defaults, put in this your code:

```c
// Use the default implementations
static const picoboot_ops_t picoboot_ops = {
    .exclusive_access   = picoboot_default_exclusive_access,
    .exit_xip           = picoboot_default_exit_xip,
    .enter_xip          = picoboot_default_enter_xip,
    .reboot2            = picoboot_default_reboot2,
    .read_prepare       = picoboot_default_read_prepare, 
    .read               = picoboot_default_read,
    .write_prepare      = picoboot_default_write_prepare,
    .write              = picoboot_default_write,
    .otp_read           = picoboot_default_otp_read,
    .otp_write          = picoboot_default_otp_write,
    .get_info_prepare   = picoboot_default_get_info_prepare,
    .get_info           = picoboot_default_get_info,
    .flash_page_write   = picoboot_default_flash_page_write,
    .flash_erase_prepare = picoboot_default_flash_erase_prepare,
    .flash_erase        = picoboot_default_flash_erase,
};
```

## 3. Allocate Memory

The easiest way to allocate memory for picobootx is to statically allocate a `pb_state_block_t` structure.  However, if you have a heap or other allocate, you can allocate it dynamically.

To statically allocate:

```c
// Ensure 4 byte alignment and use PICOBOOT_STATE_SIZE from picobootx.h to
// size the buffer correctly
static uint32_t picoboot_state_buf[PICOBOOT_STATE_SIZE / 4];

// Set up a convenient pointer to the state block
#define picoboot_state ((pb_state_block_t *)picoboot_state_buf)
```

Flash writes also require a shared block, which holds the 256-byte flash write buffer:

```c
static uint32_t picoboot_shared_buf[PICOBOOT_SHARED_SIZE / 4];
#define picoboot_shared ((pb_shared_t *)picoboot_shared_buf)

static uint8_t flash_write_buf[256] __attribute__((aligned(4)));
```

## 4. Initialise picobootx

In main, or elsewhere, but before picobootx is used and before `tusb_init`, call `picoboot_shared_init` and `picoboot_init`.

`picoboot_shared_init` takes:
- the pointer to the shared block
- optional pointer to the 256 byte buffer for flash write support (NULL if flash writes are not supported).  The boot ROM reads it with flash out of execute-in-place, so it must not be in flash or in PSRAM, which answers through the same interface.  picobootx doesn't check where it is.

`picoboot_init` takes:
- the pointer to picobootx's state block
- the transport, `&picoboot_tinyusb` for tinyusb
- optional pointer to the shared block (NULL leaves flash writes unsupported)
- your operations struct
- optional pointer to custom protocol support (NULL if not used) - see [Custom Commands](#4a-custom-commands-optional)
- optional pointer to custom context to be passed to protocol support functions (NULL if not required, e.g. because your protocol support functions don't need any context).

The tinyusb transport reads its endpoint addresses from the descriptor tinyusb opens it with.

Example:

```c
picoboot_shared_init(picoboot_shared, flash_write_buf);

picoboot_init(
    picoboot_state,
    &picoboot_tinyusb,      // Served over tinyusb
    picoboot_shared,        // Flash write buffer
    &picoboot_ops,
    NULL,                   // No custom protocol support
    NULL                    // No custom context needed
);
```

## 4a. Custom Commands (optional)

The PICOBOOT command header carries a magic value, and picobootx dispatches any command whose magic matches your own to you instead of handling it itself.  That gives you a command ID space entirely separate from PICOBOOT's, with no risk of colliding with it now or in future.

Supply a `picoboot_custom_ops_t` to `picoboot_init` (the fifth argument, `NULL` above):

```c
static pb_status_t my_dispatch(
    const picoboot_cmd_t *cmd,
    uint8_t *buf,
    uint32_t buf_len,
    uint32_t *bytes_written,
    void *ctx
);

static const picoboot_custom_ops_t my_custom_ops = {
    .magic    = MY_MAGIC,       // must differ from PICOBOOT_MAGIC
    .dispatch = my_dispatch,
    .fill     = NULL,           // optional; see below
};
```

`dispatch` runs for every command carrying your magic.  For a command with no data phase (`transfer_len == 0`) that is all that happens: return `PB_STATUS_OK` and picobootx sends the host a zero-length packet, or return any other status to stall.

To return data to the host, set the optional `fill` callback as well.  A command whose `cmd_id` has `PICOBOOT_DIR_IN` set and whose `transfer_len` is non-zero is then handled in two stages: `dispatch` runs first, taking the "prepare" role - validate the request there, and stall by returning a non-`PB_STATUS_OK` status - and then `fill` is called repeatedly until the transfer is complete.  Each call writes up to `max_len` bytes, sets `*bytes_written`, and sets `*done` when there is nothing further to send.  Writing nothing without setting `*done` means "no room for the next item, call me again".

**`fill` keeps its own position.** picobootx holds no cursor on your behalf; it hands you the command on every call, so track your progress in your own `ctx`.  Leaving `fill` as `NULL` means custom commands cannot return data, and such a command is stalled with `PB_STATUS_UNKNOWN_CMD`.

A host-to-device data phase on a custom command is not supported, and is stalled with `PB_STATUS_UNKNOWN_CMD`.

## 5. picoboot Task Function

picobootx must be called regularly to do its work.  The simplest way to do this is to call `picoboot_task` in your main loop alongside other tasks, such as `tud_task()` if you are using tinyusb.

```c
while (1) {
    tud_task();
    picoboot_task(picoboot_state);
}
```

## 6. USB Event Callbacks

picobootx requires notification of certain USB events, in particular:
1. Received data on the picoboot OUT endpoint
2. Transmission complete on the picoboot IN endpoint
3. A bus reset, a detach, or a change of configuration
4. Control requests to the picoboot interface

For the first three, implement `app_picoboot_rx_cb()`, `app_picoboot_tx_cb()` and `app_picoboot_reset_cb()`.  Each calls the matching picobootx function with picobootx's state.

This is shown in the following example:

```c
void app_picoboot_rx_cb(uint32_t available_bytes) {
    picoboot_rx_cb(picoboot_state, available_bytes);
}
void app_picoboot_tx_cb(uint32_t sent_bytes) {
    picoboot_tx_cb(picoboot_state, sent_bytes);
}
void app_picoboot_reset_cb(void) {
    picoboot_reset(picoboot_state);
}
```

A host that has disconnected can't send INTERFACE_RESET.  The reset callback returns the instance to waiting for a command.

Your application must also implement the appropriate control request handler for your tinyusb stack and call `picoboot_control_xfer_cb()` from it.  For tinyusb this might look like this:

```c
bool tud_vendor_control_xfer_cb(
    uint8_t rhport,
    uint8_t stage,
    tusb_control_request_t const *request
) {
    // Try picobootx first
    if (picoboot_control_xfer_cb(picoboot_state, rhport, stage, request)) {
        // picobootx handled this request, so we are done
        return true;
    }

    // Handle other control requests here as required by your application,
    // such as MS OS 2.0 descriptor requests.

    return false;
}
```

## 6a. Another Transport (optional)

One build can serve PICOBOOT over more than one transport, for example USB and I2C.  Each transport has its own state block and its own call to `picoboot_init`, and they share one shared block.  One command runs at a time across them: a command arriving while another instance has one in progress fails with `PB_STATUS_INVALID_STATE`.

A transport implements the functions in `picoboot_transport_t`.  The context passed to `picoboot_init` is the address of the first word of the transport's own context, and that word holds the address of its table:

```c
typedef struct {
    const picoboot_transport_t *table;  // must be first
    // ... the transport's own state
} my_transport_t;

static my_transport_t my_transport = { .table = &my_table };

picoboot_init(my_state, &my_transport.table, picoboot_shared, &picoboot_ops,
              NULL, NULL);
```

Each function is passed that context and casts it back to `my_transport_t *`.

A transport without acknowledgements leaves `send_ack` NULL.  A command then completes as soon as it has run, and a device-to-host transfer as soon as the host has the last byte.  A transport that doesn't halt leaves `is_stalled` and `set_stalled` NULL.  After a failure the status is set, both queues are discarded and the next command is taken.

The transport calls `picoboot_status` to report the status, and `picoboot_reset` to reset the instance.  A reset abandons any command in progress and releases the lock, so a transport whose host can go away mid-command resets its instance when that happens.

A device that can tell a host has stopped part way through a command, for example after a period with no transfer in either direction, calls `picoboot_abort`.  It ends the command as failed, or as succeeded where the command sends data to the host and the host already has all of it, and releases the lock, so the next command from any instance can run.  picobootx doesn't have a clock, so when to call it is up to the application.

Call `picoboot_task` for every instance.  Call every picobootx function, for every instance, from the same thread, for example the main loop rather than an interrupt handler.

## 7. Build System

The Makefile fragment [picobootx.mk](picobootx.mk) contains definitions of the source files and include path that are required to build picobootx.  Include this in your build system as appropriate and link the object files into your final binary.

## 8. Place `.ramfunc` in RAM

An erase and a flash page program both take flash out of execute-in-place, so the parts of those sequences that run while flash is unreadable are placed in the `.ramfunc` section.  A section name places nothing on its own — your linker script decides where `.ramfunc` lands, and your startup decides whether its bytes are carried there.  A build missing either links without a warning, and what the erase or the program jumps into is a flash that has stopped answering or a RAM nothing filled.

[ci/check-ramfunc-c.sh](ci/check-ramfunc-c.sh) reads an ELF and says whether the link did both.  Point it at yours.

Your linker script needs an output section for it, in RAM and loaded from flash.  This is [the example's](examples/tinyusb/pico-sdkless-repo/examples/common/common.ld):

```text
.ramfunc ORIGIN(RAM) : AT(__text_end) {
    __ramfunc_start = .;
    *(.ramfunc*)
    . = ALIGN(4);
    __ramfunc_end = .;
}
__ramfunc_load = LOADADDR(.ramfunc);
```

The star in `*(.ramfunc*)` matters.  picobootx reads a marker word in `.ramfunc.mark` to tell whether your startup copy ran, and a script matching `.ramfunc` exactly leaves it behind, which refuses an erase on a device that would have worked.

and your reset handler needs to copy it, before anything erases or programs flash:

```c
extern uint32_t __ramfunc_start;  // Start of .ramfunc in RAM
extern uint32_t __ramfunc_end;    // End of .ramfunc in RAM
extern uint32_t __ramfunc_load;   // Where its bytes are loaded from

memcpy(&__ramfunc_start, &__ramfunc_load,
       (unsigned int)((char *)&__ramfunc_end - (char *)&__ramfunc_start));
```

The two casts are what makes the length a count of bytes.  A linker symbol declared `extern uint32_t` — which is how these are usually written, and how the section addresses in your `.data` and `.bss` copies are written too — subtracts to a count of **words**, so a `memcpy` handed that copies a quarter of the section and leaves the rest of the erase routine as whatever RAM held at reset.  That is a working boot and a flash erase that runs into rubbish, so nothing points at the copy when it goes wrong.

## 9. Build and Run

Assuming your device is exposing VID/PID 2e8a:000f (the default RP2350 VID/PID), you can test using `picotool` as follows:

```bash
picotool info -a
```

Sample result:

```text
Program Information
 target chip:         RP2350
 image type:          ARM Secure

Fixed Pin Information
 none

Build Information
 none

Metadata Block 1
 address:             0x100001c0
 next block address:  0x100001c0
 block type:          image def
 target chip:         RP2350
 image type:          ARM Secure

Metadata Block 2
 address:             0x100001c0
 next block address:  0x100001c0
 block type:          image def
 target chip:         RP2350
 image type:          ARM Secure

Device Information
 type:                RP2350
 revision:            Unknown
 package:             QFN60
 chipid:              0x0000000058ad06d6
 rom gitrev:          0xa8bfe860
 flash size:          2048
```

`picotool` has options to allow it to be run against other VIDs/PIDs, so if you have changed the default VID/PID in picobootx, you can specify that when running `picotool` with the `-d` option, for example:

```bash
picotool info --vid 0x2e8a --pid 0x000f -a
```