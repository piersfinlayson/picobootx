// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// Two instances on one device, and a transport that neither acknowledges nor
// halts.
//
// The first instance is on the tinyusb stand-in, and the second on the plain
// transport in pbt_plain.c, which has the shape of an I2C register
// interface.  Passed the same shared block, they run one command at a time
// across them.

#include <string.h>

#include "pbt.h"

static picoboot_cmd_t exit_xip(void) {
    return pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
}

static picoboot_cmd_t read_sram(uint32_t offset, uint32_t len) {
    picoboot_cmd_t cmd = pbt_cmd(PB_CMD_READ, 0x08u, len);
    pbt_args_addr_size(&cmd, RP2350_SRAM_BASE + offset, len);
    return cmd;
}

static picoboot_cmd_t write_sram(uint32_t offset, uint32_t len) {
    picoboot_cmd_t cmd = pbt_cmd(PB_CMD_WRITE, 0x08u, len);
    pbt_args_addr_size(&cmd, RP2350_SRAM_BASE + offset, len);
    return cmd;
}

// A command that fails as it arrives: its declared size disagrees with the
// table's.
static picoboot_cmd_t bad_size(void) {
    return pbt_cmd(PB_CMD_EXIT_XIP, 0x04u, 0u);
}

// Leave the first instance with a command in progress: a READ whose data has
// all gone, waiting for the host's acknowledgement.
static void usb_holds_a_command(void) {
    picoboot_cmd_t cmd = read_sram(0u, 64u);
    pbt_host_send_cmd(&cmd);
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_AWAIT_ACK);
}

// ---------------------------------------------------------------------------
// A transport that neither acknowledges nor halts
// ---------------------------------------------------------------------------

static void scenario_a_command_completes_when_it_has_run(void) {
    pbt_begin();
    pbt_plain_start_shared();

    picoboot_cmd_t cmd = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&cmd), PB_STATUS_OK);

    picoboot_status_t status = pbt_plain_status();
    PBT_CHECK_EQ(status.token, cmd.token);
    PBT_CHECK_EQ(status.cmd_id, PB_CMD_EXIT_XIP);
    PBT_CHECK_EQ(status.in_progress, 0u);
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);

    // Closed while the command ran, then open for the next one, with no wait
    // for an acknowledgement between.
    PBT_REQUIRE(pbt_count("plain_phase") == 2);
    PBT_CHECK_EQ(pbt_nth("plain_phase", 0)->a0, PB_PHASE_CLOSED);
    PBT_CHECK_EQ(pbt_nth("plain_phase", 1)->a0, PB_PHASE_COMMAND);

    // The same command over the transport that acknowledges waits for its
    // acknowledgement to go, so what ended the first was the transport.
    pbt_start();
    picoboot_cmd_t usb = exit_xip();
    pbt_host_send_cmd(&usb);
    pbt_task();
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_AWAIT_ZLP);
}

static void scenario_an_in_transfer_completes_when_the_host_has_the_last_byte(void) {
    pbt_begin();
    pbt_plain_start_shared();

    picoboot_cmd_t cmd = read_sram(0u, 8u);
    pbt_plain_send_cmd(&cmd);
    pbt_pump();

    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_DATA_IN);
    PBT_CHECK_EQ(pbt_plain_phase(), PB_PHASE_IN);
    PBT_CHECK_EQ(pbt_plain_status().in_progress, 1u);

    // Half of it, and the command is still running.
    uint8_t got[8];
    PBT_CHECK_EQ(pbt_plain_read(got, 4u), 4u);
    pbt_pump();
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_DATA_IN);
    PBT_CHECK_EQ(pbt_plain_status().in_progress, 1u);

    // The rest, and it is over.
    PBT_CHECK_EQ(pbt_plain_read(got + 4, 4u), 4u);
    pbt_pump();
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);

    picoboot_status_t status = pbt_plain_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_OK);
    PBT_CHECK_EQ(status.in_progress, 0u);
    PBT_CHECK(memcmp(got, pbt_sram(), sizeof(got)) == 0);
}

static void scenario_an_out_transfer_completes_at_the_last_byte(void) {
    pbt_begin();
    pbt_plain_start_shared();

    picoboot_cmd_t cmd = write_sram(0x100u, 8u);
    pbt_plain_send_cmd(&cmd);
    pbt_pump();
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_DATA_OUT);
    PBT_CHECK_EQ(pbt_plain_phase(), PB_PHASE_OUT);

    const uint8_t data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    pbt_plain_send(data, 4u);
    pbt_pump();
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_DATA_OUT);

    pbt_plain_send(data + 4, 4u);
    pbt_pump();
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);

    picoboot_status_t status = pbt_plain_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_OK);
    PBT_CHECK_EQ(status.in_progress, 0u);
    PBT_CHECK(memcmp(pbt_sram() + 0x100u, data, sizeof(data)) == 0);
}

static void scenario_a_failure_is_reported_and_the_next_command_taken(void) {
    pbt_begin();
    pbt_plain_start_shared();

    picoboot_cmd_t bad = bad_size();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&bad), PB_STATUS_INVALID_CMD_LENGTH);

    picoboot_status_t status = pbt_plain_status();
    PBT_CHECK_EQ(status.token, bad.token);
    PBT_CHECK_EQ(status.in_progress, 0u);
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);

    // Both queues were dropped, as a halt drops them.
    PBT_CHECK_EQ(pbt_count("plain_rx_clear"), 1);
    PBT_CHECK_EQ(pbt_count("plain_tx_clear"), 1);

    // The next command is taken without a reset in between.
    picoboot_cmd_t good = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&good), PB_STATUS_OK);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);

    // Whereas the transport that halts does halt, and takes nothing more until
    // it is reset.
    pbt_start();
    picoboot_cmd_t usb = bad_size();
    pbt_host_send_cmd(&usb);
    pbt_pump();
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_STALLED);
}

static void scenario_a_reset_drops_both_queues(void) {
    pbt_begin();
    pbt_plain_start_shared();

    // 64 bytes of a 128-byte READ are queued for the host, and it reads none.
    picoboot_cmd_t cmd = read_sram(0u, 128u);
    pbt_plain_send_cmd(&cmd);
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_DATA_IN);

    picoboot_reset(pbt_plain_state());
    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);
    PBT_CHECK_EQ(pbt_plain_status().in_progress, 0u);
    PBT_CHECK_EQ(pbt_count("plain_tx_clear"), 1);
    PBT_CHECK_EQ(pbt_count("plain_rx_clear"), 1);

    // The next READ's bytes are its own, not the abandoned one's.
    picoboot_cmd_t next = read_sram(0x40u, 4u);
    pbt_plain_send_cmd(&next);
    pbt_pump();
    uint8_t got[4];
    PBT_CHECK_EQ(pbt_plain_read(got, sizeof(got)), sizeof(got));
    PBT_CHECK(memcmp(got, pbt_sram() + 0x40u, sizeof(got)) == 0);
}

// ---------------------------------------------------------------------------
// One command at a time
// ---------------------------------------------------------------------------

static void scenario_a_command_fails_while_the_other_instance_has_one(void) {
    pbt_begin();
    pbt_start();
    pbt_plain_start_shared();

    usb_holds_a_command();

    picoboot_cmd_t refused = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&refused), PB_STATUS_INVALID_STATE);

    // The status identifies the refused command, which did not run.
    picoboot_status_t status = pbt_plain_status();
    PBT_CHECK_EQ(status.token, refused.token);
    PBT_CHECK_EQ(status.cmd_id, PB_CMD_EXIT_XIP);
    PBT_CHECK_EQ(status.in_progress, 0u);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 0);

    // And the instance holding the lock is undisturbed.
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_AWAIT_ACK);

    // The command completing releases the lock, and the same command is then
    // run.
    pbt_host_ack();
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_IDLE);

    picoboot_cmd_t accepted = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&accepted), PB_STATUS_OK);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);
}

static void scenario_a_command_over_usb_fails_while_the_other_has_one(void) {
    pbt_begin();
    pbt_start();
    pbt_plain_start_shared();

    // A READ over the plain transport the host has not read.
    picoboot_cmd_t held = read_sram(0u, 8u);
    pbt_plain_send_cmd(&held);
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_DATA_IN);

    // Over USB the refusal halts both endpoints, as any failure does there.
    picoboot_cmd_t refused = exit_xip();
    PBT_CHECK_STATUS(pbt_run_cmd(&refused), PB_STATUS_INVALID_STATE);
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_STALLED);
    PBT_CHECK(pbt_ep_stalled(PBT_EP_OUT));
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 0);

    // The host reads the rest and the lock goes with the command.
    uint8_t got[8];
    PBT_CHECK_EQ(pbt_plain_read(got, sizeof(got)), sizeof(got));
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_IDLE);

    pbt_recover();
    picoboot_cmd_t accepted = exit_xip();
    PBT_CHECK_STATUS(pbt_run_cmd(&accepted), PB_STATUS_OK);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);
}

static pb_status_t failing_write(uint32_t addr, const uint8_t *buf,
                                 uint32_t len, void *ctx) {
    (void)addr;
    (void)buf;
    (void)len;
    (void)ctx;
    pbt_log("op_write", addr, len, 0, 0);
    return PB_STATUS_INVALID_ADDRESS;
}

static void scenario_a_failed_command_releases_the_lock(void) {
    pbt_begin();
    pbt_ops.write = failing_write;
    pbt_start();
    pbt_plain_start_shared();

    // A WRITE over USB, waiting for its data.
    picoboot_cmd_t cmd = write_sram(0u, 8u);
    pbt_host_send_cmd(&cmd);
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_DATA_OUT);

    picoboot_cmd_t refused = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&refused), PB_STATUS_INVALID_STATE);

    // The data arrives and the write fails, and that ends the command.
    const uint8_t data[8] = { 0 };
    pbt_host_send(data, sizeof(data));
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_STALLED);

    // The other instance runs a command at once, while USB is still halted.
    picoboot_cmd_t accepted = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&accepted), PB_STATUS_OK);
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_STALLED);
}

static void scenario_interface_reset_releases_the_lock(void) {
    pbt_begin();
    pbt_start();
    pbt_plain_start_shared();

    usb_holds_a_command();

    picoboot_cmd_t refused = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&refused), PB_STATUS_INVALID_STATE);

    PBT_REQUIRE(pbt_ctrl_interface_reset());
    pbt_pump();

    picoboot_cmd_t accepted = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&accepted), PB_STATUS_OK);
}

// A host on the plain transport that goes quiet mid-command, and a reset of
// that instance - by its own host, or by the device after a timeout - letting
// the other instance in.
static void scenario_a_reset_of_the_holder_releases_the_lock(void) {
    pbt_begin();
    pbt_start();
    pbt_plain_start_shared();

    picoboot_cmd_t held = read_sram(0u, 8u);
    pbt_plain_send_cmd(&held);
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_DATA_IN);

    picoboot_cmd_t refused = exit_xip();
    PBT_CHECK_STATUS(pbt_run_cmd(&refused), PB_STATUS_INVALID_STATE);
    pbt_recover();

    picoboot_reset(pbt_plain_state());

    picoboot_cmd_t accepted = exit_xip();
    PBT_CHECK_STATUS(pbt_run_cmd(&accepted), PB_STATUS_OK);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);
}

// A reset of the instance not holding the lock leaves it held.
static void scenario_a_reset_of_another_instance_leaves_the_lock(void) {
    pbt_begin();
    pbt_start();
    pbt_plain_start_shared();

    usb_holds_a_command();
    picoboot_reset(pbt_plain_state());

    picoboot_cmd_t refused = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&refused), PB_STATUS_INVALID_STATE);
}

static void scenario_instances_without_a_shared_block_run_side_by_side(void) {
    pbt_begin();
    pbt_use_shared = false;
    pbt_start();
    pbt_plain_start_shared();

    usb_holds_a_command();

    picoboot_cmd_t cmd = exit_xip();
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&cmd), PB_STATUS_OK);
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);

    // And without one there is no flash write buffer either.
    picoboot_cmd_t flash = pbt_cmd(PB_CMD_WRITE, 0x08u, 256u);
    pbt_args_addr_size(&flash, RP2350_FLASH_BASE, 256u);
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&flash), PB_STATUS_NOT_PERMITTED);
}

static const pbt_scenario_t k_scenarios[] = {
    { "a command over a transport without acknowledgement completes when it has run",
      scenario_a_command_completes_when_it_has_run },
    { "an IN transfer without acknowledgement completes when the host has the last byte",
      scenario_an_in_transfer_completes_when_the_host_has_the_last_byte },
    { "an OUT transfer without acknowledgement completes at the last byte",
      scenario_an_out_transfer_completes_at_the_last_byte },
    { "a failure over a transport that doesn't halt is reported and the next command taken",
      scenario_a_failure_is_reported_and_the_next_command_taken },
    { "a reset over a transport that doesn't halt drops both queues",
      scenario_a_reset_drops_both_queues },
    { "a command fails with INVALID_STATE while the other instance has one",
      scenario_a_command_fails_while_the_other_instance_has_one },
    { "over USB that failure halts the endpoints",
      scenario_a_command_over_usb_fails_while_the_other_has_one },
    { "a failed command releases the lock",
      scenario_a_failed_command_releases_the_lock },
    { "INTERFACE RESET releases the lock",
      scenario_interface_reset_releases_the_lock },
    { "a reset of the instance holding the lock releases it",
      scenario_a_reset_of_the_holder_releases_the_lock },
    { "a reset of another instance leaves the lock held",
      scenario_a_reset_of_another_instance_leaves_the_lock },
    { "instances without a shared block run side by side",
      scenario_instances_without_a_shared_block_run_side_by_side },
};

PBT_SUITE(pbt_suite_instances, "instances", k_scenarios);
