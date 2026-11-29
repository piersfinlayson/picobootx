// Copyright (C) 2026 Piers Finlayson <piers@piers.rocks>
//
// MIT License

// picoboot_abort: a command whose host has stopped, ended so the next command
// can run.
//
// A command waiting on the host for data fails as any failed command does on
// its transport.  A READ whose data the host already has succeeds.  Anything
// else is left alone.

#include <string.h>

#include "pbt.h"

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

static picoboot_status_t ctrl_status(void) {
    picoboot_status_t status;
    memset(&status, 0, sizeof(status));
    PBT_CHECK(pbt_ctrl_get_status(&status));
    return status;
}

// The failure every data phase gets: both endpoints halted, the status the
// command's own with UNKNOWN_ERROR, and the command no longer in progress.
static void check_failed(const picoboot_cmd_t *cmd) {
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_STALLED);
    PBT_CHECK(pbt_ep_stalled(PBT_EP_OUT));
    PBT_CHECK(pbt_ep_stalled(PBT_EP_IN));

    picoboot_status_t status = ctrl_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_UNKNOWN_ERROR);
    PBT_CHECK_EQ(status.token, cmd->token);
    PBT_CHECK_EQ(status.in_progress, 0u);
}

// The host's ordinary recovery, then a command that has to be served.  Without
// it a failure that left the device unable to take another command would pass.
static void check_recovers(void) {
    PBT_REQUIRE(pbt_ctrl_interface_reset());
    pbt_pump();
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_IDLE);

    picoboot_cmd_t next = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    pbt_host_send_cmd(&next);
    pbt_pump();
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);
    PBT_CHECK_STATUS(ctrl_status().status_code, PB_STATUS_OK);
}

static void scenario_a_read_the_host_stopped_collecting_fails(void) {
    pbt_begin();
    pbt_start();

    picoboot_cmd_t cmd = read_sram(0u, 4u * PBT_PACKET_MAX);
    pbt_host_send_cmd(&cmd);
    pbt_task();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_DATA_IN);
    uint32_t sent = pbt_packet_count();

    picoboot_abort(pbt_state());

    check_failed(&cmd);
    pbt_pump();
    PBT_CHECK_EQ(pbt_packet_count(), sent);
    check_recovers();
}

static void scenario_a_write_the_host_stopped_sending_fails(void) {
    pbt_begin();
    pbt_start();

    picoboot_cmd_t cmd = write_sram(0x1000u, 4u * PBT_PACKET_MAX);
    pbt_host_send_cmd(&cmd);
    pbt_pump();
    uint8_t data[PBT_PACKET_MAX];
    memset(data, 0x5au, sizeof(data));
    pbt_host_send(data, sizeof(data));
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_DATA_OUT);

    picoboot_abort(pbt_state());

    check_failed(&cmd);
    check_recovers();
}

static void scenario_a_custom_command_the_host_stopped_collecting_fails(void) {
    pbt_begin();
    pbt_use_custom = true;
    pbt_start();

    picoboot_cmd_t cmd = pbt_custom_cmd(PBT_CUSTOM_CMD_COUNT, 0x00u,
                                        4u * PBT_PACKET_MAX);
    pbt_host_send_cmd(&cmd);
    pbt_task();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_CUSTOM_IN);

    picoboot_abort(pbt_state());

    check_failed(&cmd);
    check_recovers();
}

// The host has every byte of the reply and has not acknowledged it.  The
// command's work is done, so it succeeds, with the endpoints left working.
static void scenario_a_read_the_host_has_all_of_succeeds(void) {
    pbt_begin();
    pbt_start();

    picoboot_cmd_t cmd = read_sram(0u, PBT_PACKET_MAX);
    pbt_host_send_cmd(&cmd);
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_AWAIT_ACK);

    picoboot_abort(pbt_state());

    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_IDLE);
    PBT_CHECK(!pbt_ep_stalled(PBT_EP_OUT));
    PBT_CHECK(!pbt_ep_stalled(PBT_EP_IN));
    picoboot_status_t status = ctrl_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_OK);
    PBT_CHECK_EQ(status.token, cmd.token);
    PBT_CHECK_EQ(status.in_progress, 0u);

    // The acknowledgement arriving late is taken as nothing, and the next
    // command is served without a reset.
    pbt_host_ack();
    pbt_pump();
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_IDLE);
    PBT_CHECK(!pbt_ep_stalled(PBT_EP_OUT));

    picoboot_cmd_t next = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    pbt_host_send_cmd(&next);
    pbt_pump();
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);
}

static void scenario_nothing_happens_while_idle(void) {
    pbt_begin();
    pbt_start();

    picoboot_cmd_t cmd = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    pbt_host_send_cmd(&cmd);
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_IDLE);
    uint32_t events = pbt_event_count();

    picoboot_abort(pbt_state());

    PBT_CHECK_EQ(pbt_event_count(), events);
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_IDLE);
    PBT_CHECK(!pbt_ep_stalled(PBT_EP_OUT));
    picoboot_status_t status = ctrl_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_OK);
    PBT_CHECK_EQ(status.token, cmd.token);
}

// A FLASH_ERASE is in progress and waiting on nobody, so it runs to the end.
static void scenario_nothing_happens_during_a_flash_erase(void) {
    pbt_begin();
    memset(pbt_flash(), 0x00u, PBT_FLASH_MODELLED);
    pbt_start();

    picoboot_cmd_t cmd = pbt_cmd(PB_CMD_FLASH_ERASE, 0x08u, 0u);
    pbt_args_addr_size(&cmd, RP2350_FLASH_BASE, 0x2000u);
    pbt_host_send_cmd(&cmd);
    pbt_task();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_ERASE);

    picoboot_abort(pbt_state());

    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_ERASE);
    PBT_CHECK(!pbt_ep_stalled(PBT_EP_IN));
    pbt_pump();
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_IDLE);
    picoboot_status_t status = ctrl_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_OK);
    PBT_CHECK_EQ(status.token, cmd.token);
    PBT_CHECK_EQ(pbt_flash()[0x1fffu], 0xffu);
}

// The acknowledgement is queued and the command has already succeeded.
static void scenario_nothing_happens_while_the_acknowledgement_goes(void) {
    pbt_begin();
    pbt_start();

    picoboot_cmd_t cmd = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    pbt_host_send_cmd(&cmd);
    pbt_task();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_AWAIT_ZLP);

    picoboot_abort(pbt_state());

    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_AWAIT_ZLP);
    pbt_complete_tx();
    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_IDLE);
    PBT_CHECK_STATUS(ctrl_status().status_code, PB_STATUS_OK);
}

// A command that has already failed keeps its own status.
static void scenario_nothing_happens_to_a_failed_command(void) {
    pbt_begin();
    pbt_start();

    picoboot_cmd_t cmd = pbt_cmd(PB_CMD_EXIT_XIP, 0x04u, 0u);
    pbt_host_send_cmd(&cmd);
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_STALLED);

    picoboot_abort(pbt_state());

    PBT_CHECK_EQ(pbt_cur_state(), PB_STATE_STALLED);
    PBT_CHECK_STATUS(ctrl_status().status_code, PB_STATUS_INVALID_CMD_LENGTH);
}

// Over a transport that doesn't halt, the failure is in the status alone and
// the next command is taken at once.
static void scenario_without_halts_the_next_command_is_taken_at_once(void) {
    pbt_begin();
    pbt_plain_start_shared();

    picoboot_cmd_t cmd = read_sram(0u, 128u);
    pbt_plain_send_cmd(&cmd);
    pbt_pump();
    uint8_t got[8];
    PBT_REQUIRE(pbt_plain_read(got, sizeof(got)) == sizeof(got));
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_DATA_IN);

    picoboot_abort(pbt_plain_state());

    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);
    picoboot_status_t status = pbt_plain_status();
    PBT_CHECK_STATUS(status.status_code, PB_STATUS_UNKNOWN_ERROR);
    PBT_CHECK_EQ(status.token, cmd.token);
    PBT_CHECK_EQ(status.in_progress, 0u);

    // Nothing of the abandoned reply is left to read.
    PBT_CHECK_EQ(pbt_plain_read(got, sizeof(got)), 0u);

    picoboot_cmd_t next = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&next), PB_STATUS_OK);
}

static void scenario_without_halts_a_write_fails_too(void) {
    pbt_begin();
    pbt_plain_start_shared();

    picoboot_cmd_t cmd = write_sram(0x1000u, 128u);
    pbt_plain_send_cmd(&cmd);
    pbt_pump();
    uint8_t data[16];
    memset(data, 0xa5u, sizeof(data));
    pbt_plain_send(data, sizeof(data));
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_DATA_OUT);

    picoboot_abort(pbt_plain_state());

    PBT_CHECK_EQ(pbt_plain_cur_state(), PB_STATE_IDLE);
    PBT_CHECK_STATUS(pbt_plain_status().status_code, PB_STATUS_UNKNOWN_ERROR);

    picoboot_cmd_t next = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    PBT_CHECK_STATUS(pbt_plain_run_cmd(&next), PB_STATUS_OK);
}

// The point of aborting: a command held by one instance's silent host stops
// the other instance's commands until it is aborted.
static void scenario_an_abort_releases_the_lock(void) {
    pbt_begin();
    pbt_start();
    pbt_plain_start_shared();

    picoboot_cmd_t held = read_sram(0u, 128u);
    pbt_plain_send_cmd(&held);
    pbt_pump();
    PBT_REQUIRE(pbt_plain_cur_state() == PB_STATE_DATA_IN);

    picoboot_cmd_t refused = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    pbt_host_send_cmd(&refused);
    pbt_pump();
    PBT_REQUIRE(pbt_cur_state() == PB_STATE_STALLED);
    PBT_CHECK_STATUS(ctrl_status().status_code, PB_STATUS_INVALID_STATE);
    PBT_REQUIRE(pbt_ctrl_interface_reset());
    pbt_pump();

    picoboot_abort(pbt_plain_state());

    picoboot_cmd_t served = pbt_cmd(PB_CMD_EXIT_XIP, 0x00u, 0u);
    pbt_host_send_cmd(&served);
    pbt_pump();
    PBT_CHECK_EQ(pbt_count("op_exit_xip"), 1);
    PBT_CHECK_STATUS(ctrl_status().status_code, PB_STATUS_OK);
}

static const pbt_scenario_t k_scenarios[] = {
    { "a READ the host stopped collecting fails and halts",
      scenario_a_read_the_host_stopped_collecting_fails },
    { "a WRITE the host stopped sending fails and halts",
      scenario_a_write_the_host_stopped_sending_fails },
    { "a custom command the host stopped collecting fails and halts",
      scenario_a_custom_command_the_host_stopped_collecting_fails },
    { "a READ the host has all the data of succeeds",
      scenario_a_read_the_host_has_all_of_succeeds },
    { "nothing happens while no command is in progress",
      scenario_nothing_happens_while_idle },
    { "nothing happens to a FLASH_ERASE",
      scenario_nothing_happens_during_a_flash_erase },
    { "nothing happens while the acknowledgement is going",
      scenario_nothing_happens_while_the_acknowledgement_goes },
    { "nothing happens to a command that has already failed",
      scenario_nothing_happens_to_a_failed_command },
    { "without halts, the next command is taken at once",
      scenario_without_halts_the_next_command_is_taken_at_once },
    { "without halts, a WRITE fails the same way",
      scenario_without_halts_a_write_fails_too },
    { "an abort releases the lock for the other instance",
      scenario_an_abort_releases_the_lock },
};

PBT_SUITE(pbt_suite_abort, "abort", k_scenarios);
