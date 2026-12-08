#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../test.h"

#include "trilogy/blocking.h"
#include "trilogy/client.h"
#include "trilogy/error.h"

#define do_connect(CONN)                                                                                               \
    do {                                                                                                               \
        int err = trilogy_init(CONN);                                                                                  \
        ASSERT_OK(err);                                                                                                \
        err = trilogy_connect(CONN, get_connopt());                                                                    \
        ASSERT_OK(err);                                                                                                \
    } while (0)

TEST test_set_option_send()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    const uint16_t option = 1;

    int err = trilogy_set_option_send(&conn, option);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    trilogy_free(&conn);
    PASS();
}

TEST test_set_option_send_closed_socket()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    close_socket(&conn);

    const uint16_t option = 0;

    int err = trilogy_set_option_send(&conn, option);
    ASSERT_ERR(TRILOGY_SYSERR, err);

    trilogy_free(&conn);
    PASS();
}

TEST test_set_option_recv()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    const uint16_t option = 1;

    int err = trilogy_set_option_send(&conn, option);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    err = trilogy_set_option_recv(&conn);
    while (err == TRILOGY_AGAIN) {
        err = wait_readable(&conn);
        ASSERT_OK(err);

        err = trilogy_set_option_recv(&conn);
    }

    ASSERT_OK(err);

    trilogy_free(&conn);
    PASS();
}

TEST test_set_option_recv_closed_socket()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    const uint16_t option = 1;

    int err = trilogy_set_option_send(&conn, option);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    close_socket(&conn);

    err = trilogy_set_option_recv(&conn);
    ASSERT_ERR(TRILOGY_SYSERR, err);

    trilogy_free(&conn);
    PASS();
}

TEST test_set_option_recv_legacy_eof()
{
    trilogy_conn_t conn;
    int server_fd;

    // A server without CLIENT_DEPRECATE_EOF (e.g. MySQL 5.6) answers with a legacy EOF packet.
    ASSERT_OK(fake_server_connect(&conn, &server_fd, TRILOGY_CAPABILITIES_PROTOCOL_41));
    const uint8_t eof[] = {0x05, 0x00, 0x00, 0x01, 0xfe, 0x00, 0x00, 0x02, 0x00};
    ASSERT_OK(fake_server_send(server_fd, eof, sizeof(eof)));
    conn.packet_parser.sequence_number = 1;

    ASSERT_OK(trilogy_set_option_recv(&conn));
    ASSERT_EQ(TRILOGY_SERVER_STATUS_AUTOCOMMIT, conn.server_status);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

TEST test_set_option_recv_ok_eof()
{
    trilogy_conn_t conn;
    int server_fd;

    ASSERT_OK(fake_server_connect(&conn, &server_fd,
                                  TRILOGY_CAPABILITIES_PROTOCOL_41 | TRILOGY_CAPABILITIES_DEPRECATE_EOF));
    const uint8_t ok_eof[] = {0x07, 0x00, 0x00, 0x01, 0xfe, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};
    ASSERT_OK(fake_server_send(server_fd, ok_eof, sizeof(ok_eof)));
    conn.packet_parser.sequence_number = 1;

    ASSERT_OK(trilogy_set_option_recv(&conn));
    ASSERT_EQ(TRILOGY_SERVER_STATUS_AUTOCOMMIT, conn.server_status);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

int client_set_option_test()
{
    RUN_TEST(test_set_option_send);
    RUN_TEST(test_set_option_send_closed_socket);
    RUN_TEST(test_set_option_recv);
    RUN_TEST(test_set_option_recv_closed_socket);
    RUN_TEST(test_set_option_recv_legacy_eof);
    RUN_TEST(test_set_option_recv_ok_eof);

    return 0;
}
