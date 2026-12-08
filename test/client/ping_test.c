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

TEST test_ping_send()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    int err = trilogy_ping_send(&conn);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    trilogy_free(&conn);
    PASS();
}

TEST test_ping_send_closed_socket()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    close_socket(&conn);

    int err = trilogy_ping_send(&conn);
    ASSERT_ERR(TRILOGY_SYSERR, err);

    trilogy_free(&conn);
    PASS();
}

TEST test_ping_recv()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    int err = trilogy_ping_send(&conn);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    err = trilogy_ping_recv(&conn);
    while (err == TRILOGY_AGAIN) {
        err = wait_readable(&conn);
        ASSERT_OK(err);

        err = trilogy_ping_recv(&conn);
    }
    ASSERT_OK(err);

    trilogy_free(&conn);
    PASS();
}

TEST test_ping_recv_closed_socket()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    int err = trilogy_ping_send(&conn);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    close_socket(&conn);

    err = trilogy_ping_recv(&conn);
    ASSERT_ERR(TRILOGY_SYSERR, err);

    trilogy_free(&conn);
    PASS();
}

#define GTID_CAPS                                                                                                      \
    (TRILOGY_CAPABILITIES_PROTOCOL_41 | TRILOGY_CAPABILITIES_SESSION_TRACK | TRILOGY_CAPABILITIES_DEPRECATE_EOF)

// The reply to a COM_PING (sequence id 1): an OK packet whose session state
// reports `gtid`. `gtid` must be shorter than 245 bytes.
static size_t build_ping_reply_with_gtid(uint8_t *buf, const char *gtid)
{
    size_t gtid_len = strlen(gtid);
    size_t i = 0;

    buf[i++] = (uint8_t)(13 + gtid_len);
    buf[i++] = 0x00;
    buf[i++] = 0x00;
    buf[i++] = 0x01; // sequence id

    const uint8_t fixed[] = {0x00, 0x00, 0x00, 0x02, 0x40, 0x00, 0x00, 0x00};
    memcpy(buf + i, fixed, sizeof(fixed));
    i += sizeof(fixed);
    buf[i++] = (uint8_t)(gtid_len + 4); // session state length
    buf[i++] = 0x03;                    // SESSION_TRACK_GTIDS
    buf[i++] = (uint8_t)(gtid_len + 2); // data length
    buf[i++] = 0x00;                    // encoding specification
    buf[i++] = (uint8_t)gtid_len;
    memcpy(buf + i, gtid, gtid_len);

    return i + gtid_len;
}

static int recv_ping_reply_with_gtid(trilogy_conn_t *conn, int server_fd, const char *gtid)
{
    uint8_t buf[300];
    size_t len = build_ping_reply_with_gtid(buf, gtid);

    int err = fake_server_send(server_fd, buf, len);
    if (err != TRILOGY_OK) {
        return err;
    }

    conn->packet_parser.sequence_number = 1;
    return trilogy_ping_recv(conn);
}

TEST test_ping_recv_tagged_gtid()
{
    const char *gtid = "3e11fa47-71ca-11e1-9e33-c80aa9429562:a_32_character_long_tag_value_x:1234567";
    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(fake_server_connect(&conn, &server_fd, GTID_CAPS));

    ASSERT_OK(recv_ping_reply_with_gtid(&conn, server_fd, gtid));
    ASSERT_EQ(strlen(gtid), conn.last_gtid_len);
    ASSERT_MEM_EQ(gtid, conn.last_gtid, conn.last_gtid_len);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

TEST test_ping_recv_gtid_at_max_length_is_kept()
{
    char gtid[TRILOGY_MAX_LAST_GTID_LEN + 1];
    memset(gtid, '1', TRILOGY_MAX_LAST_GTID_LEN);
    gtid[TRILOGY_MAX_LAST_GTID_LEN] = '\0';

    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(fake_server_connect(&conn, &server_fd, GTID_CAPS));

    ASSERT_OK(recv_ping_reply_with_gtid(&conn, server_fd, gtid));
    ASSERT_EQ(TRILOGY_MAX_LAST_GTID_LEN, conn.last_gtid_len);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

TEST test_ping_recv_gtid_too_long_to_keep_is_forgotten()
{
    const char *gtid = "3e11fa47-71ca-11e1-9e33-c80aa9429562:1";
    const char *gtid_set = "3e11fa47-71ca-11e1-9e33-c80aa9429562:1-5:11-18:21-1000:2000,"
                           "4a5b6c7d-71ca-11e1-9e33-c80aa9429562:1-42";
    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(fake_server_connect(&conn, &server_fd, GTID_CAPS));

    ASSERT_OK(recv_ping_reply_with_gtid(&conn, server_fd, gtid));
    ASSERT_EQ(strlen(gtid), conn.last_gtid_len);

    // Not a protocol error, and the previous GTID is not reported as the last one.
    ASSERT_OK(recv_ping_reply_with_gtid(&conn, server_fd, gtid_set));
    ASSERT_EQ(0, conn.last_gtid_len);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

int client_ping_test()
{
    RUN_TEST(test_ping_send);
    RUN_TEST(test_ping_send_closed_socket);
    RUN_TEST(test_ping_recv);
    RUN_TEST(test_ping_recv_closed_socket);
    RUN_TEST(test_ping_recv_tagged_gtid);
    RUN_TEST(test_ping_recv_gtid_at_max_length_is_kept);
    RUN_TEST(test_ping_recv_gtid_too_long_to_keep_is_forgotten);

    return 0;
}
