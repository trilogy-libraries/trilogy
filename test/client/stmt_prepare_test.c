#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

TEST test_stmt_prepare_send()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    const char *sql = "SELECT ?";
    size_t sql_len = strlen(sql);

    int err = trilogy_stmt_prepare_send(&conn, sql, sql_len);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    trilogy_free(&conn);
    PASS();
}

TEST test_stmt_prepare_send_closed_socket()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    close_socket(&conn);

    const char *sql = "SELECT ?";
    size_t sql_len = strlen(sql);

    int err = trilogy_stmt_prepare_send(&conn, sql, sql_len);
    ASSERT_ERR(TRILOGY_SYSERR, err);

    trilogy_free(&conn);
    PASS();
}

TEST test_stmt_prepare_recv()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    const char *sql = "SELECT ?";
    size_t sql_len = strlen(sql);

    int err = trilogy_stmt_prepare_send(&conn, sql, sql_len);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    trilogy_stmt_t stmt;

    err = trilogy_stmt_prepare_recv(&conn, &stmt);
    while (err == TRILOGY_AGAIN) {
        err = wait_readable(&conn);
        ASSERT_OK(err);

        err = trilogy_stmt_prepare_recv(&conn, &stmt);
    }
    ASSERT_OK(err);

    ASSERT_EQ(1, stmt.parameter_count);

    trilogy_column_packet_t params[1];

    for (uint64_t i = 0; i < stmt.parameter_count; i++) {
        trilogy_column_packet_t *param = &params[i];

        err = trilogy_read_full_column(&conn, param);

        if (err < 0) {
            return err;
        }
    }

    ASSERT_EQ(1, stmt.column_count);

    trilogy_column_packet_t column_defs[1];

    for (uint64_t i = 0; i < stmt.column_count; i++) {
        trilogy_column_packet_t *column = &column_defs[i];

        err = trilogy_read_full_column(&conn, column);

        if (err < 0) {
            return err;
        }
    }

    trilogy_free(&conn);
    PASS();
}

TEST test_stmt_prepare_recv_closed_socket()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    const char *sql = "SELECT ?";
    size_t sql_len = strlen(sql);

    int err = trilogy_stmt_prepare_send(&conn, sql, sql_len);
    while (err == TRILOGY_AGAIN) {
        err = wait_writable(&conn);
        ASSERT_OK(err);

        err = trilogy_flush_writes(&conn);
    }
    ASSERT_OK(err);

    close_socket(&conn);

    trilogy_stmt_t stmt;

    err = trilogy_stmt_prepare_recv(&conn, &stmt);
    ASSERT_ERR(TRILOGY_SYSERR, err);

    trilogy_free(&conn);
    PASS();
}

TEST test_stmt_prepare_multi_packet_query()
{
    trilogy_conn_t conn;

    do_connect(&conn);

    // A statement longer than one packet (2^24 - 1 bytes) is sent as two
    // packets (sequence ids 0 and 1), so the reply starts at sequence id 2.
    const char *head = "SELECT 1 /*";
    const char *tail = "*/";
    size_t padding = TRILOGY_MAX_PACKET_LEN;
    size_t sql_len = strlen(head) + padding + strlen(tail);
    char *sql = malloc(sql_len);
    ASSERT(sql != NULL);
    memcpy(sql, head, strlen(head));
    memset(sql + strlen(head), 'x', padding);
    memcpy(sql + strlen(head) + padding, tail, strlen(tail));

    // The server must accept a packet that large (MySQL 8 defaults to 64 MiB).
    const char *q = "SELECT @@max_allowed_packet";
    uint64_t column_count;
    ASSERT_ERR(TRILOGY_HAVE_RESULTS, trilogy_query(&conn, q, strlen(q), &column_count));
    trilogy_column_t column;
    ASSERT_OK(trilogy_read_full_column(&conn, &column));
    trilogy_value_t value;
    ASSERT_OK(trilogy_read_full_row(&conn, &value));
    char max_allowed[32] = {0};
    memcpy(max_allowed, value.data, value.data_len < 31 ? value.data_len : 31);
    ASSERT_EOF(trilogy_read_full_row(&conn, &value));
    if (strtoull(max_allowed, NULL, 10) <= sql_len) {
        free(sql);
        trilogy_free(&conn);
        SKIPm("max_allowed_packet is too small");
    }

    trilogy_stmt_t stmt;
    int err = trilogy_stmt_prepare(&conn, sql, sql_len, &stmt);
    free(sql);
    ASSERT_OK(err);
    ASSERT_EQ(1, stmt.column_count);
    ASSERT_EQ(0, stmt.parameter_count);

    trilogy_free(&conn);
    PASS();
}

int client_stmt_prepare_test()
{
    RUN_TEST(test_stmt_prepare_send);
    RUN_TEST(test_stmt_prepare_send_closed_socket);
    RUN_TEST(test_stmt_prepare_recv);
    RUN_TEST(test_stmt_prepare_recv_closed_socket);
    RUN_TEST(test_stmt_prepare_multi_packet_query);

    return 0;
}
