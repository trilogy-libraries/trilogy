#include <stdint.h>
#include <unistd.h>

#include "../test.h"

#include "trilogy/client.h"
#include "trilogy/error.h"
#include "trilogy/protocol.h"

bool is_eof_packet(trilogy_conn_t *conn);

static int setup_conn_packet(trilogy_conn_t *conn, uint8_t packet_type, size_t packet_len, uint32_t capabilities)
{
    int err = trilogy_init(conn);
    if (err != TRILOGY_OK) {
        return err;
    }

    conn->packet_buffer.buff[0] = packet_type;
    conn->packet_buffer.len = packet_len;
    conn->capabilities = capabilities;

    return TRILOGY_OK;
}

TEST test_is_eof_packet_no_eof_marker()
{
    trilogy_conn_t conn;

    int err = setup_conn_packet(&conn, TRILOGY_PACKET_ERR, 1, 0);
    ASSERT_OK(err);

    ASSERT_EQ(false, is_eof_packet(&conn));

    trilogy_free(&conn);
    PASS();
}

TEST test_is_eof_packet_deprecated_eof_packet()
{
    trilogy_conn_t conn;

    int err = setup_conn_packet(&conn, TRILOGY_PACKET_EOF, 8, 0);
    ASSERT_OK(err);

    ASSERT_EQ(true, is_eof_packet(&conn));

    trilogy_free(&conn);
    PASS();
}

TEST test_is_eof_packet_data_without_deprecated_eof_support()
{
    trilogy_conn_t conn;

    int err = setup_conn_packet(&conn, TRILOGY_PACKET_EOF, 9, 0);
    ASSERT_OK(err);

    ASSERT_EQ(false, is_eof_packet(&conn));

    trilogy_free(&conn);
    PASS();
}

TEST test_is_eof_packet_max_length_ok_packet_with_eof_marker()
{
    trilogy_conn_t conn;

    int err = setup_conn_packet(&conn, TRILOGY_PACKET_EOF, TRILOGY_MAX_PACKET_LEN,
                                TRILOGY_CAPABILITIES_DEPRECATE_EOF);
    ASSERT_OK(err);

    ASSERT_EQ(true, is_eof_packet(&conn));

    trilogy_free(&conn);
    PASS();
}

TEST test_is_eof_packet_data_with_deprecated_eof_support()
{
    trilogy_conn_t conn;

    int err = setup_conn_packet(&conn, TRILOGY_PACKET_EOF, TRILOGY_MAX_PACKET_LEN + 1,
                                TRILOGY_CAPABILITIES_DEPRECATE_EOF);
    ASSERT_OK(err);

    ASSERT_EQ(false, is_eof_packet(&conn));

    trilogy_free(&conn);
    PASS();
}

#define CAPS_41 (TRILOGY_CAPABILITIES_PROTOCOL_41 | TRILOGY_CAPABILITIES_TRANSACTIONS)
#define CAPS_DEPRECATE_EOF (CAPS_41 | TRILOGY_CAPABILITIES_SESSION_TRACK | TRILOGY_CAPABILITIES_DEPRECATE_EOF)

// The rest of a one-column result set, as sent after the column definition.
// Sequence ids start at 3 (1 = column count, 2 = column definition).

// Text row "1"
static const uint8_t row_seq3[] = {0x02, 0x00, 0x00, 0x03, 0x01, 0x31};
// OK packet with an 0xFE header (CLIENT_DEPRECATE_EOF terminator), status AUTOCOMMIT
static const uint8_t ok_eof_seq4[] = {0x07, 0x00, 0x00, 0x04, 0xfe, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};
// ERR 1317 (ER_QUERY_INTERRUPTED) ending the result set
static const uint8_t err_seq4[] = {0x0f, 0x00, 0x00, 0x04, 0xff, 0x25, 0x05, 0x23, 0x37,
                                   0x30, 0x31, 0x30, 0x30, 0x6b, 0x69, 0x6c, 0x6c, 0x65, 0x64};

// Legacy (no CLIENT_DEPRECATE_EOF): EOF after the column definitions, the row, then the final EOF
static const uint8_t legacy_stream[] = {
    0x05, 0x00, 0x00, 0x03, 0xfe, 0x00, 0x00, 0x02, 0x00, // EOF
    0x02, 0x00, 0x00, 0x04, 0x01, 0x31,                   // row
    0x05, 0x00, 0x00, 0x05, 0xfe, 0x00, 0x00, 0x02, 0x00  // EOF
};

static int setup_drain(trilogy_conn_t *conn, int *server_fd, uint32_t caps)
{
    int err = fake_server_connect(conn, server_fd, caps);
    if (err != TRILOGY_OK) {
        return err;
    }

    // State right after trilogy_query_recv returned TRILOGY_HAVE_RESULTS and the
    // column definition was read.
    conn->column_count = 1;
    conn->started_reading_rows = false;
    conn->packet_parser.sequence_number = 3;

    return TRILOGY_OK;
}

TEST test_drain_results_deprecate_eof_before_reading_rows()
{
    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(setup_drain(&conn, &server_fd, CAPS_DEPRECATE_EOF));

    ASSERT_OK(fake_server_send(server_fd, row_seq3, sizeof(row_seq3)));
    ASSERT_OK(fake_server_send(server_fd, ok_eof_seq4, sizeof(ok_eof_seq4)));

    // There is no EOF after the column definitions in a CLIENT_DEPRECATE_EOF
    // session, so the row must not be parsed as one.
    ASSERT_OK(trilogy_drain_results(&conn));
    ASSERT_EQ(TRILOGY_SERVER_STATUS_AUTOCOMMIT, conn.server_status);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

TEST test_drain_results_legacy_eof()
{
    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(setup_drain(&conn, &server_fd, CAPS_41));

    ASSERT_OK(fake_server_send(server_fd, legacy_stream, sizeof(legacy_stream)));

    ASSERT_OK(trilogy_drain_results(&conn));
    ASSERT_EQ(TRILOGY_SERVER_STATUS_AUTOCOMMIT, conn.server_status);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

TEST test_drain_results_ends_with_err_packet()
{
    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(setup_drain(&conn, &server_fd, CAPS_DEPRECATE_EOF));
    conn.started_reading_rows = true;
    conn.server_status = TRILOGY_SERVER_STATUS_MORE_RESULTS_EXISTS;

    ASSERT_OK(fake_server_send(server_fd, row_seq3, sizeof(row_seq3)));
    ASSERT_OK(fake_server_send(server_fd, err_seq4, sizeof(err_seq4)));

    // The ERR packet ends the response: draining must stop there instead of
    // waiting for an EOF that never comes.
    ASSERT_ERR(TRILOGY_ERR, trilogy_drain_results(&conn));
    ASSERT_EQ(1317, conn.error_code);
    ASSERT_EQ(0, conn.server_status & TRILOGY_SERVER_STATUS_MORE_RESULTS_EXISTS);

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

int client_eof_packet_test()
{
    RUN_TEST(test_is_eof_packet_no_eof_marker);
    RUN_TEST(test_is_eof_packet_deprecated_eof_packet);
    RUN_TEST(test_is_eof_packet_data_without_deprecated_eof_support);
    RUN_TEST(test_is_eof_packet_max_length_ok_packet_with_eof_marker);
    RUN_TEST(test_is_eof_packet_data_with_deprecated_eof_support);
    RUN_TEST(test_drain_results_deprecate_eof_before_reading_rows);
    RUN_TEST(test_drain_results_legacy_eof);
    RUN_TEST(test_drain_results_ends_with_err_packet);

    return 0;
}
