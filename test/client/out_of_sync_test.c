#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../test.h"

#include "trilogy/client.h"
#include "trilogy/error.h"
#include "trilogy/protocol.h"

#define CAPS (TRILOGY_CAPABILITIES_PROTOCOL_41 | TRILOGY_CAPABILITIES_SESSION_TRACK | TRILOGY_CAPABILITIES_DEPRECATE_EOF)

static int nothing_sent(int server_fd)
{
    uint8_t byte;
    return recv(server_fd, &byte, 1, MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
}

TEST test_commands_refused_while_results_pending()
{
    trilogy_conn_t conn;
    int server_fd;
    ASSERT_OK(fake_server_connect(&conn, &server_fd, CAPS));

    // The last OK/EOF said more results of the previous statement follow.
    conn.server_status = TRILOGY_SERVER_STATUS_AUTOCOMMIT | TRILOGY_SERVER_STATUS_MORE_RESULTS_EXISTS;

    trilogy_stmt_t stmt = {0};

    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_query_send(&conn, "SELECT 1", 8));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_ping_send(&conn));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_change_db_send(&conn, "test", 4));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_set_option_send(&conn, 0));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_stmt_prepare_send(&conn, "SELECT 1", 8));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_stmt_execute_send(&conn, &stmt, 0, NULL));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_stmt_reset_send(&conn, &stmt));
    ASSERT_ERR(TRILOGY_COMMANDS_OUT_OF_SYNC, trilogy_stmt_close_send(&conn, &stmt));
    ASSERT(nothing_sent(server_fd));

    // Quitting is always allowed.
    ASSERT_OK(trilogy_close_send(&conn));

    close(server_fd);
    trilogy_free(&conn);
    PASS();
}

int client_out_of_sync_test()
{
    RUN_TEST(test_commands_refused_while_results_pending);

    return 0;
}
