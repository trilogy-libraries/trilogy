#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test.h"

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

int wait_readable(trilogy_conn_t *conn) { return trilogy_sock_wait_read(conn->socket); }

int wait_writable(trilogy_conn_t *conn) { return trilogy_sock_wait_write(conn->socket); }

void close_socket(trilogy_conn_t *conn) { close(trilogy_sock_fd(conn->socket)); }

int fake_server_connect(trilogy_conn_t *conn, int *server_fd, uint32_t capabilities)
{
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0) {
        return TRILOGY_SYSERR;
    }

    // Reads must not block when the fake server has nothing more to say, so a
    // client waiting for a packet that never comes returns TRILOGY_AGAIN
    // instead of hanging the test.
    if (fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK) < 0) {
        return TRILOGY_SYSERR;
    }

    int err = trilogy_init(conn);
    if (err != TRILOGY_OK) {
        return err;
    }

    trilogy_sockopt_t opts = {0};
    trilogy_sock_t *sock = trilogy_sock_new(&opts);
    if (sock == NULL) {
        return TRILOGY_MEM_ERROR;
    }

    trilogy_connect_set_fd(conn, sock, fds[0]);
    conn->capabilities = capabilities;
    *server_fd = fds[1];

    return TRILOGY_OK;
}

int fake_server_send(int server_fd, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(server_fd, buf, len);
        if (n < 0) {
            return TRILOGY_SYSERR;
        }
        buf += n;
        len -= (size_t)n;
    }

    return TRILOGY_OK;
}
