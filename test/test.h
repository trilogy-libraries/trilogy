#ifndef TEST_H
#define TEST_H

#include "greatest.h"
#include "trilogy.h"
#include <stdbool.h>
#include <stdio.h>

#define ASSERT_ERR(EXP, GOT) ASSERT_ENUM_EQ((EXP), (GOT), trilogy_error)
#define ASSERT_OK(GOT) ASSERT_ERR(TRILOGY_OK, (GOT))
#define ASSERT_EOF(GOT) ASSERT_ERR(TRILOGY_EOF, (GOT))

/* Helpers */

const trilogy_sockopt_t *get_connopt();
int wait_readable(trilogy_conn_t *conn);
int wait_writable(trilogy_conn_t *conn);
void close_socket(trilogy_conn_t *conn);

/* A trilogy_conn_t wired to one end of a socketpair; the test plays the server
 * by writing raw packets to `*server_fd`. */
int fake_server_connect(trilogy_conn_t *conn, int *server_fd, uint32_t capabilities);
int fake_server_send(int server_fd, const uint8_t *buf, size_t len);

#endif
