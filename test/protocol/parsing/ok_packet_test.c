#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../test.h"

#include "trilogy/error.h"
#include "trilogy/protocol.h"

static uint8_t ok_packet[] = {0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00};

TEST test_parse_ok_packet()
{
    trilogy_ok_packet_t packet;

    uint32_t flags = TRILOGY_CAPABILITIES_PROTOCOL_41;

    int err = trilogy_parse_ok_packet(ok_packet, sizeof(ok_packet), flags, &packet);
    ASSERT_OK(err);

    ASSERT_EQ(0, packet.affected_rows);
    ASSERT_EQ(0, packet.last_insert_id);
    ASSERT_EQ(0x02, packet.status_flags);
    ASSERT_EQ(0, packet.warning_count);

    PASS();
}

TEST test_parse_ok_packet_truncated()
{
    trilogy_ok_packet_t packet;

    uint32_t flags = TRILOGY_CAPABILITIES_PROTOCOL_41;

    int err = trilogy_parse_ok_packet(ok_packet, sizeof(ok_packet) - 2, flags, &packet);
    ASSERT_ERR(TRILOGY_TRUNCATED_PACKET, err);

    PASS();
}

#define TAGGED_GTID "3e11fa47-71ca-11e1-9e33-c80aa9429562:a_32_character_long_tag_value_x:1234567"

// An OK packet (PROTOCOL_41 + SESSION_TRACK) whose session state reports `gtid`
// through SESSION_TRACK_GTIDS. `gtid` must be shorter than 245 bytes so every
// length fits in a 1-byte length-encoded integer.
static size_t build_ok_packet_with_gtid(uint8_t *buf, const char *gtid)
{
    size_t gtid_len = strlen(gtid);
    size_t i = 0;

    buf[i++] = 0x00;                    // header
    buf[i++] = 0x00;                    // affected rows
    buf[i++] = 0x00;                    // last insert id
    buf[i++] = 0x02;                    // status: AUTOCOMMIT |
    buf[i++] = 0x40;                    //   SESSION_STATE_CHANGED
    buf[i++] = 0x00;                    // warnings
    buf[i++] = 0x00;                    //
    buf[i++] = 0x00;                    // info: ""
    buf[i++] = (uint8_t)(gtid_len + 4); // session state length
    buf[i++] = 0x03;                    // SESSION_TRACK_GTIDS
    buf[i++] = (uint8_t)(gtid_len + 2); // data length
    buf[i++] = 0x00;                    // encoding specification
    buf[i++] = (uint8_t)gtid_len;
    memcpy(buf + i, gtid, gtid_len);

    return i + gtid_len;
}

TEST test_parse_ok_packet_with_tagged_gtid()
{
    uint8_t buf[256];
    size_t len = build_ok_packet_with_gtid(buf, TAGGED_GTID);
    trilogy_ok_packet_t packet;

    uint32_t flags = TRILOGY_CAPABILITIES_PROTOCOL_41 | TRILOGY_CAPABILITIES_SESSION_TRACK;

    int err = trilogy_parse_ok_packet(buf, len, flags, &packet);
    ASSERT_OK(err);

    ASSERT_EQ(strlen(TAGGED_GTID), packet.last_gtid_len);
    ASSERT_MEM_EQ(TAGGED_GTID, packet.last_gtid, packet.last_gtid_len);

    PASS();
}

TEST test_parse_ok_packet_with_gtid_set()
{
    // What session_track_gtids = ALL_GTIDS reports once gtid_executed has gaps.
    const char *gtid_set = "3e11fa47-71ca-11e1-9e33-c80aa9429562:1-5:11-18:21-1000:2000,"
                           "4a5b6c7d-71ca-11e1-9e33-c80aa9429562:1-42";
    uint8_t buf[256];
    size_t len = build_ok_packet_with_gtid(buf, gtid_set);
    trilogy_ok_packet_t packet;

    uint32_t flags = TRILOGY_CAPABILITIES_PROTOCOL_41 | TRILOGY_CAPABILITIES_SESSION_TRACK;

    int err = trilogy_parse_ok_packet(buf, len, flags, &packet);
    ASSERT_OK(err);

    ASSERT_EQ(strlen(gtid_set), packet.last_gtid_len);

    PASS();
}

int parse_ok_packet_test()
{
    RUN_TEST(test_parse_ok_packet);
    RUN_TEST(test_parse_ok_packet_truncated);
    RUN_TEST(test_parse_ok_packet_with_tagged_gtid);
    RUN_TEST(test_parse_ok_packet_with_gtid_set);

    return 0;
}
