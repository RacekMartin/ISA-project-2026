/**
 * @file proxy_server.h
 * @author xracekm00
 * @brief Header file for <idk>.
 * @version 0.1
 * @date 2026-10-11
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#ifndef PROXY_SERVER_H
#define PROXY_SERVER_H

#include "blocklist.h"

#define INVALID_DESCRIPTOR -1 // Every file descriptor with value >= 0 is considered as valid

#define IPV4_ADDRESS_BYTE_COUNT 4 // Size of IPv4 address in bytes
#define IPV6_ADDRESS_BYTE_COUNT 16 // Size of IPv6 address in bytes

// Maximum number of sockets, that can be opened at the same time (for now only 2 since only UDP is supported)
#define MAX_SOCKET_COUNT 2

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

#define message_is_blocked(message) \
    (message).verdict == VERDICT_FORWARDED && \
    (blocklist_match(&(message).bytes[DNS_HEADER_SIZE], (message).query_info.qlength - DNS_QUESTION_FIXED_SIZE))

// ***************************** FUNCTION PROTOTYPES ***************************** //

void proxy_server_cleanup(void);

void proxy_server_init(void);

void proxy_server_run(void);

#endif
