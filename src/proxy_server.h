/**
 * @file proxy_server.h
 * @author xracekm00
 * @brief Header file for proxy server module.
 * @version 0.1
 * @date 2026-10-11
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#ifndef PROXY_SERVER_H
#define PROXY_SERVER_H

#include "blocklist.h"

#define INVALID_DESCRIPTOR -1 // Every file descriptor with value >= 0 is valid

#define IPV4_ADDRESS_BYTES 4  // Size of IPv4 address in bytes
#define IPV6_ADDRESS_BYTES 16 // Size of IPv6 address in bytes

#define MAX_SOCKET_COUNT 2    // Maximum number of sockets, that can be opened at the same time (for now only 2 since only UDP is supported)

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// True when message is valid and has a blocklist entry
#define message_is_blocked(message) \
    ((message).verdict == VERDICT_FORWARDED && \
    (blocklist_match(&(message).bytes[DNS_HEADER_SIZE], (message).query_info.qlength - DNS_QUESTION_FIXED_SIZE)))

// True when message should be answered locally
#define answer_locally(message) \
    ((message).verdict == VERDICT_FORWARDED)

// True when message should be answered locally
#define send_to_upstream(message) \
    ((message).verdict == VERDICT_FORWARDED)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void proxy_server_init(void);

void proxy_server_run(void);

void proxy_server_cleanup(void);

#endif
