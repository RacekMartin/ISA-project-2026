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
#include "dns_message.h"

#include <sys/socket.h>

#define INVALID_DESCRIPTOR -1     // Every file descriptor with value >= 0 is valid
    
#define IPV4_ADDRESS_BYTES 4      // Size of IPv4 address in bytes
#define IPV6_ADDRESS_BYTES 16     // Size of IPv6 address in bytes
    
#define MAX_SOCKET_COUNT 2        // Maximum number of sockets, that can be opened at the same time (for now only 2 since only UDP is supported)
#define TCP_LENGTH_PREFIX_SIZE 2  // Two byte length before every TCP message

// Transport protocol used for delivering the query to the proxy
typedef enum {
    TRANSPORT_UDP,
    TRANSPORT_TCP
} transport_protocol_t;

/**
 * @brief Data type storing information abbout one received DNS message until
 *        response is sent. The response is built in its "response_buffer", which is
 *        universal for TCP and UDP -  the first two bytes of are reserved for TCP length prefix
 */
typedef struct {
    dns_message_t dns_message;
    size_t message_length;
    transport_protocol_t protocol;

    int udp_socket_fd;
    struct sockaddr_storage client_address;
    socklen_t client_address_size;

    // DNS response buffer starts at "&response_buffer[TCP_LENGTH_PREFIX_SIZE]"
    uint8_t response_buffer[TCP_LENGTH_PREFIX_SIZE + DNS_MESSAGE_SIZE];
    // length of the DNS response without the two byte prefix
    size_t response_length;
} *query_context_ptr, query_context_t;


// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// Pointes to the beginning of the DNS response inside the query context
#define ctx_response(ctx) \
    (&(ctx)->response_buffer[TCP_LENGTH_PREFIX_SIZE])

// True when message is valid and has a blocklist entry
#define message_is_blocked(message) \
    ((message).verdict == VERDICT_FORWARDED && \
    (blocklist_match(&(message).bytes[DNS_HEADER_SIZE], \
    (message).query_info.qlength - DNS_QUESTION_FIXED_SIZE)))

// True when message should be answered locally
#define send_to_upstream(message) \
    ((message).verdict == VERDICT_FORWARDED)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void proxy_server_init(void);

void proxy_server_run(void);

void proxy_server_cleanup(void);

#endif
