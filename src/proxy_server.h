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

#include <stdbool.h>
#include <time.h>

#include <sys/socket.h>

#define INVALID_DESCRIPTOR -1      // Every file descriptor with value >= 0 is valid

#define IPV4_ADDRESS_BYTES 4       // Size of IPv4 address in bytes
#define IPV6_ADDRESS_BYTES 16      // Size of IPv6 address in bytes

#define TCP_LENGTH_PREFIX_SIZE 2   // Two byte length before every TCP message

#define MAX_SOCKET_COUNT 4         // Maximum number of UDP and TCP listening sockets
#define MAX_UDP_SOCKET_COUNT 2     // Maximum number of UDP sockets
#define MAX_LISTEN_SOCKET_COUNT 2  // Maximum number of TCP listening sockets

#define MAX_TCP_CONNECTIONS 64     // How many TCP connections can be established at the same time
#define POLL_ARRAY_SIZE (MAX_UDP_SOCKET_COUNT + MAX_LISTEN_SOCKET_COUNT + MAX_TCP_CONNECTIONS)

#define TCP_IDLE_TIMEOUT_MS 10000  // maximum time for which TCP connection can remain idle
#define TCP_SEND_TIMEOUT_S 1       // maximum time one send() can block the program flow on inactive client

#define TCP_LISTEN_BACKLOG 64
#define POLL_TIMEOUT_MS 1000

// Transport protocol used for delivering the query to the proxy
typedef enum { TRANSPORT_UDP, TRANSPORT_TCP } transport_protocol_t;

// Data type storing information abbout one accepted TCP connection
typedef struct {
    int socket_fd;
    struct sockaddr_storage client_address;
    socklen_t client_address_size;

    // Received bytes not processed yet
    uint8_t buffer[TCP_LENGTH_PREFIX_SIZE + DNS_MESSAGE_SIZE];
    size_t buffered_length;

    struct timespec last_activity;
    bool should_close;
} *tcp_connection_ptr, tcp_connection_t;

/**
 * @brief Data type storing information abbout one received DNS message until
 *        response is sent. The response is built in its "response_buffer", which is
 *        universal for TCP and UDP - the first two bytes are reserved for TCP length prefix
 */
typedef struct {
    dns_message_t dns_message;
    size_t message_length;
    transport_protocol_t protocol;

    int udp_socket_fd; // used by UDP only
    tcp_connection_ptr connection; // used by TCP only
    struct sockaddr_storage client_address;
    socklen_t client_address_size;

    // DNS response buffer starts at "&response_buffer[TCP_LENGTH_PREFIX_SIZE]"
    uint8_t response_buffer[TCP_LENGTH_PREFIX_SIZE + DNS_MESSAGE_SIZE];
    // length of the DNS response without the two byte prefix
    size_t response_length;
} *query_context_ptr, query_context_t;

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// Pointes to the beginning of the DNS response inside the query context
#define ctx_response(ctx) (&(ctx)->response_buffer[TCP_LENGTH_PREFIX_SIZE])

// True when message is valid and has a blocklist entry
#define message_is_blocked(message)                                                                \
    ((message).verdict == VERDICT_FORWARDED &&                                                     \
     (blocklist_match(&(message).bytes[DNS_HEADER_SIZE],                                           \
                      (message).query_info.qlength - DNS_QUESTION_FIXED_SIZE)))

// True when message should be answered locally
#define send_to_upstream(message) ((message).verdict == VERDICT_FORWARDED)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void proxy_server_init(void);

void proxy_server_run(void);

void proxy_server_cleanup(void);

#endif
