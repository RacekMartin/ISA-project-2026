/**
 * @file proxy_server.c
 * @author xracekm00
 * @brief Implements the proxy server logic: creates and binds sockets, initializes the
 *        main poll loop, handles query context and suitable takes care of each and every 
 *        received DNS query. Supports communication via both TCP and UDP transport protocols
 *
 * @version 0.1
 * @date 2026-10-11
 *
 * @copyright Copyright (c) 2026
 *
 */

#include "zones.h"
#include "dns_message.h"
#include "arg_parser.h"
#include "proxy_server.h"
#include "query_log.h"
#include "error.h"
#include "blocklist.h"
#include "doh_forwarding.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <poll.h>
#include <unistd.h>

// Set by the SIGINT/SIGTERM handler, stops the proxy's main loop
extern volatile sig_atomic_t stop_signal;

// Stores information about active sockets
// For now UDP only
static int socket_descriptors[MAX_SOCKET_COUNT] = {INVALID_DESCRIPTOR, INVALID_DESCRIPTOR};
static int socket_fd_count = 0;

/**
 * @brief Creates and binds UDP scoket to the given local address and port
 *
 * @note For IPv6 sockets the IPV6_V6ONLY option is enabled, so the socket accepts
 *       only IPv6 traffic and does not block the IPv4 socket bound to the same port
 *
 * @param family
 * @param addr
 * @param port
 *
 * @return int - Socket file descriptor
 */
static int udp_socket_open(int family, const void *addr, uint16_t port) {
    // Create new socket
    int socket_fd = socket(family, SOCK_DGRAM, 0);
    if (socket_fd == INVALID_DESCRIPTOR) {
        error_exit("Error occured while creating socket", EX_UNAVAILABLE);
    }

    // If family is IPv6, change socket's options to IPv6 only
    if (family == AF_INET6) {
        int only_ipv6 = 1;
        if (setsockopt(socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &only_ipv6, sizeof(int)) == ERR_FUNCTION) {
            error_exit("Error occured while setting socket options", EX_INTERNAL);
        }
    }

    if (family == AF_INET) {
        struct sockaddr_in local_address;
        memset(&local_address, 0, sizeof(local_address));

        local_address.sin_family = family;
        local_address.sin_port = htons(port);
        memcpy(&local_address.sin_addr, addr, IPV4_ADDRESS_BYTES);

        if (bind(socket_fd, (struct sockaddr *)&local_address, sizeof(local_address)) != 0) {
            error_exit("Unable to bind socket: %s", EX_UNAVAILABLE, strerror(errno));
        }
    } else {
        struct sockaddr_in6 local_address;
        memset(&local_address, 0, sizeof(local_address));

        local_address.sin6_family = family;
        local_address.sin6_port = htons(port);
        memcpy(&local_address.sin6_addr, addr, IPV6_ADDRESS_BYTES);

        if (bind(socket_fd, (struct sockaddr *)&local_address, sizeof(local_address)) != 0) {
            error_exit("Unable to bind socket: %s", EX_UNAVAILABLE, strerror(errno));
        }
    }

    return socket_fd;
}

/**
 * @brief Forwards the query to the upstream and creates DNS response
 *
 * @note dns_message has to be checked for blocklist record beforehand
 *
 * @param dns_message
 * @param message_length
 * @param response
 *
 * @return size_t - response length in bytes
 */
static size_t forward_query(dns_message_ptr dns_message, size_t message_length, uint8_t *response) {
    // When forwarding to upstream, set ID bits in header to 0
    dns_write_id(dns_message->bytes, 0);

    // Send query to upstream and validate the response
    size_t response_len = 0;
    bool success = doh_send(dns_message->bytes, message_length, response, &response_len);
    success &= dns_check_upstream_response(dns_message, response, response_len);

    // When everything went successfully send answer to the client
    if (success) {
        // Set ID bits in header to previous value
        dns_write_id(response, dns_message->header.id);

        // Set the DNS rcode value (the lower 4 bits)
        dns_message->header.rcode = response[3] & DNS_RCODE_MASK;
        return response_len;
    }

    // When server was unable to answer the query or its response is invalid
    dns_message->header.rcode = RCODE_SERVFAIL;
    return 0;
}

/****************************** QUERY CONTEXT ******************************/

/**
 * @brief Constructor for query_context_ptr datatype
 * 
 * @param protocol 
 * 
 * @return query_context_ptr - pointer to newly allocated query_context_ptr instance
 */
static query_context_ptr query_context_ctor(transport_protocol_t protocol) {
    // Calloc sets all fields to zero so the attributes like ancount are 0 by default
    query_context_ptr new_ctx = calloc(1, sizeof(query_context_t));
    if (new_ctx == NULL) {
        error_exit("Memory allocation failed", EX_INTERNAL);
    }

    // Set the transport protocol
    new_ctx->protocol = protocol;

    return new_ctx;
}

/**
 * @brief Destructor for query_context_ptr datatype
 * 
 * @note TO DO (step 2: detach from TCP connection, step 3: remove from pending list)
 * 
 * @param ctx 
 */
static void query_context_dtor(query_context_ptr ctx) {
    if (ctx == NULL) {
        return;
    }
    free(ctx);

    return;
}

/**
 * @brief Builds proxys own response, sends it back to the client via correct
 *        transport protocol, logs to the stderr and frees the query contexxt
 * 
 * @note Makes sure that every message is logged exactely once
 * 
 * @param ctx 
 */
static void deliver_dns_response(query_context_ptr ctx) {
    // Droppred messages are only loged
    if (ctx->dns_message.verdict == VERDICT_DROPPED) {
        query_log_write(&ctx->client_address, &ctx->dns_message);
        query_context_dtor(ctx);
        return;
    }

    // Check if upstream was able to answer successfully, if not proxy builds the response
    if (ctx->response_length == 0) {
        ctx->response_length = dns_build_response(&ctx->dns_message, ctx_response(ctx));
    }

    // Send reponse over the correct transport protocol
    switch (ctx->protocol) {
        case TRANSPORT_UDP:
            // DNS response sent from the same socket that received the query
            if (sendto(ctx->udp_socket_fd, ctx_response(ctx), ctx->response_length, 0,
                    (struct sockaddr *)&ctx->client_address,
                    ctx->client_address_size) == ERR_FUNCTION) {
                fprintf(stderr, "Sending DNS response back failed : %s\n", strerror(errno));
            }
            break;
        case TRANSPORT_TCP:
            // TO DO: length prefix + send over the connection
            break;
        default:
            break;
    }

    // Log the message and free the context
    query_log_write(&ctx->client_address, &ctx->dns_message);
    query_context_dtor(ctx);

    return;
}

/**
 * @brief Handles the received DNS query:
 *          - performs validtion
 *          - tries to answer correspondingly
 *          - TCP / UDP
 * 
 * @note (step 3: forwarded queries will start an async request and return here)
 *
 * 
 * @param ctx - parsed information abbout DNS query
 */
static void process_query(query_context_ptr ctx) {
    // Check if the received DNS message is valid and parse its information
    dns_check_message(&ctx->dns_message, ctx->message_length);


    /**
     * @note Every massage will be passsed to the delived_dns_response() function,
     *       which takes care of queries suitably - dropes invalid messages, if necessary builds
     *       proxys repsponse and sends answers back to the client.
     *       The message handling priority is: local -> blocked -> forwarded           
     */
    if (ctx->dns_message.verdict == VERDICT_FORWARDED && !zone_resolve(&ctx->dns_message, ctx_response(ctx))){
        // Cant be answered locally - check blocklist entries
        if (message_is_blocked(ctx->dns_message)){
            ctx->dns_message.verdict = VERDICT_BLOCKED;
            ctx->dns_message.header.rcode = RCODE_NXDOMAIN;
        }
        // Neither local nor blocked - pass it to the upstream
        else{
            ctx->response_length = forward_query(&ctx->dns_message, ctx->message_length, ctx_response(ctx));
        }
    }

    deliver_dns_response(ctx);
    return;
}

/****************************** UDP ******************************/

/**
 * @brief Receives one datagram, stores its data into query cotnext and
 *        invoked message processing functions
 *
 * @note One fault datagram doesn't crash the whole program
 *
 * @param socket_fd
 */
static void udp_receive(int socket_fd) {
    // Create query context for the received DNS query
    query_context_ptr ctx = query_context_ctor(TRANSPORT_UDP);
    ctx->client_address_size = sizeof(ctx->client_address);

    // Copy received dgram into query context buffer
    ssize_t received_bytes = recvfrom(socket_fd, ctx->dns_message.bytes, DNS_MESSAGE_SIZE, 0,
        (struct sockaddr *)&ctx->client_address, &ctx->client_address_size);

    // Program has to continue when one of DNS queries wasn't received successfully
    if (received_bytes == ERR_FUNCTION) {
        fprintf(stderr, "UDP packet wasn't received successfully: %s\n", strerror(errno));
        query_context_dtor(ctx);
        return;
    }

    // Update the lenth and socket query context attributes
    ctx->message_length = (size_t)received_bytes;
    ctx->udp_socket_fd = socket_fd;

    process_query(ctx);

    return;
}

/**
 * @brief Initializes UDP sockets and after all sockets are bound,
 *        prints "listening on <address>:<port>" on stderr for each of them
 *
 */
void proxy_server_init() {
    // Binary representation of 0.0.0.0 while [::] is provided as in6addr_any
    struct in_addr local_address;
    local_address.s_addr = htonl(INADDR_ANY);

    // When -a argument was specified only one socket is needed, otherwise two are required
    switch (g_args->address_family) {
        case AF_INET:
            socket_descriptors[socket_fd_count++] = udp_socket_open(AF_INET, &g_args->address_binary, (uint16_t)g_args->port);
            fprintf(stderr, "listening on %s:%ld\n", g_args->address, g_args->port);
            break;
        case AF_INET6:
            socket_descriptors[socket_fd_count++] = udp_socket_open(AF_INET6, &g_args->address_binary, (uint16_t)g_args->port);
            fprintf(stderr, "listening on [%s]:%ld\n", g_args->address, g_args->port);
            break;
        case AF_UNSPEC:
            socket_descriptors[socket_fd_count++] = udp_socket_open(AF_INET, &local_address, (uint16_t)g_args->port);
            socket_descriptors[socket_fd_count++] = udp_socket_open(AF_INET6, &in6addr_any, (uint16_t)g_args->port);
            fprintf(stderr, "listening on 0.0.0.0:%ld\n", g_args->port);
            fprintf(stderr, "listening on [::]:%ld\n", g_args->port);
            break;
        default:
            break;
    }

    return;
}

/**
 * @brief Main loop of the proxy server. Runs until SIGINT or SIGTERM is received.
 *        Waits with poll() for incoming UDP datagrams on all listening sockets
 *
 */
void proxy_server_run() {
    // Poll requires an array of struct pollfd
    struct pollfd file_descriptors[MAX_SOCKET_COUNT];
    memset(file_descriptors, 0, sizeof(file_descriptors));

    for (int i = 0; i < socket_fd_count; i++) {
        file_descriptors[i].fd = socket_descriptors[i];
        file_descriptors[i].events = POLLIN;
    }

    // The proxy server's main loop
    while (!stop_signal) {
        int ready_fd_count = poll(file_descriptors, socket_fd_count, -1);

        // Check if signal was sent or if an error occured
        if (ready_fd_count == ERR_FUNCTION) {
            if (errno == EINTR) {
                continue;
            } else {
                error_exit("Error occurred while waiting for UDP datagrams", EX_INTERNAL);
            }
        }

        // Iterate through all sockets and check which one has received a datagram
        for (int i = 0; i < socket_fd_count; i++) {
            // socket's descriptor revents can have more than just POLLIN set
            if (file_descriptors[i].revents & POLLIN) {
                udp_receive(file_descriptors[i].fd);
            }
        }
    }

    return;
}

/**
 * @brief Closes all open UDP sockets
 */
void proxy_server_cleanup() {
    for (int i = 0; i < MAX_SOCKET_COUNT; i++) {
        if (socket_descriptors[i] >= 0) {
            close(socket_descriptors[i]);
            socket_descriptors[i] = INVALID_DESCRIPTOR;
        }
    }
    socket_fd_count = 0;

    return;
}
