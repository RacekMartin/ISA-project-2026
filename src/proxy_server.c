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
#include <time.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/time.h>

#include <poll.h>
#include <unistd.h>

// Set by the SIGINT/SIGTERM handler, stops the proxy's main loop
extern volatile sig_atomic_t stop_signal;

// Stores file descriptors of UDP and TCP listening sockets
static int socket_fd_count = 0;
static int socket_descriptors[MAX_SOCKET_COUNT] = {INVALID_DESCRIPTOR, INVALID_DESCRIPTOR, INVALID_DESCRIPTOR, INVALID_DESCRIPTOR};
static int socket_types[MAX_SOCKET_COUNT];
// Array of open TCP connections
static tcp_connection_ptr tcp_connections[MAX_TCP_CONNECTIONS];


/**
 * @brief This Function prototype is necessary jsut because I decided to
 *        orgnazie the functions into groups by its usage
 */
static void tcp_send_response(query_context_ptr ctx);

/****************************** SOCKETS ******************************/

/**
 * @brief Creates and binds scoket to the given local address and port
 *
 * @note TCP socket is set to listening mode.
 *
 * @param family
 * @param pdu_type
 * @param addr
 * @param port
 *
 * @return int - Scocket file descriptor
 */
static int socket_open(int family, int pdu_type, const void *addr, uint16_t port) {
    // Create new socket
    int socket_fd = socket(family, pdu_type, 0);
    if (socket_fd == INVALID_DESCRIPTOR) {
        error_exit("Error occured while creating socket", EX_UNAVAILABLE);
    }

    /**
     * @note If the socket belongs to TCP connection, allow reusing the local add and port.
     *       When the TCP connection is closed, the socket remains in TIME_WAIT state.
     *       This has to be prevented for program to work correctly when start repeatedly
     */
    if (pdu_type == SOCK_STREAM) {
        int reuse_address = 1;
        if (setsockopt(socket_fd, SOL_SOCKET, SO_REUSEADDR, &reuse_address, sizeof(int)) == ERR_FUNCTION) {
            error_exit("Error occured while setting socket options: %s", EX_INTERNAL, strerror(errno));
        }
    }

    /**
     * @note For IPv6 sockets the IPV6_V6ONLY option has to be enabled, so the socket accepts   
     *       only IPv6 traffic and does not block the IPv4 socket bound to the same port
     */
    if (family == AF_INET6) {
        int only_ipv6 = 1;
        if (setsockopt(socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &only_ipv6, sizeof(int)) == ERR_FUNCTION) {
            error_exit("Error occured while setting socket options", EX_INTERNAL);
        }
    }

    // Bind the socket to the local address and port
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

    // After binding, the UDP socket starts receiving datagrams
    if (pdu_type == SOCK_DGRAM){
        return socket_fd;    
    }
    
    /**
     * @note After binding the socket, TCP needs to change the sockets tate from passive to listening.
     *       Listening sockets start filling the syn_que and accept_que with (hald)opened TCP connections
     */
    if (listen(socket_fd, TCP_LISTEN_BACKLOG) == ERR_FUNCTION) {
        error_exit("Unable to listen on socket: %s", EX_UNAVAILABLE, strerror(errno));
    }

    /**
     * @note Set the TCP socket to non-blocking. When the accept_que is empty accept()
     *       returns -1 and sets EAGAIN instead of waiting indefinitely
     */
    // AI GENERATED
    int flags = fcntl(socket_fd, F_GETFL);
    if (flags == ERR_FUNCTION || fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK) == ERR_FUNCTION) {
        error_exit("Unable to set socket to non-blocking mode: %s", EX_INTERNAL, strerror(errno));
    }

    // Now the TCP socket file descriptor can be returned
    return socket_fd;
}

/**
 * @brief Returns how many milliseconds passed since the moment specified by parameter
 *
 * @note This function is AI GENERATED
 * 
 * @param since
 *
 * @return long - the ammount of milliseconds passed since then
 */
static long elapsed_ms(const struct timespec *since) {
    // Current time of the monotonic clock
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    // Difference in milliseconds
    return (long)(now.tv_sec - since->tv_sec) * 1000 + (now.tv_nsec - since->tv_nsec) / 1000000;
}

/****************************** QUERY CONTEXT ******************************/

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
 *        transport protocol, logs to the stderr and frees the query context
 *
 * @note Makes sure that every message is logged exactely once
 *
 * @param ctx
 */
static void deliver_dns_response(query_context_ptr ctx) {
    // Dropped messages are only logged
    if (ctx->dns_message.verdict == VERDICT_DROPPED) {
        // Set flag that TCP socket should be closed
        if (ctx->protocol == TRANSPORT_TCP && ctx->connection != NULL){
            ctx->connection->should_close = true;
        }
        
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
        // Makes sure that two bytes of length preffix are inserted and that
        // response is sent from the same socket that received the query
        tcp_send_response(ctx);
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
 *          - tries to answer suitably
 *          - universal for both TCP and UDP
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
    if (ctx->dns_message.verdict == VERDICT_FORWARDED &&
        !zone_resolve(&ctx->dns_message, ctx_response(ctx))) {
        // Cant be answered locally - check blocklist entries
        if (message_is_blocked(ctx->dns_message)) {
            ctx->dns_message.verdict = VERDICT_BLOCKED;
            ctx->dns_message.header.rcode = RCODE_NXDOMAIN;
        }
        // Neither local nor blocked - pass it to the upstream
        else {
            ctx->response_length =
                forward_query(&ctx->dns_message, ctx->message_length, ctx_response(ctx));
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
    ssize_t received_bytes =
        recvfrom(socket_fd, ctx->dns_message.bytes, DNS_MESSAGE_SIZE, 0,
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

/****************************** TCP ******************************/

/**
 * @brief Writes two bytes of length preffix at the beginning of the response
 *        and sends the response over TCP connection that received the query
 *
 * @param ctx 
 */
static void tcp_send_response(query_context_ptr ctx){
    // Chcek if the connection should be closed
    if (ctx->connection == NULL || ctx->connection->should_close){
        return;
    }
    
    // Insert the length prefix in network byte order
    uint16_t response_length_net = htons((uint16_t)ctx->response_length);
    memcpy(ctx->response_buffer, &response_length_net, TCP_LENGTH_PREFIX_SIZE);

    size_t total_length = TCP_LENGTH_PREFIX_SIZE + ctx->response_length;
    size_t sent_length = 0;

    /**
     * @brief DNS message can be devided into multiple segments, therefore send() 
     *        has to be called in a loop until the whole message has been sent
     */
    while (sent_length < total_length){
        ssize_t sent_bytes = send(ctx->connection->socket_fd, ctx->response_buffer + sent_length, total_length - sent_length, 0);
        // Chcek if send was successfull
        if (sent_bytes == ERR_FUNCTION){
            // When signal interrupt occurec, continue
            if (errno == EINTR){
                continue;
            }
            fprintf(stderr, "Sending TCP response failed: %s\n", strerror(errno));
            ctx->connection->should_close = true;
            return;
        }
        sent_length += (size_t)sent_bytes;
    }

    // When response sent successfully update the last acitivity status
    clock_gettime(CLOCK_MONOTONIC, &ctx->connection->last_activity);

    return;
}

/**
 * @brief Takes one ready connection from kernels accept_que, validates the
 *        socket file descriptor and stores it in the first free slot of global 
 *        connections array
 * 
 * @note When the array is full, the connection is accepted and closed right away
 * 
 * @param listen_fd 
 */
static void tcp_accept(int listen_fd){
    /*
    // Chcek if another TCP connection can be established
    if (connection_count >= MAX_TCP_CONNECTIONS){
        return;
    }
    */

    // Take one established connection from accept que
    struct sockaddr_storage client_address;
    socklen_t client_address_size = sizeof(client_address);

    int socket_fd = accept(listen_fd, (struct sockaddr *)&client_address, &client_address_size);

    // Validate the file descriptor
    if (socket_fd == INVALID_DESCRIPTOR){
        // Empty accept_que, client sent RST and signal interrupts are not errors
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED || errno == EINTR){
            return;
        }
        // The other causes are considered an error and should be logged
        fprintf(stderr, "accept() failed to create new TCP socket");
        return;
    }

    // Find free slot in the global connections array
    int slot = 0;
    while (slot < MAX_TCP_CONNECTIONS && tcp_connections[slot] != NULL){
        slot++;
    }
    // When there's not room for another tcp connection, close the socket
    if (slot == MAX_TCP_CONNECTIONS){
        close(socket_fd);
        return;
    }

    // Allocate new tcp connection
    tcp_connection_ptr new_connection = calloc(1, sizeof(tcp_connection_t));
    if (new_connection == NULL) {
        close(socket_fd);
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    // Set its attributes
    new_connection->socket_fd = socket_fd;
    memcpy(&new_connection->client_address, &client_address, client_address_size);
    new_connection->client_address_size = client_address_size;

    // Set how long can one send() block the program flow on inactive client
    struct timeval send_timeout = {TCP_SEND_TIMEOUT_S, 0};
    if (setsockopt(socket_fd, SOL_SOCKET, SO_SNDTIMEO, &send_timeout, sizeof(send_timeout)) == ERR_FUNCTION) {
        fprintf(stderr, "Setting TCP send timeout failed: %s\n", strerror(errno));
    }

    // Update the timer and store the connection int the free slot
    clock_gettime(CLOCK_MONOTONIC, &new_connection->last_activity);
    tcp_connections[slot] = new_connection;

    return;
}

/**
 * @brief Closes the TCP connection, frees the resources and releases the slot
 *        in global connactions array.
 * 
 * @note Unlike in IPK, the 3-w handshake and FIN packet is taken care of by kerne;
 *       TO DO (step 3: detach pending queries of this connection)
 * 
 * @param slot 
 */
static void tcp_connection_close(int slot){
    tcp_connection_ptr connection = tcp_connections[slot];
    if (connection == NULL) {
        return;
    }

    close(connection->socket_fd);
    free(connection);
    tcp_connections[slot] = NULL;

    return;
}

/**
 * @brief Takes TCP messages from connection's buffer and passes it to process_query()
 * 
 * @note After message is dropped, the rest of the buffer is not processed
 * 
 * @param connection 
 */
static void tcp_process_message(tcp_connection_ptr connection){
    // Process complete frames until the buffer holds less than a frame or a dropped message closed it

    /**
     * @note DNS message can be sent over multiple segments. One recv() can return
     *       part of a message / several messages. Therefore the whole messages are
     *       taken from buffer one by one until whle message can't be rad or a dropped
     *       message closes the connection
     */
    while (!connection->should_close && connection->buffered_length >= TCP_LENGTH_PREFIX_SIZE){
        // Reasemble the message length prefix
        size_t message_length = (size_t)((connection->buffer[0] << 8) | (connection->buffer[1]));
        size_t segment_length = TCP_LENGTH_PREFIX_SIZE + message_length;
        
        // Incomplete frame has to wait for more data to arrive
        if (connection->buffered_length < segment_length){
            break;
        }
        
        // Create new query kontext
        query_context_ptr ctx = query_context_ctor(TRANSPORT_TCP);
        memcpy(ctx->dns_message.bytes, &connection->buffer[TCP_LENGTH_PREFIX_SIZE], message_length);
        // Set the attirbutes
        ctx->message_length = message_length;
        ctx->connection = connection;
        // Copy the client address and client address size into the context
        memcpy(&ctx->client_address, &connection->client_address, connection->client_address_size);
        ctx->client_address_size = connection->client_address_size;

        // Delete the segment from buffer and move the rest to the beginning
        memmove(connection->buffer, &connection->buffer[segment_length], connection->buffered_length - segment_length);
        connection->buffered_length -= segment_length;

        // Validate and answer the query
        process_query(ctx);
    }

    return;
}


/**
 * @brief Fatches data stored in kernels TCP buffer and processes the whole segments
 * 
 * @param connection 
 */
static void tcp_receive(tcp_connection_ptr connection) {
    // Read as much data as possible to fill the empty space in connection's buffer
    size_t size_to_read = sizeof(connection->buffer) - connection->buffered_length;
    ssize_t received_bytes = recv(connection->socket_fd, &connection->buffer[connection->buffered_length], size_to_read, 0);

    // If received_bytes == 0 it means that client has sent FIN
    if (received_bytes == 0) {
        connection->should_close = true;
        return;
    }

    // If received_bytes == -1 it means that an error occured during recv()
    if (received_bytes == ERR_FUNCTION) {
        // Empty accept_que and signal interrupts are not errors
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return;
        }
        // Set the should_close flag to true
        connection->should_close = true;
        return;
    }

    // The data has been fetched successfully, update attributes
    connection->buffered_length += (size_t)received_bytes;
    clock_gettime(CLOCK_MONOTONIC, &connection->last_activity);
    // Process received frames
    tcp_process_message(connection);

    return;
}

/**
 * @brief Closes TCP connections that are marked to be closed and those that
 *        are idle for TCP_IDLE_TIMEOUT_MS
 * 
 */
static void tcp_sweep_connections(void) {
    // Iterate through all tcp connections
    for (int slot = 0; slot < MAX_TCP_CONNECTIONS; slot++) {
        tcp_connection_ptr connection = tcp_connections[slot];
        if (connection == NULL) {
            continue;
        }
        // Check if the connection is supposed to be closed
        if (connection->should_close || elapsed_ms(&connection->last_activity) >= TCP_IDLE_TIMEOUT_MS) {
            tcp_connection_close(slot);
        }
    }

    return;
}

/**
 * @brief Finds the open TCP connection to which the passed socket file descriptor belongs to
 *
 * @param socket_fd
 *
 * @return tcp_connection_ptr - the connection when match is found, NULL otherwise
 */
static tcp_connection_ptr tcp_find_connection(int socket_fd) {
    for (int i = 0; i < MAX_TCP_CONNECTIONS; i++) {
        if (tcp_connections[i] != NULL && tcp_connections[i]->socket_fd == socket_fd) {
            return tcp_connections[i];
        }
    }
    return NULL;
}

/****************************** PROXY SERVER ******************************/

/**
 * @brief Opens and binds socket UDP socket or TCP listening socket and stores the
 *        descriptor and type in global arrays
 *
 * @param family
 * @param pdu_type
 * @param addr
 */
static void socket_register(int family, int pdu_type, const void *addr) {
    socket_types[socket_fd_count] = pdu_type;
    socket_descriptors[socket_fd_count++] = socket_open(family, pdu_type, addr, (uint16_t)g_args->port);

    return;
}

/**
 * @brief Fills the poll array with UDP sockets and TCP listening sockets first, then with
 *        every open TCP connection
 *
 * @param file_descriptors
 * @param fd_connections
 *
 * @return nfds_t - number of socket fds passed to the poll
 */
static nfds_t build_poll_array(struct pollfd *file_descriptors) {
    // nfds_t is plarform universal numeric data type of max "long" size
    nfds_t count = 0;

    // Fill the array with UDP socket and TCP listening socket fds
    for (int i = 0; i < socket_fd_count; i++) {
        file_descriptors[count].fd = socket_descriptors[i];
        file_descriptors[count].events = POLLIN;
        file_descriptors[count++].revents = 0;
    }

    // Fill the array with every openned TCP connection
    for (int slot = 0; slot < MAX_TCP_CONNECTIONS; slot++) {
        if (tcp_connections[slot] == NULL) {
            continue;
        }
        file_descriptors[count].fd = tcp_connections[slot]->socket_fd;
        file_descriptors[count].events = POLLIN;
        file_descriptors[count++].revents = 0;
    }

    return count;
}

/**
 * @brief Initializes UDP sockets and TCP listening sockets and after all sockets are bound,
 *        prints "listening on <address>:<port>" on stderr for each of them
 *
 */
void proxy_server_init() {
    // Binary representation of 0.0.0.0 while [::] is provided as in6addr_any
    struct in_addr local_address;
    local_address.s_addr = htonl(INADDR_ANY);

    // When -a argument is specified handle IPv4 / IPv6 only for TCP and UDP
    // Otherwise handle both familis for both transport protocols
    switch (g_args->address_family) {
    case AF_INET:
        socket_register(AF_INET, SOCK_DGRAM, &g_args->address_binary);
        socket_register(AF_INET, SOCK_STREAM, &g_args->address_binary);

        fprintf(stderr, "listening on %s:%ld\n", g_args->address, g_args->port);
        fprintf(stderr, "listening on %s:%ld\n", g_args->address, g_args->port);
        break;
    case AF_INET6:
        socket_register(AF_INET6, SOCK_DGRAM, &g_args->address_binary);
        socket_register(AF_INET6, SOCK_STREAM, &g_args->address_binary);

        fprintf(stderr, "listening on [%s]:%ld\n", g_args->address, g_args->port);
        fprintf(stderr, "listening on [%s]:%ld\n", g_args->address, g_args->port);
        break;
    case AF_UNSPEC:
        socket_register(AF_INET, SOCK_DGRAM, &local_address);
        socket_register(AF_INET, SOCK_STREAM, &local_address);
        socket_register(AF_INET6, SOCK_DGRAM, &in6addr_any);
        socket_register(AF_INET6, SOCK_STREAM, &in6addr_any);

        fprintf(stderr, "listening on 0.0.0.0:%ld\n", g_args->port);
        fprintf(stderr, "listening on 0.0.0.0:%ld\n", g_args->port);
        fprintf(stderr, "listening on [::]:%ld\n", g_args->port);
        fprintf(stderr, "listening on [::]:%ld\n", g_args->port);
        break;
    default:
        break;
    }

    return;
}

/**
 * @brief Main loop of the proxy server. Runs until SIGINT or SIGTERM is received.
 *        Waits with poll() for UDP datagrams, new TCP connections and data on open
 *        TCP connections
 *
 * @note The current poll implementation checks the status every POLL_TIMEOUT_MS (1s)
 */
void proxy_server_run() {
    // Poll requires an array of struct pollfd
    struct pollfd file_descriptors[POLL_ARRAY_SIZE];

    // The proxy server's main loop
    while (!stop_signal) {
        nfds_t fd_count = build_poll_array(file_descriptors);
        int ready_socket_count = poll(file_descriptors, fd_count, POLL_TIMEOUT_MS);

        // Check if signal was sent or if an error occured
        if (ready_socket_count == ERR_FUNCTION) {
            if (errno == EINTR) {
                continue;
            }
            else {
                error_exit("Error occurred while waiting for DNS message", EX_INTERNAL);
            }
        }

        // Iterate through all sockets and check which one has progressed
        for (nfds_t i = 0; i < fd_count; i++) {
            short revents = file_descriptors[i].revents;

            // UDP sockets or TCP listening socket
            if (i < (nfds_t)socket_fd_count) {
                // Check revents has been modified
                if (!(revents & POLLIN)) {
                    continue;
                }

                // Differentiate between TCP and UDP scokets
                if (socket_types[i] == SOCK_DGRAM) {
                    udp_receive(file_descriptors[i].fd);
                } else {
                    tcp_accept(file_descriptors[i].fd);
                }
            }
            // TCP connection scokets
            else if (revents & (POLLIN | POLLHUP | POLLERR)) {
                tcp_connection_ptr connection = tcp_find_connection(file_descriptors[i].fd);
                tcp_receive(connection);
            }
        }

        // Close connections marked for closing or inactive for a while
        tcp_sweep_connections();
    }

    return;
}

/**
 * @brief Closes all open UDP sockets, TCP listening sockets and TCP connections
 */
void proxy_server_cleanup() {
    // UDP and TCP listening scokets
    for (int i = 0; i < MAX_SOCKET_COUNT; i++) {
        if (socket_descriptors[i] >= 0) {
            close(socket_descriptors[i]);
            socket_descriptors[i] = INVALID_DESCRIPTOR;
        }
    }
    socket_fd_count = 0;

    // TCP connections sockets
    for (int i = 0; i < MAX_TCP_CONNECTIONS; i++){
        tcp_connection_close(i);
    }

    return;
}
