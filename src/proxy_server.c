/**
 * @file proxy_server.c
 * @author xracekm00
 * @brief Implements the logic of UDP comunication, initializes proxy servers
 *        main poll loop and processes received DNS messages suitably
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

// Global variable storing information about active sockets
static int socket_descriptors[MAX_SOCKET_COUNT] = {INVALID_DESCRIPTOR, INVALID_DESCRIPTOR};
static int socket_fd_count = 0;

/**
 * @brief Creates and binds UDP scoket to the given local address and port
 * 
 *        For IPv6 sockets the IPV6_V6ONLY option is enabled, so the socket
 *        accepts only IPv6 traffic and does not block the IPv4 socket bound to
 *        the same port.
 * 
 * @param family 
 * @param addr 
 * @param port 
 * 
 * @return int - Socket file descriptor
 */
static int udp_socket_open(int family, const void* addr, uint16_t port){
    // Create new socket
    int socket_fd = socket(family, SOCK_DGRAM, 0);
    if (socket_fd == INVALID_DESCRIPTOR){
        error_exit("Error occured while creating socket", EX_UNAVAILABLE);
    }
    
    // If family is IPv6, change socket's options to IPv6 only
    if (family == AF_INET6){
        int only_ipv6 = 1;
        if (setsockopt(socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &only_ipv6, sizeof(int)) == ERR_FUNCTION){
            error_exit("Error occured while setting socket options", EX_INTERNAL);
        }   
    }

    if (family == AF_INET){
        struct sockaddr_in local_address;
        memset(&local_address, 0, sizeof(local_address));

        local_address.sin_family = family;
        local_address.sin_port = htons(port);
        memcpy(&local_address.sin_addr, addr, IPV4_ADDRESS_BYTES);

        if (bind(socket_fd, (struct sockaddr *)&local_address, sizeof(local_address)) != 0){
            error_exit("Unable to bind socket: %s", EX_UNAVAILABLE, strerror(errno));
        }
    }
    else{
        struct sockaddr_in6 local_address;
        memset(&local_address, 0, sizeof(local_address));

        local_address.sin6_family = family;
        local_address.sin6_port = htons(port);
        memcpy(&local_address.sin6_addr, addr, IPV6_ADDRESS_BYTES);

        if (bind(socket_fd, (struct sockaddr *)&local_address, sizeof(local_address)) != 0){
            error_exit("Unable to bind socket: %s", EX_UNAVAILABLE, strerror(errno));
        }
    }

    return socket_fd;
}

/**
 * @brief Forwards the query to the upstream and creates the response for the client.
 * 
 * @note dns_message has to be checked for blocklist record beforehand
 * 
 * @param dns_message 
 * @param message_length 
 * @param response 
 * 
 * @return size_t - response length in bytes
 */
static size_t forward_query(dns_message_ptr dns_message, size_t message_length, uint8_t *response){
    // Set ID to 0
    dns_write_id(dns_message->bytes, 0);

    // Send query to upstream and validate the response
    size_t response_len = 0;
    bool success = doh_send(dns_message->bytes, message_length, response, &response_len);
    success &= dns_check_upstream_response(dns_message, response, response_len);

    // When everything went successfully send the andser to the client
    if (success){
        dns_write_id(response, dns_message->header.id);

        // Set the DNS rcode value for the logger (the lower 4 bits)
        dns_message->header.rcode = response[3] & DNS_RCODE_MASK;
        return response_len;
    }

    // When something failed, set rcode to SERVFAIL
    dns_message->header.rcode = RCODE_SERVFAIL;
    
    return 0;
}

/**
 * @brief Receives one datagram and invokes the logger
 * 
 * @note One fault datagram doesn't crash the whole program
 * 
 * @param socket_fd 
 */
static void udp_receive(int socket_fd){
    // Instantiate datagram structure
    dns_message_t dns_message;
    memset(&dns_message, 0, sizeof(dns_message));
    
    // The source is underetmined, can be both IPv4 and IPv6 address
    struct sockaddr_storage client_address;
    socklen_t client_address_size = sizeof(client_address);

    ssize_t received_bytes = recvfrom(socket_fd, &(dns_message.bytes), DNS_MESSAGE_SIZE, 0,
        (struct sockaddr *)&client_address, &client_address_size);

    // Program has to continue when one of DNS queries wasn't reeceived successfully
    if (received_bytes == ERR_FUNCTION){
        fprintf(stderr, "UDP packet wasn't received successfully: %s\n", strerror(errno));
        return;
    }

    // Check if the received DNS message is valid and parse its information
    dns_check_message(&dns_message, (size_t)received_bytes);

    /**
     * @note If the message should be dropped, log it to stderr and continue.
     *       Otherwise it should be answered suitably
     */
    if (dns_message.verdict == VERDICT_DROPPED){
        query_log_write(&client_address, &dns_message);
        return;
    }

    // Initialize DNS message response
    uint8_t dns_response[DNS_MESSAGE_SIZE];
    memset(dns_response, 0, sizeof(dns_response));
    size_t response_len = 0;

    /**     
     * @note Firstly, try answering the DNS query locally. Has priority beefore blocklist check.
     *       If handled successfully move on to the next DNS query
     */
    if (answer_locally(dns_message)){
        zone_resolve(&dns_message, dns_response);
    }
    
    /**     
     * @note Secondly, chcek if the queried name has an blocklist entry.
     */
    if (message_is_blocked(dns_message)){
        dns_message.verdict = VERDICT_BLOCKED;
        dns_message.header.rcode = RCODE_NXDOMAIN;
    }

    /**     
     * @note Thirdly, the message is valid but the answer is uknown.
     *       Should be passed to the upstream via DoH
     */
    if (send_to_upstream(dns_message)){
        response_len = forward_query(&dns_message, (size_t)received_bytes, dns_response);
    }
    
    // Check if upstream was able to answer successfully, if not proxy builds the response
    if (response_len == 0){
        response_len = dns_build_response(&dns_message, dns_response);
    }

    // DNS response sent from the same socket that received the DNS query
    if (sendto(socket_fd, dns_response, response_len, 0, (struct sockaddr *)&client_address, client_address_size) == ERR_FUNCTION){
        fprintf(stderr, "Sending DNS response back failed : %s\n", strerror(errno));
    }
    query_log_write(&client_address, &dns_message);

    return;
}

/**
 * @brief Initializes UDP sockets and after all sockets are bound,
 *        prints "listening on <address>:<port>" on stderr
 * 
 */
void proxy_server_init(){
    // Binary representation of 0.0.0.0 while [::] is provided as in6addr_any
    struct in_addr local_address;
    local_address.s_addr = htonl(INADDR_ANY);
    
    // When -a argument was specified only one socket is needed, otherwise two are required
    switch (g_args->address_family){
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
void proxy_server_run(){
    // Poll requires an array of struct pollfd
    struct pollfd file_descriptors[MAX_SOCKET_COUNT];

    memset(file_descriptors, 0, sizeof(file_descriptors));

    for (int i = 0; i < socket_fd_count; i++){
        file_descriptors[i].fd = socket_descriptors[i];
        file_descriptors[i].events = POLLIN;
    }

    // The proxy server's main loop
    while(!stop_signal){
        int ready_fd_count = poll(file_descriptors, socket_fd_count, -1);

        // Check if signal was sent or an error occured
        if (ready_fd_count == ERR_FUNCTION){
            if (errno == EINTR){
                continue;
            }
            else{
                error_exit("Error occurred while waiting for UDP datagrams", EX_INTERNAL);
            }
        }

        // Iterate through all sockets and check which one has received a datagram
        for (int i = 0; i < socket_fd_count; i++){
            // socket's descriptor revents can have more than just POLLIN set
            if (file_descriptors[i].revents & POLLIN){
                udp_receive(file_descriptors[i].fd);
            }
        }
    }

    return;
}

/**
 * @brief Closes all open UDP sockets
 */
void proxy_server_cleanup(){
    for (int i = 0; i < MAX_SOCKET_COUNT; i++){
        if (socket_descriptors[i] >= 0){
            close(socket_descriptors[i]);
            socket_descriptors[i] = INVALID_DESCRIPTOR;
        }
    }
    socket_fd_count = 0;

    return;
}
