/**
 * @file proxy_server.c
 * @author xracekm00
 * @brief <Implements logic of>.
 * @version 0.1
 * @date 2026-10-11
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "dns_message.h"
#include "arg_parser.h"
#include "proxy_server.h"
#include "query_log.h"
#include "error.h"
#include "blocklist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>

extern volatile sig_atomic_t stop_signal;

// Global variable storing information about active sockets
static int udp_socket_fd[MAX_SOCKET_COUNT] = {INVALID_DESCRIPTOR, INVALID_DESCRIPTOR};
static int udp_socket_fd_count = 0;

/**
 * @brief Auxiliary function, creates a UDP scoket and binds it to the given local address and port
 * 
 *        For IPv6 sockets the IPV6_V6ONLY option is enabled, so the socket
 *        accepts only IPv6 traffic and does not block the IPv4 socket bound to
 *        the same port.
 * 
 * @param family 
 * @param addr 
 * @param port 
 * 
 * @return int - File descriptor of the bound socket
 */
static int udp_socket_open(int family, const void* addr, uint16_t port){
    // Inicialize socket
    int socket_fd = socket(family, SOCK_DGRAM, 0);
    if (socket_fd == INVALID_DESCRIPTOR){
        error_exit("Error occured while creating socket", EX_UNAVAILABLE);
    }
    
    // If family is IPv6, change socket's options to IPv6 only
    if (family == AF_INET6){
        int only_ipv6 = 1;
        if (setsockopt(socket_fd,
               IPPROTO_IPV6,
               IPV6_V6ONLY,
               &only_ipv6,
               sizeof(int)) == ERR_FUNCTION){
            error_exit("Error occured while setting socket options", EX_INTERNAL);
        }   
    }

    if (family == AF_INET){
        struct sockaddr_in local_addr4;
        memset(&local_addr4, 0, sizeof(struct sockaddr_in));

        local_addr4.sin_family = family;
        local_addr4.sin_port = htons(port);
        memcpy(&local_addr4.sin_addr, addr, IPV4_ADDRESS_BYTE_COUNT);

        if (bind(socket_fd, (struct sockaddr *)&local_addr4, sizeof(local_addr4)) != 0){
            error_exit("Unable to bind socket: %s", EX_UNAVAILABLE, strerror(errno));
        }
    }
    else{
        struct sockaddr_in6 local_addr6;
        memset(&local_addr6, 0, sizeof(local_addr6));

        local_addr6.sin6_family = family;
        local_addr6.sin6_port = htons(port);
        memcpy(&local_addr6.sin6_addr, addr, IPV6_ADDRESS_BYTE_COUNT);

        if (bind(socket_fd, (struct sockaddr *)&local_addr6, sizeof(local_addr6)) != 0){
            error_exit("Unable to bind socket: %s", EX_UNAVAILABLE, strerror(errno));
        }
    }

    return socket_fd;
}

/**
 * @brief Receives one datagram from UDP scoket and invokes the logger
 * 
 * @note A single fault datagram can not crash the whole program
 * 
 * @param socket_fd 
 */
static void udp_receive(int socket_fd){
    // Instantiate datagram structure
    dns_message_t dns_message;
    memset(&dns_message, 0, sizeof(dns_message));
    
    struct sockaddr_storage client_address;
    socklen_t client_address_size = sizeof(client_address);

    ssize_t received_bytes = recvfrom(socket_fd, &(dns_message.bytes), DNS_MESSAGE_SIZE, 0, (struct sockaddr *)&client_address, &client_address_size);

    if (received_bytes == ERR_FUNCTION){
        fprintf(stderr, "UDP packet wasn't received successfully: %s\n", strerror(errno));
        return;
    }

    dns_check_message(&dns_message, (size_t)received_bytes);

    if (dns_message.verdict == VERDICT_DROPPED){
        query_log_write(&client_address, &dns_message);
        return;
    }

    // Check if the valid questions domain name is blocked or not
    if (message_is_blocked(dns_message)){
        dns_message.verdict = VERDICT_BLOCKED;
        dns_message.header.rcode = RCODE_NXDOMAIN;
    }
    
    // Build DNS message response
    uint8_t dns_response[DNS_MESSAGE_SIZE];
    memset(dns_response, 0, sizeof(dns_response));
    size_t response_len = dns_build_response(&dns_message, dns_response);

    // Responde from the same socket that received the query
    if (sendto(socket_fd, dns_response, response_len, 0, (struct sockaddr *)&client_address, client_address_size) == ERR_FUNCTION){
        fprintf(stderr, "UDP packet wasn't sent successfully: %s\n", strerror(errno));
    }
    query_log_write(&client_address, &dns_message);
}

/**
 * @brief Closes all open UDP listening sockets
 * 
 */
void proxy_server_cleanup(){
    for (int i = 0; i < MAX_SOCKET_COUNT; i++){
        if (udp_socket_fd[i] >= 0){
            close(udp_socket_fd[i]);
            udp_socket_fd[i] = INVALID_DESCRIPTOR;
        }
    }
    udp_socket_fd_count = 0;
}

/**
 * @brief Opens and binds the UDP listening sockets.
 *        After all sockets are bound, prints "listening on <address>:<port>" on stderr.
 * 
 */
void proxy_server_init(){
    // stands for binary representation of 0.0.0.0 while [::] is provided as global variable
    struct in_addr local_address;
    local_address.s_addr = htonl(INADDR_ANY);
    
    // When -a argument was specified only one socket is needed, otherwise two are required
    switch (g_args->address_family){
    case AF_INET:
        udp_socket_fd[udp_socket_fd_count++] = udp_socket_open(AF_INET, &g_args->address_binary, (uint16_t)g_args->port);
        
        fprintf(stderr, "listening on %s:%ld\n", g_args->address, g_args->port);
        break;
    case AF_INET6:
        udp_socket_fd[udp_socket_fd_count++] = udp_socket_open(AF_INET6, &g_args->address_binary, (uint16_t)g_args->port);
        
        fprintf(stderr, "listening on [%s]:%ld\n", g_args->address, g_args->port);
        break;
    case  AF_UNSPEC:
        udp_socket_fd[udp_socket_fd_count++] = udp_socket_open(AF_INET, &local_address, (uint16_t)g_args->port);
        udp_socket_fd[udp_socket_fd_count++] = udp_socket_open(AF_INET6, &in6addr_any, (uint16_t)g_args->port);

        fprintf(stderr, "listening on 0.0.0.0:%ld\n", g_args->port);
        fprintf(stderr, "listening on [::]:%ld\n", g_args->port);
        break;
    default:
        break;
    }
}

/**
 * @brief Main loop of the proxy server. Runs until SIGINT or SIGTERM is received.
 *        Waits with poll() for incoming UDP datagrams on all listening sockets.
 * 
 */
void proxy_server_run(){
    // Poll requires an array of struct pollfd
    struct pollfd file_descriptors[MAX_SOCKET_COUNT];
    // Set the arrays elements to corresponding values
    memset(file_descriptors, 0, sizeof(file_descriptors));
    for (int i = 0; i < udp_socket_fd_count; i++){
        file_descriptors[i].fd = udp_socket_fd[i];
        file_descriptors[i].events = POLLIN;
    }

    // The proxy main loop
    while(!stop_signal){
        int ready_fd_count = poll(file_descriptors, udp_socket_fd_count, -1);

        // If poll returned -1, check if it was caused by signal or an error occured
        if (ready_fd_count == ERR_FUNCTION){
            // Check if signal was receiver, if so the loops condition will take care of it
            if (errno == EINTR){
                continue;
            }
            else{
                error_exit("Error occurred while waiting for UDP datagrams", EX_INTERNAL);
            }
        }

        for (int i = 0; i < udp_socket_fd_count; i++){
            if (file_descriptors[i].revents & POLLIN){
                udp_receive(file_descriptors[i].fd);
            }
        }
    }
}
