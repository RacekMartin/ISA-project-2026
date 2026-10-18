/**
 * @file proxy_server.h
 * @author xracekm00
 * @brief Header file f or proxy server module
 * @version 0.1
 * @date 2026-10-11
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#ifndef PROXY_SERVER_H
#define PROXY_SERVER_H

#define INVALID_DESCRIPTOR -1 // Every file descriptor with value >= 0 is considered as valid

#define IPV4_ADDRESS_BYTE_COUNT 4 // Size of IPv4 address in bytes
#define IPV6_ADDRESS_BYTE_COUNT 16 // Size of IPv6 address in bytes

// Maximum number of sockets, that can be opened at the same time (for now only 2 since only UDP is supported)
#define MAX_SOCKET_COUNT 2
// Maximum length of string representation of IP address and port in the format "ip:port" or "[ip]:port"
#define MAX_ADDR_PORT_STR_LEN (INET6_ADDRSTRLEN + 8)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void proxy_server_cleanup();

void proxy_server_init();

void proxy_server_run();

#endif
