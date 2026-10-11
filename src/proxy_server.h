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

#define INVALID_DESCRIPTOR -1
#define IPV4_ADDRESS_BYTE_COUNT 4
#define IPV6_ADDRESS_BYTE_COUNT 16
#define MAX_SOCKET_COUNT 2
#define UDP_BUFFER_SIZE 65535
#define MAX_ADDR_PORT_STR_LEN (INET6_ADDRSTRLEN + 8)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void proxy_server_cleanup();

void proxy_server_init();

void proxy_server_run();

#endif