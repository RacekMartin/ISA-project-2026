/**
 * @file query_log.h
 * @author xracekm00
 * @brief Header file for query log module.
 * @version 0.1
 * @date 2026-10-12
 * 
 * @copyright Copyright (c) 2026
 * 
 */
#ifndef QUERY_LOG_H
#define QUERY_LOG_H

#include "dns_message.h"

#include <sys/socket.h>
#include <netinet/in.h>

// Maximum length of string representing IP address and port in the format "ip:port" or "[ip]:port"
#define LOG_CLIENT_MAX_LEN (INET6_ADDRSTRLEN + 8)
// Maximum length of string representing the timestamp 
#define LOG_TIMESTAMP_SIZE 32
// Maximum length of string representing question name in the log
#define LOG_QNAME_SIZE (4 * DNS_MAX_NAME_LENGTH + 1)


// ***************************** FUNCTION PROTOTYPES ***************************** //

void query_log_write(const struct sockaddr_storage *client, dns_message_ptr dns_message);

#endif
