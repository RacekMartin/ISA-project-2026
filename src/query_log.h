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


#define LOG_CLIENT_MAX_LEN (INET6_ADDRSTRLEN + 8) // Max string length of "ip:port" / "[ip]:port"

#define LOG_QNAME_LEN (4 * DNS_MAX_NAME_LENGTH + 1) // Max question name length

#define LOG_TIMESTAMP_LEN 32 // timestamp string length rounded up

#define LOG_FIELD_SIZE 16 // qtype/verdict/rcode string length rounded up

#define LOG_MAX_CHAR_LEN 6 // Worst case scenario the character has to be stored as "\DDD.\0"

// ***************************** FUNCTION PROTOTYPES ***************************** //

void query_log_write(const struct sockaddr_storage *client, dns_message_ptr dns_message);

#endif
