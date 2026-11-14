/**
 * @file query_log.c
 * @author xracekm00
 * @brief Implements logging for DNS messages.
 * @version 0.1
 * @date 2026-10-18
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "error.h"
#include "dns_message.h"
#include "query_log.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdbool.h>
#include <ctype.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// DNS response verdicts interpreted as strings
static const char *verdict_names[] = {
    "dropped", "invalid", "forwarded", "local", "blocked"
};

// rcode names interpreted as strings, anything above 15 is out of scope
static const char *rcode_names[16] = {
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
    "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI",
    NULL, NULL, NULL, NULL
};

/**
 * @brief Determines rcode string name based on rcode value passed as parameter
 * 
 * @param rcode
 * 
 * @return const char* - string representation of DNS rcode, NULL otherwise
 */
static const char *dns_rcode_name(uint8_t rcode){
    // Make sure only the lower 4 bits are taken in consideratiom
    size_t index = rcode & DNS_RCODE_MASK;
    return rcode_names[index];
}

/**
 * @brief Writes the current time into buffer passed as a paramter
 * 
 * @note Format specified by the assignment: "2026-09-15T09:57:29Z"
 * 
 * @param buffer 
 * @param buffer_size 
 */
static void format_timestamp(char * buffer, size_t buffer_size){
    // Capture the time passed since seed
    time_t now = time(NULL);

    // Convert time into UTC format
    struct tm * utc_time = gmtime(&now);

    if (utc_time == NULL || strftime(buffer, buffer_size, "%Y-%m-%dT%H:%M:%SZ", utc_time) == 0){
        snprintf(buffer, buffer_size, "-");
    }
    return;
}

/**
 * @brief Converts a socket address to text format "ip:port"
 * 
 * @param socket_address 
 * @param out 
 * @param out_size 
 */
static void sockaddr_to_str(const struct sockaddr_storage *socket_address, char *out, size_t out_size){
    // Buffer big enough to store both IPv4 and IPv6 addresses
    char ip_string[INET6_ADDRSTRLEN];

    if (socket_address->ss_family == AF_INET){
        const struct sockaddr_in *host_ipv4_address = (const struct sockaddr_in*)socket_address; 
        if (inet_ntop(AF_INET, &(host_ipv4_address->sin_addr), ip_string, INET6_ADDRSTRLEN) == NULL){
            snprintf(out, out_size, "-");
            return;
        }
        snprintf(out, out_size, "%s:%u", ip_string, ntohs(host_ipv4_address->sin_port));
    }
    else{
        const struct sockaddr_in6 *host_ipv6_address = (const struct sockaddr_in6*)socket_address;
        if (inet_ntop(AF_INET6, &(host_ipv6_address->sin6_addr), ip_string, INET6_ADDRSTRLEN) == NULL){
            snprintf(out, out_size, "-");
            return;
        }
        snprintf(out, out_size, "[%s]:%u", ip_string, ntohs(host_ipv6_address->sin6_port));
    }
    return;
}

/**
 * @brief Figures out whether a character is one of the special characters,
 *        which logger has to handle specially
 * 
 * @note ".;()@$\"\\" that
 * 
 * @param character 
 * 
 * @return bool - true when character is special, false otherwise
 */
static bool special_ch(uint8_t character){
    return (strchr(".;()@$\"\\", character) != NULL);
}

/**
 * @brief Converts the question name starting at 12th byte to a string
 * 
 * @note lowercase, trailing dot, root as ".", special characters via escape sequences
 * 
 * @param dns_message 
 * @param buffer 
 * @param buffer_size 
 */
static void format_qname(const uint8_t *dns_message, char *buffer, size_t buffer_size){
    size_t offset = DNS_HEADER_SIZE;
    size_t written_chars = 0;

    // Check if the question name is root
    if (dns_message[offset] == 0){
        snprintf(buffer, buffer_size, ".");
        return;
    }
    
    // Loop through the question name's labels
    while (dns_message[offset] != '\0'){
        // Read the label length preceeding every label
        uint8_t label_len = dns_message[offset];
        offset++;

        // Handle the label
        for (uint8_t i = 0; i < label_len; i++){
            uint8_t character = dns_message[offset];
            offset++;

            // Check if thres enough space for character in "buffer 
            if (written_chars + LOG_MAX_CHAR_LEN > buffer_size){
                buffer[written_chars] = '\0';
                return;
            }
            
            // Unpritable bytes are represented as \DDD
            if (character < 0x21 || character > 0x7E){
                written_chars += (size_t)snprintf(buffer + written_chars, buffer_size - written_chars, "\\%03u", character);
            }
            else if (special_ch(character)){
                // Special characters are escaped
                buffer[written_chars++] = '\\';
                buffer[written_chars++] = (char)character;
            }
            else{
                // Normal characters are converted to lowercase
                buffer[written_chars++] = tolower((char)(character));
            }
        }
        // Label ends with dot
        buffer[written_chars++] = '.';
    }
    // Terminating null character
    buffer[written_chars] = '\0';
}

/**
 * @brief Prints log message to stdout for each received / dropped DNS message
 * 
 * @note Output message format: <timestamp> <client> <qname> <qtype> <verdict> <rcode>
 *       for instance: 2026-09-15T09:57:29+02:00 127.0.0.1:50417 router.home.lan. A local NOERROR
 * 
 * @param client_sock_add 
 * @param dns_message 
 */
void query_log_write(const struct sockaddr_storage *client_sock_add, dns_message_ptr dns_message){
    char timestamp[LOG_TIMESTAMP_LEN];
    char client[LOG_CLIENT_MAX_LEN];
    char qname[LOG_QNAME_LEN] = "-";
    char qtype[LOG_FIELD_SIZE] = "-";
    const char *verdict;
    char rcode[LOG_FIELD_SIZE] = "-";

    format_timestamp(timestamp, sizeof(timestamp));
    sockaddr_to_str(client_sock_add, client, sizeof(client));

    // Check if question was parsed successfully
    if (dns_message->query_info.qlength > 0){
        format_qname(dns_message->bytes, qname, sizeof(qname));

        const char *qtype_name = dns_type_to_string(dns_message->query_info.qtype);
        // For supported qtypes, use the name, otherwise use "TYPE" and numeric value
        if (qtype_name != NULL){
            snprintf(qtype, sizeof(qtype), "%s", qtype_name);
        }
        else{
            snprintf(qtype, sizeof(qtype), "TYPE%u", dns_message->query_info.qtype);
        }
    }
    
    verdict = verdict_names[dns_message->verdict];

    // For dropped messages, rcode should remain "-"
    if (dns_message->verdict != VERDICT_DROPPED){
        const char *rcode_name = dns_rcode_name(dns_message->header.rcode);

        // For supported rcodes, use the name, otherwise use "RCODE" and numeric value
        if (rcode_name != NULL){
            snprintf(rcode, sizeof(rcode), "%s", rcode_name);
        }
        else{
            snprintf(rcode, sizeof(rcode), "RCODE%u", dns_message->header.rcode);
        }

    }
    
    fprintf(stdout, "%s %s %s %s %s %s\n", timestamp, client, qname, qtype, verdict, rcode);
    fflush(stdout);
}
