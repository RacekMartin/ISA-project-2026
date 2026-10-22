/**
 * @file query_log.c
 * @author xracekm00
 * @brief Implements logging for received/dropped DNS messages.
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

// Received request verdicts interpreted as string
static const char *verdict_names[] = {
    "dropped", "invalid", "forwarded", "local", "blocked"
};

// rcode names interpreted as string - used by logger
// Anything above 15 is out of scope of this projects sassignemnt
static const char *rcode_names[16] = {
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
    "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI",
    NULL, NULL, NULL, NULL
};

/**
 * @brief Returns the name of a DNS rcode as a string.
 * 
 * @param rcode 
 * @return const char* 
 */
const char *dns_rcode_name(uint8_t rcode){
    return rcode_names[rcode & DNS_RCODE_MASK];
}

/**
 * @brief Writes the current time in format specified by the assignment "2026-09-15T09:57:29Z"
 * 
 * @param out 
 * @param element_count 
 */
static void format_timestamp(char *out, size_t element_count){
    // Capture the time passed since seed
    time_t now = time(NULL);

    // Split the captured seconds into UTC format
    struct tm * utc_time = gmtime(&now);

    if (utc_time == NULL || strftime(out, element_count, "%Y-%m-%dT%H:%M:%SZ", utc_time) == 0){
        snprintf(out, element_count, "-");
    }
}

/**
 * @brief Converts a client's socket IP address to text in the format "ip:port"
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
}

/**
 * @brief Auxiliary function for figuring out whether a character
 *        is one of the special characters: ".;()@$\"\\" that
 *        has to be handled specially by logger
 * 
 * @return bool
 */
static bool special_ch(uint8_t character){
    return strchr(".;()@$\"\\", character) != NULL;
}


/**
 * @brief Converts the question name starting at 12-th B into a string format.
 * 
 * @note lowercase, trailing dot, root as ".", special characters written as escape sequences
 * 
 * @param question 
 * @param out 
 * @param element_count 
 */
static void format_qname(const uint8_t *dns_message, char *out, size_t element_count){
    size_t offset = DNS_HEADER_SIZE;
    size_t written_chars = 0;

    if (dns_message[offset] == 0){
        snprintf(out, element_count, ".");
        return;
    }
    
    while (dns_message[offset] != '\0'){
        // Read the label length that preceeds every label
        uint8_t current_label_len = dns_message[offset];
        offset++;

        for (uint8_t i = 0; i < current_label_len; i++){
            // Read the labels content by characters
            uint8_t character = dns_message[offset];
            offset++;

            // Check if thres enough space in "out" parameter
            // wors case scenario the character has to be stored as "\DDD.\0"
            if (written_chars + 6 > element_count){
                out[written_chars] = '\0';
                return;
            }
            
            // Handle special characters - see ascii table
            if (character < 0x21 || character > 0x7E){
                written_chars += (size_t)snprintf(out + written_chars, element_count - written_chars, "\\%03u", character);
            }
            else if (special_ch(character)){
                out[written_chars++] = '\\';
                out[written_chars++] = (char)character;
            }
            else{
                // The characters that are not uppercase aren't altered by tolower
                out[written_chars++] = tolower((char)(character));
            }
        }
        // Label end with dot
        out[written_chars++] = '.';
    }
    out[written_chars] = '\0';
}

void query_log_write(const struct sockaddr_storage *client, dns_message_ptr dns_message){
    char timestamp[LOG_TIMESTAMP_SIZE];
    char client_str[LOG_CLIENT_MAX_LEN];
    char qname[LOG_QNAME_SIZE] = "-";
    char qtype[16] = "-";
    char rcode[16] = "-";

    format_timestamp(timestamp, sizeof(timestamp));
    sockaddr_to_str(client, client_str, sizeof(client_str));

    // Name and type logged only when question parsed successfully
    if (dns_message->query_info.qlength > 0){
        format_qname(dns_message->bytes, qname, sizeof(qname));

        const char *qtype_name = dns_type_to_string(dns_message->query_info.qtype);
        if (qtype_name != NULL){
            snprintf(qtype, sizeof(qtype), "%s", qtype_name);
        }
        else{
            snprintf(qtype, sizeof(qtype), "TYPE%u", dns_message->query_info.qtype);
        }
    }
    
    const char *rcode_name = dns_rcode_name(dns_message->header.rcode);
    if (dns_message->verdict != VERDICT_DROPPED){
        if (rcode_name != NULL){
            snprintf(rcode, sizeof(rcode), "%s", rcode_name);
        }
        else{
            snprintf(rcode, sizeof(rcode), "RCODE%u", dns_message->header.rcode);
        }

    }
    
    fprintf(stdout, "%s %s %s %s %s %s\n", timestamp, client_str, qname, qtype, verdict_names[dns_message->verdict], rcode);
    fflush(stdout);
}