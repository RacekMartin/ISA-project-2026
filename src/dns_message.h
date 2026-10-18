/**
 * @file dns_message.h
 * @author xracekm00
 * @brief Header file for DNS message module
 * @version 0.1
 * @date 2026-10-12
 * 
 * @copyright Copyright (c) 2026
 * 
 */
#ifndef DNS_MESSAGE_H
#define DNS_MESSAGE_H

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

#define DNS_HEADER_SIZE 12     // Size of DNS message header in bytes
#define DNS_MESSAGE_SIZE 65535 // Maximum size of DNS message in bytes (header + payload)

#define QUESTION 0 // QR value of query
#define RESPONSE 1 // QR value of response

#define DNS_OPCODE_QUERY 0 // Standard query opcode, the only one that is supported

/**
 * @note Length byte preceeding the label has to follow these rules:
 *          0 = end of name
 *          1 - 63 = label length
 *          64 - 191 = reserved
 *          192 - 255 = compress pointer
 */

#define DNS_MAX_LABEL_LENGTH 63 // Maximum length of a single label in a domain name
#define DNS_MIN_POINTER 192     // Smallest length byte value markin a compression pointer
#define DNS_RR_FIXED_SIZE 10    // Fixed ammount of bytes between NAME and RDATA: TYPE(2B) + CLASS(2B) + TTL(4B) + RDLENGTH(2B)
#define DNS_TYPE_OPT 41         // TYPE value of the EDNS(0) OPT pseudo-record

#define DNS_OPT_PAYLOAD_SIZE 1232             // Maximum payload size of the OPT record in bytes
#define DNS_OPT_RR_SIZE 1 + DNS_RR_FIXED_SIZE // Size of proxy's own OPT NAME(1B) + fixed part (10B) + no RDATA

#define DNS_CLASS_IN 1    // QCLASS of the internet - the only one supported
#define DNS_TYPE_IXFR 251 // Incremental zone transfare
#define DNS_TYPE_AXFR 252 // Full zone transfare

// Maximum length of a domain name
// (including every label length bytes, the label characters and the terminating zero byte)
#define DNS_MAX_NAME_LENGTH 255

// Enum representing the possible return codes of a DNS response message
typedef enum {
    RCODE_NOERROR = 0,   // When query was answered successfully
    RCODE_FORMERR = 1,   // When the query has invalid format
    RCODE_SERVFAIL = 2,  // When query was valid but the server failed to process it
    RCODE_NOTIMP = 4,    // The query is valid but not supported
    RCODE_REFUSED = 5    // When query QTYPE is AXFR or IXFR
}dns_rcode_t;

// Enum representing the possible verdicts of a DNS message after its validation
typedef enum {
    VERDICT_DROPPED,
    VERDICT_INVALID,
    VERDICT_FORWARDED
}dns_verdict_t;

/**
 * @brief Holds information extracted from a received DNS message - only
 *        those necessary for the response and log.
 */
typedef struct{
    uint16_t id;
    uint8_t opcode;
    uint8_t rd;
    uint8_t cd;
    dns_verdict_t verdict;
    dns_rcode_t rcode;
}* dns_header_ptr, dns_header_t;

typedef struct{
    // Primary question information
    uint16_t qtype;
    uint16_t qclass;
    uint16_t qlength;
    // Optional record information
    bool has_opt;
    size_t opt_payload_size;
} *query_info_ptr, query_info_t;

typedef struct{
    dns_header_t header;
    uint8_t bytes[DNS_MESSAGE_SIZE];
    query_info_t query_info;
} *dns_message_ptr, dns_message_t;

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

#define is_zone_transfare(qtype) \
    ((qtype) == DNS_TYPE_AXFR || (qtype) == DNS_TYPE_IXFR)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void dns_check_message(dns_message_ptr dns_message, size_t length);

size_t dns_build_response(dns_message_ptr dns_message, uint8_t *response);

#endif
