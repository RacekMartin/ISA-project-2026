/**
 * @file dns_message.h
 * @author xracekm00
 * @brief Header file for DNS message module.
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

#define DNS_HEADER_SIZE 12   // Size of DNS message header in bytes
#define DNS_BODY_SIZE 65523  // Maximum size of DNS message body in bytes
#define DNS_MESSAGE_SIZE (DNS_HEADER_SIZE + DNS_BODY_SIZE) // Maximum DNS message size in bytes

#define QUESTION 0 // QR value of query
#define RESPONSE 1 // QR value of response

#define DNS_OPCODE_QUERY 0 // Standard query opcode, the only one supported

/**
 * @note Byte preceeding each label has to follow these rules:
 *          0         = end of name
 *          1 - 63    = label length
 *          64 - 191  = reserved
 *          192 - 255 = name pointer
 */
#define DNS_MAX_LABEL_LENGTH 63   // Maximum length of a single label within a domain name
#define DNS_MIN_POINTER 192       // Smallest value marking a compression pointer

#define DNS_QUESTION_FIXED_SIZE 4 // Every question has at least QTYPE(2B) + QCLASS(2B) = 4B
#define DNS_RR_FIXED_SIZE 10      // Every RR has at least TYPE(2B) + CLASS(2B) + TTL(4B) + RDLENGTH(2B) = 10B

#define DNS_OPT_MIN_SIZE 512      // Minimal size of UDP payload advertised in OPT class
#define DNS_OPT_MAX_SIZE 1232     // Maximal size of UDP payload advertised in OPT class
#define DNS_OPT_RR_SIZE (1 + DNS_RR_FIXED_SIZE) // OPT NAME(1B) + fixed part (10B) + no RDATA

#define DNS_CLASS_IN 1    // QCLASS of the internet, the only one supported


#define DNS_TYPE_A 1      // IPv4 address
#define DNS_TYPE_NS 2     // Name server
#define DNS_TYPE_CNAME 5  // alternative name
#define DNS_TYPE_SOA 6    // start of authority (for zone files)
#define DNS_TYPE_MX 15    // mail server
#define DNS_TYPE_AAAA 28  // IPv6 address
#define DNS_TYPE_OPT 41   // OPT resource record
#define DNS_TYPE_IXFR 251 // Incremental zone transfer
#define DNS_TYPE_AXFR 252 // Full zone transfer
#define DNS_TYPE_ANY 255  // All available RRs

#define DNS_MAX_NAME_LENGTH 255 // Maximum length of a domain name in wire format

#define DNS_RR_POINTER_SIZE 2 // Size of compression pointer to a name in bytes

#define DNS_RCODE_MASK 0x0F // Rcode is represented only by 4bits within the header

// Enum representing rcodes of a DNS response
typedef enum {
    RCODE_NOERROR = 0,   // Query was answered successfully
    RCODE_FORMERR = 1,   // Query has invalid format
    RCODE_SERVFAIL = 2,  // Query is valid but the server failed
    RCODE_NXDOMAIN = 3,  // Domain name does not exist (blocked / missing in a zone)
    RCODE_NOTIMP = 4,    // Query is valid but not supported
    RCODE_REFUSED = 5    // Query is refused (QTYPE = AXFR/IXFR)
}dns_rcode_t;

// Enum representing the possible verdicts of a DNS message
typedef enum {
    VERDICT_DROPPED,
    VERDICT_INVALID,
    VERDICT_FORWARDED,
    VERDICT_LOCAL,
    VERDICT_BLOCKED
}dns_verdict_t;

// Data type storing the necessary information from received message
// for DNS response creation
typedef struct{
    uint16_t id;        // message id
    uint8_t opcode;     // 0 = standard query
    uint8_t rd;         // recursion desired
    uint8_t cd;         // cheking disabled - DNSSEC validation
    dns_rcode_t rcode;  // response code
    uint16_t ancount;   // answer RR count by zone module
    uint16_t nscount;   // authority RR count by zone module
}* dns_header_ptr, dns_header_t;

// Data type storing additional inforamtion about queried question
// and optional resource records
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
    
    dns_verdict_t verdict;   // message processing result
    query_info_t query_info; // information extracted from the question
    size_t records_length;   // Ammount of zone RRs bytes stored after the question
} *dns_message_ptr, dns_message_t;

// Data type representing an entry of IANA resource recorde register
typedef struct{
    uint16_t number;
    const char *name;
} dns_type_entry_t;

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// True when question is incremental / full zone transfer
#define is_zone_transfer(qtype) \
    ((qtype) == DNS_TYPE_AXFR || (qtype) == DNS_TYPE_IXFR)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void dns_check_message(dns_message_ptr dns_message, size_t length);

size_t dns_build_response(dns_message_ptr dns_message, uint8_t *response);

void dns_write_two_bytes(uint8_t *out, size_t offset, uint16_t value);

uint16_t dns_read_two_bytes(const uint8_t *buffer, size_t offset);

bool dns_check_upstream_response(dns_message_ptr query, const uint8_t *response, size_t response_len);

const char *dns_type_to_string(uint16_t type);

bool get_dns_type(char *name, uint16_t *type);

#endif
