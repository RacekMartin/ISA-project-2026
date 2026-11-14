/**
 * @file zones.h
 * @author xracekm00
 * @brief Header file for zone files processing module.
 * @version 0.1
 * @date 2026-11-10
 *
 * @copyright Copyright (c) 2026
 *
 */
#ifndef ZONES_H
#define ZONES_H

#include "dns_message.h"

#include <stdint.h>
#include <stdlib.h>

#define ZONE_MAX_RDATA_SIZE                                                                        \
    (2 * DNS_MAX_NAME_LENGTH + 5 * 4) // SOA: mname, rname, serial, refresh, retry, expire, minimum
#define ZONE_MAX_TOKENS 11            // Maximum ammout of tokens per one line
#define ZONE_MAX_CNAME_HOPS 8         // Max CNAME RRs returned within one answer

#define ZONE_MAX_TTL 2147483647
#define ZONE_MAX_SOA_COUNTER 4294967295UL
#define ZONE_MAX_MX_PREF 65535

// Data type representing one resource record in zonefile
typedef struct zone_rrecord zone_rrecord_t, *zone_rrecord_ptr;
struct zone_rrecord {
    uint16_t type; // A, AAAA, CNAME, ...
    uint32_t ttl;
    uint16_t rdata_size;                // RR data size in bytes
    uint8_t rdata[ZONE_MAX_RDATA_SIZE]; // Data in wire format
    zone_rrecord_ptr next_rr;
};

// Data type storing RRs of unique name within a zone files
// soa_record attribute is set only for the apex node of zone file
typedef struct {
    zone_rrecord_ptr records;    // Heade of Linked list of RRs
    zone_rrecord_ptr soa_record; // Pointer to a SOA resource record

    bool has_cname;
    bool has_other_records;
} *zone_node_ptr, zone_node_t;

// Data type storing additional information about state of currently
// processed zone file
typedef struct {
    const char *path;   // Zone file path
    size_t line_number; // Line that is being processed

    uint32_t default_ttl; // Value of $TTL for records with no TTL specified
    bool has_default_ttl; // True when $TTL was set

    bool has_processed_records; // true after the first record ($ORIGIN isn’t allowed anymore)
    int soa_counter;            // There can be only one SOA record per zone file

    // Name of the whole zone, appended to the relative names
    uint8_t origin[DNS_MAX_NAME_LENGTH];
    size_t origin_len;
    bool has_origin;

    // RRs beggining with whitespaces copy the previous RR owener (the queried name)
    uint8_t prev_owner[DNS_MAX_NAME_LENGTH];
    bool has_prev_owner;
} *zone_parser_ptr, zone_parser_t;

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// True when rr type is supported within assignemnt's zone file definition
#define is_valid_type(type)                                                                        \
    ((type) == DNS_TYPE_A || (type) == DNS_TYPE_NS || (type) == DNS_TYPE_CNAME ||                  \
     (type) == DNS_TYPE_SOA || (type) == DNS_TYPE_MX || (type) == DNS_TYPE_AAAA)

// ***************************** FUNCTION PROTOTYPES ***************************** //

void zonefile_load(const char *zonefile_path);

bool zone_resolve(dns_message_ptr dns_message, uint8_t *response);

#endif
