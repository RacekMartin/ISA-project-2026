/**
 * @file zones.c
 * @author xracekm00
 * @brief Implements logic of zone files loading into hash table
 * @version 0.1
 * @date 2026-11-08
 *
 * @copyright Copyright (c) 2026
 *
 */

#include "zones.h"
#include "dns_message.h"
#include "hash_table.h"
#include "blocklist.h"
#include "error.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>

#include <arpa/inet.h>

// Global zonefile file descriptor
static FILE *zonefile_fd = NULL;
static char *zone_line = NULL;
static zone_parser_t zone_parser;

/**
 * @brief Releases file descriptor, frees line buffer and exits with
 *        corresponding error code
 *
 * @param message
 */
static void zone_error(const char *message) {
    if (zonefile_fd != NULL) {
        fclose(zonefile_fd);
        free(zone_line);
    }
    error_exit("%s:%zu: %s", EX_CONFIG, zone_parser.path, zone_parser.line_number, message);
}

/**
 * @brief Converts a decimal token to a number. Checks if it is within range
 *        specified by parameters
 *
 * @note suffixes and preceeding signs are rejected
 *
 * @param token
 * @param max
 * @param number
 *
 * @return bool - true when token is valid number, false otherwise
 */
static bool token_to_number(const char *token, uint64_t max, uint64_t *number) {
    // The first character must be a digit
    if (!isdigit((unsigned char)token[0])) {
        return false;
    }

    errno = 0;
    char *endptr = NULL;
    unsigned long long converted_nb = strtoull(token, &endptr, 10);

    // Chcek if its valid number
    if (errno == ERANGE || converted_nb > max || *endptr != '\0') {
        return false;
    }

    // Store the numver into passed parameter
    *number = (uint64_t)converted_nb;

    return true;
}

/**
 * @brief Validates a field from a zone file and converts it into a wire format
 *
 * @note Uses name_to_wire_format function from blocklist module.
 *       Requires additional checks so name_to_wire_format was not enough
 *
 * @param text
 * @param wire
 *
 * @return bool - true when converted successfully , false otherwise
 */
static bool field_to_wire_format(const char *text, uint8_t *wire) {
    // Chcek if the field is @, meaning origin
    if (!strcmp(text, "@")) {
        // Check if the zonefile has origin
        if (!zone_parser.has_origin) {
            return false;
        }
        memcpy(wire, zone_parser.origin, zone_parser.origin_len);
        return true;
    }

    // Validate labels and convert them to wire format
    if (!name_to_wire_format(text, wire)) {
        return false;
    }

    // If the name is absolute, ends with dot, the name is complete
    if (text[strlen(text) - 1] == '.') {
        return true;
    }

    /**
     * @note Otherwise the name is relative and requires the origin to be appended
     *       to the end. Check if the zonefile has origin
     */
    if (!zone_parser.has_origin) {
        return false;
    }

    // Check if the name in wire format is within bounds after adding origin
    size_t wire_name_len = strlen((const char *)wire);
    if ((wire_name_len + zone_parser.origin_len) > DNS_MAX_NAME_LENGTH) {
        return false;
    }

    // Insert the origin to the terminating zero character
    memcpy(&wire[wire_name_len], zone_parser.origin, zone_parser.origin_len);

    return true;
}

/**
 * @brief Checks whether the name or its substring belongs to local zone
 *
 * @note Continuously removes labels from the left
 *
 * @param name
 * @param apex
 *
 * @return bool - true if it does, false otherwise
 */
static bool belongs_to_zone(const uint8_t *name, const uint8_t *apex) {
    // Each candidate starts at a length byte of the label
    size_t lookup_start = 0;
    while (name[lookup_start] != 0) {
        if (!strcmp((const char *)&name[lookup_start], (const char *)apex)) {
            return true;
        }
        // Advance to the next label
        lookup_start += (1 + name[lookup_start]);
    }

    return false;
}

/**
 * @brief Returns bytes, stored within zone file hash table, creates a new entry
 *        when it doesnt yet exist
 *
 * @param name
 *
 * @return zone_node_ptr - matching zonefile htable entry
 */
static zone_node_ptr find_node(const uint8_t *name) {
    // Search in hash table
    htab_pair_ptr pair = htab_find_element(g_zone_table, (const char *)name);
    if (pair != NULL) {
        return pair->value;
    }

    // If no results were found, create new enrty
    zone_node_ptr node = calloc(1, sizeof(zone_node_t));
    if (node == NULL) {
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    htab_insert_node(g_zone_table, (const char *)name, node);

    return node;
}

/**
 * @brief Creates empty nodes in htable for all substrings of the name, contiunuosly
 *        removing labels from the left, until origin name is reached
 *
 * @note Before using this function, check whether owner belongs to the zone file.
 *       That means invocation is performed after "belongs_to_zone(owener)"
 *
 * @param owner
 */
static void add_parent_nodes(const uint8_t *owner) {
    size_t name_start = 0;

    // Create nodes for all owner substrings, the owner is already established
    while (strcmp((const char *)&owner[name_start], (const char *)zone_parser.origin)) {
        name_start += owner[name_start] + 1;
        find_node(&owner[name_start]);
    }
    return;
}

/**
 * @brief Appends new resource new_record to linked list of coresponding owner node
 *
 * @param owner
 * @param new_record
 */
static void append_record(const uint8_t *owner, zone_rrecord_ptr new_record) {
    // Fetch the node from hash table or create a new one
    zone_node_ptr node = find_node(owner);

    // Records with the same type, under one owner, have to share TTL
    zone_rrecord_ptr previous_rr = NULL;
    for (zone_rrecord_ptr current_rr = node->records; current_rr != NULL;
         current_rr = current_rr->next_rr) {
        if (current_rr->type == new_record->type && current_rr->ttl != new_record->ttl) {
            zone_error("records with the same type have different TTLs set");
        }
        previous_rr = current_rr;
    }

    // Check if the new record being added has type CNAME
    if (new_record->type == DNS_TYPE_CNAME) {
        if (node->has_other_records) {
            zone_error("CNAME record detected under owner with other records");
        }
        node->has_cname = true;
    } else {
        // The type of new record is different from CNAME
        if (node->has_cname) {
            zone_error("Other record detected under owner with CNAME record");
        }
        node->has_other_records = true;
    }

    // Append new record to the end of the linked list
    if (previous_rr == NULL) {
        node->records = new_record;
    } else {
        previous_rr->next_rr = new_record;
    }

    add_parent_nodes(owner);
    return;
}

/**
 * @brief Creates empty node for owner of unsupported RR type
 *
 * @note The response for such RR is supposed to be NOERROR with no data
 *
 * @param owner
 */
static void handle_unsupported_rr(const uint8_t *owner) {
    // Fetch the node from hash table or create a new one
    zone_node_ptr node = find_node(owner);

    // Update the record type flag in zone parser
    if (node->has_cname) {
        zone_error("Other record detected under owner with CNAME record");
    }
    node->has_other_records = true;

    add_parent_nodes(owner);
    return;
}

/**
 * @brief Processes the %ORIGIN and $TTL directives
 *
 * @param line_tokens
 * @param token_count
 */
static void parse_directive(char **line_tokens, int token_count) {
    // Check if theres the expected ammount of tokens
    if (token_count != 2) {
        zone_error("directive requires exactly one value");
    }

    // Differentiate between %ORIGIN and $TTL
    if (!strcmp(line_tokens[0], "$origin")) {
        // Validate the origin status
        if (zone_parser.has_origin || zone_parser.has_processed_records) {
            zone_error("$ORIGIN has to exist in zone before any other RR");
        }

        // The name has to be absolute
        size_t name_size = strlen(line_tokens[1]);
        if (line_tokens[1][name_size - 1] != '.') {
            zone_error("$ORIGIN must be an absolute name");
        }

        // Convert to wire format and store the origin into zone parser
        if (!field_to_wire_format(line_tokens[1], zone_parser.origin)) {
            zone_error("$ORIGIN name is invalid");
        }
        zone_parser.origin_len = strlen((const char *)zone_parser.origin) + 1;
        zone_parser.has_origin = true;
    } else if (!strcmp(line_tokens[0], "$ttl")) {
        // Convert ttl to a number
        uint64_t ttl;
        if (!token_to_number(line_tokens[1], ZONE_MAX_TTL, &ttl)) {
            zone_error("$TTL value is invalid");
        }
        zone_parser.default_ttl = (uint32_t)ttl;
        zone_parser.has_default_ttl = true;
    } else {
        zone_error("directive is not supported");
    }

    return;
}

/**
 * @brief
 *
 * @note Each RR contains different amount of data. For instance:
 *      "@   IN MX 10 mail"
 *      "ns1 IN A  192.168.1.1"
 *
 * @param rr_type
 * @param rdata_tokens
 * @param token_count
 * @param resource_record
 *
 * @return bool -
 */
static bool parse_rdata(uint16_t rr_type, char **rdata_tokens, size_t token_count,
                        zone_rrecord_ptr rrecord) {
    // Stores numeric rdata value
    uint64_t numeric_value;

    switch (rr_type) {
    case DNS_TYPE_A:
        // Chcek if token count and the data it self is valid
        if (token_count != 1 || inet_pton(AF_INET, rdata_tokens[0], rrecord->rdata) != 1) {
            return false;
        }
        rrecord->rdata_size = 4;
        break;
    case DNS_TYPE_AAAA:
        // Chcek if token count and the data it self is valid
        if (token_count != 1 || inet_pton(AF_INET6, rdata_tokens[0], rrecord->rdata) != 1) {
            return false;
        }
        rrecord->rdata_size = 16;
        break;
    case DNS_TYPE_NS:
    case DNS_TYPE_CNAME:
        // Both require exactly one name which should be stored in wire format
        if (token_count != 1 || !field_to_wire_format(rdata_tokens[0], rrecord->rdata)) {
            return false;
        }
        rrecord->rdata_size = strlen((const char *)rrecord->rdata) + 1;
        break;
    case DNS_TYPE_MX: {
        // Chcek if token count and the data it self is valid
        if (token_count != 2 ||
            !token_to_number(rdata_tokens[0], ZONE_MAX_MX_PREF, &numeric_value)) {
            return false;
        }
        // Store the number in network byte order
        uint16_t numeric_value_net = htons((uint16_t)numeric_value);
        memcpy(rrecord->rdata, &numeric_value_net, 2);
        // Store the mail server name right after its administrative distance
        if (!field_to_wire_format(rdata_tokens[1], &rrecord->rdata[2])) {
            return false;
        }
        // Two for the administrative distance of mail server, one to include the terminating \00
        rrecord->rdata_size = 2 + strlen((const char *)&rrecord->rdata[2]) + 1;
        break;
    }
    case DNS_TYPE_SOA: {
        if (token_count != 7) {
            return false;
        }
        // Index in rdata where the following data should be stores
        size_t offset = 0;

        // Handle the mname and rname
        if (!field_to_wire_format(rdata_tokens[0], &rrecord->rdata[offset])) {
            return false;
        }
        offset += strlen((const char *)&rrecord->rdata[offset]) + 1;

        if (!field_to_wire_format(rdata_tokens[1], &rrecord->rdata[offset])) {
            return false;
        }
        offset += strlen((const char *)&rrecord->rdata[offset]) + 1;

        // Handle the 5 following 32-bit numbers
        for (int i = 2; i < 7; i++) {
            uint64_t upper_bound = (i == 6) ? ZONE_MAX_TTL : ZONE_MAX_SOA_COUNTER;
            if (!token_to_number(rdata_tokens[i], upper_bound, &numeric_value)) {
                return false;
            }

            // Store the number in network byte order
            uint32_t numeric_value_net = htonl((uint32_t)numeric_value);
            memcpy(&rrecord->rdata[offset], &numeric_value_net, 4);
            offset += 4;
        }
        rrecord->rdata_size = offset;
        break;
    }
    default:
        return false;
        break;
    }

    return true;
}

/**
 * @brief Parses one resource record line from currently processed zone file
 *
 * @note "begins_with_space" parameter informs whether the owner name should be
 *        copied from the previous RR
 *
 * @param rrecord_tokens
 * @param token_count
 * @param begins_with_space
 */
static void parse_record(char **rrecord_tokens, size_t token_count, bool begins_with_space) {
    size_t token_idx = 0;
    uint8_t owner[DNS_MAX_NAME_LENGTH];

    // Copy the owner from previous RR or convert the name to wire format
    if (begins_with_space) {
        if (!zone_parser.has_prev_owner) {
            zone_error("first record has no owner specified");
        }
        memcpy(owner, zone_parser.prev_owner, (strlen((const char *)zone_parser.prev_owner) + 1));
    } else {
        if (!field_to_wire_format(rrecord_tokens[token_idx++], owner)) {
            zone_error("invalid owner name");
        }
    }

    // Handle TTL field - optional
    bool has_ttl = false;
    uint64_t ttl = 0;
    if (token_idx < token_count && isdigit((unsigned char)rrecord_tokens[token_idx][0])) {
        if (!token_to_number(rrecord_tokens[token_idx++], ZONE_MAX_TTL, &ttl)) {
            zone_error("invalid TTL value");
        }
        has_ttl = true;
    }

    // Handle CLASS field - optional
    if (token_idx < token_count && !strcmp(rrecord_tokens[token_idx], "in")) {
        token_idx++;
    }

    // Handle TYPE field
    if (token_idx >= token_count) {
        zone_error("RR has no TYPE specified");
    }
    uint16_t type;
    if (!get_dns_type(rrecord_tokens[token_idx++], &type)) {
        zone_error("record type is not supported");
    }

    /**
     * @note With no $ORIGIN directive, the SOA record owner becomes the origin.
     *       However, the SOA record has to be the very first record within zone file
     */
    if (!zone_parser.has_origin) {
        if (type != DNS_TYPE_SOA) {
            zone_error("Zone file has no $ORIGIN, the first record is expected to be SOA");
        }
        zone_parser.origin_len = strlen((const char *)owner) + 1;
        memcpy(zone_parser.origin, owner, zone_parser.origin_len);
        zone_parser.has_origin = true;
    }

    // Record with no TTL explicitly specified copies the value of @TTL
    if (!has_ttl) {
        if (!zone_parser.has_default_ttl) {
            zone_error("record withouth TTL and no $TTL specified in zonefile");
        }
        ttl = zone_parser.default_ttl;
    }

    /**
     * @note Before processing the records data, check whether the owner belongs to
     *       zone has to be perfomed. The function handling data processing invokes
     *       add_parent_nodes which will loop indefinetely      
     */
    if (!belongs_to_zone(owner, zone_parser.origin)) {
        zone_error("owner doesnt belong to the zone");
    }

    memcpy(zone_parser.prev_owner, owner, (strlen((const char *)owner) + 1));
    zone_parser.has_prev_owner = true;
    zone_parser.has_processed_records = true;

    // If the type is not supported, create empty nodes of owners substrings
    if (!is_valid_type(type)) {
        const char *type_name = dns_type_to_string(type);
        fprintf(stderr, "%s:%zu: warning - unsupported record type %s\n", zone_parser.path,
                zone_parser.line_number, type_name);

        handle_unsupported_rr(owner);
        return;
    }

    // ********************* Create new record *********************
    zone_rrecord_ptr new_record = calloc(1, sizeof(zone_rrecord_t));
    if (new_record == NULL) {
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    // Set value of its attributes
    new_record->type = type;
    new_record->ttl = (uint32_t)ttl;
    // Validate, convert and store the record data
    if (!parse_rdata(type, &rrecord_tokens[token_idx], token_count - token_idx, new_record)) {
        free(new_record);
        zone_error("malformed rdata");
    }

    /**
     * @note SOA rules:
     *  - owner is the origin
     *  - one SOA per file
     *  - one zone per apex
     */
    if (type == DNS_TYPE_SOA) {
        // SOA owner has to be the same name as origin
        if (strcmp((const char *)owner, (const char *)zone_parser.origin)) {
            free(new_record);
            zone_error("SOA owner doesnt belong to the zone");
        }

        // Check if theres only one SOA record
        zone_parser.soa_counter++;
        if (zone_parser.soa_counter > 1) {
            free(new_record);
            zone_error("zone contains mmultiple SOA records");
        }

        // Chcek if there already is zone file with the same apex in htable
        zone_node_ptr apex_node = find_node(zone_parser.origin);
        if (apex_node->soa_record != NULL) {
            free(new_record);
            zone_error("Two zones with the same apex");
        }

        // Mark this node as a zone apex for later usage in response creation
        apex_node->soa_record = new_record;
    }

    // Apend the newly created record to the owners RR linked list
    append_record(owner, new_record);

    return;
}

/**
 * @brief Parses one line of zone file and stores its data in htable
 *
 */
static void parse_line() {
    // Locate the ; and get rid of the rest of the line
    char *comment_pos = strchr(zone_line, ';');
    if (comment_pos != NULL) {
        *comment_pos = '\0';
    }

    // Check if the line begins with white space - the previous name will be copied
    bool begins_with_space = (zone_line[0] == ' ' || zone_line[0] == '\t');

    // Convert all characters within the line to lowercase
    for (size_t i = 0; i < strlen(zone_line); i++) {
        zone_line[i] = (unsigned char)tolower((int)zone_line[i]);
    }

    // Initialize array of line tokens
    char *rrecord_tokens[ZONE_MAX_TOKENS];
    int token_count = 0;
    const char *delimeters = " \t\r\n";

    // Parse line read into tokens
    char *token = strtok(zone_line, delimeters);
    while (token != NULL) {
        // Check if there aren't too many tokens in one line
        if (token_count == ZONE_MAX_TOKENS) {
            zone_error("too much data on one line");
        }
        // Store token, increment counter and read the next one
        rrecord_tokens[token_count++] = token;
        token = strtok(NULL, delimeters);
    }

    // Check if the line was empty
    if (token_count == 0) {
        return;
    }

    if (rrecord_tokens[0][0] == '$') {
        parse_directive(rrecord_tokens, token_count);
        return;
    }
    parse_record(rrecord_tokens, token_count, begins_with_space);

    return;
}

/**
 * @brief Processes and loads zone file into hash table
 *
 * @param zf_path
 */
void zonefile_load(const char *zf_path) {
    // Init zone parser for currently processed zonefile
    memset(&zone_parser, 0, sizeof(zone_parser));
    zone_parser.path = zf_path;
    // Open zone file for reading
    zonefile_fd = fopen(zf_path, "r");
    if (zonefile_fd == NULL) {
        error_exit("%s:0: could not open zone file", EX_CONFIG, zf_path);
    }

    // Read lines until EOF is reached or error occures
    size_t line_size = 0;
    while (getline(&zone_line, &line_size, zonefile_fd) != -1) {
        zone_parser.line_number++;
        parse_line();
    }

    // Check if reading error occured
    if (ferror(zonefile_fd)) {
        zone_error("read error");
    }
    // Otherwise, the whole file has been read - check if it contains SOA RR
    if (zone_parser.soa_counter == 0) {
        zone_error("zone has no SOA record");
    }

    /*
    Since I decided to implement line and file descriptor as global mutual
    resources, the memory cleanup has to be performed at the end of each
    zonefile_load invocation
    */
    free(zone_line);
    fclose(zonefile_fd);
    zone_line = NULL;
    zonefile_fd = NULL;

    return;
}
