/**
 * @file zones.c
 * @author xracekm00
 * @brief Implements loading of zone files into hash table and answering
 *        queries from the loaded zones
 * 
 * @note Functions structure were designed with AI but fully implemented by me
 * 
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
 *        with apex specified by parameter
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
 * @brief Finds zonefile htable entry with matching name
 *
 * @note The name parameter has to be in lowercase
 * 
 * @param name
 *
 * @return zone_node_ptr - node if it exists, NULL otherwise
 */
static zone_node_ptr zone_lookup(const uint8_t *name) {
    htab_pair_ptr pair = htab_find_element(g_zone_table, (const char *)name);
    if (pair == NULL){
        return NULL;
    }
    // zone_node_t is stored in the value
    return pair->value;
}

/**
 * @brief Finds the apex of a zone to which the name belongs to
 *
 * @note The name parameter has to be in lowercase
 * 
 * @param name
 *
 * @return const uint8_t* - apex name, NULL when name doesn't belong to any zone 
 */
static const uint8_t *find_zone_apex(const uint8_t *name) {
    size_t name_offset = 0;

    while (true) {
        // Chcek if node with such key exists
        zone_node_ptr node = zone_lookup(&name[name_offset]);
        if (node != NULL && node->soa_record != NULL){
            return (&name[name_offset]);
        }
        
        // Check if the name has any labels left
        if (name[name_offset] == 0){
            return NULL;
        }
        
        // Skip one label
        name_offset += (1 + name[name_offset]);
    }
}

/**
 * @brief creates a new node and inserts it into zone file htable 
 *
 * @param name
 *
 * @return zone_node_ptr - pointer to newly created node
 */
static zone_node_ptr create_node(const uint8_t *name) {
    // Create new zone file htable entry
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
        if (zone_lookup(&owner[name_start]) == NULL){
            create_node(&owner[name_start]);
        }
    }

    return;
}

/**
 * @brief Appends new RR to linked list of coresponding owner node
 *
 * @param owner
 * @param new_record
 */
static void append_record(const uint8_t *owner, zone_rrecord_ptr new_record) {
    // Fetch the node from hash table or create a new one
    zone_node_ptr node = zone_lookup(owner);
    if (node == NULL){
        node = create_node(owner);
    }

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
    zone_node_ptr node = zone_lookup(owner);
    if (node == NULL){
        node = create_node(owner);
    }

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
 * @brief Validates rdata tokens of a supported RR type and stores them
 *        in wire format into "rrecord" passed as parameter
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
 * @return bool - true when rdata is valid, false otherwise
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
        zone_error("record type is not registerred with IANA");
    }

    /**
     * @note With no $ORIGIN directive, the SOA record owner becomes the origin.
     *       However, the SOA record has to be the very first record within zone file
     */
    if (!zone_parser.has_origin) {
        if (type != DNS_TYPE_SOA) {
            zone_error("Zone file has no $ORIGIN, the first record is expected to be SOA");
        }

        zone_parser.origin_len = (strlen((const char *)owner) + 1);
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

    // Create new resource record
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
        zone_node_ptr apex_node = zone_lookup(zone_parser.origin);
        if (apex_node == NULL){
            apex_node = create_node(zone_parser.origin);
        }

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
    while (getline(&zone_line, &line_size, zonefile_fd) != ERR_FUNCTION) {
        zone_parser.line_number++;
        parse_line();
    }

    // Check if reading error occured
    if (ferror(zonefile_fd)) {
        zone_error("read error");
    }
    // Otherwise, the whole file has been read successfully - check if it contains SOA RR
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

/**
 * @brief Writes one RR, in wire format, into DNS response at position specified by offset
 *
 * @note Data to be written: owner, TYPE, CLASS IN, TTL, RDLENGTH, RDATA
 *       There's always enoguh space for the OPT RR behind the RRs.
 *       The caller increments ancount and nscount.
 *       Parameter owner has to be passed in wire format.
 *
 * @param response
 * @param offset
 * @param owner
 * @param rr
 * @param ttl
 *
 * @return bool - true when written, false when the RR does not fit
 */
static bool write_rr_to_response(uint8_t *response, size_t *offset, const uint8_t *owner,
    zone_rrecord_ptr rrecord, uint32_t ttl) {
    // Chcek if theres enough space in response for RR to be written
    size_t owner_length = strlen((const char *)owner) + 1;
    if (*offset + owner_length + DNS_RR_FIXED_SIZE + rrecord->rdata_size + DNS_OPT_RR_SIZE > DNS_MESSAGE_SIZE){
        return false;
    }

    // owner
    memcpy(response + *offset, owner, owner_length);
    *offset += owner_length;
    // TYPE
    uint16_t type_value_net = htons(rrecord->type);
    memcpy(response + *offset, &type_value_net, 2);
    *offset += 2;
    // CLASS
    uint16_t class_value_net = htons(DNS_CLASS_IN);
    memcpy(response + *offset, &class_value_net, 2);
    *offset += 2;
    // TTL
    uint32_t ttl_value_net = htonl(ttl);
    memcpy(response + *offset, &ttl_value_net, 4);
    *offset += 4;
    // RDLENGTH
    uint16_t rdata_size_net = htons(rrecord->rdata_size);
    memcpy(response + *offset, &rdata_size_net, 2);
    *offset += 2;
    // RDATA
    memcpy(response + *offset, rrecord->rdata, rrecord->rdata_size);
    *offset += rrecord->rdata_size;

    return true;
}

/**
 * @brief Writes all RRs with the same type from one owner into responses
 *        answer section
 *
 * @note When type is DNS_TYPE_ANY all RRs from the owner are appended.
 *       Increments ancount attribute in dns_message header.
 *       Parameter owner has to be passed in wire format
 *
 * @param dns_message
 * @param response
 * @param offset
 * @param owner
 * @param node
 *
 * @return uint16_t - the ammount of RRs written into the DNS response
 */
static uint16_t append_records_by_type(dns_message_ptr dns_message, uint8_t *response, size_t *offset,
    const uint8_t *owner, zone_node_ptr node) {
    // Auxiliary variable to make code more readable
    uint16_t qtype = dns_message->query_info.qtype;
    uint16_t rrecord_counter = 0;

    // Iterate through all record under one node
    for (zone_rrecord_ptr rrecord = node->records; rrecord != NULL; rrecord = rrecord->next_rr){
        // Check if the type matches and append the record
        if (rrecord->type == qtype || qtype == DNS_TYPE_ANY){
            if (!write_rr_to_response(response, offset, owner, rrecord, rrecord->ttl)){
                // When there's not enough space for all RRs, contiunues
                break;
            }
            rrecord_counter++;
        }
    }

    // Increment ancount
    dns_message->header.ancount += rrecord_counter;

    return rrecord_counter;
}

/**
 * @brief Writes the SOA RR name of the zone into responses authority section
 *
 * @note TTL is min(SOA TTL, SOA MINIMUM).
 *       Increments nscount attribute in dns_message header.
 *       Parameter name has to be passed in wire format
 *
 * @param dns_message
 * @param response
 * @param offset
 * @param name
 */
static void append_soa_owner(dns_message_ptr dns_message, uint8_t *response, size_t *offset,
    const uint8_t *name) {
    // Find the name and node of the apex
    const uint8_t *apex_name = find_zone_apex(name);
    if (apex_name == NULL){
        return;
    }
    zone_node_ptr apex_node = zone_lookup(apex_name);
    uint16_t rdata_size = apex_node->soa_record->rdata_size;

    // TTL is min(SOA TTL, SOA MINIMUM)
    uint32_t minimum;
    memcpy(&minimum, &apex_node->soa_record->rdata[rdata_size - 4], 4);
    minimum = ntohl(minimum);

    uint32_t ttl = (apex_node->soa_record->ttl < minimum) ? apex_node->soa_record->ttl : minimum;

    // Add the SOA RR and increment counter if appended successfully
    if (write_rr_to_response(response, offset, apex_name, apex_node->soa_record, ttl)){
        dns_message->header.nscount++;
    }
    
    return;
}

/**
 * @brief Attempts to answer DNS query locally based on zone file hash table entries
 *
 * @note RRs are written into the response right after the question. "dns_build_message"
 *       completes the response by adding header and question while RRs remain unchaed
 * 
 * @param dns_message
 * @param response
 *
 * @return bool - true when DNS request is answered locally, false otherwise
 */
bool zone_resolve(dns_message_ptr dns_message, uint8_t *response) {
    // Convert the question name to lowercase
    uint8_t qname_lower[DNS_MAX_NAME_LENGTH];
    size_t qname_length = dns_message->query_info.qlength - DNS_QUESTION_FIXED_SIZE;
    for (size_t i = 0; i < qname_length; i++) {
        qname_lower[i] = (uint8_t)tolower(dns_message->bytes[DNS_HEADER_SIZE + i]);
    }

    // Chceck if the queried name belongs to any zone
    if (find_zone_apex(qname_lower) == NULL) {
        return false;
    }

    // Set the verdict and rcode of locally answered DNS query
    dns_message->verdict = VERDICT_LOCAL;
    dns_message->header.rcode = RCODE_NOERROR;

    // Auxiliary variable to make code more readable
    uint16_t qtype = dns_message->query_info.qtype;
    // Set the offset at which answer section starts in the response buffer
    size_t offset = DNS_HEADER_SIZE + dns_message->query_info.qlength;

    /**
     * @note Sotres current owner name while iterating through CNAME chain.
     *       At first the name is QNAME, ater the chain is followed up to ZONE_MAX_CNAME_HOPS
     *       the owner is the target of the last CNAME RR
     */
    const uint8_t *current_owner_name = qname_lower;
    zone_node_ptr visited_nodes[ZONE_MAX_CNAME_HOPS];
    size_t cname_count = 0;

    // Iterate through all nodes of CNAME chain
    while (true) {
        // The name belongs to a zone, check if it exists - NXDOMAIN, SOA in authority
        zone_node_ptr current_node = zone_lookup(current_owner_name);
        if (current_node == NULL) {
            dns_message->header.rcode = RCODE_NXDOMAIN;
            append_soa_owner(dns_message, response, &offset, current_owner_name);
            break;
        }

        /**
         * @note Check if the end of chain was reached or type CNAME / ANY was asked directly.
         *       Append all records of qtype belonging to the targeted name
         */
        if (!current_node->has_cname || qtype == DNS_TYPE_CNAME || qtype == DNS_TYPE_ANY) {
            if (append_records_by_type(dns_message, response, &offset, current_owner_name, current_node) == 0) {
                // The owner exists but doesnt have a RR of such type - NODATA (NOERROR, empty answer, SOA)
                append_soa_owner(dns_message, response, &offset, current_owner_name);
            }
            break;
        }

        // Chcek if CNAME hop limit has been reached - NOERROR, no SOA
        if (cname_count == ZONE_MAX_CNAME_HOPS) {
            break;
        }

        // Contuinuosly creates a chain of followed CNAMES within answer section
        zone_rrecord_ptr cname_record = current_node->records;
        if (!write_rr_to_response(response, &offset, current_owner_name, cname_record, cname_record->ttl)) {
            break;
        }
        // Update ancount in dns_message header and update history of visited RR nodes
        dns_message->header.ancount++;
        visited_nodes[cname_count++] = current_node;

        /**
         * @note Check if the CNAME target can be found in local zones - NOERROR, no SOA.
         *       The client will obtain CNAME RR and will have to ask DNS server one more time.
         *       DNS server will forward the question to the upstream
         */      
        if (find_zone_apex(cname_record->rdata) == NULL) {
            break;
        }

        // Check if the CNAME target has already been visisted - loop detected, every CNAME is returned once
        zone_node_ptr target_node = zone_lookup(cname_record->rdata);
        bool loop_detected = false;
        for (size_t i = 0; i < cname_count; i++) {
            // Chcek if theres an infinite loop between CNAME rrs
            if (visited_nodes[i] == target_node) {
                loop_detected = true;
            }
        }
        // The assignment specifies that each CNAME should be present in answer only once
        if (loop_detected){
            break;
        }

        // Update the current owner so the CNAME chain can be followed in next iteration
        current_owner_name = cname_record->rdata;
    }

    // Update the "records_length" attribute so "dns_build_response" skips them successfully
    dns_message->records_length = offset - (DNS_HEADER_SIZE + dns_message->query_info.qlength);

    return true;
}
