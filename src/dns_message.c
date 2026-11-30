/**
 * @file dns_message.c
 * @author xracekm00
 * @brief Implements dns message processing, validation and response creation.
 * @version 0.1
 * @date 2026-10-12
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "dns_message.h"

#include <string.h>
#include <stdbool.h>
#include <ctype.h>

/**
 * @brief This table is AI generated. I found the registry on official
 *        IANA website, but didn't want ot waste time rewriting it to code manually
 *
 * IANA "Resource Record (RR) TYPEs" registry, state of 2026-16-10:
 * https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4
 * Value 255 is registered as "*", the assignment requires the mnemonic "ANY".
 */
static const dns_type_entry_t dns_types[] = {
    {1, "A"},           {2, "NS"},          {3, "MD"},          {4, "MF"},
    {5, "CNAME"},       {6, "SOA"},         {7, "MB"},          {8, "MG"},
    {9, "MR"},          {10, "NULL"},       {11, "WKS"},        {12, "PTR"},
    {13, "HINFO"},      {14, "MINFO"},      {15, "MX"},         {16, "TXT"},
    {17, "RP"},         {18, "AFSDB"},      {19, "X25"},        {20, "ISDN"},
    {21, "RT"},         {22, "NSAP"},       {23, "NSAP-PTR"},   {24, "SIG"},
    {25, "KEY"},        {26, "PX"},         {27, "GPOS"},       {28, "AAAA"},
    {29, "LOC"},        {30, "NXT"},        {31, "EID"},        {32, "NIMLOC"},
    {33, "SRV"},        {34, "ATMA"},       {35, "NAPTR"},      {36, "KX"},
    {37, "CERT"},       {38, "A6"},         {39, "DNAME"},      {40, "SINK"},
    {41, "OPT"},        {42, "APL"},        {43, "DS"},         {44, "SSHFP"},
    {45, "IPSECKEY"},   {46, "RRSIG"},      {47, "NSEC"},       {48, "DNSKEY"},
    {49, "DHCID"},      {50, "NSEC3"},      {51, "NSEC3PARAM"}, {52, "TLSA"},
    {53, "SMIMEA"},     {54, "DELEGPARAM"}, {55, "HIP"},        {56, "NINFO"},
    {57, "RKEY"},       {58, "TALINK"},     {59, "CDS"},        {60, "CDNSKEY"},
    {61, "OPENPGPKEY"}, {62, "CSYNC"},      {63, "ZONEMD"},     {64, "SVCB"},
    {65, "HTTPS"},      {66, "DSYNC"},      {67, "HHIT"},       {68, "BRID"},
    {69, "UNECE"},      {70, "ISO"},
    {99, "SPF"},        {100, "UINFO"},     {101, "UID"},       {102, "GID"},
    {103, "UNSPEC"},    {104, "NID"},       {105, "L32"},       {106, "L64"},
    {107, "LP"},        {108, "EUI48"},     {109, "EUI64"},
    {128, "NXNAME"},
    {249, "TKEY"},      {250, "TSIG"},      {251, "IXFR"},      {252, "AXFR"},
    {253, "MAILB"},     {254, "MAILA"},     {255, "ANY"},       {256, "URI"},
    {257, "CAA"},       {258, "AVC"},       {259, "DOA"},       {260, "AMTRELAY"},
    {261, "RESINFO"},   {262, "WALLET"},    {263, "CLA"},       {264, "IPN"},
    {32768, "TA"},      {32769, "DLV"},     {61440, "DELEG"},
};

/**
 * @brief Writes 16bit number in network byte order into buffer at offset
 *        specified by parameters
 * 
 * @param out 
 * @param offset
 * @param value
 * 
 */
void dns_write_two_bytes(uint8_t *out, size_t offset, uint16_t value){
    out[offset] = (uint8_t)(value >> 8);
    out[offset + 1] = (uint8_t)(value & 0xFF);
}

/**
 * @brief Reads 16bit number from buffer stored in network byte order starting from
 *        offset specified by parameters
 * 
 * @param buffer 
 * @param offset
 * 
 * @return uint16_t - Number in host byte order format
 */
uint16_t dns_read_two_bytes(const uint8_t *buffer, size_t offset){
    return (uint16_t)(buffer[offset] << 8 | buffer[offset+1]);
}

/**
 * @brief Parses the DNS question which starts right after the header. Stores QTYPE, 
 *        QCLASS and question length into query_info structure passed as parameter
 * 
 * @note The question name is in wire format
 * 
 * @param dns_message 
 * @param msg_length 
 * @param query_info 
 * 
 * @return bool - true when parsed successfully, false otherwise
 */
static bool parse_question(const uint8_t *dns_message, size_t msg_length, query_info_ptr query_info){
    size_t question_len = 0;
    size_t offset = DNS_HEADER_SIZE;
    size_t label_len;

    // Read the whole question name in wire format
    while (true){
        // Check if the offset is within boundaries
        if (offset >= msg_length){
            return false;
        }

        // Each label is preceeded by length byte
        label_len = dns_message[offset];

        // Check if the end of the name is reached
        if (label_len == 0){
            question_len += 1;
            offset += 1;
            break;
        }
        
        // Question name cannot be a pointer nor belong to the reserved range
        if (label_len > DNS_MAX_LABEL_LENGTH){
            return false;
        }
        
        // Check if the name's length is within boundaries
        if (offset + 1 + label_len > msg_length){
            return false;
        }
        
        // Advance the offset and increment the name length counter
        question_len += (1 + label_len);
        offset += (1 + label_len);
    }

    // Check if the name length isn't longer than allowed
    if (question_len > DNS_MAX_NAME_LENGTH){
        return false;
    }

    // Check if there is enough space for QTYPE and QCLASS
    if (offset + DNS_QUESTION_FIXED_SIZE > msg_length){
        return false;
    }

    // Fill the query_info structure
    query_info->qtype = dns_read_two_bytes(dns_message, offset);
    offset += 2;
    query_info->qclass = dns_read_two_bytes(dns_message, offset);
    offset += 2;
    query_info->qlength = (uint16_t)(offset - DNS_HEADER_SIZE);

    // Question is vlaid and was parsed successfully
    return true;
}

/**
 * @brief Skips the name of resource record (answer, authority, additional), validates
 *        each ones format and sets the value of offset parameter
 *
 * @note Compression pointer can be present.
 * 
 * @param dns_message 
 * @param msg_length 
 * @param offset 
 *
 * @return bool - true when all RRs have valid format and are skipped successfully,
 *                false otherwise
 */
static bool skip_rr_name(const uint8_t *dns_message, size_t msg_length, size_t *offset){
    size_t label_len = 0;

    // Read all the lables of resource record name
    while (true){
        // Check if the offset is within the boundaries
        if ((*offset) >= msg_length){
            return false;
        }

        // Each label is preceeded by length byte
        label_len = dns_message[*offset];

        // Check if the end of the name is reached
        if (label_len == 0){
            *offset += 1;
            return true;
        }
        
        // Label is a pointer
        if (label_len >= DNS_MIN_POINTER){
            // Check if the pointer fits into the dns_message
            if (*offset + DNS_RR_POINTER_SIZE > msg_length){
                return false;
            }
            else{
                // The name ends right after the pointer
                *offset += DNS_RR_POINTER_SIZE;
                return true;
            }
        }
        
        // The label length belongs to reserved range
        if (label_len > DNS_MAX_LABEL_LENGTH){
            return false;
        }
        
        // Check if the name is within the dns_message boundaries
        if (*offset + 1 + label_len > msg_length){
            return false;
        }
        
        // Advance the offset
        *offset += (1 + label_len);
    }
    // Other checks are performed in handle_rrs function
}

/**
 * @brief Skips all resource records and validates the OPT record if present.
 *        Sets additional RR info within query_info passed as parameters
 * 
 * @param dns_message 
 * @param msg_length 
 * @param query_info 
 * 
 * @return bool - true if all records were skipped successfully and OPT has been validated,
 *                false otherwise
 */
static bool handle_rrs(const uint8_t *dns_message, size_t msg_length, query_info_ptr query_info){
    // Set offset to point to right after the question
    size_t offset = DNS_HEADER_SIZE + query_info->qlength;

    // Each RR has TYPE, CLASS, (TTL), RDLENGTH 
    uint16_t type;
    uint16_t class;
    uint16_t rdlength;

    // Auxiliary variables
    bool has_opt = false;
    uint16_t payload_size = 0;

    // Read ANCOUNT, NSCOUNT, ARCOUNT from the DNS message header
    size_t ancount = dns_read_two_bytes(dns_message, 6);
    size_t nscount = dns_read_two_bytes(dns_message, 8);
    size_t arcount = dns_read_two_bytes(dns_message, 10);
    size_t total_rr_count = ancount + nscount + arcount;

    // Take care of all resource records
    for (size_t i = 0; i < total_rr_count; i++){
        // Skip the name
        size_t rr_name_start = offset;
        if (!skip_rr_name(dns_message, msg_length, &offset)){
            return false;
        }

        // Empty name represents root
        bool owner_is_root = (offset == (rr_name_start + 1));

        // Check if there is enough space for TYPE, CLASS, TTL and RDLENGTH
        if (offset + DNS_RR_FIXED_SIZE > msg_length){
            return false;
        }

        // Read the TYPE, CLASS, RDLENGTH
        type = dns_read_two_bytes(dns_message, offset);
        class = dns_read_two_bytes(dns_message, offset + 2);
        rdlength = dns_read_two_bytes(dns_message, offset + 8);
        // Advance the offset
        offset += DNS_RR_FIXED_SIZE;

        // Check if there is enough space for RDATA
        if (offset + rdlength > msg_length){
            return false;
        }
        // Skip the payload
        offset += rdlength;

        // Check if the resource record is OPT
        if (type == DNS_TYPE_OPT){
            // Check if the OPT record is in the additional section
            if (i < ancount + nscount){
                return false;
            }
            // OPT can only be present when the owner is root
            if (!owner_is_root){
                return false;
            }
            // OPT can only be present once
            if (has_opt){
                return false;
            }

            has_opt = true;
            payload_size = class;
        }
    }

    // Everything went successfully, store the optional record info
    query_info->has_opt = has_opt;
    query_info->opt_payload_size = payload_size;
    
    return true;
}

/**
 * @brief Processes the DNS message. Determines its "verdict" of how it should be
 *        handled. Performs checks 1-8 from the assignment
 * 
 * @param dns_message 
 * @param msg_length
 * 
 */
void dns_check_message(dns_message_ptr dns_message, size_t msg_length){
    // Message shorter than the header is dropped
    if (msg_length < DNS_HEADER_SIZE){
        dns_message->verdict = VERDICT_DROPPED;
        return;
    }

    // Received DNS message has to be a question
    uint16_t flags = dns_read_two_bytes(dns_message->bytes, 2);
    uint8_t qr = (flags >> 15 & 0x1);
    if (qr == RESPONSE){
        dns_message->verdict = VERDICT_DROPPED;
        return;
    }
    
    // Fill the DNS message header
    dns_message->header.id = dns_read_two_bytes(dns_message->bytes, 0);
    dns_message->header.opcode = (flags >> 11 & 0xF);
    dns_message->header.rd = (flags >> 8 & 0x1);
    dns_message->header.cd = (flags >> 4 & 0x1);
    
    // Only standard queries are supported
    if (dns_message->header.opcode != DNS_OPCODE_QUERY){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_NOTIMP;
        return;
    }

    // Only one question per DNS message is supported
    uint16_t qdcount = dns_read_two_bytes(dns_message->bytes, 4);
    if (qdcount != 1){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_FORMERR;
        return;
    }

    // Parse the question
    if (!parse_question(dns_message->bytes, msg_length, &dns_message->query_info)){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_FORMERR;
        return;
    }

    // Take care of all the resource records
    if (!handle_rrs(dns_message->bytes, msg_length, &(dns_message->query_info))){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_FORMERR;
        return;
    }
    
    // Only "IN" namespace is supported
    if (dns_message->query_info.qclass != DNS_CLASS_IN){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_NOTIMP;
        return;
    }
    
    // AXFR or IXFR is not supported
    if (is_zone_transfer(dns_message->query_info.qtype)){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_REFUSED;
        return;
    }
    
    dns_message->verdict = VERDICT_FORWARDED;

    return;
}

/**
 * @brief Builds a proxy's own DNS response which consists of:
 *        header, the copied question (if parsed) and OPT (if specified)
 * 
 * @note For VERDICT_LOCAL the zone module has already written "records_length" bytes
 *       right after the question. This function has to skip them without overwriting
 * 
 * @param dns_message
 * @param response
 * 
 * @return size_t - length of the response in bytes
 */
size_t dns_build_response(dns_message_ptr dns_message, uint8_t *response){
    // Copy ID form the query
    dns_write_two_bytes(response, 0, dns_message->header.id);

    // Set the QR = 1, opcode/RD/CD, RA = 1 and RCODE = result
    uint16_t flags = 0;
    flags = (1 << 15) | (dns_message->header.opcode << 11) | (dns_message->header.rd << 8) |
            (1 << 7) | (dns_message->header.cd << 4) | dns_message->header.rcode;
    // If the verdic is VERDCIT_LOCAL set AA = 1 as well
    if (dns_message->verdict == VERDICT_LOCAL){
        flags |= (1 << 10);
    }
    // Write the flags into the response
    dns_write_two_bytes(response, 2, flags);

    // QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    dns_write_two_bytes(response, 4, (dns_message->query_info.qlength > 0) ? 1 : 0);
    dns_write_two_bytes(response, 6, dns_message->header.ancount);
    dns_write_two_bytes(response, 8, dns_message->header.nscount);
    dns_write_two_bytes(response, 10, (dns_message->query_info.has_opt) ? 1 : 0);

    // Copy the question if parsed successfully
    size_t offset = DNS_HEADER_SIZE;
    if (dns_message->query_info.qlength > 0){
        memcpy(response + offset, dns_message->bytes + DNS_HEADER_SIZE, dns_message->query_info.qlength);
        offset += dns_message->query_info.qlength;
    }

    // Answer and authority RRs are already written in the response by zones module, skip them
    offset += dns_message->records_length;

    // Set the bare OPT record if  OPT was present in additional question section
    if (dns_message->query_info.has_opt){
        response[offset] = 0;
        dns_write_two_bytes(response, offset + 1, DNS_TYPE_OPT);
        dns_write_two_bytes(response, offset + 3, DNS_OPT_MAX_SIZE);
        dns_write_two_bytes(response, offset + 5, 0);
        dns_write_two_bytes(response, offset + 7, 0);
        dns_write_two_bytes(response, offset + 9, 0);
        offset += DNS_OPT_RR_SIZE;
    }
    
    // Return response length in bytes
    return offset;
}

/**
 * @brief Checks if the upstream's response is valid
 * 
 * @param query 
 * @param response 
 * @param response_len 
 * 
 * @return bool - true when the response is OK, false otherwise
 */
bool dns_check_upstream_response(dns_message_ptr query, const uint8_t *response, size_t response_len){
    // Aux var to make code more readable
    size_t qlength = query->query_info.qlength;

    // Check if the response is within dns message bounds
    if (response_len < DNS_HEADER_SIZE || response_len > DNS_MESSAGE_SIZE){
        return false;
    }
    
    // Check if the QR == 1, OPCODE == 0 and the response holds one question only
    uint16_t flags = dns_read_two_bytes(response, 2);
    uint16_t qdcount = dns_read_two_bytes(response, 4);

    uint8_t qr = (flags >> 15 & 0x1);
    uint8_t opcode = (flags >> 11 & 0xF);

    if ((qr != RESPONSE) || (opcode != DNS_OPCODE_QUERY) || (qdcount != 1)){
        return false;
    }

    // The whole question has to fit into the response before comparing it
    if (DNS_HEADER_SIZE + qlength > response_len){
        return false;
    }
    
    const uint8_t *query_question = query->bytes + DNS_HEADER_SIZE;
    const uint8_t *response_question = response + DNS_HEADER_SIZE;
    size_t qname_len = qlength - DNS_QUESTION_FIXED_SIZE;

    // Make sure the question in clients query and upstream response stay the same
    for (size_t i = 0; i < qname_len; i++){
        if (tolower(query_question[i]) != tolower(response_question[i])){
            return false;
        }
    }
    if (memcmp(query_question + qname_len, response_question + qname_len, DNS_QUESTION_FIXED_SIZE) != 0){
        return false;
    }
    
    // The upstream response is valid
    return true;
}

/**
 * @brief Returns string representation of the dns question's type
 * 
 * @note Searches the global dns_types table.
 * 
 * @param type
 * 
 * @return string representation of the type, NULL if not present in the IANA registry
 */
const char *dns_type_to_string(uint16_t type){
    // Linear search might be efficient enugh but since the array is sorted 
    // I decided to use binary search, as it should be slightly better

    int low = 0;
    int high = sizeof(dns_types)/sizeof(dns_types[0]) - 1;
    
    while (low <= high){
        int mid = low + (high - low) / 2;

        if (dns_types[mid].number == type){
            return dns_types[mid].name;
        }
        else if (dns_types[mid].number < type){
            low = mid + 1;
        }
        else{
            high = mid - 1;
        }
    }
    
    // No match found
    return NULL;
}

/**
 * @brief Checks whether the type parameter belongs to IANA rr types table.
 *        If it does, returns its numeric value within the type parameter
 * 
 * @param name 
 * @param type 
 *
 * @return bool - true when type is one of registered IANA types, false otherwise
 */
bool get_dns_type(char *name, uint16_t *type){
    // Convert to UPPER case
    for (size_t i = 0; name[i] != '\0'; i++){
        name[i] = (char)toupper((unsigned char)name[i]);
    }

    // Search fot match in the IANA RR table
    size_t entries_count = sizeof(dns_types)/sizeof(dns_types[0]);
    
    for (size_t i = 0; i < entries_count; i++){
        if (!strcmp(name, dns_types[i].name)){
            *type = dns_types[i].number;
            return true;
        }
    }

    return false;
}
