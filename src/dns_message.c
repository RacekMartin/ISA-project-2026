/**
 * @file dns_message.c
 * @author xracekm00
 * @brief <Implements logic of>.
 * @version 0.1
 * @date 2026-10-12
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "dns_message.h"

#include <string.h>
#include <stdbool.h>

/**
 * @brief I let AI generate this table. I found the registry on official
 *        IANA website, but didn't want ot waste time.
 *
 * IANA "Resource Record (RR) TYPEs" registry, state of 2026-10-16:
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
 * @brief Writes 2B long number in network byte order into buffer specified by param.
 * 
 * @param out 
 * @param offset
 * @param value
 * 
 */
static void write_2B(uint8_t *out, size_t offset, uint16_t value){
    out[offset] = (uint8_t)(value >> 8);
    out[offset + 1] = (uint8_t)(value & 0xFF);
}

/**
 * @brief Reads 2B long number stored in network byte order.
 * 
 * @param message 
 * @param offset
 * 
 * @return uint16_t - the two byte long nb composing og msg[offser] and msg[offser + 1] 
 */
static uint16_t read_2B(const uint8_t *message, size_t offset){
    return (uint16_t)(message[offset] << 8 | message[offset+1]);
}

/**
 * @brief Parses the DNS question which starts right after the header.
 *        Stores QTYPE, QCLASS, QLENGTH into query_infor_structure passed as parameter. 
 * 
 * @param message 
 * @param msg_length 
 * @param query_info 
 * 
 * @return bool - true when parsed successfully, false otherwise
 */
static bool parse_question(const uint8_t *message, size_t msg_length, query_info_ptr query_info){
    // Counter for how many bytes does the domain name consist of
    size_t name_length = 0;
    // Auxiliary variables for navigating through the message
    size_t offset = DNS_HEADER_SIZE;
    size_t current_label_len;

    while (true){
        // Check if the offset is within the message boundaries
        if (offset >= msg_length){
            return false;
        }

        // Store the length of the label that is about to be processed
        current_label_len = message[offset];

        // Check if the end of the name is reached
        if (current_label_len == 0){
            name_length += 1;
            offset += 1;
            break;
        }
        
        /**
         * Within the primary question the label can not be a pointer.
         * It also can not belong to reserver range.
         */
        if (current_label_len > DNS_MAX_LABEL_LENGTH){
            return false;
        }
        
        // Check if the name is within the message boundaries
        if (offset + 1 + current_label_len > msg_length){
            return false;
        }
        
        // Advance the offset and increment the name byte counter
        name_length += 1 + current_label_len;
        offset += 1 + current_label_len;
    }

    // Check if the name length isn't longer than allowed
    if (name_length > DNS_MAX_NAME_LENGTH){
        return false;
    }

    // Check if there is enough space for QTYPE and QCLASS
    if (offset + 4 > msg_length){
        return false;
    }

    // Fill the query_info structure
    query_info->qtype = read_2B(message, offset);
    query_info->qclass = read_2B(message, offset + 2);
    offset += 4;
    query_info->qlength = (uint16_t)(offset - DNS_HEADER_SIZE);

    // Everything went successfully
    return true;
}

/**
 * @brief Moves offset past a domain name of a optional record (answer, authority, additional)
 *        This time a compression pointer is allowed - can point to the name used in the main question.
 * 
 * @note The name isn't important but has to be processed properly.
 * 
 * @param message 
 * @param msg_length 
 * @param offset 
 *
 * @return bool - true when name was skipped, false otherwise
 */
static bool skip_resource_name(const uint8_t *message, size_t msg_length, size_t *offset){
    // Once again, the name consists of labels preceeded with its length specification
    size_t current_label_len = 0;
    
    while (true){
        // Check if the offset is within the message boundaries
        if ((*offset) >= msg_length){
            return false;
        }

        // Store the length of the label that is about to be processed
        current_label_len = message[*offset];

        // Check if the end of the name is reached
        if (current_label_len == 0){
            *offset += 1;
            return true;
        }
        
        // The name itself or its part - label - is specified by a pointer
        if (current_label_len >= DNS_MIN_POINTER){
            // Check if the pointer fit into the message
            if (*offset + 2 > msg_length){
                return false;
            }
            else{
                *offset += 2;
                return true;
            }
        }
        
        // The label length belongs to reserved range
        if (current_label_len > DNS_MAX_LABEL_LENGTH){
            return false;
        }
        
        // Check if the name is within the message boundaries
        if (*offset + 1 + current_label_len > msg_length){
            return false;
        }
        
        // Advance the offset
        *offset += 1 + current_label_len;
    }
}

/**
 * @brief Skips all records after the primary question and validates the OPT record.
 *        Sets optional records info within query_info_ptr argument.
 * 
 * @param message 
 * @param msg_length 
 * @param query_info 
 * 
 * @return bool - true if all records were skipped successfully, false otherwise
 */
static bool handle_resource_records(const uint8_t *message, size_t msg_length, query_info_ptr query_info){
    // Set offset to corresponding value
    size_t offset = DNS_HEADER_SIZE + query_info->qlength;

    // Optional variables
    uint16_t type;
    uint16_t class;
    uint16_t rdlength;

    // Auxiliary variables
    bool has_opt = false;
    uint16_t opt_payload_size = 0;

    // Read the number of records from the header
    size_t ancount = read_2B(message, 6);
    size_t nscount = read_2B(message, 8);
    size_t arcount = read_2B(message, 10);
    size_t total_record_count = ancount + nscount + arcount;

    // Skip all records
    for (size_t i = 0; i < total_record_count; i++){
        // By how much the offset changed its possible to decide what the name was
        size_t name_start = offset;
        // Skip the name of the record
        if (!skip_resource_name(message, msg_length, &offset)){
            return false;
        }

        // Check if the name was left empty
        bool owner_is_root = (offset == (name_start + 1));

        // Check if there is enough space for TYPE, CLASS, TTL and RDLENGTH
        if (offset + DNS_RR_FIXED_SIZE > msg_length){
            return false;
        }
        // Read the TYPE, CLASS, RDLENGTH and advance the offset
        type = read_2B(message, offset);
        class = read_2B(message, offset + 2);
        rdlength = read_2B(message, offset + 8);
        offset += DNS_RR_FIXED_SIZE;

        // Check if there is enough space for RDATA
        if (offset + rdlength > msg_length){
            return false;
        }
        // Skip the payload
        offset += rdlength;

        // Check if the record is an OPT record
        if (type == DNS_TYPE_OPT){
            // Check if the OPT record is in the additional section
            if (i < ancount + nscount){
                return false;
            }
            // OPT can only be preseent when the owner is root
            if (!owner_is_root){
                return false;
            }
            // OPT can only be present once
            if (has_opt){
                return false;
            }

            has_opt = true;
            opt_payload_size = class;
        }
    }

    // Everything went successfully, store the optional record info
    query_info->has_opt = has_opt;
    query_info->opt_payload_size = opt_payload_size;
    return true;
}

/**
 * @brief
 * 
 * @param dns_message 
 * @param msg_length 
 */
void dns_check_message(dns_message_ptr dns_message, size_t msg_length){
    // If the header is shorter then 12B it is considered as invalid
    if (msg_length < DNS_HEADER_SIZE){
        dns_message->verdict = VERDICT_DROPPED;
        return;
    }
    
    // Auxiliary variables for deciding what to do with the message received
    uint16_t flags = read_2B(dns_message->bytes, 2);
    uint8_t qr = (flags >> 15 & 0x1);
    uint16_t qdcount = read_2B(dns_message->bytes, 4);
    
    // Fill the header with corresponding attribute values
    dns_message->header.id = read_2B(dns_message->bytes, 0);
    dns_message->header.opcode = (flags >> 11 & 0xF);
    dns_message->header.rd = (flags >> 8 & 0x1);
    dns_message->header.cd = (flags >> 4 & 0x1);

    // QR = 1 means the message is a DNS response
    if (qr == RESPONSE){
        dns_message->verdict = VERDICT_DROPPED;
        return;
    }
    
    // Only standar queries are supported
    if (dns_message->header.opcode != DNS_OPCODE_QUERY){
        dns_message->verdict = VERDICT_INVALID;
        dns_message->header.rcode = RCODE_NOTIMP;
        return;
    }
    
    // Only one question per message is supported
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

    // Skip the resource records
    if (!handle_resource_records(dns_message->bytes, msg_length, &(dns_message->query_info))){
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
    
    // TEMPORARY: otherwise the message is valid
    dns_message->verdict = VERDICT_FORWARDED;
    dns_message->header.rcode = RCODE_SERVFAIL; // Just for now, because it is not handled yet
}

/**
 * @brief Builds a proxy's own response for a checked DNS query. The response consists of:
 *        header, the copied question (if parsed) and OPT (if one was specified)
 * 
 * @param dns_message
 * @param response
 * 
 * @return size_t - length of the response in bytes
 */
size_t dns_build_response(dns_message_ptr dns_message, uint8_t *response){
    // Copy ID form the query
    write_2B(response, 0, dns_message->header.id);

    // Set the QR = 1, opcode/RD/CD, RA = 1 and RCODE = result
    // AA, TC, Z and AD are set by the caller to zero
    uint16_t flags = 0;
    flags = (1 << 15) | (dns_message->header.opcode << 11) | (dns_message->header.rd << 8) |
            (1 << 7) | (dns_message->header.cd << 4) | dns_message->header.rcode;
    write_2B(response, 2, flags);

    // QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    write_2B(response, 4, dns_message->query_info.qlength > 0 ? 1 : 0);
    write_2B(response, 6, 0);
    write_2B(response, 8, 0);
    write_2B(response, 10, dns_message->query_info.has_opt ? 1 : 0);

    // Helps navigate within the response and calculates its length in bytes
    size_t offset = DNS_HEADER_SIZE;

    // Copy the question when parsed successfully 
    if (dns_message->query_info.qlength > 0){
        memcpy(response + offset, dns_message->bytes + DNS_HEADER_SIZE, dns_message->query_info.qlength);
        offset += dns_message->query_info.qlength;
    }

    // Set the bare OPT record, when OPT was present in additional questions section
    if (dns_message->query_info.has_opt){
        response[offset] = 0;
        write_2B(response, offset + 1, DNS_TYPE_OPT);
        write_2B(response, offset + 3, DNS_OPT_PAYLOAD_SIZE);
        write_2B(response, offset + 5, 0);
        write_2B(response, offset + 7, 0);
        write_2B(response, offset + 9, 0);
        offset += DNS_OPT_RR_SIZE;
    }
    
    // When everything went successfully, return the response element_count
    return offset;
}

const char *dns_type_name(uint16_t type){
    // Linear search might be efficient enugh but since the
    // array is sorted binary should be slightly better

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
    
    return NULL;
}
