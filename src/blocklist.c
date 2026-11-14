/**
 * @file blocklists.c
 * @author xracekm00
 * @brief Implements logic of blocklists loading into hash table and matching
 *        queried names against those entries.
 * @version 0.1
 * @date 2026-10-20
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "blocklist.h"
#include "hash_table.h"
#include "error.h"
#include "dns_message.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <ctype.h>
#include <string.h>
#include <errno.h>

// Names that must be ignored even when present in blocklists file
static const char *ignored_names[] = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"
};

// Global blocklist file descriptor
static FILE *blocklist_fd = NULL;
static char *blocklist_line = NULL;

/**
 * @brief Releases file descriptor, frees line buffer and exits with 
 *        corresponding error code
 * 
 * @param blocklist_path 
 * @param line_nb 
 * @param message 
 */
static void blocklist_error(const char *blocklist_path, size_t line_nb, const char *message) {
    if (blocklist_fd != NULL) {
        fclose(blocklist_fd);
        free(blocklist_line);
    }
    error_exit("%s:%zu: %s", EX_CONFIG, blocklist_path, line_nb, message);
}

/**
 * @brief Validates a blocklist entrie's name and converts it to
 *        DNS wire format. All letters are interpreted as lowercase
 * 
 * @param name 
 * @param wire_format 
 *
 * @return bool - true when converted successfully, false otherwise
 */
bool name_to_wire_format(const char *name, uint8_t *wire_format){
    // Ignore the trailing dot
    size_t name_len = strlen(name);
    if (name[name_len - 1] == '.'){
        name_len--;
    }
    
    // Check if the name length is within bounds
    if (name_len == 0 || name_len > BLOCKLIST_MAX_NAME_LEN){
        return false;
    }
 
    size_t prefix_len_pos = 0; // Index of preceeding length B
    size_t out = 1;            // Index where next B should be written
    size_t label_len = 0;

    // Iterate through all characters of the name
    for (size_t i = 0; i < name_len; i++){
        int character = (unsigned char)name[i];

        // Instead of dots there should be label length byte
        if (character == '.'){
            // Label can not be empty
            if (label_len == 0){
                return false;
            }
            wire_format[prefix_len_pos] = label_len;
            prefix_len_pos = out++;
            label_len = 0;
            
            continue;
        }
        
        // Check whetehr the character is allowed
        if (!is_allowed_char(character)){
            return false;
        }
        
        wire_format[out++] = tolower(character);
        label_len++;

        // Check if the label length is within bounds
        if (label_len > DNS_MAX_LABEL_LENGTH){
            return false;
        }
    }
    
    // Chcek if the last label is not empty
    if (label_len == 0){
        return false;
    }
    // Insert the label length prefix for the last label
    wire_format[prefix_len_pos] = label_len;
    wire_format[out] = 0;

    return true;
}

/**
 * @brief Checks if the name consists of numbers and dots only
 * 
 * @param token 
 *
 * @return bool - true when it does, false otherwise
 */
static bool is_numeric_name(const char *token){
    for (size_t i = 0; i < strlen(token); i++){
        if (token[i] != '.' && !isdigit((int)token[i])){
            return false;
        }
    }
    return true;
}

/**
 * @brief Checks if the name passed as parameter should be ignored even when
 *        present in blocklists.
 * 
 * @note Such names belongs to list of ignored names.
 *       Funcion requires the name to be passed as lowercase.
 *       The trailing dot is ignored.
 * 
 * @param name 
 *
 * @return bool - true when name is ignored because it belongs to ignored names list, 
 *                false otherwise
 */
static bool is_ignored_name(const char *name){
    // Ignore the trailing dot
    size_t name_len = strlen(name);
    if (name[name_len - 1] == '.'){
        name_len--;
    }
    
    // Look for match in the ignored names table
    size_t entries_count = sizeof(ignored_names)/sizeof(ignored_names[0]);
    for (size_t i = 0; i < entries_count; i++){
        if ((strlen(ignored_names[i]) == name_len) && (strncmp(name, ignored_names[i], name_len) == 0)){
            return true;
        }
    }

    return false;
}

/**
 * @brief Parses one line of blocklist entry and stores the data in hash table
 * 
 * @param blocklist_path 
 * @param line_nb 
 */
static void parse_line(const char *blocklist_path, size_t line_nb){
    // Locate the # and get rid of the rest of the line
    char *comment_pos = strchr(blocklist_line, '#');
    if (comment_pos != NULL){
        *comment_pos = '\0';
    }
    
    // Convert all characters to lowercase
    for (size_t i = 0; i < strlen(blocklist_line); i++){
        blocklist_line[i] = (unsigned char)tolower((int)blocklist_line[i]);
    }

    const char *delimeters = " \t\n\v\f\r";
    char *token = strtok(blocklist_line, delimeters);

    // Check for empty line
    if (token == NULL){
        return;
    }

    // If first token contains colon, it is considered to be IPv6 adress and should be skipped
    if (strchr(token, ':') != NULL){
        token = strtok(NULL, delimeters);
    }

    while (token != NULL){
        // The rest of the tokens should be valid domain names
        uint8_t wire_format[DNS_MAX_NAME_LENGTH];
        if (!name_to_wire_format(token, wire_format)){
            blocklist_error(blocklist_path, line_nb, "Invalid domain name");
        }

        // Insert new entry into blocklsist hash table
        if(!is_ignored_name(token) && !is_numeric_name(token)){
            htab_insert_node(g_blocklist_table, (const char *)wire_format, NULL);
        }

        // Parse next token of the same line
        token = strtok(NULL, delimeters);
    }

    return;
}

/**
 * @brief Loads content of blocklists file into the blocklists hashtable
 * 
 * @param blocklist_path 
 */
void blocklist_load(const char *blocklist_path){
    // Create blocklist filedescriptor
    blocklist_fd = fopen(blocklist_path, "r");
    if (blocklist_fd == NULL){
        error_exit("%s:0: could not open blocklists file", EX_CONFIG, blocklist_path);
    }
    
    size_t line_size = 0;
    size_t line_nb = 1;

    // Read lines until EOF is reached or error occures
    while (getline(&blocklist_line, &line_size, blocklist_fd) != ERR_FUNCTION){
        parse_line(blocklist_path, line_nb++);
    }
    
    if (ferror(blocklist_fd)){
        blocklist_error(blocklist_path, line_nb, "read error");
    }

    free(blocklist_line);
    blocklist_line = NULL;
    fclose(blocklist_fd);
}

/**
 * @brief Checks whether domain name or its substring has blocklist entry
 * 
 * @note Continuously removes labels from the left
 * 
 * @param qname 
 * @param qname_len 
 *
 * @return bool - true when the queried name is blocked, false otherwise
 */
bool blocklist_match(const uint8_t *qname, size_t qname_len){
    uint8_t qname_lower[DNS_MAX_NAME_LENGTH];
    for (size_t i = 0; i < qname_len; i++){
        qname_lower[i] = (uint8_t)tolower((int)qname[i]);
    }
    
    // Each candidate starts at a length byte of the label
    size_t lookup_start = 0;
    while (qname_lower[lookup_start] != 0){
        if (htab_find_element(g_blocklist_table, (const char *)&qname_lower[lookup_start]) != NULL){
            return true;
        }
        // Advance to the next label
        lookup_start += (1 + qname_lower[lookup_start]);
    }
    
    return false;
}
