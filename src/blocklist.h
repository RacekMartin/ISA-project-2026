/**
 * @file blocklists.h
 * @author xracekm00
 * @brief Header file for hash blocklists module.
 * @version 0.1
 * @date 2026-10-20
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#ifndef BLOCK_LIST_H
#define BLOCK_LIST_H

#include <stdbool.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>

#define BLOCKLIST_MAX_NAME_LEN 253 // 255 without the trailing dot and '\0'

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// Characters allowed within a blocklists label
#define is_valid_char(c) \
    (isalnum(c) || (c) == '-' || (c) == '_')

// ***************************** FUNCTION PROTOTYPES ***************************** //

bool blocklist_match(const uint8_t *qname, size_t qname_len);

void blocklist_load(const char *blocklist_path);

#endif
