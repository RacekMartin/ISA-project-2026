/**
 * @file hash_table.h
 * @author xracekm00
 * @brief Header file for hash table module.
 *
 * @note I took and amended the code from my IJC and IAL projects.
 *
 * @version 0.1
 * @date 2026-10-19
 *
 * @copyright Copyright (c) 2026
 *
 */

#ifndef HTAB_H
#define HTAB_H

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

#define MAX_ARRAY_SIZE 200003 // Number of nodes within hash table

// Enum representing the usage of hash table
typedef enum {
    HTAB_BLOCKLIST,
    HTAB_ZONEFILE
}htable_usage;

// Pair data type - key and value form a pair
typedef struct htab_pair {
    char *key;
    void *value;
} *htab_pair_ptr, htab_pair_t;

// Hash table node data type
typedef struct node node_t, *node_ptr;
struct node {
    htab_pair_ptr pair;
    node_ptr next;
};

// Hash table data type
typedef struct {
    size_t entries_count;  // number of nodes currently stored in the hash table
    size_t max_node_count; // max node count of hash table
    node_ptr node_array[]; // array of nodes
} *htab_ptr, htab_t;

// Global hash table instances declared in main
extern htab_ptr g_blocklist_table;
extern htab_ptr g_zone_table;

// ***************************** FUNCTION PROTOTYPES ***************************** //

htab_ptr htab_init(size_t n);

void htab_free(htab_ptr h_table, htable_usage usage);

htab_pair_ptr htab_find_element(htab_ptr h_table, const char *key);

void htab_insert_node(htab_ptr h_table, const char *key, void *value);

// Not used in the project
void htab_erase_node(htab_ptr h_table, const char *key);

#endif
