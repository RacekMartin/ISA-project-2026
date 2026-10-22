/**
 * @file hash_table.h
 * @author xracekm00
 * @brief Header file for hash table module.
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

#define MAX_ARRAY_SIZE 200003 // Number od nodes within hash table, prime number for an even spread

// Pair data type - key and value form a pair in hash table using explicit linking
typedef struct htab_pair {
    char *key;
    void *value;
}*htab_pair_ptr, htab_pair_t;

// Node data type
typedef struct node node_t, *node_ptr;
struct node{
    htab_pair_ptr element;
    node_ptr next;
};

// Hash-table data type
typedef struct{
    size_t element_count;       // number of elements stored in the hash table
    size_t array_size;          // max node count of hash table
    node_ptr node_array[];      // array of nodes
}* htab_ptr, htab_t;

// Global instances of tables declared in main
extern htab_ptr g_blocklist_table;
extern htab_ptr g_zones_table;

// ***************************** FUNCTION PROTOTYPES ***************************** //

htab_ptr htab_init(size_t n);

void htab_free(htab_ptr h_table);

htab_pair_ptr htab_find_element(htab_ptr h_table, const char *key);

void htab_insert_node(htab_ptr h_table, const char *key, void *value);

// Not necessary but I implemented anyway
bool htab_erase_node(htab_ptr h_table, const char *key);

#endif
