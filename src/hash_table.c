/**
 * @file hash_table.c
 * @author xracekm00
 * @brief Implemts operations upon hash table. I designed it in such way
 *        it can be used by both blocklists and zone files
 * 
 * @note I took and amended the code from my IJC and IAL projects. 
 * 
 * @version 0.1
 * @date 2026-10-19
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "hash_table.h"
#include "zones.h"
#include "error.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

/**
 * @brief Constructor for hashtable
 * 
 * @param node_count 
 * 
 * @return htab_ptr - newly allocated hash table instance
 */
htab_ptr htab_init(size_t node_count){
    /**
     * @note I placed the node array at the end of the structure so it can be 
     *       (re)allocated like this:
     */
    htab_ptr hash_table = malloc(sizeof(htab_t) + node_count * sizeof(node_ptr));
    if (hash_table == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }

    // Set the attributes initial values
    hash_table->entries_count = 0;
    hash_table->max_node_count = node_count;

    for (size_t i = 0; i < node_count; i++){
        hash_table->node_array[i] = NULL;
    }

    return hash_table;
}

/**
 * @brief Destructor of hashtable
 * 
 * @param h_table 
 * @param usage 
 */
void htab_free(htab_ptr h_table, htable_usage usage){
    // Check if hash table exist to prevent double free
    if (h_table == NULL){
        return;
    }
    
    // Iterate through each node of linked list
    node_ptr temp, next;
    for (size_t i = 0; i < h_table->max_node_count; i++) {
        temp = h_table->node_array[i];

        // Iterate through explicit linked list
        while (temp != NULL) {
            next = temp->next;

            if (usage == HTAB_ZONEFILE && temp->pair->value != NULL){
                zone_node_ptr zone_node = temp->pair->value;

                // Iterate through zone RR linked list and free all entries
                zone_rrecord_ptr record = zone_node->records;
                while (record != NULL){
                    zone_rrecord_ptr next_record = record->next_rr;
                    free(record);
                    record = next_record;
                }
                
                // Free the hash table "value" itself
                free(zone_node);
            }
            
            free(temp->pair->key);
            free(temp->pair);
            free(temp);

            temp = next;
        }

        h_table->node_array[i] = NULL;
    }

    free(h_table);

    return;
}

/**
 * @brief SDBM hash function
 * 
 * @details One of many possible hash functions. I also took inspiration
 *          from IJC project
 * 
 * @param str 
 * 
 * @return size_t - hash
 */
static size_t htab_hash_function(const char *str){
    uint32_t h = 0;
    const unsigned char *p;
    for (p = (const unsigned char *)str; *p != '\0'; p++)
        h = 65599 * h + *p;
    return h;
}

/**
 * @brief Finds pair with specific key
 * 
 * @param h_table
 * @param key
 * 
 * @return htab_pair_ptr_t - pair with the key, NULL when not found
 */
htab_pair_ptr htab_find_element(htab_ptr h_table, const char *key){
    size_t index = htab_hash_function(key) % h_table->max_node_count;
    
    // Iterating through explicit linked list at that position
    node_ptr temp = h_table->node_array[index];
    while (temp != NULL){
        if (strcmp(temp->pair->key, key) == 0){
            return temp->pair;
        }
        temp = temp->next;
    }
    
    // When no match was found
    return NULL;
}

/**
 * @brief Inserts new entry into hash table at the beginning of explicit linked list
 * 
 * @note Such situation shouldn't happen for blocklist nor zonefiles but
 *       insertion is implemented in such way that when there already is
 *       a pair with the same key, its value is changed
 * 
 * @param h_table 
 * @param key 
 * @param value 
 */
void htab_insert_node(htab_ptr h_table, const char *key, void *value){
    // First look for such pair in existing table
    htab_pair_ptr existing_entry = htab_find_element(h_table, key);

    // Check if such pair already exists
    if (existing_entry != NULL){
        existing_entry->value = value;
        return;
    }
    
    // Otherwise create new entry
    node_ptr new_entry = calloc(1, sizeof(node_t));
    if (new_entry == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    
    new_entry->pair = calloc(1, sizeof(htab_pair_t));
    if (new_entry->pair == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }

    size_t key_size = (strlen(key) + 1);

    new_entry->pair->value = value;
    new_entry->pair->key = calloc(1, key_size);
    if (new_entry->pair->key == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    memcpy(new_entry->pair->key, key, key_size);

    // Insert the entry in hash table
    size_t new_element_idx = htab_hash_function(key) % h_table->max_node_count;
    new_entry->next = h_table->node_array[new_element_idx];
    h_table->node_array[new_element_idx] = new_entry;

    // Update counter of current entries within hash table
    h_table->entries_count++;
}

/**
 * @brief Deletes hash table entry with matching key value
 * 
 * @param h_table 
 * @param key 
 * 
 */
void htab_erase_node(htab_ptr h_table, const char *key){
    // See if such pair exists in the hash table
    size_t index = htab_hash_function(key) % h_table->max_node_count;
    htab_pair_ptr temp_pair = htab_find_element(h_table, key);

    // When there isn't a pair with such key
    if (temp_pair == NULL){
        error_exit("htab_erase: hash table entry with such key doesn't exist", EX_INTERNAL);
    }
    else{
        // Iterate through explicit linked list
        node_ptr temp_node = h_table->node_array[index];
        node_ptr prev_node = NULL;
        while (strcmp(temp_node->pair->key, key) != 0){
            prev_node = temp_node;
            temp_node = temp_node->next;
        }

        // When the node that's being erased is the first
        if (prev_node == NULL){
            h_table->node_array[index] = temp_node->next;
        }
        // When the node that's being erased is the last
        else if (temp_node->next == NULL){
            prev_node->next = NULL;
        }else{
            prev_node->next = temp_node->next;
        }

        // Memory clean up adn update info
        free(temp_node->pair->key);
        free(temp_node->pair);
        free(temp_node);

        // Update counter of current entries within hash table
        h_table->entries_count--;
    }
}
