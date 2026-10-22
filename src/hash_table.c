/**
 * @file hash_table.c
 * @author xracekm00
 * @brief Implemts oerations for working with hash table.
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
#include "error.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

/**
 * @brief Constructor for hashtable
 * 
 * @param n 
 * 
 * @return htab_ptr
 */
htab_ptr htab_init(size_t n){
    /**
     * @note this is a speciality - array at the end of struct can be 
     *       allocated like this
     */
    htab_ptr hash_table = malloc(sizeof(htab_t) + n * sizeof(node_ptr));
    if (hash_table == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }

    hash_table->element_count = 0;
    hash_table->array_size = n;

    for (size_t i = 0; i < n; i++){
        hash_table->node_array[i] = NULL;
    }

    return hash_table;
}

/**
 * @brief Destructor of hashtable
 * 
 * @param h_table 
 */
void htab_free(htab_ptr h_table){
    // Check if htabe exist
    if (h_table == NULL){
        return;
    }
    
    // Iterate through each node of linked list
    node_ptr temp, next;
    for (size_t i = 0; i < h_table->array_size; i++) {
        temp = h_table->node_array[i];

        // Within each node, there can be explicit linked list
        while (temp != NULL) {
            next = temp->next;

            free(temp->element->key);
            free(temp->element);
            free(temp);

            temp = next;
        }
        h_table->node_array[i] = NULL;
    }
    free(h_table);

    return;
}

/**
 * @brief sdbm hash function
 * 
 * @details One of manny possible hash functions.
 * 
 * @param str 
 * @return size_t 
 */
static size_t htab_hash_function(const char *str){
    uint32_t h = 0;
    const unsigned char *p;
    for (p = (const unsigned char *)str; *p != '\0'; p++)
        h = 65599 * h + *p;
    return h;
}

/**
 * @brief Find pair of specific value
 * 
 * @param h_table
 * @param key
 * 
 * @return htab_pair_ptr_t 
 */
htab_pair_ptr htab_find_element(htab_ptr h_table, const char *key){
    size_t index = htab_hash_function(key) % h_table->array_size;
    node_ptr temp = h_table->node_array[index];

    // Iterating through linked list
    while (temp != NULL){
        if (strcmp(temp->element->key, key) == 0){
            return temp->element;
        }
        temp = temp->next;
    }
    
    // If no match was found
    return NULL;
}

/**
 * @brief Inserts new node into hash table specified by parameters
 * 
 * @param h_table 
 * @param key 
 * @param value 
 */
void htab_insert_node(htab_ptr h_table, const char *key, void *value){
    // First look for such element in existing table
    htab_pair_ptr existin_element = htab_find_element(h_table, key);

    // When element exists, change its value
    if (existin_element != NULL){
        existin_element->value = value;
    }
    
    // Otherwise this item is non existant and has to be created
    node_ptr new_node = calloc(1, sizeof(node_t));
    if (new_node == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    
    new_node->element = calloc(1, sizeof(htab_pair_t));
    if (new_node->element == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }

    size_t key_size = strlen(key) + 1;

    new_node->element->value = value;
    new_node->element->key = calloc(1, key_size);
    if (new_node->element->key == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    memcpy(new_node->element->key, key, key_size);

    size_t new_element_idx = htab_hash_function(key) % h_table->array_size;
    new_node->next = h_table->node_array[new_element_idx];
    h_table->node_array[new_element_idx] = new_node;

    h_table->element_count++;
}

/**
 * @brief Deletes a node with matching pair
 * 
 * @param h_table 
 * @param key 
 *
 * @return bool 
 */
bool htab_erase_node(htab_ptr h_table, const char *key){
    size_t index = htab_hash_function(key) % h_table->array_size;
    // See if such element exists in the hash table
    htab_pair_ptr temp_pair = htab_find_element(h_table, key);

    // When there isn't a pair with such key
    if (temp_pair == NULL){
        fprintf(stderr, "Error - htab_erase: key can not be erased because it doesn't exist\n");
        return false;
    }
    else{
        // Iterating through linked list
        node_ptr temp_node = h_table->node_array[index];
        node_ptr previous = NULL;
        while (strcmp(temp_node->element->key, key) != 0){
            previous = temp_node;
            temp_node = temp_node->next;
        }

        // When the node that's being erased is the first
        if (previous == NULL){
            h_table->node_array[index] = temp_node->next;
        }
        // When the node that's being erased is the last
        else if (temp_node->next == NULL){
            previous->next = NULL;
        }else{
            previous->next = temp_node->next;
        }

        // Memory clean up adn update info
        free(temp_node->element->key);
        free(temp_node->element);
        free(temp_node);
        h_table->element_count--;

        return true;
    }
}
