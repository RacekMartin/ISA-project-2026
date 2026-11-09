/**
 * @file doh_forwarding.h
 * @author xracekm00
 * @brief Header file for DOH forwarding modeule.
 * @version 0.1
 * @date 2026-11-8
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#ifndef DOH_FORWARDING_H
#define DOH_FORWARDING_H

#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

// Data type storing HTTP response from upstream
typedef struct{
    uint8_t *data;
    size_t length;
} *http_res_buffer_ptr, http_res_buffer_t;

// ***************************** FUNCTION PROTOTYPES ***************************** //

void doh_init(void);

bool doh_send(const uint8_t *query, size_t query_len, uint8_t *response, size_t *response_len);

void doh_cleanup(void);

#endif
