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

#include "proxy_server.h"

#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

#include <curl/curl.h>

// Data type representing one query forwarded to the upstream and waiting for its response
typedef struct doh_request doh_request_t, *doh_request_ptr;
struct doh_request {
    query_context_ptr query_ctx; // DNS query data that is being forwarded

    CURL *easy_handle;    // libcurl handle of this HTTP request
    doh_request_ptr next; // points to the next pending request for easier cleanup
};

// ***************************** FUNCTION PROTOTYPES ***************************** //

void doh_init(void);

bool doh_request_create(query_context_ptr query_ctx);

bool doh_poll(struct curl_waitfd *fds, unsigned int fd_count, int timeout_ms);

bool doh_next_finished(query_context_ptr *query_ctx);

bool doh_abort_next(query_context_ptr *query_ctx);

void doh_cleanup(void);

#endif
