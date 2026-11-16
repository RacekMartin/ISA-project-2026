/**
 * @file doh_forwarding.c
 * @author xracekm00
 * @brief Implementation of DoH forwarding.
 * @version 0.1
 * @date 2026-11-08
 *
 * @copyright Copyright (c) 2026
 *
 */

#include "doh_forwarding.h"
#include "arg_parser.h"
#include "dns_message.h"
#include "error.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The assignment allows to use external libraries like libcrul and openssl
#include <curl/curl.h>

// It was AI idea to not create each handle manuualy, instaed use a template
// libcurls HTTP request handle template with all options set
static CURL *template_handle = NULL;
// consists of easy handles, runs all HTTP requests concurrently
static CURLM *multi_handle = NULL;

static bool curl_has_been_init = false; // libcurl has been initialized
static struct curl_slist *http_headers = NULL; // Linked list of HTTP headers sent with every request
static doh_request_ptr pending_requests = NULL; // Linked list of requests waiting for response

/**
 * @brief Used by libcurl when there's new received data. Appends the data at the end
 *        of the already received bytes
 *
 * @note The default callback would print the content of HTTP response to stdout
 *       This function was suggested by AI and adapted by me.
 * 
 * @param bytes - internal libcurl buffer with received data
 * @param size - always set to 1
 * @param nmemb - number of received bytes
 * @param userdata - destination set by CURLOPT_WRITEDATA
 *
 * @return size_t - number of bytes appended to the buffer
 */
static size_t write_callback(char *bytes, size_t size, size_t nmemb, void *userdata) {
    query_context_ptr ctx = (query_context_ptr)userdata;
    size_t data_size = size * nmemb;

    // Check if the response is within DNS message bounds
    if (ctx->response_length + data_size > DNS_MESSAGE_SIZE) {
        return 0;
    }

    // Append the data at the end of already received bytes
    memcpy(ctx_response(ctx) + ctx->response_length, bytes, data_size);
    ctx->response_length += data_size;

    return data_size;
}

/**
 * @brief Initializes libcurl, sets options shared by all requests and creates the multi handle
 *
 * @note Has to be called once per program
 */
void doh_init(void) {
    // Initialize libcurl
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        error_exit("libcrul initialization failed", EX_INTERNAL);
    }
    curl_has_been_init = true;

    // Create easy handle template
    template_handle = curl_easy_init();
    if (template_handle == NULL) {
        error_exit("libcrul handle creation failed", EX_INTERNAL);
    }

    /**
     * @brief HTTP headers necessary for DoH forwarding.
     *        The empty "Expect:" deactivates waiting for response
     */
    const char *headers_content[] = {"Content-Type: application/dns-message",
                                     "Accept: application/dns-message", "Expect:"};

    // Create the linked lis of HTTP headers
    for (size_t i = 0; i < sizeof(headers_content) / sizeof(headers_content[0]); i++) {
        struct curl_slist *new_headers = curl_slist_append(http_headers, headers_content[i]);
        if (new_headers == NULL) {
            error_exit("libcurl header list creation failed", EX_INTERNAL);
        }
        http_headers = new_headers;
    }

    // Upstream URL, HTTP headers and POST method
    curl_easy_setopt(template_handle, CURLOPT_URL, g_args->doh_url);
    curl_easy_setopt(template_handle, CURLOPT_HTTPHEADER, http_headers);
    curl_easy_setopt(template_handle, CURLOPT_POST, 1L);
    // Request must finish within -w seconds
    curl_easy_setopt(template_handle, CURLOPT_TIMEOUT, g_args->upstream_timeout_s);
    // HTTP redirects (3xx) are not followed
    curl_easy_setopt(template_handle, CURLOPT_FOLLOWLOCATION, 0L);

    if (g_args->insecure) {
        // Disable TLS certificate and hostname verification
        curl_easy_setopt(template_handle, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(template_handle, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        // TLS certificate and hostanem verification is turned on by default,
        // however libcurl may not find the path in Nix
        const char *certificate = getenv("SSL_CERT_FILE");
        if (certificate != NULL) {
            curl_easy_setopt(template_handle, CURLOPT_CAINFO, certificate);
        }
    }

    // Set write callback function
    curl_easy_setopt(template_handle, CURLOPT_WRITEFUNCTION, write_callback);

    // Create the multi handle, runs all HTPP requests without blocking
    multi_handle = curl_multi_init();
    if (multi_handle == NULL) {
        error_exit("libcurl multi handle creation failed", EX_INTERNAL);
    }

    return;
}

/**
 * @brief Removes the requests from the pending requests list and its easy handle from
 *        the multi handle. Frees the easy handle and the request itself
 *
 * @param request
 */
static void doh_request_release(doh_request_ptr request) {
    // Delete the easy handle from the the multi handle and free it
    curl_multi_remove_handle(multi_handle, request->easy_handle);
    curl_easy_cleanup(request->easy_handle);

    // Unlink the request from the pending requests linked list
    if (pending_requests == request) {
        pending_requests = request->next;
    } else {
        doh_request_ptr previous = pending_requests;
        while (previous != NULL && previous->next != request) {
            previous = previous->next;
        }
        if (previous != NULL) {
            previous->next = request->next;
        }
    }

    free(request);
    return;
}

/**
 * @brief Creates a DoH request for dns query and passes it to the multi handle
 *
 * @note DNS message is read from ctx->dns_message.bytes and theresponse is
 *       stored in ctx_response(ctx)
 *
 * @param query_ctx
 *
 * @return bool - true when the request was created successfully, false otherwise
 */
bool doh_request_create(query_context_ptr query_ctx) {
    // Allocate the state of the new request
    doh_request_ptr new_request = calloc(1, sizeof(doh_request_t));
    if (new_request == NULL) {
        return false;
    }

    // Create a new easy handle and copy the options from the template
    new_request->easy_handle = curl_easy_duphandle(template_handle);
    if (new_request->easy_handle == NULL) {
        free(new_request);
        return false;
    }
    new_request->query_ctx = query_ctx;

    // Nothing has been received from the upstream yet
    query_ctx->response_length = 0;
    
    // HTTP request body is the DNS query, its length has to be set
    curl_easy_setopt(new_request->easy_handle, CURLOPT_POSTFIELDS, query_ctx->dns_message.bytes);
    curl_easy_setopt(new_request->easy_handle, CURLOPT_POSTFIELDSIZE, (long)query_ctx->message_length);
    // Set the destination where the callback write function stores the received data
    curl_easy_setopt(new_request->easy_handle, CURLOPT_WRITEDATA, query_ctx);

    /**
     * @note curl_multi_info_read returns only easy handle of the HTTP request.
     *       Store pointer to request within the easy handle for later use
     */
    curl_easy_setopt(new_request->easy_handle, CURLOPT_PRIVATE, new_request);

    // Add the request to the multi handle
    if (curl_multi_add_handle(multi_handle, new_request->easy_handle) != CURLM_OK) {
        curl_easy_cleanup(new_request->easy_handle);
        free(new_request);
        return false;
    }

    // Insert the request at the beginning of the pending requests linked list
    new_request->next = pending_requests;
    pending_requests = new_request;

    return true;
}

/**
 * @brief Waits until proxy or upstream socket is ready, timeout occurs or signal is received
 *
 * @param fds
 * @param fd_count
 * @param timeout_ms
 *
 * @return bool - true on success, false on failure
 */
bool doh_poll(struct curl_waitfd *fds, unsigned int fd_count, int timeout_ms) {
    return (curl_multi_poll(multi_handle, fds, fd_count, timeout_ms, NULL) == CURLM_OK);
}

/**
 * @brief Allows libcurl to handle all ready requests and passes over the query context 
 *        of one finished request via the context parameter
 *
 * @note Has to be called in a loop until all finished requests are handled.
 *       On failure the response_length is set to 0.
 *
 * @param query_ctx
 *
 * @return bool - true when finished request is successfully passed back, false when there is none
 */
bool doh_next_finished(query_context_ptr *query_ctx) {
    // Send and receive as much HTTP req and res as possible
    int running_count = 0;
    curl_multi_perform(multi_handle, &running_count);

    // Look for one finished request
    CURLMsg *message;
    int messages_left = 0;
    while ((message = curl_multi_info_read(multi_handle, &messages_left)) != NULL) {
        if (message->msg != CURLMSG_DONE) {
            continue;
        }

        // Figure out which request has finished from the easy handle
        char *private_pointer = NULL;
        curl_easy_getinfo(message->easy_handle, CURLINFO_PRIVATE, &private_pointer);
        doh_request_ptr request = (doh_request_ptr)private_pointer;

        // Check if the transfer succeeded
        bool success = (message->data.result == CURLE_OK);
        if (!success) {
            fprintf(stderr, "Upstream request failed: %s\n", curl_easy_strerror(message->data.result));
        }

        // Check the HTTP status codes
        long http_status = 0;
        curl_easy_getinfo(message->easy_handle, CURLINFO_RESPONSE_CODE, &http_status);
        if (success && (http_status < 200 || http_status > 299)) {
            fprintf(stderr, "Upstream returned HTTP status code: %ld\n", http_status);
            success = false;
        }

        // If request failed, set response length to zero so it can be overwritten by dns_build_response()
        if (!success) {
            request->query_ctx->response_length = 0;
        }

        // Hand over the results, the message is invalid after the request is released
        *query_ctx = request->query_ctx;

        doh_request_release(request);
        return true;
    }

    // No request finished
    return false;
}

/**
 * @brief Stops one pending request and passes over its query context 
 *
 * @note Used on SIGINT/SIGTERM , in a loop until all pending queries are answered suitably
 *
 * @param query_ctx
 *
 * @return bool - true when a request was stopped, false when none is pending
 */
bool doh_abort_next(query_context_ptr *query_ctx) {
    // Check if there are any request pending
    if (pending_requests == NULL) {
        return false;
    }

    // Hand over pending request from the linked list and stop it
    *query_ctx = pending_requests->query_ctx;
    (*query_ctx)->response_length = 0;
    doh_request_release(pending_requests);

    return true;
}

/**
 * @brief Frees all pending requests, the multi handle, the HTTP headers,
 *        the template handle and deinitializes libcurl
 */
void doh_cleanup(void) {
    // Pending requests have to be removed first
    while (pending_requests != NULL) {
        doh_request_release(pending_requests);
    }
    // Free the multihandle
    if (multi_handle != NULL) {
        curl_multi_cleanup(multi_handle);
        multi_handle = NULL;
    }

    // Free HTTP headers
    curl_slist_free_all(http_headers);
    http_headers = NULL;
    // Free the easy handle template
    curl_easy_cleanup(template_handle);
    template_handle = NULL;

    // Deinitialize libcurl
    if (curl_has_been_init) {
        curl_global_cleanup();
        curl_has_been_init = false;
    }

    return;
}
