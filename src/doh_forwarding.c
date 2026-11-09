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

static CURL *curl_handle = NULL;               // libcurl keeps the TLS connection open
static struct curl_slist *http_headers = NULL; // linkedl ist of HTTP request header
static bool curl_has_been_init = false;        // Represents that lubcurl has been initialized

/**
 * @brief Used as callback function by libcurl when there's new received data
 *        that has to be saved. Append this data to the response buffer
 *
 * @note Size parameter is always set to one
 *
 * @param bytes
 * @param size
 * @param nmemb
 * @param userdata
 *
 * @return size_t - number of bytes appended to the buffer
 */
static size_t write_callback(char *bytes, size_t size, size_t nmemb, void *userdata) {
    http_res_buffer_ptr buffer = (http_res_buffer_ptr)userdata;
    size_t data_size = size * nmemb;

    // Check if the size is within DNS message bounds
    if (buffer->length + data_size > DNS_MESSAGE_SIZE) {
        return 0;
    }

    // Append the data at the end of already received bytes
    memcpy(buffer->data + buffer->length, bytes, data_size);
    buffer->length += data_size;

    return data_size;
}

/**
 * @brief Initializes libcurl and sets its options
 *
 * @note This function has to be called once per program
 */
void doh_init(void) {
    // Initialize libcurl
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        error_exit("libcrul initialization failed", EX_INTERNAL);
    }
    curl_has_been_init = true;

    // Create the libcurl handle for TLS connection
    curl_handle = curl_easy_init();
    if (curl_handle == NULL) {
        error_exit("libcrul handle creation failed", EX_INTERNAL);
    }

    // HTTP headers necessary for DoH forwarding
    // empty "Expect:" deactivates waiting for response
    const char *headers_content[] = {"Content-Type: application/dns-message",
                                     "Accept: application/dns-message", "Expect:"};

    // Append headers
    for (size_t i = 0; i < sizeof(headers_content) / sizeof(headers_content[0]); i++) {
        struct curl_slist *new_headers = curl_slist_append(http_headers, headers_content[i]);
        if (new_headers == NULL) {
            error_exit("libcurl header list creation failed", EX_INTERNAL);
        }
        http_headers = new_headers;
    }

    // Set upstream URL
    curl_easy_setopt(curl_handle, CURLOPT_URL, g_args->doh_url);
    // Set HTTP request headers
    curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, http_headers);
    // Set HTTP method to POST just to make sure
    curl_easy_setopt(curl_handle, CURLOPT_POST, 1L);
    // Set upstream progress timeout
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT, g_args->upstream_timeout_s);
    // Make sure the request wont be forwarded anymore if response code is 3xx
    curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 0L);

    if (g_args->insecure) {
        curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        // TLS certificate and hostanem verification is turned on by default,
        // however libcurl does not read the certificate automatically
        const char *certificate = getenv("SSL_CERT_FILE");
        if (certificate != NULL) {
            curl_easy_setopt(curl_handle, CURLOPT_CAINFO, certificate);
        }
    }

    // Set this function to be the write callback libcurl function
    curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, write_callback);
}

/**
 * @brief Sends one DNS query to the upstream and waits for the response.
 *        Blocking for now, concurency will be added later
 *
 * @note The query parameter is expected at wire format with ID already set to 0
 *
 * @param query
 * @param query_len
 * @param response
 * @param response_len
 *
 * @return bool - true when 2xx http response code is received, false otherwise
 */
bool doh_send(const uint8_t *query, size_t query_len, uint8_t *response, size_t *response_len) {
    http_res_buffer_t buffer;
    buffer.data = response;
    buffer.length = 0;

    // Set http request body
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, query);
    // Set http request body size
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, (long)query_len);
    // Set where write_callback stores the response body
    curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, &buffer);

    // HTTP exchange
    CURLcode result = curl_easy_perform(curl_handle);
    if (result != CURLE_OK) {
        fprintf(stderr, "Upstream request failed: %s\n", curl_easy_strerror(result));
        return false;
    }

    // libcurl doesn't treat http reponse codes 3xx or 4xx as transfer errors
    long http_status = 0;
    curl_easy_getinfo(curl_handle, CURLINFO_RESPONSE_CODE, &http_status);
    if (http_status < 200 || http_status > 299) {
        fprintf(stderr, "Upstream returned HTTP status code: %ld\n", http_status);
        return false;
    }

    *response_len = buffer.length;
    return true;
}

/**
 * @brief Frees the http headers, curl handle and deinitializes libcurl
 *
 */
void doh_cleanup(void) {
    curl_slist_free_all(http_headers);
    curl_easy_cleanup(curl_handle);
    http_headers = NULL;
    curl_handle = NULL;

    if (curl_has_been_init) {
        curl_global_cleanup();
        curl_has_been_init = false;
    }
}
