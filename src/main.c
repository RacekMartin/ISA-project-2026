/**
 * @file main.c
 * @author xracekm00
 * @brief Starting point of the proxy server.
 * @version 0.1
 * @date 2026-10-04
 *
 * @copyright Copyright (c) 2026
 *
 */

#include "error.h"
#include "arg_parser.h"
#include "proxy_server.h"
#include "hash_table.h"
#include "blocklist.h"
#include "doh_forwarding.h"
#include "zones.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

// Global structures instances used throughout modules
input_arguments_ptr g_args = NULL;
htab_ptr g_blocklist_table = NULL;
htab_ptr g_zone_table = NULL;

// Set to one when SIGINT or SIGTERM has to be handled
volatile sig_atomic_t stop_signal = 0;

// The following two signal handling functions were genereted by AI
/**
 * @brief Handler of SIGINT and SIGTERM, only sets the flag checked by the main loop
 * 
 * @param sig 
 */
static void stop_handler(int sig) {
    (void)sig;
    stop_signal = 1;
}

/**
 * @brief Registers stop_handler for SIGINT and SIGTERM and ignores SIGPIPE
 */
static void signals_init() {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    sa.sa_handler = stop_handler;
    if (sigaction(SIGINT, &sa, NULL) == ERR_FUNCTION ||
        sigaction(SIGTERM, &sa, NULL) == ERR_FUNCTION) {
        error_exit("sigaction failed", EX_INTERNAL);
    }

    sa.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa, NULL) == ERR_FUNCTION) {
        error_exit("sigaction failed", EX_INTERNAL);
    }
}

int main(int argc, char const *argv[]) {
    // Handle signals
    signals_init();

    // Parsing input arguments
    g_args = args_ctor();
    parse_args(argc, argv, g_args);

    // Initialize hashtables
    g_blocklist_table = htab_init(MAX_ARRAY_SIZE);
    g_zone_table = htab_init(MAX_ARRAY_SIZE);

    // Parse blocklists
    for (int i = 0; i < g_args->blocklist_count; i++) {
        blocklist_load(g_args->blocklists[i]);
    }

    // Parse zone files
    for (int i = 0; i < g_args->zonefile_count; i++) {
        zonefile_load(g_args->zone_files[i]);
    }

    // Initialize DoH forwarding before proxy
    doh_init();

    // Chcek for signal during zone files and blocklist loading
    if (stop_signal){
        error_exit("Interrupt received during blocklist/zonefile loading", EX_INTERNAL);
    }

    // Initialize proxy server
    proxy_server_init();
    // Run proxy server
    proxy_server_run();

    // Free resources and exit
    cleanup_all();
    return EXIT_SUCCESS;
}
