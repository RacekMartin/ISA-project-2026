/**
 * @file main.c
 * @author xracekm00
 * @brief The whole protocol logic is implemented in this module.
 *        Also handles signals and global structures cleanup.
 * @version 0.1
 * @date 2026-10-04
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#include "error.h"
#include "arg_parser.h"
#include "proxy_server.h"

// Global structures for cleanup
InputArgumentsPtr g_args = NULL;
// Flag set to one when SIGINT or SIGTERM has to be handled
volatile sig_atomic_t stop_signal = 0;

// The following two signal handling functions were genereted by AI

static void stop_handler(int sig){
    (void)sig;
    stop_signal = 1;
}

static void signals_init(){
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    sa.sa_handler = stop_handler;
    if (sigaction(SIGINT, &sa, NULL) == ERR_FUNCTION || sigaction(SIGTERM, &sa, NULL) == ERR_FUNCTION){
        error_exit("sigaction failed", EX_INTERNAL);
    }

    sa.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa, NULL) == ERR_FUNCTION){
        error_exit("sigaction failed", EX_INTERNAL);
    }
}

int main(int argc, char const *argv[])
{
    // Handle signals
    signals_init();
    
    // Parsing input arguments
    g_args = args_ctor();
    parse_args(argc, argv, g_args);

    // Initialize proxy server
    proxy_server_init();

    // Run proxy server
    proxy_server_run();

    // Free resources and exit
    cleanup_all();
    return EXIT_SUCCESS;
}
