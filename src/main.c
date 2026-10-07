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

// Global structures for cleanup
InputArgumentsPtr g_args = NULL;

// Handling signals
static void signal_handler(int sig){
    (void)sig;
    cleanup_all();
    exit(EXIT_SUCCESS);
}

int main(int argc, char const *argv[])
{
    // Specify how to handle signals
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Parsing input arguments
    g_args = args_ctor();
    parse_args(argc, argv, g_args);

    cleanup_all();
    return EXIT_SUCCESS;
}
