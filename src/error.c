/**
 * @file error.c
 * @author xracekm00
 * @brief Implements:
 *  - error printing and program exitting function,
 *  - global structures clean-up function.
 * 
 * @version 0.1
 * @date 2026-10-04
 * 
 * @copyright Copyright (c) 2026
 * 
 */

// #define _DEFAULT_SOURCE

#include "error.h"
#include "arg_parser.h"
#include "proxy_server.h"
#include "hash_table.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

/**
 * @brief Frees the resources used by all global structs 
 *        used throughout modules.
 */
void cleanup_all(){
    args_dtor(g_args);
    htab_free(g_blocklist_table);
    htab_free(g_zones_table);

    // Destructors already set pointers to NULL, but just to be sure
    g_args = NULL;
    g_blocklist_table = NULL;
    g_zones_table = NULL;

    // Close all open socket file descriptors
    proxy_server_cleanup();
}

/**
 * @brief Variadic function for printing errors. 
 *        terminates program with corrseponding error code.
 *        Cleans all memory used before exit.
 * 
 * @param format 
 * @param error_v 
 * @param ... 
 */
void error_exit(const char *format, ERROR_CODES error_v, ...){
    va_list args;
    va_start(args, error_v);

    //fprintf(stderr, "Error: ");
    vfprintf(stderr, format, args);
    fprintf(stderr, "\n");

    va_end(args);

    cleanup_all();
    exit(error_v);
}
