/**
 * @file arg_parse.c
 * @author xracekm00
 * @brief Implementation of argument parser.
 * @version 0.1
 * @date 2026-10-04
 * 
 * @copyright Copyright (c) 2026
 * 
 */

#include "arg_parser.h"
#include "error.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>

#include <arpa/inet.h>

/**
 * @brief Prints instruction on how to use program
 */
void print_help(){
    printf("USAGE:\n");
    printf("  ./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]\n");
    printf("  ./isa-dnsproxy -h | --help\n");
    printf("\nParameters in square brackets are optional while the rest is mandatory.");
    printf("\nParameters can be specified in any order.");
    printf("Zonefile and blocklists are the only ones that can be repeated.\n");
    printf("\nOPTIONS:\n");
    printf("  -u DOH_URL     URL of the upstream DoH resolver\n");
    printf("  -p PORT        UDP and TCP port to listen on\n");
    printf("  -a ADDRESS     Local IPv4 or IPv6 address to bind to\n");
    printf("  -z ZONEFILE    File with DNS records under one domain\n");
    printf("  -b BLOCKLIST   File with blocked domains\n");
    printf("  -w TIMEOUT     Upstream resolver timeout in seconds\n");
    printf("  --insecure     Disables TLS certificate and hostname verification\n");
    printf("  -h, --help     Prints this help message and exits with zero rcode\n");
}

/**
 * @brief Destructor for InputArgumentsPtr datatype
 * 
 * @param args 
 */
void args_dtor(InputArgumentsPtr args){
    if (args == NULL)
        return;

    free(args->zone_files);
    free(args->blocklists);
    free(args);

    args = NULL;
}

/**
 * @brief Constructor for InputArgumentsPtr datatype
 * 
 * @return SrcAddressPtr - newly allocated InputArgumentsPtr instance
 */
InputArgumentsPtr args_ctor(){
    InputArgumentsPtr args_temp = calloc(1, sizeof(InputArguments));
    if (args_temp == NULL){
        error_exit("Memory allocation failed", EX_INTERNAL);
    }
    
    args_temp->zone_files = NULL;
    args_temp->blocklists = NULL;

    return args_temp;
}

/**
 * @brief Performs argument parsing. Fills the InputArgumentsPtr instance.
 * 
 * @param argc 
 * @param argv
 * @param args
 */
void parse_args(int argc, char const* argv[], InputArgumentsPtr args){
    if (argc < 2){
        error_exit("Too few arguments. Use -h or for help.", EX_USAGE);
    }
    else{
        // Auxiliary counters
        int zf_count = 0;
        int bl_count = 0;

        // -h / --help has priority
        for (int i = 1; i < argc; i++){
            if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")){
                print_help();
                cleanup_all();
                exit(EXIT_SUCCESS);
            }
            else if (!strcmp(argv[i], "-z")){
                zf_count++;
            }
            else if (!strcmp(argv[i], "-b")){
                bl_count++;
            }
        }

        // Allocate memory based on how many zone files and blocklists were specified
        if (zf_count > 0){
            args->zone_files = calloc(zf_count, sizeof(char *));    
            if (args->zone_files == NULL){
                error_exit("Memory allocation failed", EX_INTERNAL);
            }
        }
        if (bl_count > 0){
            args->blocklists = calloc(bl_count, sizeof(char *));    
            if (args->blocklists == NULL){
                error_exit("Memory allocation failed", EX_INTERNAL);
            }
        }

        // Parse arguments
        for (int i = 1; i < argc; i++){
            if (!strcmp(argv[i], "-u")){
                // Check for duplicate
                if (args->doh_url != NULL){
                    error_exit("-u can only be specified once", EX_USAGE);
                }
                // Check whether any value follows the flag
                if (i + 1 >= argc || is_flag(argv[i + 1])){
                    error_exit("-u requires a following DoH url specification", EX_USAGE);
                }
                // Store the value and advance
                args->doh_url = argv[++i];
                // Check DoH URL format
                if (strncmp(args->doh_url, "http://", 7) != 0 && strncmp(args->doh_url, "https://", 8) != 0){
                    error_exit("Invalid DoH URL format", EX_USAGE);
                }
            }
            else if (!strcmp(argv[i], "-p")){
                // Check for duplicate
                if (args->port != 0){
                    error_exit("-p can only be specified once", EX_USAGE);
                }
                // Check whether any value follows the flag
                if (i + 1 >= argc || is_flag(argv[i + 1])){
                    error_exit("-p requires a following port number specification", EX_USAGE);
                }
                // Convert, store the port number and advance
                char* endptr = NULL;
                errno = 0;
                args->port = strtol(argv[++i], &endptr, 10);
                // Check port number value
                if (errno == ERANGE || args->port < 1 || args->port > 65535 || *endptr != '\0'){
                    error_exit("Invalid port number format", EX_USAGE);
                }
            }
            else if (!strcmp(argv[i], "-a")){
                // Check for duplicate
                if (args->address != NULL){
                    error_exit("-a can only be specified once", EX_USAGE);
                }
                // Check whether any value follows the flag
                if (i + 1 >= argc || is_flag(argv[i + 1])){
                    error_exit("-a requires a following address specification", EX_USAGE);
                }
                // Store the value and advance
                args->address = argv[++i];

                // Validate the address and translate it to binary form
                if (inet_pton(AF_INET, args->address, &(args->address_binary).ipv4) != 1){
                    if (inet_pton(AF_INET6, args->address, &(args->address_binary).ipv6) != 1){
                        error_exit("-a requires a valid address value specification", EX_USAGE);
                    }
                    args->address_family = AF_INET6;
                }
                else{
                    args->address_family = AF_INET;
                }
            }
            else if (!strcmp(argv[i], "-z")){
                // Check whether any value follows the flag
                if (i + 1 >= argc){
                    error_exit("-z requires a following zonfile specification", EX_USAGE);
                }
                // Store the value, increment counter and advance
                args->zone_files[args->zonefile_count] = argv[++i];
                args->zonefile_count++;
            }
            else if (!strcmp(argv[i], "-b")){
                // Check whether any value follows the flag
                if (i + 1 >= argc){
                    error_exit("-b requires a following blocklists specification", EX_USAGE);
                }
                // Store the value and advance
                args->blocklists[args->blocklist_count] = argv[++i];
                args->blocklist_count++;
            }
            else if (!strcmp(argv[i], "-w")){
                // Check for duplicate
                if (args->upstream_timeout_s != 0){
                    error_exit("-w can only be specified once", EX_USAGE);
                }
                // Check whether any value follows the flag
                if (i + 1 >= argc || is_flag(argv[i + 1])){
                    error_exit("-w requires a timeout value", EX_USAGE);
                }
                // Convert, store the timeout and advance
                char* endptr = NULL;
                errno = 0;
                args->upstream_timeout_s = strtol(argv[++i], &endptr, 10);
                // Check timeout number value
                if (errno == ERANGE || args->upstream_timeout_s < 1 || args->upstream_timeout_s > 3600 || *endptr != '\0'){
                    error_exit("Invalid upstream timeout format", EX_USAGE);
                }
            }
            else if (!strcmp(argv[i], "--insecure")){
                // Check for duplicate
                if (args->insecure == true){
                    error_exit("--insecure can only be used once as an argument", EX_USAGE);
                }
                // Store flag and continue
                args->insecure = true;
            }
            else{
                error_exit("Unknown argument: %s\n Use -h for help", EX_USAGE, argv[i]);
            }
        }

        // Check if mandatory argument values were specified
        if (args->doh_url == NULL){
            error_exit("Mandatory parameter -u DOH_URL must be specified", EX_USAGE);
        }

        // If no port number was specified, use 53
        if (args->port == 0){
            args->port = DEFAULT_PORT;
        }

        // If no address was specified bound to all local addresses
        if (args->address == NULL){
            args->address_family = AF_UNSPEC;
        }

        // When no timeout was specified, use 3 by default
        if (args->upstream_timeout_s == 0){
            args->upstream_timeout_s = DEFAULT_UPSTREAM_TIMEOUT_S;
        }
    }
}
