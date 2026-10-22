/**
 * @file arg_parse.h
 * @author xracekm00
 * @brief Header file for argument parser module.
 * @version 0.1
 * @date 2026-10-04
 * 
 * @copyright Copyright (c) 2026
 * 
 */
#ifndef ARG_PARSER_H
#define ARG_PARSER_H

#include <stdbool.h>
#include <netinet/in.h>

#define MAX_STRING_SIZE 255          // Maximum length of string allowed - defined by me as boundary
#define DEFAULT_UPSTREAM_TIMEOUT_S 3 // Default timeout for upstream resolver in seconds
#define DEFAULT_PORT 53              // Default port to listen on

// Data type that stores all input arguments
typedef struct{
    const char *doh_url;            // -u URL of the upstream DoH resolver       [Mandatory]

    long port;                      // -p UDP and TCP port to listen on          [default: 53]
    const char *address;            // -a Local IPv4 or IPv6 address to bind to  [default: all local addresses]
    int address_family;             // AF_INET / AF_INET6 / AF_UNSPEC
    union{                          // Sotres address translated into netwrok form - binary
        struct in_addr ipv4;        
        struct in6_addr ipv6;
    } address_binary;

    const char **zone_files;        // -z File with DNS records under one domain [repeatable]
    int zonefile_count;             //    Number of zone files specified
    const char **blocklists;        // -b File with blocked domains              [repeatable]
    int blocklist_count;            //    Number of blocklists specified
    
    long upstream_timeout_s;        // -w Upstream resolver timeout in seconds   [by default 3]
    bool insecure;                  //    Disables TLS certificate and hostname verification
}* InputArgumentsPtr, InputArguments;

extern InputArgumentsPtr g_args;

// ********************** MACROS TO MAKE CODE MORE READABLE ********************** //

// True when string is flag - begins with a hyphen
#define is_flag(str) \
    ((str) != NULL && (str)[0] == '-')

// ***************************** FUNCTION PROTOTYPES ***************************** //

void print_help(void);

InputArgumentsPtr args_ctor();

void args_dtor(InputArgumentsPtr args);

void parse_args(int argc, char const *argv[], InputArgumentsPtr args);

#endif
