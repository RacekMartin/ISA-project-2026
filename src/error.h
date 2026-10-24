/**
 * @file error.h
 * @author xracekm00
 * @brief Header file for error handling module.
 * @version 0.1
 * @date 2026-10-04
 * 
 * @copyright Copyright (c) 2026
 * 
 */
#ifndef ERROR_H
#define ERROR_H

// Enum for programs return codes
typedef enum {
    ERR_FUNCTION = -1,
    EX_INTERNAL = 1,

    EX_USAGE = 64,
    EX_UNAVAILABLE = 69,
    EX_CONFIG = 78
} ERROR_CODES;

// ***************************** FUNCTION PROTOTYPES ***************************** //

void cleanup_all(void);

void error_exit(const char *format, ERROR_CODES error_v, ...);

#endif
