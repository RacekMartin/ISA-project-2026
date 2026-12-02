# @file     Makefile
# @author   xracekm00
# @brief    ISA project - Filtering DNS-to-DoH Proxy
# @date     2026-10-04
# @copyright Copyright (c) 2026

# I added -D_POSIX_C_SOURCE=200809L flag based on AI's suggestion.
# Apparently std=c17 hides POSIX functions like getaddrinfo() and so on.

CC = gcc
CFLAGS = -g -std=c17 -pedantic -Wall -Wextra -D_POSIX_C_SOURCE=200809L
LDFLAGS = -lcurl

OBJS = src/main.o src/arg_parser.o src/error.o src/proxy_server.o src/dns_message.o \
	   src/query_log.o src/hash_table.o src/blocklist.o src/doh_forwarding.o src/zones.o

all: isa-dnsproxy

isa-dnsproxy: $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o isa-dnsproxy $(LDFLAGS)

src/main.o: src/main.c src/error.h src/arg_parser.h src/proxy_server.h src/blocklist.h \
			src/hash_table.h src/doh_forwarding.h src/zones.h src/dns_message.h
	$(CC) $(CFLAGS) -c src/main.c -o src/main.o

src/arg_parser.o: src/arg_parser.c src/arg_parser.h src/error.h
	$(CC) $(CFLAGS) -c src/arg_parser.c -o src/arg_parser.o

src/error.o: src/error.c src/error.h src/arg_parser.h src/proxy_server.h src/blocklist.h \
			 src/hash_table.h src/doh_forwarding.h src/dns_message.h
	$(CC) $(CFLAGS) -c src/error.c -o src/error.o

src/proxy_server.o: src/proxy_server.c src/proxy_server.h src/blocklist.h src/dns_message.h \
				    src/error.h  src/query_log.h src/arg_parser.h  src/doh_forwarding.h src/zones.h
	$(CC) $(CFLAGS) -c src/proxy_server.c -o src/proxy_server.o

src/dns_message.o: src/dns_message.c src/dns_message.h
	$(CC) $(CFLAGS) -c src/dns_message.c -o src/dns_message.o

src/query_log.o: src/query_log.c src/query_log.h src/dns_message.h src/error.h
	$(CC) $(CFLAGS) -c src/query_log.c -o src/query_log.o

src/hash_table.o: src/hash_table.c src/hash_table.h src/zones.h src/dns_message.h src/error.h
	$(CC) $(CFLAGS) -c src/hash_table.c -o src/hash_table.o

src/blocklist.o: src/blocklist.c src/blocklist.h src/hash_table.h src/error.h \
				 src/dns_message.h
	$(CC) $(CFLAGS) -c src/blocklist.c -o src/blocklist.o

src/doh_forwarding.o: src/doh_forwarding.c src/doh_forwarding.h src/arg_parser.h src/error.h \
					  src/dns_message.h src/proxy_server.h src/blocklist.h
	$(CC) $(CFLAGS) -c src/doh_forwarding.c -o src/doh_forwarding.o

src/zones.o: src/zones.c src/zones.h src/dns_message.h src/hash_table.h src/blocklist.h \
			 src/error.h
	$(CC) $(CFLAGS) -c src/zones.c -o src/zones.o

NixDevShellName:
	@echo "c"

clean:
	rm -f src/*.o isa-dnsproxy

test: isa-dnsproxy
	python3 tests/run_tests.py --binary ./isa-dnsproxy

valgrind: isa-dnsproxy
	$(shell which valgrind) --leak-check=full --show-leak-kinds=all ./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -b list.txt	

run: isa-dnsproxy
	./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -b list.txt

# dig @127.0.0.1 -p 5300 ads.example.com
# ./isa-dnsproxy -h
