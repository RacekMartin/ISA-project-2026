# ISA Project 2026 - Filtering DNS-to-DoH Proxy

Author: Martin Racek (`xracekm00`)

## 1. Overview

`isa-dnsproxy` is a command-line DNS proxy server.

- Toward the **clients** it acts as a DNS server - receives plain DNS queries (Do53) over UDP and TCP supporting both IPv4 and IPv6.
- Toward the **upstream** the proxy acts as a DoH client - queries that can not answer itself are forwarded to the DoH resolver.

Every received message gets exactly one verdict and produces one line of the query log on `stdout`.

| Verdict     | Meaning                                                       | Response                                                        |
|-------------|---------------------------------------------------------------|-----------------------------------------------------------------|
| `local`     | the name belongs to a loaded zone file                        | answered from the zone, `AA = 1`, `NOERROR` or `NXDOMAIN`       |
| `blocked`   | the name (or one of its parent domains) has a blocklist entry | `NXDOMAIN`, empty answer and authority sections                 |
| `forwarded` | the query was sent to the upstream                            | upstream response relayed unchanged (except ID) or `SERVFAIL`   |
| `invalid`   | the message is a query, but it is malformed or not supported  | `FORMERR`, `NOTIMP` or `REFUSED`                                |
| `dropped`   | the message is too short or is a response                     | none                                                            |



The upstream communication (HTTP, TLS, name resolution of the upstream host) is done by **libcurl**. Concurrency is achieved with the libcurl **multi interface** (`curl_multi_poll`).

---

## 2. Build Instructions

The project is built inside the course development environment (dev-envs)

```text
# Print the required devShell name (prints "c")
make NixDevShellName

# Build inside the isa devShell chained with the c devShell
nix develop dev-envs#isa -c nix develop dev-envs#c -c make

# Run the automated tests
nix develop dev-envs#isa -c nix develop dev-envs#c -c make test

# Remove object files and the binary
make clean
```

The executable `isa-dnsproxy` is created in the root of the repository. 

The `Makefile` compiles with `-std=c17 -pedantic -Wall -Wextra -D_POSIX_C_SOURCE=200809L` and links `-lcurl`. The feature-test macro is needed because `-std=c17` hides POSIX functions such as `getline()` and `clock_gettime()`.

---

## 3. Run Instructions

```
./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]
./isa-dnsproxy -h | --help
```

| Option         | Description                                                                 | Default            |
|----------------|-----------------------------------------------------------------------------|--------------------|
| `-u DOH_URL`   | URL of the upstream DoH resolver - ***mandatory***. | -      |
| `-p PORT`      | UDP and TCP port to listen on, `1..65535`                                   | `53`               |
| `-a ADDRESS`   | local IPv4 or IPv6 address to bind to                               | all local addresses (IPv4 and IPv6) |
| `-z ZONEFILE`  | zone file, can be repeated                                                  | -                  |
| `-b BLOCKLIST` | blocklist file, can be repeated                                             | -                  |
| `-w TIMEOUT`   | upstream timeout in seconds, `1..3600`                                | `3`                |
| `--insecure`   | disables TLS certificate and hostname verification                          | off                |
| `-h`, `--help` | prints usage on `stdout` and exits with `0` | -                  |

Arguments can be given in any order. A repeated single-valued option, a value out of range, an unknown option, or a missing `-u` ends the program with `EX_USAGE (64)`.

Exit codes:

| Code | Name             | When                                                                 |
|------|------------------|----------------------------------------------------------------------|
| 0    | -                | `-h`, or normal end after `SIGINT`/`SIGTERM`                         |
| 1    | `EX_INTERNAL`    | internal error |
| 64   | `EX_USAGE`       | invalid command-line arguments                                       |
| 69   | `EX_UNAVAILABLE` | socket cannot be created or bound                                  |
| 78   | `EX_CONFIG`      | error in a zone file or blocklist |

### Examples

```bash
# Forward everything to Cloudflare, listen on port 5300 (IPv4 and IPv6)
./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300

# Listen only on IPv4 loopback, upstream timeout 5 s
./isa-dnsproxy -u https://dns.google/dns-query -p 5300 -a 127.0.0.1 -w 5

# Query the proxy
dig @127.0.0.1 -p 5300 www.fit.vut.cz AAAA +tcp
```

---

## 4. Implemented Features

- CLI argument parsing and validation
- Loading of zone files and blocklists at start-up
- Storing blocklist entries and zone records in hash tables
- DNS message validation (steps 1-8 of the assignment)
- Answering from zones
- Blocking of whole domain subtrees
- DoH forwarding with response validation
- Building the proxy's own responses
- UDP and TCP
- IPv4 and IPv6 (two sockets per transport protocol)
- Query log on stdout
- Signal handling (`SIGINT`, `SIGTERM`, ignores `SIGPIPE`)
- Concurrent upstream requests

**Not implemented:** UDP truncation, the optional cap of outstanding upstream requests, caching, optional record types.

---

## 5. Behaviour

### Start-up

1. Signal handlers are registered
2. Arguments are parsed
3. All blocklists and zone files are loaded. Any error ends the program with `EX_CONFIG (78)`.
4. libcurl is initialised.
5. If a signal arrived during steps 1-4, the program exits with `EX_INTERNAL (1)`.
6. The sockets are created and bound. Only after **all** of them are bound, one `listening on <address>:<port>` line per socket is printed to `stderr`.

### Message processing

Every received message goes through these steps:

| Step | Condition                                    | Verdict     | RCODE sent to the client                 |
|------|----------------------------------------------|-------------|------------------------------------------|
| 1    | shorter than 12 B                            | `dropped`   | none (no response)                       |
| 2    | `QR = 1`                                     | `dropped`   | none (no response)                       |
| 3    | `OPCODE != QUERY`                             | `invalid`   | `NOTIMP`                                 |
| 4    | `QDCOUNT != 1`                                | `invalid`   | `FORMERR`                                |
| 5    | question does not parse                      | `invalid`   | `FORMERR`                                |
| 6    | other sections cannot be skipped / bad `OPT` | `invalid`   | `FORMERR`                                |
| 7    | `QCLASS != IN`                                | `invalid`   | `NOTIMP`                                 |
| 8    | `QTYPE` is `AXFR` / `IXFR`                  | `invalid`   | `REFUSED`                                |
| 9a   | name belongs to a loaded zone                | `local`     | `NOERROR` or `NXDOMAIN` (`AA = 1`)       |
| 9b   | name matches a blocklist entry               | `blocked`   | `NXDOMAIN`                               |
| 9c   | otherwise                                    | `forwarded` | upstream's `RCODE`, or `SERVFAIL`        |

Zones are checked **before** the blocklist, so a name inside a loaded zone is never blocked or forwarded.

`local`, `blocked` and `invalid` responses are built immediately. A `forwarded` query starts a non-blocking HTTP request and the main loop continues serving other clients. 
The response is sent when the upstream answers, fails, or the timeout `-w` expires.

### Responses built by the proxy

Responses for `local`, `blocked`, `invalid` and `forwarded SERVFAIL`:

- `QR = 1`, `RA = 1`, `AD = Z = 0`, `TC = 0`
- `OPCODE`, `RD`, `CD` copied from the query
- `AA = 1` only for `local`
- the client's ID is copied
- if the question was parsed `QDCOUNT = 1` and the question bytes are copied byte for byte
- if the question was not parsed `QDCOUNT = 0` and there are no question bytes
- bare `OPT` record if the query had an `OPT`

`blocked` responses always have empty answer and authority sections, whatever the `QTYPE`.

### Forwarded responses

The query is sent to the upstream unchanged, except that its ID is set to `0`. A `2xx` response whose body is a valid DNS message for the same question is relayed to the client **unchanged** except for the ID, which is set back to the client's ID. Its `RCODE`, flags, TTLs and `OPT` are set by the upstream.

The proxy answers `SERVFAIL` when the upstream host does not resolve, the connection or TLS handshake fails, the final HTTP status is not `2xx`, the body is not a valid response, the timeout `-w` expires or the proxy is shutting down.

### TCP connections

- Each message is preceded by a 2B length prefix. A message may arrive in several segments, and one segment may contain several messages.
- Several queries can be sent over one connection. Forwarded queries are answered when their upstream response arrives.
- A connection is closed after 10 s without activity, when the client closes it, or after a `dropped` message.
- If client closes the connection in the middle of a message, the pending message is discarded and no log line is printed.

### Shutdown

After `SIGINT` or `SIGTERM` the main loop stops accepting new messages. Every query still waiting for the upstream is answered `SERVFAIL` and logged. Then all resources are released and the program exits with `0`.

### Query log

One line per received message is printed to `stdout`. The messagge is written immediately after the response was sent or the message was dropped.

```
<timestamp> <client> <qname> <qtype> <verdict> <rcode>
2026-11-16T09:57:29Z 127.0.0.1:50417 router.home.lan. A local NOERROR
2026-11-16T09:57:30Z [::1]:44669 www.ads.example.com. AAAA blocked NXDOMAIN
```

- The timestamp is in UTC with the `Z` suffix
- IPv6 clients are printed in brackets
- IPv4 clients are never printed as IPv4-mapped addresses, because IPv4 and IPv6 use separate sockets
- The name is lowercase with a trailing dot
- `. ; ( ) @ $ " \` inside a label are written as `\c` and bytes outside `0x21..0x7E` as `\DDD`
- Unknown types are printed as `TYPE<n>`, unknown RCODEs as `RCODE<n>`.
- For messages whose question was not parsed, `qname` and `qtype` are `-`. For `dropped` messages, `rcode` is `-`.

---

## 6. Architecture

### Project structure

```
isa-project-2026/
├── Makefile
├── README.md
├── CHANGELOG.md
├── LICENSE
├── src/
│   ├── main.c              Entry point, signal handling, start-up order
│   ├── arg_parser.c/.h     CLI argument parsing and validation
│   ├── error.c/.h          Exit codes, error_exit(), cleanup_all()
│   ├── proxy_server.c/.h   Sockets, main loop, UDP/TCP handling, query dispatching
│   ├── dns_message.c/.h    DNS message validation, building own responses, IANA type table
│   ├── doh_forwarding.c/.h DoH requests via libcurl multi interface
│   ├── blocklist.c/.h      Blocklist loading and matching, name to wire format conversion
│   ├── zones.c/.h          Zone file loading and answering from zones
│   ├── hash_table.c/.h     Generic hash table used by blocklists and zones
│   └── query_log.c/.h      Query log line formatting
└── tests/
    ├── run_tests.py        Automated black-box tests generated by AI (make test)
    └── README.md           Test documentation
```

`proxy_server` is the centre of the program. It has sockets and the main loop and decides what happens with every message. The other modules do one job each and do not know about sockets.

### Main data structures

| Structure (module)                       | Lifetime                             | Content |
|------------------------------------------|--------------------------------------|---------|
| `query_context_t` (`proxy_server.h`)     | from receiving a message until its response is sent | the received message (`dns_message_t`), transport, client address, UDP socket or TCP connection, response buffer |
| `dns_message_t` (`dns_message.h`)        | part of the query context            | raw bytes, parsed header fields, `query_info_t` (QTYPE, QCLASS, question length, OPT), verdict, length of zone records |
| `tcp_connection_t` (`proxy_server.h`)    | from `accept()` until the connection is closed | socket, client address, receive buffer for incomplete frames, time of last activity, `should_close` flag, number of queries waiting for the upstream |
| `doh_request_t` (`doh_forwarding.h`)     | while the query waits for the upstream | libcurl easy handle, pointer to the query context, link to the next pending request |
| `zone_parser_t` (`zones.h`)              | while one zone file is being loaded, reset for every file | file path and current line number, `$TTL` value, `$ORIGIN` in wire format, previous owner (for lines starting with whitespace), number of `SOA` records, flag which types of records were already processed |
| `zone_node_t` (`zones.h`)                | whole run                            | records of one owner name, pointer to `SOA` for the apex node, `has_cname` and `has_other_records` flags |
| `zone_rrecord_t` (`zones.h`)             | part of a `zone_node_t`              | one resource record: `TYPE`, `TTL`, `RDLENGTH`, `RDATA` already in wire format, link to the next record of the same owner |

The response buffer in `query_context_t` has 2 extra bytes at the beginning. They are reserved for the TCP length prefix, so the same buffer is used for UDP  and TCP.

### Life of one message

1. **Waiting:** The main loop `proxy_server_run()` builds an array of the proxy's sockets and open TCP connections and waits in `curl_multi_poll()` until one of them, or one of libcurl's sockets to the upstream, is ready.
2. **Receiving:** A UDP datagram is read by `udp_receive()`. A new TCP connection is accepted by `tcp_accept()`. Data on a TCP connection is read by `tcp_receive()`, and `tcp_process_message()` takes out every complete frame. Each message gets its own query context and is passed to `process_query()`.
3. **Deciding:** `process_query()` validates the message `dns_check_message()`, then tries the zones `zone_resolve()`, then the blocklist `message_is_blocked()`. If none of them answers, it starts a DoH request `forward_start()` and returns without waiting.
4. **Answering:** `deliver_dns_response()` builds the response if needed, sends it over UDP / TCP, writes the log line and frees the query context. For `local`, `blocked`, `invalid` and `dropped` messages it is called right away from `process_query()`. For forwarded queries it is called later from `forward_finish()`, after `doh_next_finished()` reports that the upstream answered or failed.
5. **Cleanup:** At the end of each iteration `tcp_sweep_connections()` closes TCP connections that are idle or marked to be closed.

Every message ends in `deliver_dns_response()` exactly once. This is how the program guarantees exactly one response and one log line per message.

---

## 7. Concurrency

The assignment requires that a slow upstream or client must not delay other messages. The proxy solves this with an **event loop in one thread**, using the libcurl multi interface.

### How the project got there

The project was first implemented in a simple way: the main loop waited with `poll()` on the proxy's sockets, and a forwarded query was sent with the blocking `curl_easy_perform()`. That worked, but while one query waited for the upstream, the whole loop was stuck and every other client had to wait. 

The forwarding module was later rewritten to the multi interface and `poll()` was replaced with `curl_multi_poll()`. The rest of the program (message processing, zones, blocklists, TCP) did not have to change, only the place where forwarded queries are started and finished did.

### libcurl multi interface

- An **easy handle** (`CURL *`) is one HTTP transfer with its own options and state.
- A **multi handle** (`CURLM *`) holds any number of easy handles and drives all of them at the same time. It also keeps a shared connection cache, so transfers can reuse open connections to the upstream.
- The application never waits inside libcurl. It waits in one place for all sockets, then lets libcurl do whatever work is ready.


| Function | What it does here |
|---|---|
| `curl_multi_init()` | creates the multi handle once at start-up  |
| `curl_easy_duphandle()` | creates a new easy handle for every forwarded query by copying a template handle that already has the URL and all other options set |
| `curl_multi_add_handle()` | adds new transfer to the multi handle |
| `curl_multi_poll()` | waits until one of the proxy's sockets or one of libcurl's own sockets to the upstream is ready, until a libcurl timer expires or until 1s passes |
| `curl_multi_perform()` | lets libcurl do all work that is ready (connect, TLS handshake, send the request, read the response) without blocking while response data is passed to `write_callback()` |
| `curl_multi_info_read()` | returns transfers that have finished, with their result code |
| `CURLOPT_PRIVATE` / `CURLINFO_PRIVATE` | a pointer to the `doh_request_t` stored inside the easy handle, so the finished easy handle can be mapped back to its query context |

### One loop iteration

1. `build_poll_array()` fills an array with the UDP sockets, the TCP listening sockets and all open TCP connections.
2. `curl_multi_poll()` waits on this array and on libcurl's sockets at the same time.
3. Ready proxy sockets are handled: new UDP datagrams, new TCP connections, data on TCP connections. Local, blocked and invalid queries are answered right away. Forwarded queries only create a new easy handle and return.
4. `doh_next_finished()` calls `curl_multi_perform()` and `curl_multi_info_read()`. For each finished transfer the HTTP status is checked, the response is validated, and the client is answered.
5. `tcp_sweep_connections()` closes TCP connections that should be closed.

### Consequences of the single-threaded design

- No locks are needed.
- Each forwarded query has its own easy handle, so responses are matched to queries by the HTTP exchange.
- Two clients using the same ID at the same time each get their own response.
- The multi handle does not limit the number of connections.

---

## 8. Used Libraries

| Library | Project URL | Version | License | Responsibility |
|---|---|---|---|---|
| libcurl | https://curl.se/libcurl/ | 8.21.0 | curl license (MIT/X derivative) | Whole DoH transport: resolving the upstream hostname with the system resolver, TCP connection, TLS handshake and certificate/hostname verification, HTTP/1.1 or HTTP/2, sending the `POST` request, receiving the response, timeouts, running many transfers at once (multi interface) |
| OpenSSL (used by libcurl, not called directly) | https://www.openssl.org/ | 3.6.3 | Apache License 2.0 | TLS backend of libcurl |

Everything else (DNS message parsing and building, zone file parsing, zone lookup, blocklists, hash table, query log, sockets, handling multiple TCP frames) is implemented in the project without libraries.

### libcurl settings used for every request:

| Option | Value | Meaning |
|---|---|---|
| `CURLOPT_URL` | value of `-u` | specifies upstream resolver |
| `CURLOPT_POST` | `1` | makes sure `POST` method is used |
| `CURLOPT_HTTPHEADER` | `Content-Type: application/dns-message`, `Accept: application/dns-message`, `Expect:` | required DoH headers, the empty `Expect:` disables waiting for `100 Continue` before the request body is sent |
| `CURLOPT_TIMEOUT` | value of `-w` | upstream timeout |
| `CURLOPT_FOLLOWLOCATION` | `0` | redirects must not be followed - `3xx` is the final response |
| `CURLOPT_CAINFO` | `$SSL_CERT_FILE` if set | certificate verification against the CA bundle of the devShell |
| `CURLOPT_SSL_VERIFYPEER`, `CURLOPT_SSL_VERIFYHOST` | `0` only with `--insecure` | disables certificate and hostname verification |
| `CURLOPT_WRITEFUNCTION` | `write_callback()` | The default callback would print the content of HTTP response to stdout. This one appends body data to the query context |
| `CURLOPT_POSTFIELDS`, `CURLOPT_POSTFIELDSIZE` | the query bytes and their length | body of the HTTP `POST` request |
| `CURLOPT_WRITEDATA` | the query context | where `write_callback()` stores the received response body |

---

## 9. DNS Message Parsing and Building

Parsing is performed directly on the received bytes `dns_message_t.bytes`. 16-bit fields are read and written in network byte order `dns_read_two_bytes()` / `dns_write_two_bytes()`. Names are kept in **wire format** - length byte + label, terminated by a zero byte.

### Validation

1. **Length** less than 12 B (the header) - `dropped`.
2. **QR bit** = `1` means a response - `dropped`.
3. The header fields needed for the response are stored: `ID`, `OPCODE`, `RD`, `CD`. `OPCODE != 0` - `invalid NOTIMP`.
4. `QDCOUNT != 1` - `invalid FORMERR`.
5. **Question** `parse_question()`:
   - a length byte `0` ends the name
   - a length byte `64..255` is an error
   - every label and the final `QTYPE`/`QCLASS` must fit into the message
   - the whole name must be at most 255 B
   - On success, `QTYPE`, `QCLASS` and the question length `qlength` are stored
6. **RR sections** `handle_rrs()` = `ANCOUNT + NSCOUNT + ARCOUNT` records are skipped one by one. Everything must fit into the message. For an `OPT` record it is checked that it is in the additional section, its owner is the root, and it is the only one.
7. `QCLASS != IN` - `invalid NOTIMP`.
8. `QTYPE` is `AXFR` / `IXFR` - `invalid REFUSED`.

### Building the proxy's own response (`dns_build_response()`)

The response is written into the response buffer of the query context:

| Offset | Content |
|---|---|
| 0-1 | client's ID |
| 2-3 | flags: `QR=1`, `OPCODE` copied, `AA=1` only for `local`, `TC=0`, `RD` copied, `RA=1`, `Z=0`, `AD=0`, `CD` copied, `RCODE` |
| 4-11 | `QDCOUNT` (1 if the question was parsed, else 0), `ANCOUNT`, `NSCOUNT` (set by the zone module), `ARCOUNT` (1 if `OPT`, else 0) |
| 12 ... | the question copied byte for byte from the query |
| ... | answer and authority records (only for `local`) |
| ... | bare `OPT`: root name `00`, `TYPE 41`, `CLASS 1232` (payload size), `TTL 0` (extended RCODE 0, version 0, flags 0), `RDLENGTH 0` |

For `local` answers the zone module writes the records **directly at their final position** (offset 12 + question length) before the header exists, and stores how many bytes it wrote `records_length`. `dns_build_response()` then writes the header and the question in front of them and the `OPT` behind them without rewriting them.

### Forwarded queries

- Before sending, the ID in the query bytes is set to `0`. The client's ID stays saved in the parsed header.
- The upstream body is validated `dns_check_upstream_response()`
- If it is valid, only the first two bytes are overwritten with the client's ID and the message is sent unchanged.
- If it is not valid (or the transfer failed), the proxy builds its own `SERVFAIL`.

### Truncation

- UDP truncation is not implemented

---

## 10. Blocklists

### Loading

Blocklists are read line by line with `getline()`. Each line is cut at the first `#`, converted to lowercase and split on `spaces, tabs, \r, \n`, so CRLF files work. If the first token contains `:`, it is considered an IPv6 address and is skipped. Every other token must be a valid domain name: 1..63 characters per label from letters, digits, `-` and `_`, at most 253 characters without the optional trailing dot, no empty labels. An invalid token ends the program with `<file>:<line>: Invalid domain name` and `EX_CONFIG (78)`.

Names made only of digits and dots and names specified by the assignment like `localhost`, `broadcasthost`, `ip6-localhost`... are valid but ignored.

### Storage

Entries are stored in hash table. The **key is the name in lowercase wire format**, the value is `NULL`

The hash table code comes from my ***IJC and IAL projects*** and was adapted so that the same module is used for blocklists and zones. It uses explicit linked list when multiple entries are mapped on the same node, there are 200 003 nodes total. The SDBM hash function was used.

I chose a hash table because the average lookup is O(1). I also considered a binary search tree, but a lookup there is O(log n) and the hash table is simpler for this use.

### Matching

`blocklist_match()` takes the queried name in wire format, converts it to lowercase and looks it up in the table. If it is not found, it skips the first label and tries again, until the root is reached.

---

## 11. Zones

### Loading and validation

Each zone file is read line by line as well. The state of the file being read (path, line number, $ORIGIN etc.) is stored in a `zone_parser_t` structure that is reset for every file.

The comment after `;` is removed, the line is converted to lowercase and split into tokens. A line starting with whitespace reuses the previous owner.

- `$ORIGIN <absolute name>` is allowed once, before the first record. `$TTL <seconds>` sets the default TTL. Any other directive is considered an error.
- A record is read in the order `[owner] [ttl] [IN] type rdata`. A token starting with a digit after the owner is the TTL. `IN` is optional. `@` means the origin. 
- Name without a trailing dot gets the origin appended.
- Without `$ORIGIN`, the first record must be the `SOA` with an absolute owner, which becomes the origin.
- The type is looked up in the IANA RR TYPE table `get_dns_type()`. Unregistered type is considered an error.
- The `rdata` of the mandatory types is validated and converted to wire format.

**Optional types:** no optional types are supported. A record of a registered but unsupported type is skipped with a warning `<file>:<line>: warning - unsupported record type <TYPE>` on `stderr`. Its owner still exists.

### Storage

All zones share **one hash table**. The key is the owner name in lowercase wire format abd the value is a `zone_node_t`:

```c
typedef struct {
    zone_rrecord_ptr records;    // linked list of RRs of this owner
    zone_rrecord_ptr soa_record; // set only for the apex node of a zone
    bool has_cname;
    bool has_other_records;
} zone_node_t;
```

Each `zone_rrecord_t` holds `TYPE`, `TTL`, `RDLENGTH` and the `rdata` already in wire format, so building an answer is just copying bytes. 

When a record is added, a node is also created for every **ancestor** of its owner, up to the apex (`add_parent_nodes()`). For the record `deep.x.y.home.lan.` the empty nodes `x.y.home.lan.` and `y.home.lan.` are created. Thanks to that, "the name exists" simply means "the node exists".

The apex node is marked by its `soa_record` pointer.

### Lookup (`zone_resolve()`)

1. **Find the zone** - `find_zone_apex()` looks up the queried name, then removes labels from the left, and returns the first node that has a `SOA`. Because it starts from the longest name, the **longest apex wins** among nested zones. If there is none, the name does not belong to any zone and processing continues.
2. **Find the name** - if no node exists for the name, the response is `NXDOMAIN` with the zone's `SOA` in the authority section.
3. **Positive answer** -  If the node has no `CNAME` or `QTYPE` is `CNAME`/`ANY`, all records of the queried type are written into the answer section. If there are none - NODATA: `NOERROR`, empty answer, `SOA` in the authority section.
4. **CNAME chain** - If the node owns a `CNAME` and `QTYPE` is neither `CNAME` nor `ANY`:
   - the `CNAME` record is written into the answer section
   - if the target is outside all loaded zones, the chain ends: `NOERROR`, no `SOA`
   - if the target was already visited, it is a loop: the chain ends, each `CNAME` is in the answer once, `NOERROR`, no `SOA`
   - otherwise steps 2-4 continue with the target name
   - The **last name reached** decides the `RCODE` and the zone whose `SOA` is added
   - at most 8 `CNAME` records are followed
   - If the name reached after 8 hops is still a `CNAME`, the chain ends with `NOERROR` and no `SOA`

**Negative responses** (`NXDOMAIN` and NODATA) carry the `SOA` of the zone that contains the last name reached, with TTL `min(SOA TTL, SOA MINIMUM)`. All other TTLs are returned unchanged.

Records are written without name compression. If a record would not fit into 65535 B it and the following ones are left out.

## 12. Design Decisions

**Two sockets per transport instead of a dual-stack socket.** Without `-a`, the proxy opens four sockets: UDP and TCP on `0.0.0.0`, and UDP and TCP on `::` with `IPV6_V6ONLY = 1`. With `-a` it opens two sockets of that family. A dual-stack socket would need different settings and IPv4 clients would arrive as IPv4-mapped addresses (`::ffff:127.0.0.1`), which the log would have to convert back to IPv4. With two sockets, one function `socket_open(family, type, address, port)` covers every case. TCP listening sockets have `SO_REUSEADDR`, so the proxy can be restarted immediately on the same port while old connections are in `TIME_WAIT`.

**UDP responses are sent from the receiving socket.** The query context stores the socket that received the datagram. The client expects the answer from the same address and port, and an IPv6 client cannot be answered through the IPv4 socket.

**Single-thread** besides avoiding locks, makes signal handling simple: the handler only sets a `volatile sig_atomic_t` flag, which the loop checks every iteration.

**Global variables** are used throughout the project. For instance `g_args`, `g_blocklist_table`, `g_zone_table` (defined in `main.c`) or module-level `static` variables like sockets and TCP connections in `proxy_server.c`. I decided to use them because its much esaier to perform memory cleanup and release resources from one place `cleanup_all()`. Functions still get the data they work with as parameters where it makes sense.

**Program termination and memory management:** `error_exit()` prints a formatted message to `stderr`, calls `cleanup_all()` (frees arguments and both hash tables, closes all sockets and TCP connections, removes pending libcurl transfers and deinitialises libcurl) and exits with the given code. Every fatal error in every module goes through this function, so no error path forgets to release resources. The design was inspired by a similar utility from the ***IJC course***.

**Wire format is useda as the key in both hash tables.** The queried name is already in wire format in the message, so at it only has to be converted to lowercase. Removing labels from the left is just moving an index by `1 + length`. Label-boundary matching for blocklists and the "longest apex wins" rule for zones are both implemented in the same simple loop.

**TCP connections are closed in one place only.** Other code only sets `should_close = true`. `tcp_sweep_connections()` closes connections that are marked or idle for 10 s, but never a connection that still has queries waiting for the upstream (`pending_queries > 0`). Otherwise a finished transfer could use a pointer to an already freed connection. If the client has already closed the connection, the late response is not sent, but it is still logged.

**TCP limits.** At most 64 connections are open at the same time (`MAX_TCP_CONNECTIONS`). A new connection above the limit is accepted and closed immediately, so it does not stay in the kernel queue. The listening sockets are non-blocking, so `accept()` never blocks if the connection disappeared between `poll` and `accept`. Every accepted connection has `SO_SNDTIMEO = 1`, so a client that stops reading cannot block the loop for longer than 1s per `send()`.

**Timestamps in UTC.** The assignment allows `Z` instead of a numeric offset. One `strftime("%Y-%m-%dT%H:%M:%SZ")` call is enough.

**Log written with `fprintf()` + `fflush()`.** The line is printed with one call and flushed right away, so it reaches the pipe immediately even when `stdout` is not a terminal.

**DNS query ID is set to 0 befor forwarding to upstream.** Matching is done by the HTTP transfer (the easy handle), not by the ID.

**CNAME limit of 8.** The assignment says the chain is followed "for up to 8 hops". I interpreted it as at most 8 `CNAME` records in the answer.

---

## 13. Chosen Public DoH Resolver

During development I tested against **Cloudflare**: `https://cloudflare-dns.com/dns-query`. The upstream is taken only from `-u`, so any RFC 8484 resolver works.

The assignment requires an upstream that supports RFC 8484 `POST` and has a publicly trusted certificate. I verified both with `kdig` which sends the query the same way the proxy does:

```bash
kdig @cloudflare-dns.com +https +tls-ca=$SSL_CERT_FILE +tls-hostname=cloudflare-dns.com example.com A
```

- `+https` sends the DNS query in the body of an HTTP `POST` with `Content-Type: application/dns-message`
- `+tls-ca=$SSL_CERT_FILE` and `+tls-hostname` make kdig verify the certificate chain against the CA bundle of the devShell and check the hostname.

Output:

```text
;; TLS session (TLS1.3)-(ECDHE-X25519)-(ECDSA-SECP256R1-SHA256)-(AES-256-GCM)
;; HTTP session (HTTP/2-POST)-(cloudflare-dns.com/dns-query)-(status: 200)
;; ->>HEADER<<- opcode: QUERY; status: NOERROR; id: 0
;; Flags: qr rd ra ad; QUERY: 1; ANSWER: 2; AUTHORITY: 0; ADDITIONAL: 1

;; EDNS PSEUDOSECTION:
;; Version: 0; flags: ; UDP size: 1232 B; ext-rcode: NOERROR
;; PADDING: 392 B

;; QUESTION SECTION:
;; example.com.                 IN      A

;; ANSWER SECTION:
example.com.            56      IN      A       104.20.23.154
example.com.            56      IN      A       172.66.147.243

;; Received 468 B
;; Time 2026-11-16 20:12:27 CET
;; From 104.16.248.249@443(HTTPS) in 43.4 ms
```

What the output shows:

- `;; TLS session (TLS1.3)...`: the TLS handshake succeeded with certificate and hostname verification enabled, so the certificate is publicly trusted.
- `;; HTTP session (HTTP/2-POST)-(cloudflare-dns.com/dns-query)-(status: 200)`: the query was sent with `POST` and the resolver answered with HTTP status `200`.
- `id: 0`: the query used DNS ID 0, as RFC 8484 recommends and as the proxy does.
- The response is a valid DNS message (`qr`, `NOERROR`) for the same question.

---

## 14. Packet Capture of One Query

The capture was taken on the testing machine (WSL2). The proxy listened on `127.0.0.1:5300` and used `https://cloudflare-dns.com/dns-query` (`104.16.248.249`) as the upstream. The capture was started before the proxy, so the forwarded query also shows the new connection to the upstream.

```bash
# terminal 1 - capture (started first)
sudo $(which tcpdump) -i any -nn -w capture.pcap 'udp port 5300 or host 104.16.248.249 or host 104.16.249.249'

# terminal 2 - proxy
./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -a 127.0.0.1

# terminal 3 - one client query, then Ctrl+C in terminal 1
dig @127.0.0.1 -p 5300 www.fit.vut.cz A

# print the capture
tcpdump -nn -tttt -r capture.pcap
```

Captured packets:

```text
2026-11-16 20:21:07.050359 lo    In  IP 127.0.0.1.53747 > 127.0.0.1.5300: UDP, length 55
2026-11-16 20:21:07.067582 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [S], seq 3196239599, win 64240, options [mss 1460,sackOK,TS val 3247421951 ecr 0,nop,wscale 7], length 0
2026-11-16 20:21:07.088642 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [S.], seq 1608087054, ack 3196239600, win 65535, options [mss 1400,sackOK,TS val 3523638201 ecr 3247421951,nop,wscale 13], length 0
2026-11-16 20:21:07.088749 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [.], ack 1, win 502, options [nop,nop,TS val 3247421973 ecr 3523638201], length 0
2026-11-16 20:21:07.096839 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [P.], seq 1:1568, ack 1, win 502, options [nop,nop,TS val 3247421981 ecr 3523638201], length 1567
2026-11-16 20:21:07.104745 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [.], ack 785, win 16, options [nop,nop,TS val 3523638230 ecr 3247421981], length 0
2026-11-16 20:21:07.104747 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [.], ack 1568, win 16, options [nop,nop,TS val 3523638230 ecr 3247421981], length 0
2026-11-16 20:21:07.105103 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [.], seq 1:1449, ack 1568, win 16, options [nop,nop,TS val 3523638232 ecr 3247421981], length 1448
2026-11-16 20:21:07.105133 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [.], ack 1449, win 525, options [nop,nop,TS val 3247421989 ecr 3523638232], length 0
2026-11-16 20:21:07.105247 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [P.], seq 1449:3720, ack 1568, win 16, options [nop,nop,TS val 3523638232 ecr 3247421981], length 2271
2026-11-16 20:21:07.105264 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [.], ack 3720, win 561, options [nop,nop,TS val 3247421989 ecr 3523638232], length 0
2026-11-16 20:21:07.115536 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [P.], seq 1568:1648, ack 3720, win 561, options [nop,nop,TS val 3247421999 ecr 3523638232], length 80
2026-11-16 20:21:07.115855 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [P.], seq 1648:1875, ack 3720, win 561, options [nop,nop,TS val 3247422000 ecr 3523638232], length 227
2026-11-16 20:21:07.115989 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [P.], seq 1875:1923, ack 3720, win 561, options [nop,nop,TS val 3247422000 ecr 3523638232], length 48
2026-11-16 20:21:07.121265 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [.], ack 1923, win 16, options [nop,nop,TS val 3523638250 ecr 3247421999], length 0
2026-11-16 20:21:07.121266 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [P.], seq 3720:4289, ack 1923, win 16, options [nop,nop,TS val 3523638250 ecr 3247421999], length 569
2026-11-16 20:21:07.121588 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [P.], seq 1923:1954, ack 4289, win 583, options [nop,nop,TS val 3247422005 ecr 3523638250], length 31
2026-11-16 20:21:07.124851 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [P.], seq 4289:4450, ack 1923, win 16, options [nop,nop,TS val 3523638254 ecr 3247421999], length 161
2026-11-16 20:21:07.125008 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [P.], seq 4450:4546, ack 1923, win 16, options [nop,nop,TS val 3523638254 ecr 3247421999], length 96
2026-11-16 20:21:07.125032 eth0  Out IP 192.168.94.109.38260 > 104.16.248.249.443: Flags [.], ack 4546, win 606, options [nop,nop,TS val 3247422009 ecr 3523638254], length 0
2026-11-16 20:21:07.125133 lo    In  IP 127.0.0.1.5300 > 127.0.0.1.53747: UDP, length 65
2026-11-16 20:21:07.182672 eth0  In  IP 104.16.248.249.443 > 192.168.94.109.38260: Flags [.], ack 1954, win 16, options [nop,nop,TS val 3523638297 ecr 3247422005], length 0
```

Query log line of the proxy for this query:

```text
2026-11-16T19:21:07Z 127.0.0.1:53747 www.fit.vut.cz. A forwarded NOERROR
```

What the capture shows, in order:

1. **Client query** (`20:21:07.050`, interface `lo`): `dig` sends one UDP datagram (55 B, the DNS query) from `127.0.0.1:53747` to the proxy on `127.0.0.1:5300`.
2. **TCP handshake** (`.067`-`.088`, interface `eth0`): this is the first forwarded query, so libcurl opens a new TCP connection to the upstream `104.16.248.249:443` (`[S]`, `[S.]`, `[.]`). Before that, libcurl resolved `cloudflare-dns.com` with the system resolver. That traffic is not in the capture because of the filter.
3. **TLS handshake** (`.096`-`.115`): the proxy sends the ClientHello (1567 B), the upstream answers with the ServerHello, its certificate chain and the rest of its handshake (1448 B + 2271 B), and the proxy finishes the handshake (80 B). From here on everything is encrypted, so `tcpdump` shows only segment lengths.
4. **HTTP request** (`.115`): the following encrypted segments from the proxy (227 B and 48 B) carry the HTTP request: the `POST` to `/dns-query` with `Content-Type: application/dns-message`, and the 55 B DNS query with ID 0 as the body.
5. **HTTP response** (`.121`-`.125`): the encrypted segments from the upstream (569 B, 161 B, 96 B) carry the HTTP response with status `200` and the DNS response as the body. The 31 B segment from the proxy is an HTTP-level control message, not data.
6. **Response to the client** (`.125`, interface `lo`): the proxy sends one UDP datagram (65 B) from `127.0.0.1:5300` back to `127.0.0.1:53747`. It is the upstream's DNS response with only the ID changed back to the client's ID. `dig` reports the same size (`MSG SIZE rcvd: 65`).

The whole exchange took about 75 ms, most of it spent on the TCP and TLS handshakes. After the response, the TCP/TLS connection stays open in libcurl's connection cache, so the next forwarded query skips steps 2 and 3.

---

## 15. Testing

### Environment

| Item | Value |
|---|---|
| OS | Ubuntu 24.04.4 LTS on WSL2, kernel `6.6.87.2-microsoft-standard-WSL2` |
| `dev-envs` commit | `d3ec76c08946c0f2c50725c091f062a2dbdc27d3` |
| devShell | `nix develop dev-envs#isa -c nix develop dev-envs#c` |
| Compiler | GCC 15.2.0 |
| libcurl / OpenSSL | 8.21.0 / 3.6.3 |
| Python (tests) | 3.13.15 |
| Topology | everything on one machine: the proxy, the test clients and a local fake DoH upstream communicate over loopback (`127.0.0.1`, `::1`) |

### Automated tests (`make test`)

`tests/run_tests.py` is a black-box test suite. It starts `isa-dnsproxy` as a separate process, sends DNS messages over raw UDP and TCP sockets, and checks the responses byte by byte, the query log on `stdout`, `stderr` and the exit codes. Forwarding is tested against a **local fake DoH upstream** (HTTP/1.1, optionally TLS with a self-signed certificate) that records every request and can be told to answer normally, slowly, with an error status, with a redirect, with an invalid body, etc. Thanks to that, the tests do not need the Internet and can check that blocked and local names never reach the upstream.

Only the Python 3 standard library is used and `openssl` is used to create the test certificate.

```bash
make test                                # all tests except the slow TCP idle test
python3 tests/run_tests.py --slow        # + 10 s TCP idle timeout test
python3 tests/run_tests.py -c zones,tcp  # selected categories
python3 tests/run_tests.py -v            # print proxy stdout/stderr of failed tests
python3 tests/run_tests.py --list        # list all tests with descriptions
```

Every `MUST` of the "Required functionality" section of the assignment is covered by at least one test:

| Category | What is tested (input - expected output) |
|---|---|
| `cli` | `-h`/`--help` (also together with invalid options) - usage on `stdout`, exit 0. Missing `-u`, repeated options, port/timeout out of range, non-http(s) URL, invalid `-a`, unknown option - exit 64 and a message on `stderr` |
| `startup` | `listening on` lines with and without `-a`. `-a 127.0.0.1` / `-a ::1` serve only that family. Port in use on each of the four sockets - exit 69. 200 000 blocklist entries - start-up under 5 s. `SIGINT`/`SIGTERM` - exit 0 within 2 s. Signal before `listening on` - non-zero exit. `stdout` contains only log lines |
| `validation` | steps 1-8: zero-length and 11-byte datagram, `QR=1` - dropped, no response. `OPCODE=2` - `NOTIMP`. `QDCOUNT` 0 and 2 - `FORMERR` with `QDCOUNT=0`. Labels 64..191, compression pointer, truncated question, 256-byte name - `FORMERR`. Two `OPT`, `OPT` in the wrong section or with a non-root owner, unskippable records - `FORMERR`. `QCLASS` `CH`/`ANY` - `NOTIMP`. `AXFR`/`IXFR` - `REFUSED`. Flags and `OPT` of the proxy's own responses |
| `log` | one line per message, escapes (`\.`, `\032`, `\"`), lowercase names, root `.`, type mnemonics and `TYPE<n>`, IPv4 and `[IPv6]` client format |
| `blocklist` | blocked name - `NXDOMAIN`, empty sections, no `AA`, nothing sent upstream. Any `QTYPE`. Subtree matching on label boundaries (`bads.example.com` not blocked). hosts(5) format, several names per line, IPv6 first token. Ignored header names and numeric names. CRLF files. Several `-b` files. Invalid entries and unreadable files - exit 78 with `<file>:<line>:`. Response within 200 ms |
| `forwarding` | response relayed unchanged except the ID. Request is `POST` with `Content-Type`/`Accept: application/dns-message`, ID 0, otherwise unchanged. Upstream `NXDOMAIN`/`SERVFAIL`/`OPT` relayed. Query without `OPT` relayed without one. Mixed-case question accepted. Two clients with the same ID. HTTP 500/404/403, redirect (not followed), invalid bodies, connection refused, unresolvable host, timeout `-w` - `SERVFAIL`. Slow but in-time upstream. Untrusted certificate - `SERVFAIL`, `--insecure` and `SSL_CERT_FILE` - success. Large responses with and without EDNS. IPv6 client |
| `concurrency` | upstream delayed 3 s: 10 forwarded + 1 blocked query - blocked answer under 200 ms, all forwarded under 5 s. Two slow queries run in parallel |
| `zones` | `A`, `AAAA` (case-insensitive), `SOA`/`NS`/`MX` at the apex, `ANY`. NODATA and `NXDOMAIN` with `SOA` and TTL `min(TTL, MINIMUM)`. Empty non-terminals. CNAME chain, `QTYPE` `CNAME`/`ANY`, CNAME to a missing name, to a name outside all zones, CNAME loop. Nested zones (longest apex wins). Unsupported type `TXT` skipped with a warning. `xhome.lan` not in `home.lan`. Zone wins over blocklist. `AXFR` of a zone name. Truncation. 15 kinds of zone file errors and duplicate apex - exit 78 with `<file>:<line>:`. Response within 200 ms |
| `tcp` | blocked query over TCP/IPv4 and TCP/IPv6. Several queries on one connection. Message (and length prefix) split across segments. Two queries in one segment. Client closes the connection while its query waits for the upstream. Idle TCP connection does not stall UDP. Large forwarded and zone responses over TCP are not truncated. Connection closed after a dropped message. Client closing mid-message - no log line. Idle connection closed after 10 s (slow test) |
| `shutdown` | `SIGTERM` with a query in flight - `SERVFAIL` sent and logged, exit 0 within 2 s. Clients disconnecting before the answer do not crash the proxy |
| `zz-log-format` | every `stdout` line printed during the whole run matches the regular expression from the assignment |

#### Results

```
category         pass   fail   skip
cli                10      0      0
startup            12      0      0
validation         20      0      0
log                 6      0      0
blocklist          10      0      0
forwarding         19      1      0
concurrency         2      0      0
zones              22      1      0
tcp                11      0      0
shutdown            2      0      0
zz-log-format       1      0      0

TOTAL: 115 passed, 2 failed
```

The two failing tests are `forwarding/big_response_truncated` and `zones/zone_truncation`. Both expect `TC = 1` for UDP responses over the size limit, which is not implemented. All other tests pass.

### Comparison with existing tools

- **Pi-hole.** The proxy behaves like Pi-hole for local names and forwarding, with the two differences required by the assignment: blocked names get `NXDOMAIN` (Pi-hole's default is NULL blocking with `0.0.0.0`/`::`), and an entry blocks its whole subtree (Pi-hole hosts lists match exact names only), consistent with RFC 8020.

---

## 16. Known Limitations

- **UDP truncation is not implemented:** UDP responses larger than 512 B (without `OPT`) or larger than the client's advertised size (with `OPT`) are sent whole instead of being replaced by a header with `TC = 1`.
- **No cap of outstanding upstream requests:** The optional cap is not implemented, so nothing is printed at start-up.
- **Max 64 TCP connections at once:** Further connections are accepted and closed immediately.
- **Slow TCP readers:** A client that stops reading responses can block `send()` for up to `1s`.
- **Signal during loading:** A `SIGINT`/`SIGTERM` received while the zone files and blocklists are loading is noticed only after loading finishes. The program then exits with a non-zero code as required, just not immediately.
- **No name compression:** Theres no name compression, even when present in the original query, in responses built from zones.
- **Fixed-size hash tables:** I decided to set the hash table nodes to fixed 200 003 buckets. Much larger blocklists still work correctly, only lookups get slower since the explicit linked list has to be traversed.

---

## 17. Use of AI

I used AI during the whole project. All ways are listed below. Code generated by AI and used without significant changes is also marked with a comment in the source:

**ChatGPT**
- Research of the zone file and blocklist formats.

**GitHub Copilot**
- Checking dependencies between modules (included headers), so I could update the `Makefile`.

**Claude**
- **Explanations and design:** Discussing what the project should do, how DNS, DoH, EDNS, TCP frames and the libcurl multi interface work, and why things are actually done like that. I need to understand every concept before writing code. Information found on websites is often too complex for me to comprehand.
- **Structure:** Splitting the project into modules and designing the data structures that I then implemented. When suggested I split the code into multiple smaller static helper functions to make code more readable.
- **Code review and debugging:** Reviewing my functions, finding bugs and pointing them.
- **Generated code that I adapted:**
  - `doh_forwarding.c` - `easy handle template` and `write_callback()`
  - `zones.c` - I let AI split the module into functions with brief comments of what should each one do. Then I implemented those myself. This was done after I undrestood the format of zone files but didn't have enough time to think of the whole solution myself.
  - `proxy_server.c` - At first the proxy server was using plain poll(). When refactoring the main loop with `curl_multi_poll()` there were many bugs which AI helped me to pinpoint and suggested how to fix them.
- **Generated code used without significant changes:**
  - the IANA RR TYPE table in `dns_message.c`
  - `elapsed_ms()` in `proxy_server.c`
  - `signals_init()` and `stop_handler()` in `main.c`
  - setting the TCP listening socket to non-blocking with `fcntl()` in `socket_open()`
  - `-D_POSIX_C_SOURCE=200809L` in  `Makefile`
- **Tests:** `tests/run_tests.py` with its `tests/README.md` were generated by Claude.
- **Documentation:** This README was formatted and its grammar corrected by Claude. Also sections like the kdig part, was generated based on my terminal output.

---

## 18. References

Code reuse:

- Hash table (`hash_table.c/.h`) and the `error_exit()` design were taken from my own projects for the IJC and IAL courses at FIT VUT and adapted for this project.

Standards:

- MOCKAPETRIS, Paul. *RFC 1034: Domain Names - Concepts and Facilities* [online]. IETF, 1987 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc1034
- MOCKAPETRIS, Paul. *RFC 1035: Domain Names - Implementation and Specification* [online]. IETF, 1987 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc1035
- ELZ, Robert and BUSH, Randy. *RFC 2181: Clarifications to the DNS Specification* [online]. IETF, 1997 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc2181
- ANDREWS, Mark. *RFC 2308: Negative Caching of DNS Queries (DNS NCACHE)* [online]. IETF, 1998 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc2308
- THOMSON, Susan et al. *RFC 3596: DNS Extensions to Support IP Version 6* [online]. IETF, 2003 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc3596
- GUSTAFSSON, Andreas. *RFC 3597: Handling of Unknown DNS Resource Record (RR) Types* [online]. IETF, 2003 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc3597
- EASTLAKE, Donald. *RFC 4343: DNS Case Insensitivity Clarification* [online]. IETF, 2006 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc4343
- KAWAMURA, Seiichi and KAWASHIMA, Masanobu. *RFC 5952: A Recommendation for IPv6 Address Text Representation* [online]. IETF, 2010 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc5952
- DAMAS, Joao, GRAFF, Michael and VIXIE, Paul. *RFC 6891: Extension Mechanisms for DNS (EDNS(0))* [online]. IETF, 2013 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc6891
- DICKINSON, John et al. *RFC 7766: DNS Transport over TCP - Implementation Requirements* [online]. IETF, 2016 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc7766
- BORTZMEYER, Stéphane and HUQUE, Shumon. *RFC 8020: NXDOMAIN: There Really Is Nothing Underneath* [online]. IETF, 2016 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc8020
- HOFFMAN, Paul and McMANUS, Patrick. *RFC 8484: DNS Queries over HTTPS (DoH)* [online]. IETF, 2018 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc8484
- BELLIS, Ray and HOFFMAN, Paul. *RFC 9619: In the DNS, QDCOUNT Is (Usually) One* [online]. IETF, 2024 [cit. 2026-11-16]. Available at: https://www.rfc-editor.org/rfc/rfc9619
- IANA. *Domain Name System (DNS) Parameters* [online]. IANA [cit. 2026-11-16]. Available at: https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml

libcurl:

- STENBERG, Daniel et al. *libcurl-multi - how to use the multi interface* [online]. curl project [cit. 2026-11-16]. Available at: https://curl.se/libcurl/c/libcurl-multi.html
- STENBERG, Daniel et al. *libcurl - client-side URL transfers* [online]. curl project [cit. 2026-11-16]. Available at: https://curl.se/libcurl/c/libcurl.html
- STENBERG, Daniel et al. *CURLOPT_WRITEFUNCTION* [online]. curl project [cit. 2026-11-16]. Available at: https://curl.se/libcurl/c/CURLOPT_WRITEFUNCTION.html
- STENBERG, Daniel et al. *curl_multi_info_read* [online]. curl project [cit. 2026-11-16]. Available at: https://curl.se/libcurl/c/curl_multi_info_read.html

POSIX and Linux system interfaces:

- THE OPEN GROUP. *inet_pton* [online]. The Single UNIX Specification [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/009619199/inet_pton.htm
- THE OPEN GROUP. *inet_ntop* [online]. The Open Group Base Specifications Issue 6 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/009604499/functions/inet_ntop.html
- THE OPEN GROUP. *netinet/in.h - Internet address family* [online]. The Open Group Base Specifications Issue 7 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/netinet_in.h.html
- THE OPEN GROUP. *sys/socket.h - Internet Protocol family* [online]. The Single UNIX Specification, Version 2 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/7908799/xns/syssocket.h.html
- THE OPEN GROUP. *bind* [online]. The Open Group Base Specifications Issue 6 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/009696599/functions/bind.html
- THE OPEN GROUP. *sendto* [online]. The Open Group Base Specifications Issue 6 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/009604499/functions/sendto.html
- THE OPEN GROUP. *sigaction* [online]. The Open Group Base Specifications Issue 6 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/007904875/functions/sigaction.html
- THE OPEN GROUP. *unistd.h - standard symbolic constants and types* [online]. The Single UNIX Specification, Version 2 [cit. 2026-11-16]. Available at: https://pubs.opengroup.org/onlinepubs/7908799/xsh/unistd.h.html
- KERRISK, Michael. *poll(2) - Linux manual page* [online]. man7.org [cit. 2026-11-16]. Available at: https://man7.org/linux/man-pages/man2/poll.2.html
- KERRISK, Michael. *epoll(7) - Linux manual page* [online]. man7.org [cit. 2026-11-16]. Available at: https://man7.org/linux/man-pages/man7/epoll.7.html
- KERRISK, Michael. *getline(3) - Linux manual page* [online]. man7.org [cit. 2026-11-16]. Available at: https://man7.org/linux/man-pages/man3/getline.3.html
- *poll(2) - Linux man page* [online]. die.net [cit. 2026-11-16]. Available at: https://linux.die.net/man/2/poll
- HALL, Brian "Beej". *struct sockaddr_in, struct in_addr* [online]. Beej's Guide to Network Programming [cit. 2026-11-16]. Available at: https://www.gta.ufrj.br/ensino/eel878/sockets/sockaddr_inman.html
- *sockaddr_storage* [online]. SourceVu, Sysprogs [cit. 2026-11-16]. Available at: https://sourcevu.sysprogs.com/stm32/Libraries/LwIP/symbols/sockaddr_storage
- *How to use poll system call in C* [online]. LinuxHint [cit. 2026-11-16]. Available at: https://linuxhint.com/use-poll-system-call-c/
- *Why does nfds_t type exist in C poll?* [online]. Stack Overflow, 2022 [cit. 2026-11-16]. Available at: https://stackoverflow.com/questions/71959270/why-does-nfdt-t-type-exist-in-c-poll

C standard library:

- *strncmp* [online]. cplusplus.com [cit. 2026-11-16]. Available at: https://cplusplus.com/reference/cstring/strncmp/
- *fflush* [online]. cplusplus.com [cit. 2026-11-16]. Available at: https://cplusplus.com/reference/cstdio/fflush/
- *gmtime* [online]. cplusplus.com [cit. 2026-11-16]. Available at: https://cplusplus.com/reference/ctime/gmtime/

Other:

- YIGIT, Ozan. *Hash Functions* [online]. York University [cit. 2026-11-16]. Available at: http://www.cse.yorku.ca/~oz/hash.html
- *DNS Message Format* [online]. GeeksforGeeks [cit. 2026-11-16]. Available at: https://www.geeksforgeeks.org/computer-networks/dns-message-format/
- *HTTP messages* [online]. MDN Web Docs, Mozilla [cit. 2026-11-16]. Available at: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Messages
- *ASCII Code - The extended ASCII table* [online]. ascii-code.com [cit. 2026-11-16]. Available at: https://www.ascii-code.com/
- *Prime Number Calculator* [online]. CalculatorSoup [cit. 2026-11-16]. Available at: https://www.calculatorsoup.com/calculators/math/prime-number-calculator.php
- PI-HOLE. *Blocking mode* [online]. Pi-hole documentation [cit. 2026-11-16]. Available at: https://docs.pi-hole.net/ftldns/blockingmode/