# HTTP/2 Web Fuzzer

A fast, dependency-free HTTP/2 directory fuzzer written in pure Python, using only its standard library.

## Overview

Most fuzzers open a new connection for every request or fall back to HTTP/1.1, which limits throughput and wastes bandwidth. This tool keeps a single HTTP/2 connection alive and multiplexes requests across it, roughly reaching an astonishing **1,000-2,000 requests per second** in testing.

## How It Works

- **Stream ID rotation:** each request uses a new HTTP/2 stream ID, so the initial TCP connection stays open. Up to 32,767 requests (`2^16 / 2 - 1`) can be sent before the connection must be restarted.
- **Stream resets:** when the server sends a `RST_STREAM` frame, the tool rotates to a fresh stream ID and continues.
- **Connection resets:** when the server sends a `GOAWAY` frame, or the stream ID limit is reached, the TCP connection is re-established automatically.
- **Concurrency:** requests run across multiple threads (64 by default), which keeps throughput high while the connection is reused.

## Features

- Pure Python, no third-party dependencies
- Persistent, multiplexed HTTP/2 connections
- Automatic recovery from stream and connection resets
- Multithreaded (configurable thread count)
- Response filtering by status code or content length

## Usage

```
usage: http2fuzz.py [-h] [-v] [-t THREADS] [-i]
                    [-s STATUS_EQUALS | -sn STATUS_NOT_EQUALS | -cn CONTENT_LENGTH_NOT_EQUALS]
                    url wordlist
```

### Arguments

| Argument | Description |
|---|---|
| `url` | URL to fuzz (e.g., `http://localhost`) |
| `wordlist` | Path to the directory wordlist |

### Options

| Option | Description |
|---|---|
| `-h`, `--help` | Show the help message and exit |
| `-v` | Enable debugging output |
| `-t`, `--threads` | Number of threads to run (default: 64) |
| `-s` | Show only responses where the status code equals the given value(s), e.g. `-s 200,201` |
| `-sn` | Hide responses where the status code equals the given value(s), e.g. `-sn 404` |
| `-cn` | Hide responses where the content length equals the given value, e.g. `-cn 0` |

The `-s`, `-sn`, and `-cn` filters are mutually exclusive.

### Examples

```bash
# Fuzz a local server, hiding 404 responses
python3 http2fuzz.py -sn 404 http://localhost wordlist.txt

# Show only 200 and 201 responses using 128 threads
python3 http2fuzz.py -t 128 -s 200,201 http://localhost wordlist.txt
```

## Requirements

- Python 3.x (standard library only)

## Disclaimer

This tool is intended for educational use and for testing systems you own or have explicit permission to test.
