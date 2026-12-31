# trans-F

A lightweight, direct IP-and-port command-line file-sharing tool written in C using raw POSIX TCP sockets. Built from scratch to explore network programming, binary wire protocols, and reliable stream I/O without external networking libraries.

> **Security Notice (v1.0):** This initial version transmits the handshake header, filename, and file contents in **cleartext** over TCP. Do not use it to transfer sensitive data over untrusted networks. End-to-End Encryption (E2EE) using `libsodium` is currently in development for v2.0.

---

## Features

* **Direct Peer-to-Peer Transfer:** No intermediate server or cloud storage required—connect directly via IPv4 address and port.
* **Custom Binary Wire Protocol:** Packed fixed-size header with a magic number (`TRNS`), 64-bit file size (supports files > 4 GB), and network byte-order normalization (Big-Endian).
* **Reliable Socket I/O:** Custom `send_all()` and `recv_all()` loops handle partial TCP transfers, `EINTR` signal retries, and `SIGPIPE` suppression.
* **Memory-Efficient Streaming:** Transfers files in fixed 64 KB chunks (`fread`/`fwrite`) so large files never exhaust RAM.
* **Path-Traversal Protection:** Receiver strips directory components and rejects unsafe filenames (`.`, `..`, empty names) before writing to disk.

---

## Wire Protocol (v1.0)

Before streaming file bytes, the sender transmits a packed 14-byte `FileHeader` in Big-Endian byte order, followed immediately by the variable-length filename:

| Field | Type | Size | Description |
| :--- | :--- | :--- | :--- |
| `magic` | `uint32_t` | 4 bytes | Protocol identifier (`0x54524E53` / `"TRNS"`) |
| `file_size` | `uint64_t` | 8 bytes | Total size of the file in bytes |
| `name_len` | `uint16_t` | 2 bytes | Length of the filename that follows |
| `filename` | `char[]` | `name_len` bytes | Base filename (stripped of directory path) |
| `payload` | `bytes` | `file_size` bytes | Raw file data streamed in 64 KB chunks |

---

## Compilation & Installation

### Build from source

```bash
gcc -Wall -Wextra -o trans-F trans-F.c
```

### Optional: Run from anywhere (Ubuntu/Linux)

Install the binary into `/usr/local/bin` so you can run `trans-F` without `./`:

```bash
sudo cp trans-F /usr/local/bin/
sudo chmod +x /usr/local/bin/trans-F
```

---

## Usage

### Receive Mode (`-r`)

Start the receiver on a port between `1024` and `65535`. Optionally specify a directory where the incoming file should be saved (defaults to the current directory `.`).

```bash
trans-F -r <port> [save_directory]
```

Example:

```bash
trans-F -r 8080 ./downloads
```

### Send Mode (`-s`)

Send a regular file to a listening receiver by providing the port, target IPv4 address, and local file path.

```bash
trans-F -s <port> <target_ip> <local_file_path>
```

Example:

```bash
trans-F -s 8080 127.0.0.1 /path/to/file.txt
```

### Verify Integrity

After transferring a file, you can verify zero corruption or truncation using `sha256sum`:

```bash
sha256sum original_file received_file
```

---

## Roadmap (v2.0 — End-to-End Encryption)

The next major update will replace the cleartext stream with authenticated encryption using **libsodium**:

* **Minimal Cleartext Handshake:** Only send `magic`, a random per-transfer Argon2id salt, and the `secretstream` header in cleartext.
* **Key Derivation:** Derive a 256-bit symmetric key from a shared passphrase using `crypto_pwhash` (Argon2id).
* **Encrypted Metadata & Payload:** Move both the filename and file size *inside* the `crypto_secretstream_xchacha20poly1305` stream so network sniffers cannot see what file is being sent.
* **Tamper & Truncation Detection:** Authenticate every 64 KB chunk and enforce `TAG_FINAL` on the last chunk.

---

## Author

Built by a Year 3 Networking & Security student as a hands-on systems and network security project.