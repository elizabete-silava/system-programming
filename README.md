# P2P chat in C (Linux)

Two or more copies of the program find each other on the local network with
**UDP broadcast** (no server) and then talk **directly over TCP**. Every
message is **encrypted with ChaCha20**. Three or more users can be in one
**group chat** (each program has its own TCP connection to every other one),
and users can **send files** (`/send <file>`).

## Build and run

```bash
git clone https://github.com/<your-user>/p2pchat.git
cd p2pchat
make
./p2pchat Alice          # terminal 1
./p2pchat Bob            # terminal 2
```

In Alice's terminal, after the line `[discovery] found Bob ...` appears:

```
/list
/connect 1
hello Bob!
```

| Command          | What it does                                        |
|------------------|-----------------------------------------------------|
| `/list`          | users found by discovery                            |
| `/connect <n>`   | open a TCP connection to user `n` (or by name)      |
| `/all`           | connect to every user found (group chat)            |
| `/who`           | who is in your chat room                            |
| `/send <file>`   | send a file to everybody in your chat room          |
| `/quit`          | exit (Ctrl+D also works)                            |
| any other text   | sent to everybody you are connected to              |

Options: `-k <passphrase>` – encryption key (all users must use the same one,
default `rbs-p2p-chat`); `-b <ip>` – broadcast address (default
`255.255.255.255`).

## Files (modules)

| File          | Job                                                                 |
|---------------|---------------------------------------------------------------------|
| `protocol.h`  | ports, limits, the frame layout, frame types                        |
| `discovery.c` | UDP socket on port 50000, broadcast announcements, table of peers   |
| `net.c`       | TCP listen / connect, building and parsing frames, encryption call  |
| `crypto.c`    | ChaCha20 stream cipher (written from scratch), key from passphrase  |
| `main.c`      | `poll()` event loop, keyboard commands, connection table            |
| `Makefile`    | builds `p2pchat` with `gcc`                                         |

## Discovery

Each program binds a UDP socket to port **50000** with `SO_REUSEADDR` (so
two programs on the same machine can share the port) and `SO_BROADCAST`.
Every 2 seconds it sends to `255.255.255.255:50000` the text

```
P2PCHAT1 <random id> <tcp port> <name>
```

Every program receives these packets, ignores its own (same id), and stores
name, sender IP (from `recvfrom`) and TCP port in a table. A peer not heard
for 7 seconds is removed. No server is involved.

## Message frame (TCP)

```
offset size  field
0      1     type     1 = HELLO ("<id> <name>"), 2 = TEXT (message),
                      3 = FILE_START ("<size> <file name>"), 4 = FILE_DATA
1      4     length   payload length, network byte order (htonl)
5      12    nonce    random bytes, new for every frame
17     N     payload  ChaCha20(key, nonce) XOR plaintext
```

TCP is a byte stream, so a `recv()` can return half a frame or two frames.
`conn_next_frame()` keeps bytes in a per-connection buffer and only takes a
frame out when `17 + length` bytes are there.

## Architecture: one process, one thread, `poll()`

`main()` loops forever. Each iteration it:

1. every 2 s broadcasts the announcement and expires old peers;
2. calls `poll()` on: all TCP chat sockets, the UDP socket, the TCP
   listening socket and stdin (timeout 500 ms);
3. handles whichever are ready: incoming frames, discovery packets,
   `accept()` of a new connection, a typed line.

Nothing blocks for long, so no threads are needed.

## How one message travels from terminal A to terminal B

1. Alice types `hi` + Enter. `poll()` reports stdin readable,
   `handle_stdin()` reads the line, `handle_line()` sees it is not a command.
2. `send_text_to_all()` calls `send_frame()` for every greeted connection.
3. `send_frame()` writes type=2, length=2, a random 12-byte nonce, copies
   `hi`, encrypts it with `chacha20_xor()` and `send()`s 19 bytes.
4. The kernel sends it over the TCP connection straight to Bob's program.
5. Bob's `poll()` reports that socket readable, `handle_conn()` ->
   `conn_fill()` reads the bytes, `conn_next_frame()` cuts out the frame and
   decrypts it with the same key and the nonce from the header.
6. Type is TEXT, so it prints `[Alice] hi`.

## Connection setup and group chat

* `/connect` -> `tcp_connect()` to the IP and port learned from discovery.
  The other side's listening socket `accept()`s it. Both sides immediately
  send a HELLO frame with their id and name.
* With `/all` every program connects to every other one, so with 3 users
  there are 3 TCP connections (A–B, A–C, B–C). A message is sent on every
  connection, so everybody sees it: one common chat room.
* If two users connect to each other at the same moment, there are two
  connections between them. On HELLO both sides keep the connection that was
  opened by the program with the **smaller id**, and close the other one, so
  both make the same choice.

## Sending files

`/send photo.jpg` (in `cmd_send()`):

1. `stat()` gets the file size; a `FILE_START` frame with `"<size> photo.jpg"`
   goes to every connected user.
2. The file is read with `fread()` in pieces of 4096 bytes; each piece is a
   `FILE_DATA` frame (encrypted like every frame).

The receiver (`handle_file_start()` / `handle_file_data()`) creates the
folder `received-<its own name>/`, opens the file and writes every
`FILE_DATA` payload into it until `<size>` bytes have arrived, then prints
`received file ...`. File names with `/` or `..` are rejected so a peer
cannot write outside that folder. The files are byte-for-byte identical:
`sha256sum photo.jpg received-Bob/photo.jpg` prints the same hash.

## Encryption

ChaCha20 (RFC 8439): key 32 bytes (from the passphrase), nonce 12 bytes
(random per frame, sent in clear in the header), counter starts at 1.
Encrypt and decrypt are the same XOR operation. Proof:
`sudo tcpdump -i any -A tcp port <port>` shows only unreadable bytes.
Limitations: shared passphrase, no authentication tag (a real product would
use ChaCha20-Poly1305 and a key exchange).

## Troubleshooting

* Nobody found: both machines must be in the same network/subnet; check the
  firewall (`sudo ufw status`). Without any network connection try
  `-b 127.255.255.255` (one machine only).
* `handshake failed`: the users started with different `-k` keys.
