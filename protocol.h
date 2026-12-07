/*
 * protocol.h - constants shared by all modules: ports, limits,
 * the discovery packet format and the TCP message frame.
 */
#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

/* ---------- discovery (UDP broadcast) ---------- */
#define DISCOVERY_PORT        50000      /* every program listens here     */
#define DISCOVERY_MAGIC       "P2PCHAT1" /* first word of every packet     */
#define ANNOUNCE_INTERVAL_SEC 2          /* how often we shout "I'm here"  */
#define PEER_TIMEOUT_SEC      7          /* forget peers silent this long  */

/* Discovery packet is plain text:  "P2PCHAT1 <id> <tcp_port> <name>"   */

/* ---------- limits ---------- */
#define NAME_MAX_LEN 32
#define MAX_PEERS    16   /* discovered programs we remember   */
#define MAX_CONNS    16   /* open TCP chat connections         */
#define MAX_PAYLOAD  4096 /* biggest message text in one frame */

/* ---------- TCP message frame ----------
 *
 *  offset  size  field
 *  ------  ----  -----------------------------------------------
 *    0      1    type      (FRAME_HELLO or FRAME_TEXT)
 *    1      4    length    payload length, network byte order
 *    5     12    nonce     random, used by ChaCha20 for this frame
 *   17      N    payload   ChaCha20-encrypted bytes (N = length)
 */
#define FRAME_TYPE_OFF   0
#define FRAME_LEN_OFF    1
#define FRAME_NONCE_OFF  5
#define FRAME_DATA_OFF   17
#define FRAME_HEADER_LEN 17
#define NONCE_LEN        12

enum frame_type {
    FRAME_HELLO      = 1, /* payload: "<id> <name>"  first frame on every connection */
    FRAME_TEXT       = 2, /* payload: chat message text                           */
    FRAME_FILE_START = 3, /* payload: "<size> <file name>"  a file follows        */
    FRAME_FILE_DATA  = 4  /* payload: next piece of the file (up to MAX_PAYLOAD)  */
};

/* File transfer: one FILE_START, then FILE_DATA frames until <size> bytes
 * have arrived. The receiver saves the file to received-<its name>/.      */
#define FILE_NAME_MAX 200

#endif
