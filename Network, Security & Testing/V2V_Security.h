/**
 * V2V_Security.h - application-layer security for the ESP-NOW V2V link.
 *
 * Every Basic Safety Message that leaves the vehicle is sealed into a packet
 * with this format (all multi-byte fields little-endian):
 *
 *   offset  size  field
 *   0       1     version
 *   1       1     payload_len        (ciphertext length, 0..V2V_MAX_PAYLOAD)
 *   2       2     sender_id          (vehicle id: VEH1..VEH3 in the prototype)
 *   4       4     boot_id            (random per boot, keeps nonces unique)
 *   8       4     sequence           (per-sender counter, never reused)
 *   12      4     timestamp_ms       (sender uptime in ms)
 *   16      1     hop_count          relays used so far (0 = direct)
 *   17      1     priority           0 = critical (10 Hz), 1 = telemetry (1 Hz)
 *   18      n     ciphertext         AES-128-CTR
 *   18+n    16    tag                HMAC-SHA256(header || ciphertext), truncated
 *
 * The header is authenticated because the HMAC input starts at offset 0, so a
 * forged or edited sender_id / sequence / timestamp / hop_count fails
 * verification.
 *
 * Relaying: a receiver that accepts a packet for the first time re-broadcasts
 * it with hop_count+1 until V2V_MAX_HOPS is reached, which extends the range
 * past the direct radio reach. Duplicates are suppressed by the same per-sender
 * sequence window that blocks replays, so a packet is forwarded at most once
 * per node. A relay re-seals the same plaintext under the same nonce, which
 * yields the same ciphertext: nothing new leaks, and the receiver still sees a
 * single authenticated packet per origin sequence.
 *
 * Nonce layout for AES-128-CTR (12-byte nonce + 4-byte block counter):
 *   sender_id (4 LE) || boot_id (4 LE) || sequence (4 LE) || block counter
 * A nonce therefore never repeats for a given key unless a sender reuses a
 * sequence number inside one boot, which the sender side never does.
 *
 * Replay protection is per sender: a 64-packet sliding window on the sequence
 * number rejects duplicates and packets that are too old, and the authenticated
 * timestamp must not fall more than V2V_MAX_SKEW_MS behind the newest timestamp
 * already accepted from that sender. Freshness is measured against the sender's
 * own clock on purpose: the two vehicles have independent uptimes, so comparing
 * the packet timestamp with the local millis() would be meaningless without a
 * shared time base (SNTP), which this build does not have.
 *
 * Rate limiting is a per-sender token bucket, so one noisy or spoofed sender
 * cannot starve the others.
 *
 * This file is plain C++ with no Arduino or mbedtls dependency, so the exact
 * code that runs on the ESP32 also builds and runs on a host for testing
 * (see tests/test_v2v_security.cpp).
 */
#ifndef V2V_SECURITY_H
#define V2V_SECURITY_H

#include <stddef.h>
#include <stdint.h>

#define V2V_VERSION        1
#define V2V_KEY_LEN        16
#define V2V_TAG_LEN        16
#define V2V_NONCE_LEN      12
#define V2V_HEADER_LEN     18
#define V2V_MAX_HOPS       3
#define V2V_MAX_PAYLOAD    64
#define V2V_MAX_PACKET     (V2V_HEADER_LEN + V2V_MAX_PAYLOAD + V2V_TAG_LEN)

#define V2V_MAX_SENDERS    8
#define V2V_REPLAY_WINDOW  64
#define V2V_MAX_SKEW_MS    2000
#define V2V_RATE_BURST     12
#define V2V_RATE_PER_SEC   10

typedef enum {
  V2V_OK = 0,
  V2V_ERR_FORMAT,   /* wrong version, length or payload_len */
  V2V_ERR_AUTH,     /* HMAC mismatch: tampered or wrong key */
  V2V_ERR_REPLAY,   /* duplicate or too-old sequence number */
  V2V_ERR_STALE,    /* timestamp far behind the sender's newest */
  V2V_ERR_RATE,     /* sender over its packet budget */
  V2V_ERR_SENDER    /* sender table full */
} V2V_Result;

typedef struct {
  uint32_t accepted;
  uint32_t rejected_auth;
  uint32_t rejected_replay;
  uint32_t rejected_stale;
  uint32_t rejected_rate;
  uint32_t rejected_format;
  uint32_t rejected_sender;
  uint32_t sequence_gaps;   /* gaps detected in a sender's sequence */
  uint32_t lost_packets;    /* sum of the missed sequence numbers */
} V2V_Stats;

typedef struct {
  uint16_t sender_id;
  uint32_t boot_id;
  uint32_t sequence;
  uint32_t timestamp_ms;
  uint8_t  hop_count;
  uint8_t  priority;
  uint8_t  payload_len;
  uint8_t  payload[V2V_MAX_PAYLOAD];
} V2V_Opened;

/* --- crypto primitives (exposed so the tests can check known vectors) --- */
void v2v_aes128_encrypt_block(const uint8_t key[V2V_KEY_LEN],
                              const uint8_t in[16], uint8_t out[16]);
void v2v_aes128_ctr_xcrypt(const uint8_t key[V2V_KEY_LEN],
                           const uint8_t nonce[V2V_NONCE_LEN], uint8_t *buf,
                           size_t len);
void v2v_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void v2v_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                     size_t len, uint8_t out[32]);

/* --- packet layer --- */
bool v2v_security_init(const uint8_t aes_key[V2V_KEY_LEN],
                       const uint8_t hmac_key[V2V_KEY_LEN], uint32_t boot_id);
void v2v_security_reset(void);
const V2V_Stats *v2v_security_stats(void);
const char *v2v_result_name(V2V_Result r);

/**
 * Seal one message. Returns the packet length, or 0 when the arguments do not
 * fit (payload_len > V2V_MAX_PAYLOAD or out_cap too small).
 */
size_t v2v_seal(uint16_t sender_id, uint32_t sequence, uint32_t timestamp_ms,
                uint8_t hop_count, uint8_t priority, const uint8_t *payload,
                uint8_t payload_len, uint8_t *out, size_t out_cap);

/**
 * Verify, decrypt and replay/rate-check one received packet.
 * now_ms is the receiver's monotonic clock and is used only for rate limiting.
 */
V2V_Result v2v_open(const uint8_t *packet, size_t len, uint32_t now_ms,
                    V2V_Opened *out);

/**
 * Full receive path: authenticate, decrypt, suppress duplicates and decide
 * whether this node has to relay the packet one hop further.
 *
 * relay_len is set to 0 when no relay is needed (hop limit reached), otherwise
 * to the length of the packet written into relay_out.
 */
V2V_Result v2v_handle_incoming(const uint8_t *packet, size_t len,
                               uint32_t now_ms, V2V_Opened *out,
                               uint8_t *relay_out, size_t relay_cap,
                               size_t *relay_len);

#endif /* V2V_SECURITY_H */
