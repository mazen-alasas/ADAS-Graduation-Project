/**
 * V2V_Security.cpp - AES-128-CTR + HMAC-SHA256 packet security for the V2V
 * link, with sequence-window replay protection and per-sender rate limiting.
 *
 * No external crypto library is used: the same file builds for the ESP32 and
 * for the host test runner, and the primitives are checked against published
 * test vectors (FIPS-197, FIPS-180-4, RFC 4231) by tests/test_v2v_security.cpp.
 */
#include "V2V_Security.h"

#include <string.h>

/* ------------------------------------------------------------------ AES-128 */

static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void aes_key_expand(const uint8_t key[V2V_KEY_LEN], uint8_t rk[176]) {
  memcpy(rk, key, V2V_KEY_LEN);
  uint8_t rcon = 0x01;
  for (int i = V2V_KEY_LEN; i < 176; i += 4) {
    uint8_t t0 = rk[i - 4], t1 = rk[i - 3], t2 = rk[i - 2], t3 = rk[i - 1];
    if (i % V2V_KEY_LEN == 0) {
      /* RotWord, SubWord, Rcon */
      uint8_t tmp = t0;
      t0 = (uint8_t)(sbox[t1] ^ rcon);
      t1 = sbox[t2];
      t2 = sbox[t3];
      t3 = sbox[tmp];
      rcon = xtime(rcon);
    }
    rk[i + 0] = (uint8_t)(rk[i - 16 + 0] ^ t0);
    rk[i + 1] = (uint8_t)(rk[i - 16 + 1] ^ t1);
    rk[i + 2] = (uint8_t)(rk[i - 16 + 2] ^ t2);
    rk[i + 3] = (uint8_t)(rk[i - 16 + 3] ^ t3);
  }
}

static void aes_add_round_key(uint8_t s[16], const uint8_t rk[176], int round) {
  for (int i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
}

static void aes_sub_bytes(uint8_t s[16]) {
  for (int i = 0; i < 16; i++) s[i] = sbox[s[i]];
}

/* state is column-major: s[row + 4*col] */
static void aes_shift_rows(uint8_t s[16]) {
  uint8_t t;
  t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
  t = s[2]; s[2] = s[10]; s[10] = t;
  t = s[6]; s[6] = s[14]; s[14] = t;
  t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void aes_mix_columns(uint8_t s[16]) {
  for (int c = 0; c < 4; c++) {
    uint8_t *col = &s[c * 4];
    uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
    uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
    col[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
    col[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
    col[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
    col[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
  }
}

void v2v_aes128_encrypt_block(const uint8_t key[V2V_KEY_LEN],
                              const uint8_t in[16], uint8_t out[16]) {
  uint8_t rk[176];
  uint8_t s[16];
  aes_key_expand(key, rk);
  memcpy(s, in, 16);
  aes_add_round_key(s, rk, 0);
  for (int round = 1; round <= 9; round++) {
    aes_sub_bytes(s);
    aes_shift_rows(s);
    aes_mix_columns(s);
    aes_add_round_key(s, rk, round);
  }
  aes_sub_bytes(s);
  aes_shift_rows(s);
  aes_add_round_key(s, rk, 10);
  memcpy(out, s, 16);
}

void v2v_aes128_ctr_xcrypt(const uint8_t key[V2V_KEY_LEN],
                           const uint8_t nonce[V2V_NONCE_LEN], uint8_t *buf,
                           size_t len) {
  uint8_t counter_block[16];
  uint8_t keystream[16];
  memcpy(counter_block, nonce, V2V_NONCE_LEN);
  uint32_t block_counter = 0;
  for (size_t off = 0; off < len; off += 16) {
    counter_block[12] = (uint8_t)(block_counter >> 24);
    counter_block[13] = (uint8_t)(block_counter >> 16);
    counter_block[14] = (uint8_t)(block_counter >> 8);
    counter_block[15] = (uint8_t)(block_counter);
    v2v_aes128_encrypt_block(key, counter_block, keystream);
    size_t n = (len - off < 16) ? (len - off) : 16;
    for (size_t i = 0; i < n; i++) buf[off + i] ^= keystream[i];
    block_counter++;
  }
}

/* ---------------------------------------------------------------- SHA-256 */

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t rotr(uint32_t x, int n) {
  return (uint32_t)((x >> n) | (x << (32 - n)));
}

static void sha256_block(uint32_t h[8], const uint8_t block[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
           ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
  uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = hh + S1 + ch + sha256_k[i] + w[i];
    uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + maj;
    hh = g; g = f; f = e; e = (uint32_t)(d + t1);
    d = c; c = b; b = a; a = (uint32_t)(t1 + t2);
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d;
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void v2v_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
  uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  size_t full = len / 64;
  for (size_t i = 0; i < full; i++) sha256_block(h, data + i * 64);

  uint8_t tail[128];
  size_t rem = len - full * 64;
  memset(tail, 0, sizeof(tail));
  memcpy(tail, data + full * 64, rem);
  tail[rem] = 0x80;
  size_t tail_len = (rem + 1 + 8 <= 64) ? 64 : 128;
  uint64_t bits = (uint64_t)len * 8u;
  for (int i = 0; i < 8; i++) {
    tail[tail_len - 1 - i] = (uint8_t)(bits >> (8 * i));
  }
  sha256_block(h, tail);
  if (tail_len == 128) sha256_block(h, tail + 64);

  for (int i = 0; i < 8; i++) {
    out[i * 4 + 0] = (uint8_t)(h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)(h[i]);
  }
}

void v2v_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                     size_t len, uint8_t out[32]) {
  uint8_t k[64];
  uint8_t ipad[64];
  uint8_t opad[64];
  memset(k, 0, sizeof(k));
  if (key_len > 64) {
    v2v_sha256(key, key_len, k);
  } else {
    memcpy(k, key, key_len);
  }
  for (int i = 0; i < 64; i++) {
    ipad[i] = (uint8_t)(k[i] ^ 0x36);
    opad[i] = (uint8_t)(k[i] ^ 0x5c);
  }

  uint8_t inner[64 + 32 + V2V_MAX_PACKET];
  memcpy(inner, ipad, 64);
  if (len > V2V_MAX_PACKET) len = V2V_MAX_PACKET;
  memcpy(inner + 64, data, len);
  uint8_t inner_hash[32];
  v2v_sha256(inner, 64 + len, inner_hash);

  uint8_t outer[64 + 32];
  memcpy(outer, opad, 64);
  memcpy(outer + 64, inner_hash, 32);
  v2v_sha256(outer, 96, out);
}

/* ------------------------------------------------------------ packet layer */

static uint8_t g_aes_key[V2V_KEY_LEN];
static uint8_t g_hmac_key[V2V_KEY_LEN];
static uint32_t g_boot_id;
static bool g_ready = false;
static V2V_Stats g_stats;

typedef struct {
  bool used;
  uint16_t sender_id;
  uint32_t boot_id;
  uint32_t max_seq;
  uint64_t window;       /* bit i = sequence (max_seq - i) already seen */
  uint32_t newest_ts_ms;
  uint32_t tokens_milli; /* packet budget, in thousandths of a packet */
  uint32_t last_refill_ms;
} SenderState;

static SenderState g_senders[V2V_MAX_SENDERS];

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
  uint8_t diff = 0;
  for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

bool v2v_security_init(const uint8_t aes_key[V2V_KEY_LEN],
                       const uint8_t hmac_key[V2V_KEY_LEN], uint32_t boot_id) {
  if (aes_key == NULL || hmac_key == NULL) return false;
  memcpy(g_aes_key, aes_key, V2V_KEY_LEN);
  memcpy(g_hmac_key, hmac_key, V2V_KEY_LEN);
  g_boot_id = boot_id;
  g_ready = true;
  v2v_security_reset();
  return true;
}

void v2v_security_reset(void) {
  memset(&g_stats, 0, sizeof(g_stats));
  memset(g_senders, 0, sizeof(g_senders));
}

const V2V_Stats *v2v_security_stats(void) { return &g_stats; }

const char *v2v_result_name(V2V_Result r) {
  switch (r) {
    case V2V_OK: return "OK";
    case V2V_ERR_FORMAT: return "FORMAT";
    case V2V_ERR_AUTH: return "AUTH";
    case V2V_ERR_REPLAY: return "REPLAY";
    case V2V_ERR_STALE: return "STALE";
    case V2V_ERR_RATE: return "RATE";
    case V2V_ERR_SENDER: return "SENDER";
  }
  return "?";
}

static void write_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v);
  p[1] = (uint8_t)(v >> 8);
}

static void write_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v);
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static uint16_t read_u16(const uint8_t *p) {
  return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void make_nonce(uint16_t sender_id, uint32_t boot_id, uint32_t sequence,
                       uint8_t nonce[V2V_NONCE_LEN]) {
  write_u32(nonce + 0, (uint32_t)sender_id);
  write_u32(nonce + 4, boot_id);
  write_u32(nonce + 8, sequence);
}

size_t v2v_seal(uint16_t sender_id, uint32_t sequence, uint32_t timestamp_ms,
                uint8_t hop_count, uint8_t priority, const uint8_t *payload,
                uint8_t payload_len, uint8_t *out, size_t out_cap) {
  if (!g_ready || out == NULL) return 0;
  if (payload_len > V2V_MAX_PAYLOAD) return 0;
  size_t total = (size_t)V2V_HEADER_LEN + payload_len + V2V_TAG_LEN;
  if (out_cap < total) return 0;
  if (sequence == 0) return 0;

  out[0] = V2V_VERSION;
  out[1] = payload_len;
  write_u16(out + 2, sender_id);
  write_u32(out + 4, g_boot_id);
  write_u32(out + 8, sequence);
  write_u32(out + 12, timestamp_ms);
  out[16] = hop_count;
  out[17] = priority;

  uint8_t nonce[V2V_NONCE_LEN];
  make_nonce(sender_id, g_boot_id, sequence, nonce);
  if (payload_len > 0 && payload != NULL) {
    memcpy(out + V2V_HEADER_LEN, payload, payload_len);
    v2v_aes128_ctr_xcrypt(g_aes_key, nonce, out + V2V_HEADER_LEN, payload_len);
  }

  uint8_t mac[32];
  v2v_hmac_sha256(g_hmac_key, V2V_KEY_LEN, out, V2V_HEADER_LEN + payload_len,
                  mac);
  memcpy(out + V2V_HEADER_LEN + payload_len, mac, V2V_TAG_LEN);
  return total;
}

V2V_Result v2v_open(const uint8_t *packet, size_t len, uint32_t now_ms,
                    V2V_Opened *out) {
  if (!g_ready || packet == NULL) return V2V_ERR_FORMAT;
  if (len < (size_t)V2V_HEADER_LEN + V2V_TAG_LEN) {
    g_stats.rejected_format++;
    return V2V_ERR_FORMAT;
  }
  if (packet[0] != V2V_VERSION) {
    g_stats.rejected_format++;
    return V2V_ERR_FORMAT;
  }
  uint8_t payload_len = packet[1];
  if (payload_len > V2V_MAX_PAYLOAD) {
    g_stats.rejected_format++;
    return V2V_ERR_FORMAT;
  }
  if (len != (size_t)V2V_HEADER_LEN + payload_len + V2V_TAG_LEN) {
    g_stats.rejected_format++;
    return V2V_ERR_FORMAT;
  }

  /* Authenticate before anything else: forged traffic is dropped before it can
   * touch the replay window or the rate budget of a real sender. */
  uint8_t mac[32];
  v2v_hmac_sha256(g_hmac_key, V2V_KEY_LEN, packet,
                  V2V_HEADER_LEN + payload_len, mac);
  if (!ct_equal(mac, packet + V2V_HEADER_LEN + payload_len, V2V_TAG_LEN)) {
    g_stats.rejected_auth++;
    return V2V_ERR_AUTH;
  }

  uint16_t sender_id = read_u16(packet + 2);
  uint32_t boot_id = read_u32(packet + 4);
  uint32_t sequence = read_u32(packet + 8);
  uint32_t timestamp_ms = read_u32(packet + 12);
  uint8_t hop_count = packet[16];
  uint8_t priority = packet[17];

  /* find or create the sender slot */
  SenderState *st = NULL;
  SenderState *free_slot = NULL;
  for (int i = 0; i < V2V_MAX_SENDERS; i++) {
    if (g_senders[i].used && g_senders[i].sender_id == sender_id) {
      st = &g_senders[i];
      break;
    }
    if (!g_senders[i].used && free_slot == NULL) free_slot = &g_senders[i];
  }
  if (st == NULL) {
    if (free_slot == NULL) {
      g_stats.rejected_sender++;
      return V2V_ERR_SENDER;
    }
    st = free_slot;
    memset(st, 0, sizeof(*st));
    st->used = true;
    st->sender_id = sender_id;
    st->boot_id = boot_id;
    st->tokens_milli = (uint32_t)V2V_RATE_BURST * 1000u;
    st->last_refill_ms = now_ms;
  }

  /* a new boot on the sender restarts its sequence numbering */
  if (st->boot_id != boot_id) {
    st->boot_id = boot_id;
    st->max_seq = 0;
    st->window = 0;
    st->newest_ts_ms = 0;
  }

  /* per-sender rate limit: token bucket */
  uint32_t elapsed = now_ms - st->last_refill_ms;
  st->tokens_milli += elapsed * V2V_RATE_PER_SEC;
  if (st->tokens_milli > (uint32_t)V2V_RATE_BURST * 1000u) {
    st->tokens_milli = (uint32_t)V2V_RATE_BURST * 1000u;
  }
  st->last_refill_ms = now_ms;
  if (st->tokens_milli < 1000u) {
    g_stats.rejected_rate++;
    return V2V_ERR_RATE;
  }
  st->tokens_milli -= 1000u;

  /* freshness against the sender's own clock */
  if (st->newest_ts_ms != 0 &&
      timestamp_ms + V2V_MAX_SKEW_MS < st->newest_ts_ms) {
    g_stats.rejected_stale++;
    return V2V_ERR_STALE;
  }
  if (timestamp_ms > st->newest_ts_ms) st->newest_ts_ms = timestamp_ms;

  /* replay window on the sequence number */
  if (sequence == 0) {
    g_stats.rejected_replay++;
    return V2V_ERR_REPLAY;
  }
  if (st->max_seq == 0) {
    st->max_seq = sequence;
    st->window = 1;
  } else if (sequence > st->max_seq) {
    uint32_t delta = sequence - st->max_seq;
    if (delta >= V2V_REPLAY_WINDOW) {
      st->window = 1;
    } else {
      st->window = (st->window << delta) | 1u;
    }
    st->max_seq = sequence;
    if (delta > 1) {
      g_stats.sequence_gaps++;
      g_stats.lost_packets += delta - 1;
    }
  } else {
    uint32_t diff = st->max_seq - sequence;
    if (diff >= V2V_REPLAY_WINDOW) {
      g_stats.rejected_replay++;
      return V2V_ERR_REPLAY;
    }
    if (st->window & (1ull << diff)) {
      g_stats.rejected_replay++;
      return V2V_ERR_REPLAY;
    }
    st->window |= (1ull << diff);
  }

  if (out != NULL) {
    out->sender_id = sender_id;
    out->boot_id = boot_id;
    out->sequence = sequence;
    out->timestamp_ms = timestamp_ms;
    out->hop_count = hop_count;
    out->priority = priority;
    out->payload_len = payload_len;
    if (payload_len > 0) {
      memcpy(out->payload, packet + V2V_HEADER_LEN, payload_len);
      uint8_t nonce[V2V_NONCE_LEN];
      make_nonce(sender_id, boot_id, sequence, nonce);
      v2v_aes128_ctr_xcrypt(g_aes_key, nonce, out->payload, payload_len);
    }
  }
  g_stats.accepted++;
  return V2V_OK;
}

V2V_Result v2v_handle_incoming(const uint8_t *packet, size_t len,
                               uint32_t now_ms, V2V_Opened *out,
                               uint8_t *relay_out, size_t relay_cap,
                               size_t *relay_len) {
  if (relay_len != NULL) *relay_len = 0;
  V2V_Opened local;
  V2V_Result r = v2v_open(packet, len, now_ms, out != NULL ? out : &local);
  if (r != V2V_OK) return r; /* duplicates and replays never get relayed */

  const V2V_Opened *opened = (out != NULL) ? out : &local;
  if (opened->hop_count >= V2V_MAX_HOPS) return V2V_OK; /* last hop */
  if (relay_out == NULL || relay_len == NULL) return V2V_OK;

  size_t n = v2v_seal(opened->sender_id, opened->sequence,
                      opened->timestamp_ms,
                      (uint8_t)(opened->hop_count + 1), opened->priority,
                      opened->payload, opened->payload_len, relay_out,
                      relay_cap);
  if (n == 0) return V2V_ERR_FORMAT;
  *relay_len = n;
  return V2V_OK;
}
