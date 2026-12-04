/**
 * test_v2v_security.cpp - host test suite for the V2V security layer.
 *
 * Build and run (no Arduino toolchain needed):
 *   g++ -std=c++17 -O2 -Wall -Wextra -o test_v2v_security \
 *       tests/test_v2v_security.cpp V2V_Security.cpp && ./test_v2v_security
 *
 * The suite covers: the crypto primitives against published vectors, packet
 * authentication (valid accept, tampered reject), replay rejection, stale
 * timestamp rejection, per-sender rate limiting and sequence-gap accounting
 * for three vehicles (VEH1..VEH3, the prototype's vehicle count).
 */
#include <stdio.h>
#include <string.h>

#include <vector>

#include "../V2V_Network.h"
#include "../V2V_Security.h"

static int g_pass = 0;
static int g_fail = 0;

static void check(const char *name, bool ok, const char *detail = "") {
  if (ok) {
    g_pass++;
    printf("  [PASS] %s\n", name);
  } else {
    g_fail++;
    printf("  [FAIL] %s %s\n", name, detail);
  }
}

static void hex(const uint8_t *b, size_t n, char *out) {
  static const char *d = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = d[b[i] >> 4];
    out[2 * i + 1] = d[b[i] & 0x0f];
  }
  out[2 * n] = 0;
}

static bool eq_hex(const uint8_t *b, size_t n, const char *expect) {
  char got[2 * 64 + 1];
  hex(b, n, got);
  return strcmp(got, expect) == 0;
}

static const uint8_t AES_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t HMAC_KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                     0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                     0x09, 0xcf, 0x4f, 0x3c};

static void test_crypto_vectors() {
  printf("\n[crypto primitives vs published vectors]\n");

  /* FIPS-197 appendix C.1 */
  uint8_t pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
  uint8_t ct[16];
  v2v_aes128_encrypt_block(AES_KEY, pt, ct);
  check("AES-128 block matches FIPS-197 C.1",
        eq_hex(ct, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));

  /* FIPS-180-4 */
  uint8_t d[32];
  v2v_sha256((const uint8_t *)"abc", 3, d);
  check("SHA-256(\"abc\") matches FIPS-180-4",
        eq_hex(d, 32,
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

  v2v_sha256((const uint8_t *)"", 0, d);
  check("SHA-256(\"\") matches FIPS-180-4",
        eq_hex(d, 32,
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

  /* RFC 4231 test case 1 */
  uint8_t k1[20];
  memset(k1, 0x0b, sizeof(k1));
  v2v_hmac_sha256(k1, sizeof(k1), (const uint8_t *)"Hi There", 8, d);
  check("HMAC-SHA256 matches RFC 4231 case 1",
        eq_hex(d, 32,
               "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
}

static size_t seal(uint16_t veh, uint32_t seq, uint32_t ts,
                   const uint8_t *payload, uint8_t len, uint8_t *out) {
  return v2v_seal(veh, seq, ts, 0, V2V_PRIORITY_CRITICAL, payload, len, out,
                  V2V_MAX_PACKET);
}

static void test_packet_path() {
  printf("\n[packet authentication]\n");
  v2v_security_init(AES_KEY, HMAC_KEY, 0xA1B2C3D4u);

  const uint8_t payload[8] = {'B', 'S', 'M', '0', '0', '0', '1', '!'};
  uint8_t pkt[V2V_MAX_PACKET];
  size_t n = seal(1, 1, 1000, payload, sizeof(payload), pkt);
  check("seal produces a packet", n == V2V_HEADER_LEN + 8 + V2V_TAG_LEN);

  V2V_Opened out;
  memset(&out, 0, sizeof(out));
  V2V_Result r = v2v_open(pkt, n, 0, &out);
  check("valid packet accepted", r == V2V_OK, v2v_result_name(r));
  check("payload recovered after decryption",
        out.payload_len == 8 && memcmp(out.payload, payload, 8) == 0);
  check("sender and sequence preserved",
        out.sender_id == 1 && out.sequence == 1 && out.timestamp_ms == 1000);

  /* ciphertext must not be the plaintext on the wire */
  check("payload is encrypted on the wire",
        memcmp(pkt + V2V_HEADER_LEN, payload, 8) != 0);

  /* tamper with one ciphertext byte */
  uint8_t bad[V2V_MAX_PACKET];
  memcpy(bad, pkt, n);
  bad[V2V_HEADER_LEN] ^= 0x01;
  r = v2v_open(bad, n, 0, &out);
  check("flipped ciphertext byte rejected", r == V2V_ERR_AUTH,
        v2v_result_name(r));

  /* tamper with the tag */
  memcpy(bad, pkt, n);
  bad[n - 1] ^= 0x80;
  r = v2v_open(bad, n, 0, &out);
  check("flipped tag byte rejected", r == V2V_ERR_AUTH, v2v_result_name(r));

  /* tamper with the authenticated header (sender id) */
  memcpy(bad, pkt, n);
  bad[2] ^= 0xFF;
  r = v2v_open(bad, n, 0, &out);
  check("edited sender id rejected", r == V2V_ERR_AUTH, v2v_result_name(r));

  /* truncated packet */
  r = v2v_open(pkt, n - 1, 0, &out);
  check("truncated packet rejected", r == V2V_ERR_FORMAT, v2v_result_name(r));

  /* receiver with a different key */
  uint8_t other_key[16];
  memcpy(other_key, HMAC_KEY, 16);
  other_key[0] ^= 0xFF;
  v2v_security_init(AES_KEY, other_key, 0xA1B2C3D4u);
  r = v2v_open(pkt, n, 0, &out);
  check("packet rejected under the wrong key", r == V2V_ERR_AUTH,
        v2v_result_name(r));
}

static void test_replay() {
  printf("\n[replay protection]\n");
  v2v_security_init(AES_KEY, HMAC_KEY, 0x11223344u);
  uint8_t payload[4] = {1, 2, 3, 4};
  uint8_t pkt[V2V_MAX_PACKET];
  V2V_Opened out;

  size_t n = seal(2, 10, 1000, payload, 4, pkt);
  check("first packet accepted", v2v_open(pkt, n, 0, &out) == V2V_OK);
  V2V_Result r = v2v_open(pkt, n, 0, &out);
  check("identical replay rejected", r == V2V_ERR_REPLAY, v2v_result_name(r));

  /* out-of-order but inside the window is fine */
  uint8_t p8[V2V_MAX_PACKET];
  size_t n8 = seal(2, 8, 990, payload, 4, p8);
  check("out-of-order sequence inside window accepted",
        v2v_open(p8, n8, 0, &out) == V2V_OK);
  check("that sequence cannot be used twice",
        v2v_open(p8, n8, 0, &out) == V2V_ERR_REPLAY);

  /* far behind the window is rejected even if never seen */
  uint8_t p200[V2V_MAX_PACKET];
  size_t n200 = seal(2, 200, 5000, payload, 4, p200);
  check("newest sequence accepted", v2v_open(p200, n200, 0, &out) == V2V_OK);

  uint8_t p1[V2V_MAX_PACKET];
  size_t n1 = seal(2, 1, 4990, payload, 4, p1);
  r = v2v_open(p1, n1, 0, &out);
  check("sequence far outside the window rejected", r == V2V_ERR_REPLAY,
        v2v_result_name(r));

  /* a timestamp far behind the sender's newest is rejected */
  uint8_t p11[V2V_MAX_PACKET];
  size_t n11 = seal(2, 201, 100, payload, 4, p11);
  r = v2v_open(p11, n11, 0, &out);
  check("timestamp far behind the sender's newest rejected",
        r == V2V_ERR_STALE, v2v_result_name(r));

  /* a reboot (new boot id) restarts the sequence numbering */
  v2v_security_init(AES_KEY, HMAC_KEY, 0x55667788u);
  size_t nb = seal(2, 1, 5000, payload, 4, pkt);
  check("sender reboot with sequence 1 accepted after boot id change",
        v2v_open(pkt, nb, 0, &out) == V2V_OK);
}

static void test_rate_limit() {
  printf("\n[per-sender rate limit]\n");
  v2v_security_init(AES_KEY, HMAC_KEY, 0x99AABBCCu);
  uint8_t payload[4] = {9, 9, 9, 9};
  uint8_t pkt[V2V_MAX_PACKET];
  V2V_Opened out;

  int accepted = 0, limited = 0;
  for (uint32_t i = 1; i <= 30; i++) {
    size_t n = seal(3, i, 1000 + i, payload, 4, pkt);
    V2V_Result r = v2v_open(pkt, n, 0, &out);
    if (r == V2V_OK) accepted++;
    if (r == V2V_ERR_RATE) limited++;
  }
  char detail[128];
  snprintf(detail, sizeof(detail), "(accepted=%d limited=%d burst=%d)",
           accepted, limited, V2V_RATE_BURST);
  check("burst above the budget is limited",
        accepted == V2V_RATE_BURST && limited == 30 - V2V_RATE_BURST, detail);

  /* one second later the bucket has refilled */
  size_t n = seal(3, 31, 1031, payload, 4, pkt);
  check("budget refills with time", v2v_open(pkt, n, 1000, &out) == V2V_OK);

  /* a different vehicle is unaffected by the first one being limited */
  v2v_security_init(AES_KEY, HMAC_KEY, 0x99AABBCCu);
  for (uint32_t i = 1; i <= 30; i++) {
    size_t m = seal(1, i, 1000 + i, payload, 4, pkt);
    v2v_open(pkt, m, 0, &out);
  }
  size_t m = seal(2, 1, 1000, payload, 4, pkt);
  check("second vehicle still accepted while the first is throttled",
        v2v_open(pkt, m, 0, &out) == V2V_OK);
}

static void test_three_vehicles_and_loss_stats() {
  printf("\n[three vehicles + packet-loss accounting]\n");
  v2v_security_init(AES_KEY, HMAC_KEY, 0xDEADBEEFu);
  uint8_t payload[4] = {7, 7, 7, 7};
  uint8_t pkt[V2V_MAX_PACKET];
  V2V_Opened out;

  int accepted = 0;
  for (uint16_t veh = 1; veh <= 3; veh++) {
    for (uint32_t seq = 1; seq <= 4; seq++) {
      size_t n = seal(veh, seq, 1000 + seq, payload, 4, pkt);
      if (v2v_open(pkt, n, 0, &out) == V2V_OK) accepted++;
    }
  }
  check("three vehicles interleaved, 12 packets accepted", accepted == 12);

  /* vehicle 1: sequences 5 and 6 are lost, 7 arrives */
  size_t n = seal(1, 7, 1010, payload, 4, pkt);
  v2v_open(pkt, n, 0, &out);
  const V2V_Stats *s = v2v_security_stats();
  check("lost packets counted from the sequence gap", s->lost_packets == 2,
        "");
  check("gap event counted once", s->sequence_gaps == 1);

  char detail[160];
  snprintf(detail, sizeof(detail),
           "(accepted=%u auth=%u replay=%u stale=%u rate=%u format=%u)",
           s->accepted, s->rejected_auth, s->rejected_replay,
           s->rejected_stale, s->rejected_rate, s->rejected_format);
  printf("  stats: %s\n", detail);
  check("accepted count matches the traffic",
        s->accepted == 13 && s->rejected_auth == 0);
}


static void test_relay_and_dedup() {
  printf("\n[mesh relay: hop limit + duplicate suppression]\n");
  v2v_security_init(AES_KEY, HMAC_KEY, 0xCAFEBABEu);
  uint8_t payload[4] = {4, 4, 4, 4};
  uint8_t pkt[V2V_MAX_PACKET];
  uint8_t relay[V2V_MAX_PACKET];
  size_t relay_len = 0;
  V2V_Opened out;

  size_t n = v2v_seal(1, 1, 1000, 0, V2V_PRIORITY_CRITICAL, payload, 4, pkt,
                      sizeof(pkt));
  V2V_Result r =
      v2v_handle_incoming(pkt, n, 0, &out, relay, sizeof(relay), &relay_len);
  check("direct packet (hop 0) accepted", r == V2V_OK, v2v_result_name(r));
  check("direct packet is relayed", relay_len > 0);
  check("relayed copy carries hop_count 1", relay_len > 0 && relay[16] == 1);

  relay_len = 99;
  r = v2v_handle_incoming(pkt, n, 0, &out, relay, sizeof(relay), &relay_len);
  check("duplicate suppressed", r == V2V_ERR_REPLAY, v2v_result_name(r));
  check("duplicate is not relayed", relay_len == 0);

  size_t n2 = v2v_seal(1, 2, 1010, 1, V2V_PRIORITY_CRITICAL, payload, 4, pkt,
                       sizeof(pkt));
  relay_len = 0;
  r = v2v_handle_incoming(pkt, n2, 0, &out, relay, sizeof(relay), &relay_len);
  check("hop 1 packet accepted", r == V2V_OK, v2v_result_name(r));
  check("hop 1 packet relayed as hop 2", relay_len > 0 && relay[16] == 2);

  size_t n3 = v2v_seal(1, 3, 1020, 2, V2V_PRIORITY_CRITICAL, payload, 4, pkt,
                       sizeof(pkt));
  relay_len = 0;
  r = v2v_handle_incoming(pkt, n3, 0, &out, relay, sizeof(relay), &relay_len);
  check("hop 2 packet accepted", r == V2V_OK, v2v_result_name(r));
  check("hop 2 packet relayed as hop 3", relay_len > 0 && relay[16] == 3);

  size_t n4 = v2v_seal(1, 4, 1030, V2V_MAX_HOPS, V2V_PRIORITY_CRITICAL, payload,
                       4, pkt, sizeof(pkt));
  relay_len = 0;
  r = v2v_handle_incoming(pkt, n4, 0, &out, relay, sizeof(relay), &relay_len);
  check("packet at the hop limit is still accepted", r == V2V_OK,
        v2v_result_name(r));
  check("packet at the hop limit is not relayed again", relay_len == 0);
}

static void test_priority_and_adaptive_rate() {
  printf("\n[congestion: priority classes + adaptive rate]\n");
  v2v_net_init(0);
  uint8_t tele[2] = {0x54, 0x01};
  uint8_t crit[2] = {0x43, 0x01};
  V2V_TxItem item;

  v2v_net_enqueue(V2V_PRIORITY_TELEMETRY, tele, 2);
  v2v_net_enqueue(V2V_PRIORITY_CRITICAL, crit, 2);

  bool got = v2v_net_dequeue(0, &item);
  check("critical class drains before telemetry",
        got && item.priority == V2V_PRIORITY_CRITICAL && item.data[0] == 0x43);
  got = v2v_net_dequeue(0, &item);
  check("telemetry drains when no critical packet is pending",
        got && item.priority == V2V_PRIORITY_TELEMETRY);

  v2v_net_enqueue(V2V_PRIORITY_CRITICAL, crit, 2);
  check("critical cadence holds at 10 Hz (not due at 50 ms)",
        !v2v_net_dequeue(50, &item));
  check("critical cadence holds at 10 Hz (due at 100 ms)",
        v2v_net_dequeue(100, &item));

  check("telemetry interval starts at the 1 s base",
        v2v_net_telemetry_interval_ms() == V2V_TELEMETRY_BASE_MS);
  v2v_net_report_rx(10, 90); /* 10% loss over 100 packets */
  check("loss above 5% doubles the telemetry interval",
        v2v_net_telemetry_interval_ms() == 2000);
  v2v_net_report_rx(10, 90);
  check("still high loss: interval doubles again",
        v2v_net_telemetry_interval_ms() == 4000);
  v2v_net_report_rx(10, 90);
  v2v_net_report_rx(10, 90);
  check("interval is capped at 8 s",
        v2v_net_telemetry_interval_ms() == V2V_TELEMETRY_MAX_MS);

  uint32_t before = v2v_net_telemetry_interval_ms();
  v2v_net_report_rx(5, 5); /* only 10 packets: below the sample floor */
  check("a tiny sample does not change the rate",
        v2v_net_telemetry_interval_ms() == before);

  v2v_net_report_rx(0, 100);
  check("clean link halves the telemetry interval",
        v2v_net_telemetry_interval_ms() == 4000);

  char detail[96];
  snprintf(detail, sizeof(detail), "(critical=%u telemetry=%u dropped=%u)",
           (unsigned)v2v_net_sent(V2V_PRIORITY_CRITICAL),
           (unsigned)v2v_net_sent(V2V_PRIORITY_TELEMETRY),
           (unsigned)v2v_net_dropped());
  printf("  counters: %s\n", detail);
  check("send counters tracked", v2v_net_sent(V2V_PRIORITY_CRITICAL) == 2);
}

int main() {
  printf("== V2V security test suite ==\n");
  test_crypto_vectors();
  test_packet_path();
  test_replay();
  test_rate_limit();
  test_three_vehicles_and_loss_stats();
  test_relay_and_dedup();
  test_priority_and_adaptive_rate();

  printf("\n== summary: %d passed, %d failed ==\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
