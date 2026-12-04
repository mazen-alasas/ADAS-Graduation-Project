/**
 * V2VTests.ino - the same security and congestion checks, run on a real ESP32.
 *
 * Flash this sketch to any ESP32, open the Serial Monitor at 115200 baud, and
 * it runs the test suite once at boot and prints one line per check plus a
 * summary. No WiFi, no radio and no other board is needed: the code under test
 * is the same V2V_Security.cpp and V2V_Network.cpp that the firmware uses, so
 * this tells you the logic behaves the same on the real target as it does on a
 * host machine.
 *
 * The sources are included from the folder above so there is exactly one copy
 * of the implementation in the repository.
 */
#include <Arduino.h>

#include "../../../V2V_Network.cpp"
#include "../../../V2V_Security.cpp"

static int g_pass = 0;
static int g_fail = 0;

static void check(const char *name, bool ok) {
  if (ok) {
    g_pass++;
    Serial.printf("[PASS] %s\n", name);
  } else {
    g_fail++;
    Serial.printf("[FAIL] %s\n", name);
  }
}

static bool eq_hex(const uint8_t *b, size_t n, const char *expect) {
  static const char *d = "0123456789abcdef";
  char got[2 * 64 + 1];
  if (n > 64) return false;
  for (size_t i = 0; i < n; i++) {
    got[2 * i] = d[b[i] >> 4];
    got[2 * i + 1] = d[b[i] & 0x0f];
  }
  got[2 * n] = 0;
  return strcmp(got, expect) == 0;
}

static const uint8_t AES_KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t HMAC_KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                     0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                     0x09, 0xcf, 0x4f, 0x3c};

static size_t seal(uint16_t veh, uint32_t seq, uint32_t ts, uint8_t hop,
                   const uint8_t *payload, uint8_t len, uint8_t *out) {
  return v2v_seal(veh, seq, ts, hop, V2V_PRIORITY_CRITICAL, payload, len, out,
                  V2V_MAX_PACKET);
}

void runTests() {
  uint8_t pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
  uint8_t out16[16];
  uint8_t d[32];

  Serial.println("\n[crypto vectors]");
  v2v_aes128_encrypt_block(AES_KEY, pt, out16);
  check("AES-128 matches FIPS-197 C.1",
        eq_hex(out16, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));
  v2v_sha256((const uint8_t *)"abc", 3, d);
  check("SHA-256 matches FIPS-180-4",
        eq_hex(d, 32,
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  uint8_t k1[20];
  memset(k1, 0x0b, sizeof(k1));
  v2v_hmac_sha256(k1, sizeof(k1), (const uint8_t *)"Hi There", 8, d);
  check("HMAC-SHA256 matches RFC 4231 case 1",
        eq_hex(d, 32,
               "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

  Serial.println("\n[packet authentication]");
  v2v_security_init(AES_KEY, HMAC_KEY, 0xA1B2C3D4u);
  const uint8_t payload[8] = {'B', 'S', 'M', '0', '0', '0', '1', '!'};
  uint8_t pkt[V2V_MAX_PACKET];
  V2V_Opened opened;
  size_t n = seal(1, 1, 1000, 0, payload, 8, pkt);
  check("seal produces a packet", n == V2V_HEADER_LEN + 8 + V2V_TAG_LEN);
  check("valid packet accepted", v2v_open(pkt, n, 0, &opened) == V2V_OK);
  check("payload recovered",
        opened.payload_len == 8 && memcmp(opened.payload, payload, 8) == 0);
  check("payload is encrypted on the wire",
        memcmp(pkt + V2V_HEADER_LEN, payload, 8) != 0);

  uint8_t bad[V2V_MAX_PACKET];
  memcpy(bad, pkt, n);
  bad[V2V_HEADER_LEN] ^= 0x01;
  check("tampered ciphertext rejected",
        v2v_open(bad, n, 0, &opened) == V2V_ERR_AUTH);
  memcpy(bad, pkt, n);
  bad[n - 1] ^= 0x80;
  check("tampered tag rejected", v2v_open(bad, n, 0, &opened) == V2V_ERR_AUTH);
  memcpy(bad, pkt, n);
  bad[2] ^= 0xFF;
  check("edited sender rejected", v2v_open(bad, n, 0, &opened) == V2V_ERR_AUTH);
  check("truncated packet rejected",
        v2v_open(pkt, n - 1, 0, &opened) == V2V_ERR_FORMAT);

  Serial.println("\n[replay protection]");
  v2v_security_init(AES_KEY, HMAC_KEY, 0x11223344u);
  uint8_t p4[4] = {1, 2, 3, 4};
  size_t n10 = seal(2, 10, 1000, 0, p4, 4, pkt);
  check("first packet accepted", v2v_open(pkt, n10, 0, &opened) == V2V_OK);
  check("replay rejected", v2v_open(pkt, n10, 0, &opened) == V2V_ERR_REPLAY);
  uint8_t p8[V2V_MAX_PACKET];
  size_t n8 = seal(2, 8, 990, 0, p4, 4, p8);
  check("in-window late packet accepted",
        v2v_open(p8, n8, 0, &opened) == V2V_OK);
  uint8_t p200[V2V_MAX_PACKET];
  size_t n200 = seal(2, 200, 5000, 0, p4, 4, p200);
  v2v_open(p200, n200, 0, &opened);
  uint8_t p1[V2V_MAX_PACKET];
  size_t n1 = seal(2, 1, 4990, 0, p4, 4, p1);
  check("out-of-window sequence rejected",
        v2v_open(p1, n1, 0, &opened) == V2V_ERR_REPLAY);
  uint8_t ps[V2V_MAX_PACKET];
  size_t ns = seal(2, 201, 100, 0, p4, 4, ps);
  check("stale timestamp rejected",
        v2v_open(ps, ns, 0, &opened) == V2V_ERR_STALE);

  Serial.println("\n[rate limit]");
  v2v_security_init(AES_KEY, HMAC_KEY, 0x99AABBCCu);
  int accepted = 0, limited = 0;
  for (uint32_t i = 1; i <= 30; i++) {
    size_t m = seal(3, i, 1000 + i, 0, p4, 4, pkt);
    V2V_Result r = v2v_open(pkt, m, 0, &opened);
    if (r == V2V_OK) accepted++;
    if (r == V2V_ERR_RATE) limited++;
  }
  check("burst limited to the budget",
        accepted == V2V_RATE_BURST && limited == 30 - V2V_RATE_BURST);
  size_t mr = seal(3, 31, 1031, 0, p4, 4, pkt);
  check("budget refills with time", v2v_open(pkt, mr, 1000, &opened) == V2V_OK);

  Serial.println("\n[mesh relay]");
  v2v_security_init(AES_KEY, HMAC_KEY, 0xCAFEBABEu);
  uint8_t relay[V2V_MAX_PACKET];
  size_t relayLen = 0;
  size_t r0 = seal(1, 1, 1000, 0, p4, 4, pkt);
  check("hop 0 accepted", v2v_handle_incoming(pkt, r0, 0, &opened, relay,
                                              sizeof(relay), &relayLen) == V2V_OK);
  check("hop 0 relayed as hop 1", relayLen > 0 && relay[16] == 1);
  relayLen = 99;
  check("duplicate suppressed",
        v2v_handle_incoming(pkt, r0, 0, &opened, relay, sizeof(relay),
                            &relayLen) == V2V_ERR_REPLAY);
  check("duplicate not relayed", relayLen == 0);
  size_t r3 = seal(1, 2, 1010, V2V_MAX_HOPS, p4, 4, pkt);
  relayLen = 0;
  check("hop limit packet accepted",
        v2v_handle_incoming(pkt, r3, 0, &opened, relay, sizeof(relay),
                            &relayLen) == V2V_OK);
  check("hop limit packet not relayed", relayLen == 0);

  Serial.println("\n[congestion]");
  v2v_net_init(0);
  uint8_t tele[2] = {0x54, 0x01};
  uint8_t crit[2] = {0x43, 0x01};
  V2V_TxItem item;
  v2v_net_enqueue(V2V_PRIORITY_TELEMETRY, tele, 2);
  v2v_net_enqueue(V2V_PRIORITY_CRITICAL, crit, 2);
  bool got = v2v_net_dequeue(0, &item);
  check("critical drains before telemetry",
        got && item.priority == V2V_PRIORITY_CRITICAL);
  check("telemetry interval starts at 1 s",
        v2v_net_telemetry_interval_ms() == V2V_TELEMETRY_BASE_MS);
  v2v_net_report_rx(10, 90);
  check("loss above 5% doubles the interval",
        v2v_net_telemetry_interval_ms() == 2000);
  v2v_net_report_rx(0, 100);
  check("clean link halves it back",
        v2v_net_telemetry_interval_ms() == 1000);

  Serial.printf("\n== summary: %d passed, %d failed ==\n", g_pass, g_fail);
  Serial.printf("free heap after the run: %u bytes\n", (unsigned)ESP.getFreeHeap());
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n== V2V test suite on ESP32 ==");
  uint32_t start = millis();
  runTests();
  Serial.printf("run time: %u ms\n", (unsigned)(millis() - start));
}

void loop() { delay(1000); }
