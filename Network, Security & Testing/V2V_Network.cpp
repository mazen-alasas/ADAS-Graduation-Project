#include "V2V_Network.h"

#include <string.h>

typedef struct {
  V2V_TxItem items[V2V_TX_QUEUE_LEN];
  uint8_t head;
  uint8_t count;
} Ring;

static Ring g_critical;
static Ring g_telemetry;
static uint32_t g_next_critical_ms;
static uint32_t g_next_telemetry_ms;
static uint32_t g_telemetry_interval_ms;
static uint32_t g_dropped;
static uint32_t g_sent_critical;
static uint32_t g_sent_telemetry;

static bool ring_push(Ring *r, const V2V_TxItem *item) {
  if (r->count >= V2V_TX_QUEUE_LEN) return false;
  r->items[(r->head + r->count) % V2V_TX_QUEUE_LEN] = *item;
  r->count++;
  return true;
}

static bool ring_pop(Ring *r, V2V_TxItem *out) {
  if (r->count == 0) return false;
  *out = r->items[r->head];
  r->head = (uint8_t)((r->head + 1) % V2V_TX_QUEUE_LEN);
  r->count--;
  return true;
}

void v2v_net_init(uint32_t now_ms) {
  memset(&g_critical, 0, sizeof(g_critical));
  memset(&g_telemetry, 0, sizeof(g_telemetry));
  g_next_critical_ms = now_ms;
  g_next_telemetry_ms = now_ms;
  g_telemetry_interval_ms = V2V_TELEMETRY_BASE_MS;
  g_dropped = 0;
  g_sent_critical = 0;
  g_sent_telemetry = 0;
}

bool v2v_net_enqueue(uint8_t priority, const uint8_t *payload, uint8_t len) {
  if (len > V2V_MAX_PAYLOAD || payload == NULL) return false;
  V2V_TxItem item;
  item.priority = priority;
  item.len = len;
  memcpy(item.data, payload, len);
  Ring *r = (priority == V2V_PRIORITY_CRITICAL) ? &g_critical : &g_telemetry;
  if (!ring_push(r, &item)) {
    g_dropped++;
    return false;
  }
  return true;
}

bool v2v_net_dequeue(uint32_t now_ms, V2V_TxItem *out) {
  if (out == NULL) return false;

  /* critical class first, always */
  if (g_critical.count > 0 && (int32_t)(now_ms - g_next_critical_ms) >= 0) {
    if (ring_pop(&g_critical, out)) {
      g_next_critical_ms = now_ms + V2V_CRITICAL_BASE_MS;
      g_sent_critical++;
      return true;
    }
  }
  if (g_telemetry.count > 0 &&
      (int32_t)(now_ms - g_next_telemetry_ms) >= 0) {
    if (ring_pop(&g_telemetry, out)) {
      g_next_telemetry_ms = now_ms + g_telemetry_interval_ms;
      g_sent_telemetry++;
      return true;
    }
  }
  return false;
}

void v2v_net_report_rx(uint32_t lost, uint32_t received) {
  uint32_t total = lost + received;
  if (total < V2V_LOSS_MIN_SAMPLES) return; /* too few packets to judge */
  uint32_t loss_pct = (lost * 100u) / total;
  if (loss_pct > V2V_LOSS_HIGH_PCT) {
    uint32_t next = g_telemetry_interval_ms * 2u;
    g_telemetry_interval_ms =
        (next > V2V_TELEMETRY_MAX_MS) ? V2V_TELEMETRY_MAX_MS : next;
  } else if (loss_pct < V2V_LOSS_LOW_PCT) {
    uint32_t next = g_telemetry_interval_ms / 2u;
    g_telemetry_interval_ms =
        (next < V2V_TELEMETRY_BASE_MS) ? V2V_TELEMETRY_BASE_MS : next;
  }
}

uint32_t v2v_net_telemetry_interval_ms(void) { return g_telemetry_interval_ms; }
uint32_t v2v_net_dropped(void) { return g_dropped; }
uint32_t v2v_net_sent(uint8_t priority) {
  return (priority == V2V_PRIORITY_CRITICAL) ? g_sent_critical : g_sent_telemetry;
}
