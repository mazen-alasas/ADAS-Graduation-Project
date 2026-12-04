/**
 * V2V_Network.h - send-side scheduling for the V2V link.
 *
 * Two things the radio needs beyond the security layer:
 *
 * 1. Priority classes. A Basic Safety Message that feeds a collision warning is
 *    sent at 10 Hz; routine telemetry is sent at 1 Hz. The queue always drains
 *    the critical class first, so a burst of telemetry can never delay a safety
 *    message.
 *
 * 2. Adaptive rate. When the measured packet loss on the link passes 5% the
 *    telemetry interval doubles (up to 8x the 1 s base); when loss falls below
 *    1% it halves back towards the base. Critical traffic keeps its 10 Hz
 *    cadence: the point of the adaptation is to spend less airtime on the
 *    traffic that can wait, not to slow down warnings.
 *
 * The logic is portable C++ so it is covered by tests/test_v2v_security.cpp and
 * builds unchanged for the ESP32.
 */
#ifndef V2V_NETWORK_H
#define V2V_NETWORK_H

#include <stddef.h>
#include <stdint.h>

#include "V2V_Security.h"

#define V2V_PRIORITY_CRITICAL   0
#define V2V_PRIORITY_TELEMETRY  1

#define V2V_TX_QUEUE_LEN        16
#define V2V_CRITICAL_BASE_MS    100
#define V2V_TELEMETRY_BASE_MS   1000
#define V2V_TELEMETRY_MAX_MS    8000
#define V2V_LOSS_HIGH_PCT       5
#define V2V_LOSS_LOW_PCT        1
#define V2V_LOSS_MIN_SAMPLES    20

typedef struct {
  uint8_t priority;
  uint8_t len;
  uint8_t data[V2V_MAX_PAYLOAD];
} V2V_TxItem;

void v2v_net_init(uint32_t now_ms);
bool v2v_net_enqueue(uint8_t priority, const uint8_t *payload, uint8_t len);
bool v2v_net_dequeue(uint32_t now_ms, V2V_TxItem *out);
void v2v_net_report_rx(uint32_t lost, uint32_t received);
uint32_t v2v_net_telemetry_interval_ms(void);
uint32_t v2v_net_dropped(void);
uint32_t v2v_net_sent(uint8_t priority);

#endif /* V2V_NETWORK_H */
