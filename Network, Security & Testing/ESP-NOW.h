#ifndef ESP_NOW_H
#define ESP_NOW_H

/* Include Section Start */
#include <Firebase_ESP_Client.h>
#include <WiFi.h>
#include <Wire.h>
#include <esp_now.h>

#include <queue>

#include "V2V_Security.h"

/* Include Section End */

#define WIFI_SSID               "yasser"
#define WIFI_PASSWORD           "YOUR_WIFI_PASSWORD"
#define API_KEY                 "YOUR_FIREBASE_API_KEY"
#define DATABASE_URL            "test-88bf7-default-rtdb.firebaseio.com"
#define LEGACY_TOKEN            "YOUR_FIREBASE_DATABASE_SECRET"
#define ESP_NOW_I2C_ADDRESS     0x10
#define ESP_NOW_SDA_PIN         14
#define ESP_NOW_SCL_PIN         27
#define ESP_NOW_FREQ            100000
#define RECONNECT_INTERVAL      5000
#define FIREBASE_TIMEOUT        30000

/* ---------------- V2V link security (V2V_Security.h) ---------------- */
#define V2V_VEHICLE_ID          1  /* this car: VEH1..VEH3 in the prototype */

/* Placeholder keys: replace both with your own 16 random bytes before
   flashing. Every vehicle in the platoon must use the same pair.
   Never commit real keys. */
static const uint8_t V2V_AES_KEY[V2V_KEY_LEN] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
static const uint8_t V2V_HMAC_KEY[V2V_KEY_LEN] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};


#pragma pack(push, 1)
typedef struct {
  uint32_t msgCntMsgCount;
  uint32_t id;
  uint32_t secMarkDSecond;
  float lat;
  float lon;
  float elev;
  float accuracy;
  uint8_t transmissionState;
  float speed;
  float heading;
  float angle;
  float accelSet;
  uint8_t brakes;
  uint8_t size;
} BSMcoreData;

typedef struct {
  BSMcoreData data;
} esp_now_message;
#pragma pack(pop)

extern std::queue<BSMcoreData> dataQueue; // For Firebase upload only
extern bool firebaseConnected;
extern unsigned long lastReconnectAttempt;
extern FirebaseData fbdo;
extern FirebaseAuth auth;
extern FirebaseConfig config;
extern TaskHandle_t Core1Task;
extern uint8_t broadcastAddress[];
extern BSMcoreData BSM;
extern uint32_t v2vTxSequence;

extern TwoWire ESP_NOW_I2C;

void BSMrequestEvent();
void setupWiFi();
void setupFirebase();
bool setupESP_NOW();
bool setupV2VSecurity();
void v2vPrintStats();
void sendToATmega(BSMcoreData data);
void sendBroadcastESP_NOW(BSMcoreData data);
bool sendToFirebaseWithRetry(BSMcoreData data);
void OnDataRecv(const uint8_t *mac_addr, const uint8_t *incomingData, int len);
void printBSMData(const char* prefix, const BSMcoreData& data);

void simulateRandomBSMData();
#endif
