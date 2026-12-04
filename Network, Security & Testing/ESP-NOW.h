#ifndef ESP_NOW_H
#define ESP_NOW_H

/* Include Section Start */
#include <Firebase_ESP_Client.h>
#include <WiFi.h>
#include <Wire.h>
#include <esp_now.h>

#include <queue>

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

extern TwoWire ESP_NOW_I2C;

void BSMrequestEvent();
void setupWiFi();
void setupFirebase();
bool setupESP_NOW();
void sendToATmega(BSMcoreData data);
void sendBroadcastESP_NOW(BSMcoreData data);
bool sendToFirebaseWithRetry(BSMcoreData data);
void OnDataRecv(const uint8_t *mac_addr, const uint8_t *incomingData, int len);
void printBSMData(const char* prefix, const BSMcoreData& data);

void simulateRandomBSMData();
#endif
