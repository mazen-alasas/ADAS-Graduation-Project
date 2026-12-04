#include "ESP-NOW.h"

std::queue<BSMcoreData> dataQueue; // For Firebase upload only
bool firebaseConnected = false;
unsigned long lastReconnectAttempt = 0;
FirebaseData fbdo;
FirebaseAuth auth;
FirebaseConfig config;
TaskHandle_t Core1Task;
uint8_t broadcastAddress[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
BSMcoreData BSM;

TwoWire ESP_NOW_I2C(0);

/**
 * @brief Sends the current BSMcoreData to the ATmega device over I2C.
 *
 * This function writes the BSMcoreData structure to the ATmega device
 * using the I2C communication protocol. It is intended to request a
 * specific event or action from the ATmega based on the sent data.
 */

void BSMrequestEvent() {
  unsigned long long start = micros();
  /*Serial.printf(
      "Sending BSM:\n msgCntMsgCount=%u\n id=%u\n secMarkDSecond=%u\n "
      "fused_lat=%.6f\n fused_lon=%.6f\n elevation=%.2f\n "
      "accuracy=%.2f\n transmissionState=%u\n speed=%.2f\n heading=%.2f\n "
      "angle=%.2f\n accelSet=%.2f\n brakes=%u\n size=0x%02X\n",
      BSM.msgCntMsgCount, BSM.id, BSM.secMarkDSecond, BSM.lat, BSM.lon,
      BSM.elev, BSM.accuracy, BSM.transmissionState, BSM.speed, BSM.heading,
      BSM.angle, BSM.accelSet, BSM.brakes, BSM.size);*/
  ESP_NOW_I2C.write((uint8_t *)&BSM, sizeof(BSMcoreData));
  Serial.print("BSM Send time: ");
  Serial.print((micros() - start) / 1000.0);
  Serial.println(" ms");
}
/**
 * @brief Configures WiFi settings and attempts to connect to a predefined
 * network.
 *
 * This function disconnects any existing WiFi connections, sets the device to
 * station mode, and configures the transmission power. It then attempts to
 * connect to the WiFi network specified by the defined SSID and password.
 * The function prints the connection progress to the serial monitor, and upon
 * successful connection, it outputs the WiFi channel and RSSI. If the
 * connection attempt fails within the timeout period, a failure message is
 * printed.
 */
void setupWiFi() {
  WiFi.disconnect(true);
  delay(100);
  WiFi.mode(WIFI_STA);
  WiFi.setTxPower(WIFI_POWER_19_5dBm);

  Serial.print("Connecting to WiFi");
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 15000) {
    delay(300);
    Serial.print(".");
  }

  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\nConnected! Channel: " + String(WiFi.channel()) +
                   ", RSSI: " + String(WiFi.RSSI()) + " dBm");
  } else {
    Serial.println("\nConnection failed!");
  }
}
/**
 * @brief Initializes Firebase configuration and attempts to connect.
 *
 * This function sets up the Firebase configuration using predefined API keys
 * and database URLs. It also configures timeout settings for server responses,
 * WiFi reconnect, and socket connections. The function attempts to establish a
 * connection to Firebase and checks if both Firebase and WiFi are ready to
 * determine successful connectivity.
 *
 * If the connection is successful, a message is printed to the serial monitor
 * indicating success. Otherwise, a failure message is printed.
 */
void setupFirebase() {
  config.api_key = API_KEY;
  config.database_url = DATABASE_URL;
  config.signer.tokens.legacy_token = LEGACY_TOKEN;

  config.timeout.serverResponse = FIREBASE_TIMEOUT;
  config.timeout.wifiReconnect = 10;
  config.timeout.socketConnection = 30;

  Firebase.begin(&config, &auth);
  Firebase.reconnectWiFi(true);

  firebaseConnected = Firebase.ready() && WiFi.status() == WL_CONNECTED;
  if (firebaseConnected) {
    Serial.println("Firebase connected successfully");
  } else {
    Serial.println("Firebase connection failed");
  }
}
/**
 * @brief Initializes ESP-NOW and sets up a broadcast peer.
 *
 * This function initializes ESP-NOW and sets up a broadcast peer to send data
 * to. It registers a receive callback with ESP-NOW to process incoming data
 * packets, and adds the broadcast peer to the list of peers. If the
 * initialization or peer addition fails, it returns false.
 *
 * @return  true if the initialization and peer addition were successful, false
 *          otherwise.
 */
bool setupESP_NOW() {
  if (esp_now_init() != ESP_OK) {
    Serial.println("ESP-NOW initialization failed");
    return false;
  }

  // Register receive callback
  esp_now_register_recv_cb(
      [](const esp_now_recv_info_t *esp_now_info, const uint8_t *incomingData,
         int len) { OnDataRecv(esp_now_info->src_addr, incomingData, len); });

  // Add broadcast peer
  esp_now_peer_info_t peerInfo;
  memset(&peerInfo, 0, sizeof(peerInfo));
  memcpy(peerInfo.peer_addr, broadcastAddress, 6);
  peerInfo.channel = WiFi.channel();
  peerInfo.encrypt = false;

  if (esp_now_add_peer(&peerInfo) != ESP_OK) {
    Serial.println("Failed to add broadcast peer");
    return false;
  }

  Serial.println("ESP-NOW initialized successfully");
  return true;
}

/**
 * @brief Sends a BSMcoreData struct via ESP-NOW to all connected peers in
 * broadcast mode.
 *
 * @param[in] data The BSMcoreData struct to send.
 * @return void
 */
void sendBroadcastESP_NOW(BSMcoreData data) {
  esp_now_message msg;
  msg.data = data;

  esp_err_t result =
      esp_now_send(broadcastAddress, (uint8_t *)&msg, sizeof(msg));

  if (result == ESP_OK) {
    Serial.println("ESP-NOW broadcast sent successfully");
  } else {
    Serial.println("ESP-NOW broadcast failed: " + String(result));
  }
}

/**
 * @brief Tries to send a BSMcoreData struct to Firebase up to a
 *        specified number of times before giving up.
 *
 * This function takes a BSMcoreData struct as an argument and attempts to
 * upload it to Firebase. If the upload fails, it retries up to a maximum
 * number of times with an exponential backoff delay between attempts. If all
 * attempts fail, it returns false.
 *
 * @param[in] data  The BSMcoreData struct to upload to Firebase.
 *
 * @return          true if the upload was successful, false otherwise.
 */
bool sendToFirebaseWithRetry(BSMcoreData data) {
  const int maxRetries = 3;
  int retryCount = 0;

  // Fixed path to always update the same location
  String path = "/BSMcoreData/latest";

  // Create JSON object with all data fields
  FirebaseJson json;
  json.set("msgCntMsgCount", data.msgCntMsgCount);
  json.set("id", data.id);
  json.set("secMarkDSecond", data.secMarkDSecond);
  json.set("lat", data.lat);
  json.set("lon", data.lon);
  json.set("elev", data.elev);
  json.set("accuracy", data.accuracy);
  json.set("transmissionState", data.transmissionState);
  json.set("speed", data.speed);
  json.set("heading", data.heading);
  json.set("angle", data.angle);
  json.set("accelSet", data.accelSet);
  json.set("brakes", data.brakes);
  json.set("size", data.size);

  while (retryCount < maxRetries) {
    if (Firebase.RTDB.setJSON(&fbdo, path.c_str(), &json)) {
      Serial.println("[Firebase] Successfully updated data at: " + path);
      printBSMData("Sent to Firebase:", data);
      return true;
    }

    Serial.println("[Firebase] Attempt " + String(retryCount + 1) +
                   " failed: " + fbdo.errorReason());
    retryCount++;
    delay(1000 * retryCount);

    if (!Firebase.ready()) {
      setupFirebase();
    }
  }

  Serial.println("[Firebase] All attempts failed for path: " + path);
  return false;
}

/**
 * @brief Callback function that processes incoming ESP-NOW data packets.
 *
 * This function is called when data is received via ESP-NOW. It checks if the
 * data length matches the expected size of an `esp_now_message`. If so, it
 * deserializes the data into a `esp_now_message` struct, prints the MAC address
 * of the sender, and forwards the data to an ATmega device for further
 * processing. Note: The data is not uploaded to Firebase in this function.
 *
 * @param[in] mac_addr     The MAC address of the sender.
 * @param[in] incomingData Pointer to the received data buffer.
 * @param[in] len          Length of the received data.
 */
void OnDataRecv(const uint8_t *mac_addr, const uint8_t *incomingData, int len) {
  if (len == sizeof(esp_now_message)) {
    esp_now_message msg;
    memcpy(&msg, incomingData, sizeof(msg));

    Serial.print("Received data from: ");
    for (int i = 0; i < 6; i++) {
      Serial.print(mac_addr[i], HEX);
      if (i < 5) Serial.print(":");
    }
    Serial.println();

    //sendToATmega(msg.data);
    Serial.println("Data received via ESP-NOW (forward to ATmega disabled, not uploaded to Firebase)");
  }
}

/**
 * @brief Prints a BSMcoreData struct to the serial monitor, prefixed by a
 *        given string.
 *
 * @param[in] prefix  The string to prefix the output with.
 * @param[in] data     The BSMcoreData struct to print.
 */
void printBSMData(const char *prefix, const BSMcoreData &data) {
  Serial.print(prefix);
  Serial.print(" ID:");
  Serial.print(data.id);
  Serial.print(" Lat:");
  Serial.print(data.lat, 6);
  Serial.print(" Lon:");
  Serial.print(data.lon, 6);
  Serial.print(" Speed:");
  Serial.print(data.speed);
  Serial.print(" Heading:");
  Serial.print(data.heading);
  Serial.print(" Accel:");
  Serial.print(data.accelSet);
  Serial.print(" Brakes:");
  Serial.println(data.brakes);
}

// Function to simulate random BSM data
void simulateRandomBSMData() {
  BSM.msgCntMsgCount = random(0, 1000);
  BSM.id = random(1000, 9999);
  BSM.secMarkDSecond = millis() % 60000;
  BSM.lat = random(30000000, 40000000) / 1000000.0;
  BSM.lon = random(-90000000, 90000000) / 1000000.0;
  BSM.elev = random(-100, 1000) / 10.0;
  BSM.accuracy = random(0, 100) / 10.0;
  BSM.transmissionState = random(0, 8);
  BSM.speed = random(0, 300) / 10.0;
  BSM.heading = random(0, 3600) / 10.0;
  BSM.angle = random(-1800, 1800) / 10.0;
  BSM.accelSet = random(-100, 100) / 10.0;
  BSM.brakes = random(0, 2);
  BSM.size = random(1, 10);
}
