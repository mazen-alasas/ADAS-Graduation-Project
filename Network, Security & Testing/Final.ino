#include "C_EKF.h"
#include "ESP-NOW.h"
// =============================================
// Core 0: EKF Processing
// =============================================

FusedData data = {0};

SemaphoreHandle_t dataMutex;
void ekfTask(void *pvParameters) {
  while (1) {
    static unsigned long last_time = micros();
    float dt = (micros() - last_time) / 1e6;

    if (dt >= 0.01) {  // 100Hz update rate
      if (!first_update && new_data_received) {
        new_data_received = false;
        unsigned long long start = micros();
        ekfPredict(dt);
        if (xSemaphoreTake(dataMutex, portMAX_DELAY) == pdTRUE) {
          ekfUpdate(&data);
          xSemaphoreGive(dataMutex);
        }
        Serial.print("EKF Data Prcessing time: ");
        Serial.print((micros() - start) / 1000.0);
        Serial.println(" ms");
      }
      last_time = micros();
    }
    vTaskDelay(1 / portTICK_PERIOD_MS);  // Yield to other tasks
  }
}
// =============================================
// Core 1: ESP-NOW Task
// =============================================
void EsoNowTask(void *pvParameters) {
  Serial.println("[CORE 1] Task started - All processing handled by Core 1");
  Serial.printf("[CORE 1] Running on core %d\n", xPortGetCoreID());
  // Queue to transfer data from Core 0 to Core 1
  QueueHandle_t xQueue = xQueueCreate(10, sizeof(BSMcoreData));
  while (1) {
    FusedData localData;
    BSMcoreData dataToSend;
    if (xSemaphoreTake(dataMutex, portMAX_DELAY) == pdTRUE) {
      localData = data;  // Copy the global data
      xSemaphoreGive(dataMutex);
    }
    // Receive data from Core 0 to send via ESP-NOW
    if (xQueueReceive(xQueue, &dataToSend, 0)) {
      // 1. Send via ESP-NOW
      sendBroadcastESP_NOW(dataToSend);
      // 2. Upload to Firebase
      if (sendToFirebaseWithRetry(dataToSend)) {
        Serial.println(
            "[CORE 1] Data sent via ESP-NOW and uploaded to Firebase");
      }
    }
    simulateRandomBSMData();
    if (WiFi.status() != WL_CONNECTED &&
        millis() - lastReconnectAttempt >= RECONNECT_INTERVAL) {
      Serial.println("[CORE 1] Reconnecting WiFi...");
      setupWiFi();
      lastReconnectAttempt = millis();
    }
    vTaskDelay(100 / portTICK_PERIOD_MS);
  }
}

// =============================================
// Main Setup
// =============================================
void setup() {
  Serial.begin(115200);
  dataMutex = xSemaphoreCreateMutex();
  if (dataMutex == NULL) {
    Serial.println("Error: Could not create mutex!");
    while (1)
      ;  // Stop if mutex creation fails
  }
  // Initialize Ekf I2C as Slave to communicate with ATmega32
  EKF_I2C.begin(I2C_EKF_ADDR, EKF_SDA_SLAVE, EKF_SCL_SLAVE, EKF_I2C_FREQ);
  EKF_I2C.onReceive(EKFreceiveEvent);
  EKF_I2C.onRequest(EKFrequestEvent);
  Serial.println("[SETUP] Initializing system...");
  // Initialize EKF
  P = identity<STATE_DIM>() * 0.1;
  initializeEKF();
  Serial.println("EKF Initialized");
  setupWiFi();
  setupFirebase();

  // Initialize ESP-NOW I2C as Slave to communicate with ATmega
  ESP_NOW_I2C.begin(ESP_NOW_I2C_ADDRESS, ESP_NOW_SDA_PIN, ESP_NOW_SCL_PIN,
                    ESP_NOW_FREQ);
  ESP_NOW_I2C.onRequest(BSMrequestEvent);
  if (!setupESP_NOW()) {
    Serial.println("[SETUP] ESP-NOW init failed, restarting...");
    ESP.restart();
  }

  Serial.println("[SETUP] Creating task on Core 1 for main processing...");
  // Create tasks pinned to specific cores
  xTaskCreatePinnedToCore(ekfTask,     // Task function
                          "EKF_Task",  // Task Discription
                          10000,       // Stack size (bytes)
                          NULL,        // Parameters
                          1,           // Priority
                          NULL,        // Task handle
                          0            // Core 0
  );

  xTaskCreatePinnedToCore(EsoNowTask,    // Task function
                          "EsoNowTask",  // Task Discription
                          10000,         // Stack size (bytes)
                          NULL,          // Parameters
                          1,             // Priority
                          NULL,          // Task handle
                          1              // Core 1
  );
}

void loop() {
  // Empty - FreeRTOS tasks handle everything
  vTaskDelete(NULL);  // Delete default Arduino loop task
}
