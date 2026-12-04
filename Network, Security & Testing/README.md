# 🛡️ Network, Security & Testing

The communication and testing module of the ADAS graduation project. An ESP32 broadcasts live vehicle data to nearby vehicles over ESP-NOW (V2V), logs it to the cloud over WiFi, and exchanges it with the car's ATmega32 controller over I2C. A built-in simulator and timing logs make the whole pipeline testable without a car.

## ✨ Features

- 📡 **V2V broadcast over ESP-NOW** — every message is a Basic Safety Message (BSM) with SAE J2735-style fields: message count, vehicle ID, timestamp (DSecond), latitude, longitude, elevation, accuracy, transmission state, speed, heading, steering angle, acceleration, brakes, and vehicle size.
- ☁️ **Cloud logging to Firebase Realtime Database** — uploads the latest BSM to `/BSMcoreData/latest` with 3 retry attempts and linear backoff, plus automatic WiFi and Firebase reconnection (every 5 seconds).
- 🔗 **I2C link to the ATmega32** — the ESP32 acts as an I2C slave (address `0x10`, 100 kHz) and answers BSM data requests from the vehicle's main controller.
- 🔐 **CRC-8 packet integrity** — communication packets on the I2C bus carry a CRC-8 checksum (polynomial `0x07`) so corrupted data is detected and dropped before use.
- ⚡ **Dual-core FreeRTOS design** — communication runs on its own core with mutex-protected shared data and a queue between cores, so sending never blocks real-time processing.
- 🧪 **Testing without hardware** — `simulateRandomBSMData()` generates randomized BSMs, and `micros()` instrumentation logs receive, processing, and send times in milliseconds over Serial.

## 👤 Role in this project

Ziad Mohamed owned the IoT / network communication part of this ADAS graduation project and its testing: the ESP32 V2V module (ESP-NOW BSM broadcast, Firebase cloud logging, I2C link to the ATmega32), the BSM simulator, and the timing instrumentation used to verify the pipeline. He also designed the sub-team logo and visual identity concepts that fed into the project's unified identity, and was responsible for the business side of the project together with Eng. Doaa.

## 📁 Files

| File | What it does |
| --- | --- |
| `ESP-NOW.h` | Message structures (BSM), configuration, and function prototypes |
| `ESP-NOW.cpp` | WiFi, ESP-NOW broadcast, Firebase upload with retry, I2C responses, and the BSM simulator |
| `Final.ino` | Setup and the dual-core FreeRTOS tasks |
| `launch.json` | VS Code debug configuration |

## 🛠️ Requirements

- ESP32 board (Arduino core)
- [Firebase ESP Client](https://github.com/mobizt/Firebase-ESP-Client) library
- WiFi network for cloud logging

WiFi and Firebase credentials are set as macros in `ESP-NOW.h`. Keep your own values local and never commit real credentials.

## 🚗 How it fits in the car

The ESP32 sits between the vehicle's ATmega32 controller and the outside world: it receives fused vehicle data over I2C, broadcasts it to nearby vehicles over ESP-NOW, and mirrors it to Firebase for monitoring and analysis.
