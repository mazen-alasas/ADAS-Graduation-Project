# 🛡️ Network, Security & Testing

## 🖼️ The scenario in one picture

The flow this module implements, in one line: **VEH1 brakes hard → its BSM is sealed and broadcast → VEH2 hears it directly and relays it one hop → VEH3 raises the forward-collision warning.**

![Three-car V2V scenario: VEH1 brakes, VEH2 receives and relays the BSM, VEH3 raises the warning](docs/v2v-scenario.svg)

The drawing above is an animated SVG of exactly that sequence: three cars, the traffic light, and the BSM packets moving from VEH1 to VEH2 to VEH3 with the warning light on the third car. It is a **drawing of the implemented logic, not test footage**: no camera or telemetry recording from the car was used, and nothing in it is a measurement. Source: [`docs/v2v-scenario.svg`](docs/v2v-scenario.svg).

## 📖 Overview

The vehicle-to-vehicle communication, security and testing module of the ADAS graduation project. Three prototype cars each carry an ESP32 that broadcasts live vehicle data over ESP-NOW, relays what it hears to extend the radio range, and mirrors the data to Firebase. A second ESP32 link over I2C feeds the car's ATmega32 controller.

Everything in this folder is his part of the project: the V2V link, the packet security layer, the relay and congestion logic, the cloud link, and the tests around them. The sensor-fusion (EKF) code is a different sub-team's work and is not in this folder.

## 👤 Role in this project

<img src="https://github.com/zeyad-mohamedd.png?size=200" alt="Ziad Mohamed" width="132" align="right" />

Ziad Mohamed owned the IoT / network communication part of this ADAS graduation project and its testing: the ESP32 V2V module (ESP-NOW BSM broadcast, packet security, relay and congestion logic, Firebase cloud logging, I2C link to the ATmega32), the BSM simulator, and the timing instrumentation used to verify the pipeline. He also designed the sub-team logo and visual identity concepts that fed into the project's unified identity, and was responsible for the business side of the project together with Eng. Doaa.

## ✨ Key features

- 📡 **V2V broadcast over ESP-NOW** — every message is a Basic Safety Message (BSM) with SAE J2735-style fields: message count, vehicle ID, timestamp (DSecond), latitude, longitude, elevation, accuracy, transmission state, speed, heading, steering angle, acceleration, brakes and vehicle size.
- 🔐 **Encrypted, authenticated packets** — AES-128-CTR for confidentiality and HMAC-SHA256 for integrity and authenticity, with the header inside the MAC.
- 🔁 **Replay and flood protection** — per-sender sequence window, timestamp freshness check and a per-sender rate limit.
- 🕸️ **Mesh relaying** — a car that hears a packet for the first time re-broadcasts it one hop further, up to 3 hops, so a car out of direct range still gets the warning. Duplicates are suppressed, so a packet is forwarded at most once per node.
- 🚦 **Congestion handling** — critical safety messages are sent at 10 Hz and always drain first; routine telemetry runs at 1 Hz and slows down automatically when packet loss passes 5%.
- ☁️ **Cloud logging to Firebase Realtime Database** — the latest BSM goes to `/BSMcoreData/latest` with 3 retry attempts and linear backoff, plus automatic WiFi and Firebase reconnection.
- 🔗 **I2C link to the ATmega32** — the ESP32 is an I2C slave (address `0x10`, 100 kHz) and answers BSM requests from the vehicle controller.
- ⚡ **Dual-core FreeRTOS design** — communication runs on its own core with mutex-protected shared data, so sending never blocks real-time processing.
- 🧪 **Testing without hardware** — a BSM simulator, `micros()` timing logs, and a host test suite for the security and congestion logic (see [Verification](#-verification)).

## 🕸️ Mesh relaying

`v2v_handle_incoming()` is the single receive path: authenticate, decrypt, suppress duplicates, then decide whether to relay.

- A packet with `hop_count < 3` is re-sealed with `hop_count + 1` and broadcast again; a packet at the limit is delivered but not forwarded.
- The duplicate check is the same per-sender sequence window that blocks replays, so each node forwards a given packet at most once.
- A relay re-seals the same plaintext under the same nonce, which produces the same ciphertext: nothing new is exposed, and receivers still see one authenticated packet per origin sequence.

## 🚦 Congestion handling

`V2V_Network.h` schedules what goes on the air:

- **Priority classes.** Critical safety messages (10 Hz) drain before telemetry (1 Hz), so a burst of telemetry can never delay a warning.
- **Adaptive rate.** When measured loss passes 5% over at least 20 packets, the telemetry interval doubles, up to 8× the 1 s base. Below 1% loss it halves back towards the base. Critical traffic keeps its 10 Hz cadence: the adaptation spends less airtime on what can wait, it never slows a warning.
- **Packet-loss accounting.** Sequence gaps per sender are counted as lost packets and reported on the serial log.

## 🔐 Packet format and security

Every broadcast is sealed before it leaves the radio (`V2V_Security.h`):

| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | version | `1` |
| 1 | 1 | payload_len | ciphertext length |
| 2 | 2 | sender_id | vehicle 1–3 in the prototype |
| 4 | 4 | boot_id | random per boot, keeps nonces unique |
| 8 | 4 | sequence | per-vehicle counter, never reused |
| 12 | 4 | timestamp_ms | sender uptime |
| 16 | 1 | hop_count | relays used so far (0 = direct) |
| 17 | 1 | priority | 0 = critical, 1 = telemetry |
| 18 | n | ciphertext | AES-128-CTR |
| 18+n | 16 | tag | HMAC-SHA256(header ‖ ciphertext), truncated |

- The MAC starts at offset 0, so editing the sender, sequence, timestamp, hop count or priority invalidates the packet.
- The AES-CTR nonce is `sender_id ‖ boot_id ‖ sequence ‖ block counter`. It never repeats for a key unless a sender reuses a sequence inside one boot, which the sender never does, and a reboot draws a new boot id.
- A receiver keeps, per sender, a 64-packet sliding window on the sequence number: duplicates and packets older than the window are dropped, and up to 64 late arrivals are still accepted.
- Freshness is checked against the sender's own newest timestamp (2 s tolerance). Comparing it with the receiver's `millis()` would be meaningless because the two cars have independent uptimes; a shared time base (SNTP) is on the planned list.
- A token bucket per sender (burst 12, refill 10 per second) stops one noisy or spoofed sender from starving the others.
- The crypto is a small self-contained implementation (no mbedtls, no OpenSSL) so the exact same file runs on the ESP32 and on a host, and the primitives are checked against published vectors.

## 📡 Why ESP-NOW, and the Egypt channels

- **No infrastructure.** ESP-NOW sends frames directly between ESP32 radios: no router, no access point, no SIM card and no mobile network. Two cars that are in range talk even where there is no coverage, which is the case on the roads this prototype targets.
- **License-exempt spectrum.** It runs in the 2.4 GHz ISM band, which needs no licensed frequency allocation. In Egypt the 2.4 GHz Wi-Fi band allows channels **1 to 13, indoor use, up to 100 mW** ([Wi-Fi RegDB country table for Egypt](https://regdb.lizardsystems.com/country/EG), which reflects NTRA rules; channel 14 is not allowed). The channel plan in this module therefore stays inside 1–13, and the non-overlapping 1 / 6 / 11 are the only ones used for hopping.
- **Small frames, low latency.** ESP-NOW caps a frame at 250 bytes. One sealed BSM here is **81 bytes** (18-byte header + 47-byte BSM + 16-byte tag), so the whole safety message fits with room to spare.

## 📊 Verification

**Host test suite** — the security and congestion logic is portable C++, built and run on a normal machine:

```
$ g++ -std=c++17 -O2 -Wall -Wextra -o test_v2v_security \
      tests/test_v2v_security.cpp V2V_Security.cpp V2V_Network.cpp
$ ./test_v2v_security
...
== summary: 51 passed, 0 failed ==
```

What the 51 checks cover:

- **Crypto vectors:** AES-128 block against FIPS-197 C.1, SHA-256 against FIPS-180-4 (`"abc"` and the empty string), HMAC-SHA256 against RFC 4231 case 1.
- **Packet authentication:** valid packet accepted and payload recovered, payload is not readable on the wire, and a flipped ciphertext byte, a flipped tag byte, an edited sender id, a truncated packet and a wrong key are all rejected.
- **Replay:** identical replay rejected, out-of-order packet inside the window accepted, packet outside the window rejected, stale timestamp rejected, sender reboot with sequence 1 accepted.
- **Rate limit:** a 30-packet burst yields 12 accepted and 18 limited, the budget refills with time, and a second vehicle is unaffected while the first is throttled.
- **Mesh:** hop 0 / 1 / 2 relayed as hop 1 / 2 / 3, a duplicate is suppressed and not relayed, a packet at the hop limit is delivered but not relayed again.
- **Congestion:** critical drains before telemetry, critical cadence holds at 10 Hz, 10% loss doubles the telemetry interval 1 s → 2 s → 4 s → 8 s (capped), a sample under 20 packets is ignored, a clean link halves it back.
- **Three vehicles:** 12 interleaved packets from VEH1–VEH3 accepted, and a 2-packet sequence gap counted as 2 lost.

**Firmware build** — the module compiles for the ESP32 with `arduino-cli` 1.6.0, esp32 core 4.0.0 and the Firebase Arduino Client Library 4.4.17:

```
Sketch uses 1262298 bytes (96%) of program storage space.
Global variables use 55448 bytes (16%) of dynamic memory.
```

**On-device test sketch** — `tests/esp32/V2VTests/V2VTests.ino` runs the same checks on a real ESP32 and prints one line per check plus a summary over serial at 115200 baud. Flash it to any ESP32 and read the output; no radio and no second board are needed, because it exercises the same `V2V_Security.cpp` and `V2V_Network.cpp` the firmware uses. It compiles for the ESP32: **295,937 bytes of flash (22%)** and **25,752 bytes of RAM (7%)**.

It also **ran under ESP32 emulation**: the merged image was booted in Espressif QEMU 9.2.2 (`-M esp32`, flash attached as an MTD drive) and the sketch printed its full report over the emulated serial port:

```
== V2V test suite on ESP32 ==
...
== summary: 28 passed, 0 failed ==
free heap after the run: 334896 bytes
run time: 10 ms
```

Full serial log: [`docs/qemu-run.log`](docs/qemu-run.log).

**What this does and does not prove.** It proves the code runs on the Xtensa target and gives the same verdicts there as on the host: all 28 checks in the sketch pass, the heap has 334,896 bytes free after the run, and the suite takes 10 ms. It does **not** prove anything about the radio: QEMU emulates the CPU and peripherals, not the ESP-NOW radio, the antenna or the road. The 10 ms is emulator time, not a measurement of the real chip's timing. It has still **not been run on a physical board** — no board was available.

**Not verified:** there is no radio hardware test in this repository. Latency, real-world range, hop behaviour with three physical cars, and the effect of buildings or traffic on packet loss have not been measured. `Final.ino` is also not part of that build, because it includes `C_EKF.h`, the sensor-fusion module that belongs to another sub-team and is not in this folder.

## 🧪 Test cases

Status key: **executed (host)** means it ran in the C++ test suite on a normal machine, **executed (emulated)** means it ran on the ESP32 target under QEMU, and **planned** means it has not been run at all. No case is marked executed on physical hardware, because no radio test has been run.

| ID | Scenario | Setup | Steps | Expected result | Status |
| --- | --- | --- | --- | --- | --- |
| TC-01 | Crypto primitives match published vectors | Host, `test_v2v_security` | Run AES-128, SHA-256 and HMAC-SHA256 against FIPS-197 C.1, FIPS-180-4 and RFC 4231 case 1 | All four vectors match | executed (host) |
| TC-02 | Valid packet is accepted and decrypted | Host | Seal an 8-byte payload, open it | Accepted, payload identical, sequence and timestamp preserved | executed (host) |
| TC-03 | Payload is not readable on the wire | Host | Compare ciphertext bytes with the plaintext | Different | executed (host) |
| TC-04 | Tampered ciphertext is rejected | Host | Flip one ciphertext bit, open the packet | Rejected with AUTH | executed (host) |
| TC-05 | Tampered tag is rejected | Host | Flip one tag bit | Rejected with AUTH | executed (host) |
| TC-06 | Edited header is rejected | Host | Change the sender id byte | Rejected with AUTH | executed (host) |
| TC-07 | Wrong key is rejected | Host | Open with a different HMAC key | Rejected with AUTH | executed (host) |
| TC-08 | Truncated packet is rejected | Host | Drop the last byte | Rejected with FORMAT | executed (host) |
| TC-09 | Replay is rejected | Host | Deliver the same packet twice | Second delivery rejected with REPLAY | executed (host) |
| TC-10 | Late but in-window packet is accepted | Host | Deliver sequence 10, then 8 | Both accepted, 8 only once | executed (host) |
| TC-11 | Far-out-of-window sequence is rejected | Host | Advance to sequence 200, then send sequence 1 | Rejected with REPLAY | executed (host) |
| TC-12 | Stale timestamp is rejected | Host | Newest timestamp 5000 ms, then a packet claiming 100 ms | Rejected with STALE | executed (host) |
| TC-13 | Sender reboot is accepted | Host | Same sender, new boot id, sequence 1 | Accepted | executed (host) |
| TC-14 | Rate limit holds a burst | Host | 30 packets back to back from one vehicle | 12 accepted, 18 rejected with RATE | executed (host) |
| TC-15 | Rate limit refills | Host | Same sender one second later | Accepted again | executed (host) |
| TC-16 | One sender cannot starve another | Host | Throttle VEH1, then send from VEH2 | VEH2 accepted | executed (host) |
| TC-17 | Relay advances one hop at a time | Host | Packets at hop 0, 1, 2 | Relayed as hop 1, 2, 3 | executed (host) |
| TC-18 | Hop limit stops relaying | Host | Packet at hop 3 | Delivered, not relayed | executed (host) |
| TC-19 | Duplicate is not relayed | Host | Deliver the same packet twice with relaying on | Second delivery REPLAY, nothing relayed | executed (host) |
| TC-20 | Priority classes | Host | Queue telemetry then critical | Critical dequeues first; critical cadence 10 Hz | executed (host) |
| TC-21 | Adaptive rate on loss | Host | Report 10% loss, then a clean link | Interval 1 s → 2 s → 4 s → 8 s (capped), then halves | executed (host) |
| TC-22 | Small sample is ignored | Host | Report loss over 10 packets | Interval unchanged | executed (host) |
| TC-23 | Three vehicles interleaved | Host | 4 packets each from VEH1–VEH3 | 12 accepted, no false rejects | executed (host) |
| TC-24 | Packet-loss accounting | Host | Skip sequences 5 and 6, deliver 7 | 2 lost packets, 1 gap event | executed (host) |
| TC-25 | Firmware builds for the ESP32 | Host toolchain, arduino-cli + esp32 core | Compile the module | Build succeeds with no errors | executed (host build) |
| TC-26 | The on-device sketch runs the full check set on an ESP32 target | QEMU (Espressif 9.2.2, machine esp32), merged flash image | Boot the image, read the emulated serial port | 28 checks pass, 0 fail, summary printed | executed (emulated) |
| TC-27 | Radio range, direct vs relayed | Three cars, open road | Drive apart until the direct link drops, compare with the relayed link | Relay extends usable range; distance recorded | planned |
| TC-28 | End-to-end latency under load | Three cars, 10 Hz critical traffic | Timestamp on send and receive, 1,000 packets | Latency distribution recorded, no unproven target quoted | planned |
| TC-29 | Packet loss with 10 / 25 / 50 vehicles | Bench or traffic generator | Add senders, log loss and adaptive-rate behaviour | Loss and rate adaptation measured, not predicted | planned |
| TC-30 | Eavesdropping attempt | Third ESP32 with a sniffer, no keys | Capture broadcasts | Payload unreadable, header only | planned |
| TC-31 | Injection attempt | Third ESP32 with the keys, forged BSM | Send a forged packet | Accepted only if valid, fresh and not a duplicate; otherwise rejected and counted | planned |
| TC-32 | Replay and flood from a real radio | Third ESP32 replaying captured frames | Replay 100 frames, then flood | Replays rejected, flood rate-limited, VEH1 and VEH2 unaffected | planned |
| TC-33 | Relay with an obstructed middle car | Three cars, VEH2 shielded | Send from VEH1 | VEH3 still receives through the relay, hop count visible in the log | planned |
| TC-34 | Long-run stability | Three cars, 1 hour | Run continuously | No reboot, no memory growth, counters consistent | planned |

## 🛠️ Build and test

Firmware: open the folder with the Arduino IDE for ESP32, or with `arduino-cli`:

```
arduino-cli compile --fqbn esp32:esp32:esp32 .
```

Tests, on any machine with a C++ compiler:

```
g++ -std=c++17 -O2 -Wall -Wextra -o test_v2v_security \
    tests/test_v2v_security.cpp V2V_Security.cpp V2V_Network.cpp
./test_v2v_security
```

Requirements: an ESP32 board with the Arduino core, the [Firebase Arduino Client Library for ESP8266 and ESP32](https://github.com/mobizt/Firebase-ESP-Client), and a WiFi network for the cloud link.

## 🔑 Keys and credentials

WiFi, Firebase and the two V2V keys are macros in `ESP-NOW.h`. Every value there is a placeholder; replace them with your own and never commit real credentials. Both vehicles in the platoon must use the same AES and HMAC keys.

## 🧭 Future plan (not implemented, ordered by priority)

None of the items below are in this folder. They are ordered by how much they would add to the V2V safety goal against what they cost to build. The reason they are not built is memory: the ESP32 in the car also runs the sensor-fusion (EKF) firmware, and both firmwares share one budget. The build measured here already uses **1,262,298 bytes of flash (96% of 1,310,720)** and **55,448 bytes of RAM (16%)**, so headroom is small. Nothing below is claimed as done anywhere in this repository.

1. **Radio tests with the three physical cars.** Range, end-to-end latency and packet loss on real roads, direct versus relayed. This is the single most valuable item: every number in the design chapter is a prediction until it is measured on the hardware. It needs the cars, not more code.
2. **A shared time base (SNTP).** Cheap to add and it turns the freshness check into a real age check against the receiver's clock; today freshness is only compared with the sender's own newest timestamp, because the two cars have independent uptimes.
3. **Key provisioning and per-device rotation.** Today both cars share one pre-shared AES and HMAC key pair, which is enough to keep a casual listener out but not to survive one car being compromised. Provisioning per vehicle plus rotation is the next security step.
4. **A written OWASP IoT Top 10 threat model** next to the code, mapping each item to what this module does and does not cover. Low effort, and it makes the security claims checkable.
5. **Load and penetration testing.** The book's 10 / 25 / 50-vehicle latency and packet-loss tables and its eavesdropping and tampering percentages are **not measured here and are not quoted as results**; they stay as design targets until a test produces them. The same goes for penetration tests against the real radios (eavesdrop, inject, replay, flood), which need the hardware in hand.
6. **Channel hopping across 1 / 6 / 11 with TDMA or tuned CSMA/CA.** Good for dense traffic, but it is the largest code and memory cost of the list, and it only pays off once there are enough cars on the road to contend.
7. **RTS/CTS above 200 bytes and fragmentation.** Last, because a sealed BSM is 81 bytes: the fragmentation path would never run for the traffic this module actually sends.

## 📁 Files

| File | What it does |
| --- | --- |
| `ESP-NOW.h` | BSM structures, WiFi/Firebase/V2V configuration, prototypes |
| `ESP-NOW.cpp` | WiFi, ESP-NOW send/receive with sealing and relaying, Firebase upload with retry, I2C responses, BSM simulator |
| `V2V_Security.h` / `.cpp` | Packet format, AES-128-CTR, HMAC-SHA256, replay window, rate limit, relay decision |
| `V2V_Network.h` / `.cpp` | Priority classes, adaptive telemetry rate, send counters |
| `Final.ino` | Setup and the dual-core FreeRTOS tasks |
| `tests/test_v2v_security.cpp` | Host test suite (51 checks) |
| `launch.json` | VS Code debug configuration |
| `docs/v2v-scenario.svg` | Animated illustration of the three-car scenario (drawing, not test footage) |
| `docs/qemu-run.log` | Serial output of the on-device test sketch running under QEMU |
