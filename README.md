# Connectivitizer for ESP32

Reach a web server on your ESP32 from your app, from anywhere, without opening a port in any router. The connection is encrypted end to end with a key only your device and your app hold, and runs through the Connectivitizer relay or peer to peer.

The library needs no other library.

```cpp
#include <WiFi.h>
#include <WebServer.h>
#include <Connectivitizer.h>

WebServer server(80);

void setup() {
  WiFi.begin("your-wifi", "your-wifi-password");
  server.on("/state", []() { server.send(200, "application/json", "{\"ok\":true}"); });
  server.begin();

  Connectivitizer.setSharedKey("czs_...");               // the same key your app has
  Connectivitizer.expose("api", 80);                     // the web server above
  Connectivitizer.begin("czd_...", "living-room-lamp");  // device key, and the device's name
}

void loop() { server.handleClient(); }
```

The device appears in your workspace the first time it connects. An app then reaches it by its name:

```ts
const session = await client.connect('living-room-lamp', ['api']);
const state = await (await session.fetch('api', '/state')).json();
```

## What you need

| | Where it comes from | Where it goes |
|---|---|---|
| **Device key** `czd_…` | Web app: *Credentials → Create credential → Device key* | `begin()`. One key serves any number of devices; each logs in under its own name. |
| **Name** | You choose it | `begin()`. It is how apps address the device, so it stays the same. Give the device a friendlier alias in the web app. |
| **Shared key** `czs_…` | Web app: *Credentials → Generate a shared key* (made in your browser), or `npx connectivitizer keygen`, or `cz key new` | `setSharedKey()` on the device, and the same key in the app. It is never sent to Connectivitizer. |

## Install

- **Arduino IDE**: *Tools → Manage Libraries*, search for **Connectivitizer**, *Install*; then *File → Examples → Connectivitizer*. Or `arduino-cli lib install Connectivitizer`.
- **PlatformIO**: `lib_deps = huelakesoftwaresolutions/Connectivitizer` in `platformio.ini`.
- **ESP-IDF**: `idf.py add-dependency "huelake/connectivitizer"` and use `cz.h` (see `examples/esp-idf`). The application needs the 1.5 MB app partition on the newer chips (`CONFIG_PARTITION_TABLE_SINGLE_APP_LARGE=y`).

## Examples

| Example | Path |
|---|---|
| `examples/RelayOnly` | Every connection goes through the relay. Works in every network. |
| `examples/PeerToPeer` | App and ESP32 talk directly when the networks allow it, and fall back to the relay when not. |
| `examples/platformio` | The same web server as a PlatformIO project, with Wi-Fi and keys in a file that is not committed. |
| `examples/esp-idf` | The same without Arduino, with `esp_http_server`. |
| `examples/Link` | One ESP32 calls another: it reads `GET /state` of a second device every ten seconds, and is reachable itself. |

Both Arduino examples serve `GET /state` and `POST /led`. An app reaches them with any of the Connectivitizer SDKs (.NET, TypeScript, React Native, Python, JVM); [the guides](https://connectivitizer.com/guides/llms.md) show how.

## Calling another device

An ESP32 can reach a service of another device of your workspace: a second ESP32, a Raspberry Pi, a PC.

```cpp
Connectivitizer.link("cabin", "api", 8081);        // before begin(): the service "api" of the device "cabin"
Connectivitizer.begin(DEVICE_KEY, DEVICE_NAME);

String answer;
int status = Connectivitizer.get("cabin", "/state", answer);   // in loop(): the HTTP status, or -1
```

After `link`, the other device's service is at `127.0.0.1:8081` on the ESP32. `get` and `post` are a small HTTP client for it; any other library that speaks TCP can connect to the port as well (`HTTPClient`, a WebSocket or MQTT client). The session to the other device is opened by the first connection, which takes a few seconds, and closed after 30 seconds without one. It is encrypted end to end with the shared key the other device holds, and runs peer to peer or through the relay like every session.

Two things are needed in the workspace: the device key must have *Its devices may open sessions to other devices* switched on (where the key is created or edited; without it the log says `FORBIDDEN`), and both devices hold the same shared key, or the other device's key is passed as the fourth argument of `link`.

## Firmware updates from the app

Put this line into every project, before `begin()`:

```cpp
Connectivitizer.enableUpdates("1.4.0");   // this firmware's version; change it with each build
```

The device can then take a new firmware from anywhere: in the Connectivitizer app, *Update firmware* in the device's menu, and choose the `firmware.bin` of the build. It goes through the same end-to-end encrypted session as everything else, so only an app that holds the shared key can update the device; the update service answers nothing from the local network. With ESP-IDF: `cz_update_add(&config, "1.4.0")` before `cz_agent_create`, `cz_update_start(agent)` after it (`cz_update.h`).

- The new firmware is written to the free app slot while the running one keeps working, and checked as a whole (complete, undamaged, built for this chip) before the device restarts with it.
- After the restart it is on trial: it is kept once it is online. If it crashes or is not online within 5 minutes (`CZ_UPDATE_TRIAL_SECONDS`), the device goes back to the firmware before it by itself.
- Every firmware installed this way should call `enableUpdates()` too, or the next update needs the cable.
- It needs a partition table with two app slots: the Arduino default has them (two of 1.25 MB on a 4 MB board), *Huge APP* and *No OTA* do not. With ESP-IDF, `examples/esp-idf` has a `partitions.csv` with two slots of 1.875 MB and `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`, which the trial needs.
- It costs one of the 4 services (`update`) and about 30 KB of flash.

## Reference

| Call | Meaning |
|---|---|
| `setSharedKey(key)` | A key apps must hold to reach the device. Call again to add more (up to 4), for example one per app. |
| `expose(name, port, host, protocol)` | Makes a TCP service reachable under `name`. `host` may be another machine in the same network; leave it out for the ESP32 itself. Up to 4 services. |
| `link(device, service, port, sharedKey)` | Makes `service` of another device reachable at `127.0.0.1:port` on the ESP32. Up to 2 links (`CZ_MAX_LINKS`). |
| `get(device, path, response)`, `post(device, path, body, response)` | An HTTP request to a linked device. Returns the HTTP status, or -1 when the device was not reached in time. |
| `linkPort(device)`, `links()` | The port of a link, and how many sessions the ESP32 has open to other devices. |
| `setPeerToPeer(false)` | Never connect directly; always use the relay. |
| `setReplaceWhenFull(true)` | When there is no memory for a new connection next to the running one, end the running one instead of refusing the new one (`DEVICE_REJECTED`). For a device used from one place at a time; see *Sessions* below. ESP-IDF: `config.replace_when_full`. |
| `setAppVersion(version)` | Your firmware's version, shown in the web app next to the device (`app_version` in `cz_config`). Without it the library's version is shown there. |
| `enableUpdates(version)` | New firmware from the Connectivitizer app; see *Firmware updates from the app* above. Before `begin()`. |
| `setLog(Serial)` | Print what the library does. |
| `begin(deviceKey, name)` | Start. Returns false when a setting is not valid. |
| `connected()`, `sessions()`, `refused()`, `lastError()` | State, for a status LED or a display. |
| `end()` | Stop and free everything. |

Settings are made before `begin()`. The library runs in a task of its own; `loop()` does not have to call it.

## What it does and what it costs

- **Peer to peer** uses UDP: within the same Wi-Fi by the local address, across the internet by hole punching through the routers, and over IPv6 where the router hands out IPv6 addresses. That last one is what makes a phone on mobile data reach the device directly, since mobile IPv4 goes through the carrier's NAT. The library switches IPv6 on for the Wi-Fi (or Ethernet) interface itself when it connects; a sketch does not have to call `WiFi.enableIPv6()`. With `setLog(Serial)` every session logs the addresses both sides offered, and either the address the app was reached at or why the session went through the relay; [the troubleshooting guide](https://connectivitizer.com/guides/troubleshooting.md) explains the lines.
- **Services are TCP ports.** Whatever serves the port works unchanged: the core's `WebServer`, ESPAsyncWebServer, `esp_http_server`, WebSockets included. The service sees an ordinary local connection.
- **Encryption** between app and device is the Noise handshake `NNpsk0+hfs` with your shared key (protocol revision 3, section 4a): each connection agrees on fresh keys with X25519 and ML-KEM-768 together (FIPS 203, post-quantum), then ChaCha20-Poly1305 and SHA-256. Recorded traffic stays unreadable even if the shared key leaks later, unless both X25519 and ML-KEM are broken, by a quantum computer too. The relay forwards ciphertext. Connectivitizer never receives the shared key.
- **Session grants** carry a hybrid signature (`ML-DSA-44+ES256`, protocol section 2): the device checks both the ML-DSA-44 signature (FIPS 204) and the ECDSA P-256 one and acts on the grant only when both are valid.
- **Connections to the platform** use the TLS of the board package (`esp_tls`) and trust the two Let's Encrypt root certificates that are compiled in (`src/port/cz_roots.h`).
- **Sessions:** one app at a time by default; a new connection replaces the old one once its end-to-end handshake has shown that it holds a shared key. Until then both run side by side (for a few seconds), so a caller without the key cannot end the session of one who has it. A new connection needs 64 KB of free heap next to a running session if it can reach the device directly (`CZ_DIRECT_SESSION_HEAP`), 88 KB through the relay (`CZ_SESSION_HEAP`); with less it is refused instead (`DEVICE_REJECTED`). On an ESP32-C3 that means a new app on the same network takes over from a running direct session, while one through the relay, or one next to a relay session, is refused, unless `setReplaceWhenFull(true)`: then the running session ends at once to make room. That happens before the newcomer has shown that it holds the key, so anyone the workspace's access rules let connect can end the running session; leave it off where that matters. Set `-DCZ_MAX_SESSIONS=2` to allow more. Six simultaneous requests per session (`CZ_MAX_STREAMS`). Each link has a session of its own while it is in use; those are not replaced by apps that connect.
- **Memory:** an idle device holds one TLS connection to the platform and about 23 KB besides (two 8 KB buffers for signaling and the key document, and the three grant keys with their ML-DSA halves). A session adds about 17 KB and its grant (about 4 KB). Through the relay it also holds a second TLS connection; peer to peer it holds KCP buffers instead (at most about 50 KB under load, `CZ_KCP_WINDOW`). With the board packages' fixed TLS buffers one TLS connection is roughly 40 KB. For a few milliseconds the shared-key handshake borrows up to about 17 KB of heap (its state and ML-KEM) and each grant check about 9 KB (ML-DSA); none of that is kept, and none of it is on a task's stack. These figures are estimates. Measured on an ESP32-S3 with version 1.0 (Arduino core 2.0.17, a web server and one link): 207 KB free while online and idle; a session the ESP32 opened costs about 21 KB peer to peer and about 65 KB through the relay; with an app connected through the relay at the same time the lowest free heap was 67 KB. After the sessions ended the free heap was back at 205 KB. Version 2.0 needs about 12 KB more while idle and about 8 KB more per session; it has not been measured on a chip yet. Check `ESP.getFreeHeap()` on your board.
- **Stack:** the library runs on a task of its own with 16 KB (Arduino: `CZ_TASK_STACK`; ESP-IDF: the task you start, 16 KB in `examples/esp-idf`), which the TLS handshakes need; ML-KEM, ML-DSA and the grant check use about 2.5 KB of it at most, because their large temporaries are on the heap. The sketch's `loop()` task is not used.
- **Flash:** the sketch of the example is about 1,050 KB on an ESP32, most of which is Wi-Fi and TLS from the board package; ML-KEM and ML-DSA add about 21 KB of it.
- **Time:** the device takes the time from the platform; no NTP is needed. It keeps it on a 64-bit clock, so it does not wrap around after 49.7 days of uptime.
- **Reconnecting:** after a refusal or a lost connection the device waits a random time from a back-off that doubles up to 5 minutes, longer when the platform asks for it (`Retry-After`); a device that has been online waits 1 to 5 s first. It stops only when the platform withdrew its key. Running sessions are not ended when the connection to the platform is lost: sessions opened to the device run on, and those it opened (links) renew their lease and report on the new connection. A request the platform answers with `RATE_LIMITED` is made again only after the `retryAfter` it names.
- **Grant keys:** the device keeps at most three. It forgets those the platform's `welcome` does not name (`grantKeys`) and those a newly fetched key document no longer lists, and fetches the document when it meets an unknown key id, at most once in 30 s (longer when the platform answers `429` with `Retry-After`).

## Chips and board packages

| | Checked how |
|---|---|
| ESP32, ESP32-S2, ESP32-S3, ESP32-C3 with Arduino core 2.0.17 | Both Arduino examples compile (PlatformIO `espressif32` 6.12.0). |
| ESP32, ESP32-S2, ESP32-C2, ESP32-C5, ESP32-C6, ESP32-C61 with ESP-IDF 5.5 | The library as a component and `examples/esp-idf` compile and link (`espressif/idf:release-v5.5`). |
| The protocol code itself | Runs on a PC (`host/`) against the control plane and the relay, with the .NET library and the TypeScript SDK as the calling side, through the relay and peer to peer. |
| Calling another device (`link`) | The protocol code runs on a PC (`host/`) as the calling side against a .NET device and against itself, through the relay and peer to peer, with lease renewal and revocation. `examples/Link` compiles for ESP32, S2, S3 and C3 (Arduino core 2.0.17). On an ESP32-S3 a sketch with one link ran against a .NET device on the sandbox platform: peer to peer and through the relay, called by an app at the same time, closed after 30 idle seconds and opened again, and ended with `SESSION_REVOKED` when the right was taken from the device key. The first request took 4 s peer to peer and 6 s through the relay, because it opens the session; later ones 0.1 to 0.25 s. The other chips and a link between two ESP32s have not run on hardware. |
| Arduino core 3.x (needed for ESP32-C5 and -C6 with Arduino) | Not compiled. It is built on ESP-IDF 5, for which the library compiles. |
| ESP32-C2, -C61 | ESP-IDF only: there is no Arduino core for them. The C2 has little memory for two TLS connections. |
| On a chip | Run on an ESP32-S3 with ESP-IDF 5.5. |

## Limits

- The device key and the shared key are in the firmware. Whoever reads the flash has both; use flash encryption if that matters for your product. A device key alone lets someone register devices in your workspace and, if it allows its devices to open sessions, ask for sessions within its access rules; it does not let anyone read traffic or take part in a session without the shared key.
- A link's port is open to everything that runs on the ESP32, and to nothing else: it listens on the loopback address.
- `get` and `post` hold the whole answer in memory and block the calling task until it is there. For large answers connect to the port yourself and read in pieces.
- While a large transfer waits for a slow receiver on the relay path, the library's task waits with it (up to 15 s), and other requests of that session wait too.
- Certificates and pairing, the other way of trusting that `cz` and the .NET library offer, are not available on the ESP32: the board packages have no TLS 1.3.

## Trying it without a chip

`host/` builds the same code for a PC. `host\build.cmd` (Windows, Visual Studio 2022) or `host/build.sh` (Linux, macOS) produce `host/build/cz_host`:

```
cz_host selftest        # checks the cryptography against published test vectors and the protocol's own
                        # (docs/protocol/vectors: the hybrid handshake, hybrid grants), found from host/ or host/build/
```

`host/test/` checks the agent's behaviour against a scripted platform with a fake clock: reconnecting as protocol section 8.1 says, the clock across the 2³² ms wrap (49.7 days), a new caller replacing a running session only after its handshake, the grant keys fetched for a renewal with an unknown `kid` and forgotten when `welcome` no longer names them, `RATE_LIMITED`, sessions that outlive a lost connection to the platform, and the hybrid handshake and grants (the tests sign them with ML-DSA-44 and ES256 as the control plane does, a lease renewal that takes two mux frames included). It runs in Docker, with AddressSanitizer and UndefinedBehaviorSanitizer:

```
docker run --rm -v "$PWD":/czlib:ro -v "$PWD/host/test":/t gcc:13 sh /t/build.sh
```

## Third-party source in this library

Compiled in unchanged, under `src/vendor/`; licences in `third-party/`. mlkem-native and mldsa-native are each one file there: their single compilation unit with the files it includes inlined by `extras/amalgamate.py` (the Arduino IDE compiles every `.c` file under `src/`, and their other `.c` files would be compiled twice). `mlkem_native_config.h` and `mldsa_native_config.h` are this library's configuration of them: ML-KEM-768 and ML-DSA-44 only, portable C, verification only for ML-DSA, the RAM-saving variant, temporaries on the heap.

| | Used for | Licence |
|---|---|---|
| Monocypher 4.0.2 (Loup Vaillant) | X25519, ChaCha20-Poly1305 | BSD-2-Clause or CC0 |
| KCP, revision b1a7a21 (Lin Wei) | Reliable stream over UDP for peer-to-peer | MIT |
| micro-ecc, revision 541b3a7 (Ken MacKay) | Verifying the ES256 half of the platform's signature on session grants | BSD-2-Clause |
| mlkem-native 2.1.0, revision 4d69d6b (PQ Code Package) | ML-KEM-768 in the shared-key handshake | Apache-2.0, ISC or MIT; used under MIT |
| mldsa-native 2.1.0, revision c9999d7 (PQ Code Package) | Verifying the ML-DSA-44 half of the platform's signature on session grants | Apache-2.0, ISC or MIT; used under MIT |
