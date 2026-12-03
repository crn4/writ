# writ for Android

A Jetpack Compose app with a `VpnService` on top of the phone core (`agent/cmd/writ-android`, see `docs/agent.md`, "Phone"). As on the iPhone, the phone is a personal device of `me` and a client only.

```
android/
  build-core.sh      builds the Go core as libwrit.so (NDK 30.0.16248370, arm64, 16 KiB pages) into app/src/main/jniLibs (not in git); Gradle runs it before every build
  app/               the app (de.klementev.writ): Core.kt (JNI), Store.kt, WritVpn.kt (the VPN service), the screens, Join.kt (QR and codes)
```

Build with the Android SDK (platform 37, build-tools 36.0.0), NDK 30.0.16248370, Go and JDK 17 or later:

```sh
cd android && ./gradlew assembleDebug testDebugUnitTest
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The VPN: the service builds the interface with the phone's IPv6 address as a /128, the network's /48, the phone's IPv4 address as a /32 (192.0.0.8 until the core knows it), 100.64.0.0/10, the chosen gateways' prefixes, and the core's virtual DNS address (`virtual_dns` from `Inspect`) as the device's only DNS server. The app excludes itself from its own VPN, so the core's sockets (anchors, relays, WireGuard, the system resolvers) use the normal network and never loop into the tunnel. Android has no per-domain DNS: the core answers the network's names and forwards others to the resolvers of the default network while no gateway is chosen (`docs/agent.md`, "DNS"); names the core keeps local (`*.home.arpa`, `.local`, private reverse zones) do not resolve while the VPN is on without a gateway, and TCP DNS is not served. A change of the phone's IPv4 address or of the chosen prefixes needs a new interface: the service establishes it first, then stops the core and starts it on the new descriptor (the freshness state survives on disk). The service stops the VPN when the core stops on its own and shows why. The service starts, stops and restarts the core, and passes it network changes and wake-ups, on one thread of its own; a second thread only waits for the core's changes.

The keys are sealed with an AES-GCM key of the Android Keystore (this device only) in `noBackupFilesDir`, with the network package, the ledger and the chosen gateways; backups and device transfer are disabled. Joining uses the camera (CameraX) and ZXing to read the invitation's QR code, then the same codes as the iPhone.
