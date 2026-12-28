# REA report: test F-Droid

- File: `app.apk`  
- Size: 12.2 MB (unpacked 24.6 MB, 973 files)  
- SHA-256: `dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959`

## Key findings

- allowBackup is on: app data can be copied out with adb backup. Set it to false if the data is private.
- Cleartext (http) traffic is allowed.
- Permission `REQUEST_INSTALL_PACKAGES`: can install APKs (needed for self-update; Play Store restricts it).
- 3 exported component(s) without a permission; check each is meant to be public.
- 551 readable text files (JS/HTML/JSON). Anyone can unzip the APK and read your web source and data. Nothing is encrypted.

## Summary

- Frameworks: Kotlin (runtime files present)
- Package `org.fdroid.fdroid` vNone (None), minSdk None, targetSdk None
- Possible secrets: **0 serious**, 1 minor
- Readable text files: 551, media: 196, high-entropy unknown (maybe encrypted/packed): 0

## Size by part

| Part | Files | Compressed |
|---|---:|---:|
| Code (dex) | 3 | 7.8 MB |
| Resources | 704 | 2.8 MB |
| Other | 19 | 1.2 MB |
| Signing | 147 | 107.8 KB |
| Assets | 96 | 66.6 KB |
| Native libs (.so) | 4 | 36.5 KB |

Biggest files:

- `classes.dex`: 3.6 MB
- `classes2.dex`: 3.6 MB
- `resources.arsc`: 2.2 MB
- `org/bouncycastle/pqc/legacy/picnic/lowmcL5.bin.properties`: 731.7 KB
- `classes3.dex`: 569.1 KB
- `org/bouncycastle/pqc/legacy/picnic/lowmcL3.bin.properties`: 340.0 KB
- `res/i5.png`: 146.4 KB
- `org/bouncycastle/pqc/legacy/picnic/lowmcL1.bin.properties`: 114.6 KB
- `res/_J.png`: 82.3 KB
- `res/rM.png`: 49.9 KB
- `assets/PublicSuffixDatabase.list`: 41.5 KB
- `META-INF/CIARANG.SF`: 38.8 KB
- `META-INF/MANIFEST.MF`: 34.9 KB
- `res/aY.png`: 17.0 KB
- `res/Ru.png`: 12.2 KB

## Secrets scan (values masked)

| Severity | Type | Where | Value | Note |
|---|---|---|---|---|
| low | Generic secret assignment | `META-INF/org/jetbrains/kotlinx/kotlinx-serialization-core-jvm/verification.properties` | `TRBZ…**** (26 chars)` | Likely a false positive unless the value is real. |

## Manifest

- allowBackup: true, debuggable: None, cleartext traffic: true

Permissions:

- `android.permission.ACCESS_LOCAL_NETWORK`
- `android.permission.ACCESS_NETWORK_STATE`
- `android.permission.ACCESS_WIFI_STATE`
- `android.permission.BLUETOOTH`
- `android.permission.BLUETOOTH_ADMIN`
- `android.permission.BLUETOOTH_ADVERTISE`
- `android.permission.BLUETOOTH_CONNECT`
- `android.permission.BLUETOOTH_SCAN`
- `android.permission.CAMERA`
- `android.permission.CHANGE_NETWORK_STATE`
- `android.permission.CHANGE_WIFI_MULTICAST_STATE`
- `android.permission.CHANGE_WIFI_STATE`
- `android.permission.ENFORCE_UPDATE_OWNERSHIP`
- `android.permission.FOREGROUND_SERVICE`
- `android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE`
- `android.permission.FOREGROUND_SERVICE_DATA_SYNC`
- `android.permission.INTERNET`
- `android.permission.MANAGE_EXTERNAL_STORAGE`
- `android.permission.POST_NOTIFICATIONS`
- `android.permission.QUERY_ALL_PACKAGES`
- `android.permission.READ_EXTERNAL_STORAGE`
- `android.permission.RECEIVE_BOOT_COMPLETED`
- `android.permission.REQUEST_DELETE_PACKAGES`
- `android.permission.REQUEST_INSTALL_PACKAGES`
- `android.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION`
- `android.permission.WAKE_LOCK`
- `android.permission.WRITE_EXTERNAL_STORAGE`
- `android.permission.WRITE_SETTINGS`
- `org.fdroid.fdroid.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`
- `org.fdroid.fdroid.permission.UPDATE_REPOS`

Exported components without a permission:

- activity: org.fdroid.ui.panic.PanicActivity
- activity: org.fdroid.ui.panic.PanicResponderActivity
- activity: org.fdroid.MainActivity

## Protection check

Readable text files can be read by anyone who unzips the APK. High-entropy files with unknown format are the ones that may be encrypted or packed:

- none found

Native libraries: libandroidx.graphics.path.so (ABIs: arm64-v8a, armeabi-v7a, x86, x86_64)
Signature files: META-INF/CIARANG.SF, META-INF/CIARANG.RSA

Code: 12488 classes decompiled, 15 with 1-2 letter names (mostly readable names)

Top packages:

- `androidx.compose` (4017)
- `org.bouncycastle` (1776)
- `kotlin.reflect` (1086)
- `org.fdroid` (1082)
- `io.ktor` (461)
- `com.google` (372)
- `kotlinx.coroutines` (350)
- `androidx.core` (294)
- `kotlinx.serialization` (245)
- `ch.qos` (242)

## Hosts the app talks to (from strings)

- `logback.qos.ch` (10)
- `keepandroidopen.org` (9)
- `f-droid.org` (8)
- `www.slf4j.org` (8)
- `github.com` (7)
- `liberapay.com` (4)
- `opencollective.com` (4)
- `android.googlesource.com` (4)
- `example.org` (3)
- `xml.org` (2)
- `gitlab.com` (2)
- `youtrack.jetbrains.com` (2)
- `mirror.example.org` (2)
- `newpipe.net` (2)
- `fdroidorg6cooksyluodepej4erfctzk7rrjpjbbr6wx24jh3lqyfwyd.onion` (2)
- `dotsrccccbidkzg7oc7oj4ugxrlfbt64qebyunxbrgqhxiwj3nl6vcad.onion` (2)
- `ftpfaudev4triw2vxiwzf4334e3mynz7osqgtozhbc77fixncqzbyoyd.onion` (2)
- `lysator7eknrfl47rlyxvgeamrv7ucefgrrlhk7rouv3sna25asetwid.onion` (2)
- `mirror.ossplanetnyou5xifr6liw5vhzwc2g2fmmlohza25wwgnnaw65ytfsad.onion` (2)
- `fdroid.tetaneutral.net` (2)
- `ftp.agdsn.de` (2)
- `ftp.fau.de` (2)
- `ftp.gwdg.de` (2)
- `ftp.lysator.liu.se` (2)
- `mirror.cyberbits.eu` (2)
- `mirror.eu.ossplanet.net` (2)
- `mirror.fcix.net` (2)
- `mirror.kumi.systems` (2)
- `mirror.level66.services` (2)
- `mirror.ossplanet.net` (2)

---
Static analysis only. The app was never run. Only use on apps you own.
