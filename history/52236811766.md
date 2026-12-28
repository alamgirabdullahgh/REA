# REA report: Notepad-simple-notes_1.46.0_apkcube.apk

- File: `app.apk`  
- Size: 7.3 MB (unpacked 14.7 MB, 1332 files)  
- SHA-256: `18db6aad8ec63366e5e14cfb826bf001ec70b7af53e58a76eb784d57e2ab6913`

## Key findings

- **CRITICAL**: Private key block in `classes2.dex`. Remove from the app.
- **HIGH**: JWT in `classes2.dex`. Check if long-lived.
- Google/Firebase web key present (normal). Make sure it is restricted to your app and the APIs you use.
- allowBackup is on: app data can be copied out with adb backup. Set it to false if the data is private.
- 2 exported component(s) without a permission; check each is meant to be public.
- 1 high-entropy file(s) of unknown format: possibly encrypted or packed.

## Summary

- Frameworks: Kotlin (runtime files present)
- Package `com.atomczak.notepat` vNone (None), minSdk None, targetSdk None
- Possible secrets: **2 serious**, 1 minor
- Readable text files: 937, media: 315, high-entropy unknown (maybe encrypted/packed): 1

## Size by part

| Part | Files | Compressed |
|---|---:|---:|
| Code (dex) | 2 | 4.6 MB |
| Resources | 1048 | 2.1 MB |
| Other | 175 | 265.9 KB |
| Signing | 84 | 119.6 KB |
| Assets | 23 | 98.0 KB |

Biggest files:

- `classes.dex`: 3.1 MB
- `resources.arsc`: 1.6 MB
- `classes2.dex`: 1.5 MB
- `com/google/api/client/googleapis/google.p12`: 74.7 KB
- `META-INF/CERT.SF`: 54.0 KB
- `META-INF/MANIFEST.MF`: 50.9 KB
- `com/google/api/client/googleapis/google.jks`: 42.2 KB
- `okhttp3/internal/publicsuffix/publicsuffixes.gz`: 33.2 KB
- `assets/help_de.html`: 9.4 KB
- `assets/help_ja.html`: 9.3 KB
- `assets/help_pl.html`: 9.2 KB
- `assets/help_fr.html`: 9.2 KB
- `assets/help_nl.html`: 9.0 KB
- `assets/help_es.html`: 8.9 KB
- `assets/help_pt.html`: 8.8 KB

## Secrets scan (values masked)

| Severity | Type | Where | Value | Note |
|---|---|---|---|---|
| critical | Private key block | `classes2.dex` | `----…**** (27 chars)` | Remove from the app. |
| high | JWT | `classes2.dex` | `eyJh…**** (3084 chars)` | Check if long-lived. |
| medium | Google API key (AIza…) | `resources.arsc` | `AIza…**** (39 chars)` | Firebase/Google web keys are public by design, but restrict them in Cloud Console. |

## Manifest

- allowBackup: true, debuggable: None, cleartext traffic: None

Permissions:

- `android.permission.ACCESS_ADSERVICES_AD_ID`
- `android.permission.ACCESS_ADSERVICES_ATTRIBUTION`
- `android.permission.ACCESS_ADSERVICES_TOPICS`
- `android.permission.ACCESS_NETWORK_STATE`
- `android.permission.FOREGROUND_SERVICE`
- `android.permission.INTERNET`
- `android.permission.USE_BIOMETRIC`
- `android.permission.USE_FINGERPRINT`
- `android.permission.WAKE_LOCK`
- `com.atomczak.notepat.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`
- `com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE`
- `com.google.android.gms.permission.AD_ID`

Exported components without a permission:

- activity: com.atomczak.notepat.MainActivity
- provider: com.atomczak.notepat.external.AtoDataProvider

## Protection check

Readable text files can be read by anyone who unzips the APK. High-entropy files with unknown format are the ones that may be encrypted or packed:

- `com/google/api/client/googleapis/google.p12` 74.7 KB (entropy 8.0)

Native libraries: none (ABIs: -)
Signature files: META-INF/CERT.SF, META-INF/CERT.RSA

Code: 11680 classes decompiled, 3543 with 1-2 letter names (obfuscated)

Top packages:

- `com.google` (7823)
- `com.inmobi` (834)
- `androidx.core` (224)
- `androidx.work` (180)
- `io.reactivex` (178)
- `androidx.appcompat` (160)
- `kotlinx.coroutines` (153)
- `androidx.room` (121)
- `com.atomczak` (107)
- `Y2` (73)

## Hosts the app talks to (from strings)

- `support.google.com` (105)
- `youtu.be` (20)
- `www.googleapis.com` (18)
- `www.google.com` (17)
- `play.google.com` (12)
- `www.googletagmanager.com` (10)
- `github.com` (9)
- `googleads.g.doubleclick.net` (8)
- `drive.google.com` (8)
- `goo.gle` (7)
- `atomczak.com` (5)
- `firebase.google.com` (5)
- `developers.google.com` (4)
- `accounts.google.com` (4)
- `goo.gl` (3)
- `bit.ly` (3)
- `app-measurement.com` (2)
- `pagead2.googlesyndication.com` (2)
- `google.com` (2)
- `supply.inmobicdn.net` (2)
- `www.inmobi.com` (2)
- `g.co` (1)
- `ns.adobe.com` (1)
- `admob-gmats.uc.r.appspot.com` (1)
- `csi.gstatic.com` (1)
- `fundingchoicesmessages.google.com` (1)
- `imasdk.googleapis.com` (1)
- `issuetracker.google.com` (1)
- `youtrack.jetbrains.com` (1)
- `169.254.169.254` (1)

---
Static analysis only. The app was never run. Only use on apps you own.
