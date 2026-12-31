# API29 saved Wi-Fi fixture selection

Exact protected source `6cae9b11` and candidate `273e485` both failed the same
five lifecycle cases on the disposable API29 emulator in Actions runs
[46666610097](https://github.com/nd4y/syn443-android/actions/runs/46666610097) and
[46672481337](https://github.com/nd4y/syn443-android/actions/runs/46672481337).
The first failure was inside the Wi-Fi return helper, before the Stop/new-owner
assertions. Its closed snapshot was `NoNetwork` / `network_unavailable` /
`wifi=false`; subsequent cases were Off with no physical Wi-Fi. This establishes
the missing fixture connectivity, not the cause of Android's reassociation
failure or a VPN runtime defect. That trigger remains unverified.

Android10 has no `cmd wifi connect-network` operation. Its public
`WifiManager.enableNetwork` API explicitly selects a saved network when its
second argument is true. Although deprecated for ordinary apps targeting Q,
the exact [Android10 Wi-Fi service](https://android.googlesource.com/platform/frameworks/opt/net/wifi/+/android-10.0.0_r47/service/java/com/android/server/wifi/WifiServiceImpl.java)
admits callers holding `NETWORK_SETTINGS` (`isTargetSdkLessThanQOrPrivileged`,
`enforceChangePermission`, `enableNetwork`). The [public SDK implementation](https://android.googlesource.com/platform/frameworks/base/+/android-10.0.0_r47/wifi/java/android/net/wifi/WifiManager.java)
forwards that operation without a client-side target-SDK rejection.

Only the API29 test fixture reselects the single saved, quoted `AndroidWifi`
configuration with exactly open key management and no PSK or WEP key. It cannot
add a network, select a supplied name, use a hidden API or run on a physical
device. It requires the debug emulator, airplane mode and a dedicated
instrumentation opt-in. The packaged runner supplies that opt-in only after
checking GitHub Actions, emulator serial and the exact `syn443-ci` AVD name.
`NETWORK_SETTINGS` and `ACCESS_WIFI_STATE` are adopted only around the public
SDK lookup/selection and dropped in `finally`. Production source, manifest and
permissions are unchanged. Radio enable is bounded to eight seconds; there is
one selection request and no retry or configuration reset inside a scenario.

Every existing outage scenario still observes actual physical Wi-Fi loss and
the app's NoNetwork state. Return still requires ConnectivityManager's physical
Wi-Fi with INTERNET, NOT_VPN, NOT_SUSPENDED and VALIDATED, followed by the
unchanged VPN traffic, owner, epoch, Stop and restart-budget assertions. These
tests establish VPN recovery after real Android connectivity events; the API29
fixture does not establish automatic AP reassociation. API35/37 association
behavior is unchanged. No LTE, real-device or captive-portal acceptance is added.

The public runner now preserves only three fixed fixture-stage codes on an owned
lifecycle deadline: `unavailable_before_test`, `unavailable_after_enable`, and
`association_unavailable`. It publishes no SSID, credentials, raw configuration,
PID or arbitrary exception details. Python tests cover the closed diagnostic
vocabulary and runner guard admission. The previous ordinary test inventory is
preserved. Kotlin compilation and fresh exact-source API29/35/37 outcomes must
come from GitHub Actions; source inspection and fixture repair are not acceptance.

After the reboot stage the enrollment driver also requires the same
disposable network. On API 29, if a fresh app observation still reports
it missing after 12 seconds, the driver may request selection once using
the same guarded helper. The 70-second limit does not change. The request
must finish with the shell identity dropped. Only an independent app-UID
observation of an eligible network permits the VPN scenario to start.
