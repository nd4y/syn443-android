package io.syn443.android.vpn;

// Private same-UID capability. No provider, UI or remote-command entry point.
interface IAssignedRouteCheck {
    String start();
    String status();
    oneway void cancel();
}
