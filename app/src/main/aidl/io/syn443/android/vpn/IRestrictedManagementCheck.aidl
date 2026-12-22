package io.syn443.android.vpn;

// Private, same-UID observation of one managed peer's control path.
interface IRestrictedManagementCheck {
    // 0 pending, 1 consumed exactly once, -1 closed or unavailable.
    int take();
    oneway void cancel();
}
