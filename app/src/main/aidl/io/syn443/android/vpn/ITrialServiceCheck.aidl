package io.syn443.android.vpn;

// Private same-UID capability for one candidate-path service observation.
interface ITrialServiceCheck {
    // Null while pending, 1..6144 untrusted bytes once, empty on terminal failure.
    byte[] take();
    oneway void cancel();
}
