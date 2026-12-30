# Test frame and route observation boundaries

Exact Actions43701380800/5b9ec93240dc288e0b0ed719262510851105aa8e
reported two distinct failures. API35 ChatUiTest's recreation case applied a
TestMonotonicFrameClock frame on DefaultDispatcher-worker-3 and Android rejected
view layout from that thread. The pinned Compose1.12.1 test sources document the
legacy UnconfinedTestDispatcher default and recommend the same-version junit4.v2
API with StandardTestDispatcher. The initial change covered the chat rule. Actual
Activity/title/status, five recreation and five background transitions remain.
No application dispatcher, exception suppression or timing sleep is substituted.

In a later [API 29 run](https://github.com/nd4y/syn443-android/actions/runs/52405717908/job/162126130714)
the application process exited during account recreation. Android recorded
reentrant measure and layout in dispatchDraw. The last failed result lacked a
precise stage. A [separate API 35 run](https://github.com/nd4y/syn443-android/actions/runs/52400680156/job/162110560319)
reported a slot writer failure during archive screen disposal. These traces
do not establish a shared root cause. The account lifecycle, local route
receiver and mobile destination tests now use the same v2 scheduler as chat.
Three mandatory account replacement cycles explicitly check placement on the
main looper. The original owner must be destroyed, its held read must finish
after cancellation, and the fresh owner must observe revocation followed by
an independent grant. A failed cycle terminates the test.

API29's route driver observed Online/required_https_ok with route1working,
route2failed/ssh_banner_mismatch, and route3stillchecking/not_checked. Independent
HTTPS readiness cannot authorize an assertion about the unfinished selector.
The driver now awaits one actual complete report within35seconds, preserves
membership/required-ready/selected-path assertions, requires fresh numeric ages,
and fails immediately on a wrong completed outcome. It never retries a probe or
connect, resets a fixture, or accepts Online in place of route evidence.
Seven host negatives/positive boundaries accompany the unchanged238-outcome gate.

These are test-only corrections pending exact-head Actions acceptance. They do
not prove a permanent upstream Compose/emulator RCA or physical network quality.

A separate API29 failure in the updated chat run43707907162/8db4bfbf56af1eecb9fc863f1e2dbed9dda3123d
came from the loopback fixture reader while the native engine was intentionally
fully frozen. A10-second socket read timeout escaped its executor worker and was
reported as an instrumentation Error. The fixture now closes expected idle/reset
peer streams, retains unexpected worker failures for assertions, closes every
owned socket on teardown and confirms worker retirement. The actual frozen-host
new-PID/Online/desired-On/tunnel-count assertions are unchanged. A real idle-client
case proves EOF without any false health counter; all239outcomes are mandatory.
No client exception, timeout or crash is suppressed by this test-only correction.

Exact861170bec61171440582c050d9c6c28308f26d93/43710262610 passed239onAPI29/37,
butAPI35 rejected test-reset during setup. The live status intentionally replaces
an obsolete saved engine sample with current process evidence, while the reset
guard requires the durable Stop checkpoint to be inactive too. Those are separate
observations. Setup now polls a read-only, serialized owner snapshot before the
single reset. It never reads another process's AtomicFile or retries the reset.
The tiny test-reset-ready command is rejected on release and real hardware,
returns no private state, and changes no runtime authority. Its real lifecycle
case proves no intent change and rejection of reset while an engine is active.
All original cases plus both new fixture cases make240mandatory outcomes.
