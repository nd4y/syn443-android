# Disposable-emulator native startup evidence

The exit trap runs a bounded read-only helper when an Actions emulator suite
fails. The suite keeps its original exit code.

Collection requires GitHub Actions, `adb -e`, ranchu/goldfish hardware and the
QEMU property. It reads up to 400 crash-buffer entries and 1000 main-buffer entries
plus the emulator clock. The main-buffer query requests `Go:E` and
`runtime/cgo:F`. Each of the five ADB calls has a five-second deadline, and the
wrapper has a 30-second deadline.

The parser accepts only an exact engine-process SIGABRT tombstone in the last
120 seconds and same-owner Go/cgo headers from the preceding five seconds. Process IDs,
timestamps, package metadata and all message contents remain in RAM. The known
synthetic native panic is marked separately; old or foreign crashes are excluded.
Missing, malformed, truncated or ambiguous evidence stays explicitly unknown.

The JSON line contains the schema version and fixed values for status, precursor,
cause family, synthetic intent and thread class. The cause families cover runtime
panic, threads, memory, garbage collection, stack, signal, concurrency and cgo.
The parser handles the space-padded epoch format. Synthetic parser, collector
and privacy fixtures run in the Actions documents job.
[Go Android runtime logging](https://go.dev/src/runtime/write_err_android.go)
[Android log formatting](https://android.googlesource.com/platform/system/logging/+/refs/heads/main/liblog/logprint.cpp)
