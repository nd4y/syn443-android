# AC13 resource series

[AC13 and ENG-08](spec/TECHNICAL_SPEC_RU.md) require physical evidence. The
offline checker covers one continuous series for either 24 hours of mixed use
or eight hours of idle. Its only positive result is `resourceSeries=consistent`
with `physicalAcceptance=not_evaluated`. The same result is possible for a
synthetic fixture. It never grants a release or marks a requirement verified.

## USB collection for a running debug VPN

Use the read-only collector with a single connected USB phone, its exact
serial and the SHA-256 of the installed, signed base APK. Choose a new
absolute path in a private directory outside the repository. Use a fresh
session nonce per run and keep the planned schedule and returned digest
separately. Do not pass a login token or a device ID as the nonce.

```sh
python3 tools/collect_endurance_receipt.py --collect-usb \
  --serial "$USB_SERIAL" --apk-sha256 "$INSTALLED_SHA256" \
  --session "$NONCE" --scenario trial --interval-ms 60000 --late-ms 10000 \
  --output "$PRIVATE_TRIAL_PATH"
```

The trial has three points. The full checker rejects a trial as endurance
evidence. A separate run with `--scenario mixed`, a new nonce and a new
output path schedules a 24-hour series. A five-minute interval gives 289
points including both ends. Provide the workload independently.

The collector checks transport, boot, APK path, both process identities,
VPN and login generations before and after each sample. It hashes the APK
at the beginning and end. A session needing reauthentication, an inactive
engine, a late sample or a cached response stops collection. Do not run a
second resource sampler. Only the validated fields below enter the file.

An attached USB run cannot establish natural Doze or unplugged battery
usage. This tool never changes VPN, power, screen or network settings.

## Input and collection

Use a separate private receipt for each run. Before collection, record the
scenario (`mixed` or `idle`), a fresh random run nonce (32 lowercase hexadecimal
characters), the planned sampling interval and maximum allowed lateness in
milliseconds. Keep the plan outside the receipt. The nonce identifies this run
only. It must be independent of device identifiers, accounts and credentials.

The single UTF-8 JSON object has the following closed layout.

| Field | Value |
| --- | --- |
| `schemaVersion` | Integer 1 |
| `scenario` | The planned scenario |
| `samples` | Array in observation order |
| `samples[].session` | The run nonce from the collector |
| `samples[].bootCount` | Android boot counter at this reading |
| `samples[].generation` | Current VPN intent generation from `status` |
| `samples[].resources` | Unmodified JSON object from the [resources v1](resource-observation.md) operation |

Capture generation and boot count consistently on both sides of each reading.
Abort on a changed owner. Store only the fields above. The compact diagnostic
bundle omits the windows and cannot substitute for the original snapshots.
Keep operator records, digests, device and build provenance, actual workload,
traffic counts and OS observations private. Never commit a receipt or print a
full status response. This tool performs no collection and makes no network,
ADB, power or VPN changes.

Pin the exact byte SHA-256 at collection time in the independent trusted run
record. Recomputing an expected digest from the file under review defeats the
check. A digest detects replacement after capture. It cannot authenticate the
collector or detect an invented observation signed off at the source.

## Offline verification

Run from the Android repository with values from the trusted record.

```sh
python3 tools/check_endurance_receipt.py "$RECEIPT" \
  --sha256 "$EXPECTED_SHA256" --session "$RUN_NONCE" --scenario "$SCENARIO" \
  --interval-ms "$PLANNED_INTERVAL_MS" --late-ms "$PLANNED_LATENESS_MS"
```

Exit 0 means the pinned resource series is consistent. A rejected file or plan
returns a nonzero status and a bounded reason without filenames or raw fields.
The parser accepts at most 8 MiB. This is a local input bound.

- The first uncached reading anchors the device elapsed-time clock. Each later
  reading is due at its original slot. A final partial interval ends at the
  required duration. Maximum lateness must be shorter than the smallest
  interval so the slots cannot overlap. Plan for at least 30 seconds between
  admitted samples, including the last one. The 30 seconds come from the
  sampler cache. AC13 specifies no particular periodic collection cadence.
- Each sample must have both controller and engine readings, current CPU time
  and RSS. Nullable thread and descriptor counts remain unknown. The initial
  baseline or previously measured window contributes no earlier CPU time.
  Subsequent windows must reconcile exactly with preceding elapsed time,
  uptime, CPU deltas and CPU permille, including the sampler's clock bracket.
- Missing, cached, extra or out-of-order readings, invalid counters, unknown
  fields, duplicate keys, new sessions, reboot, intent changes and process
  discontinuities invalidate the single series. Preserve failed runs. A
  restart needs separate incident evidence. Never splice two sessions or
  replace missing readings with zeroes.

## Remaining physical evidence

The summary shows first, last and peak RSS and cumulative CPU per role. AC13
still needs analysis of the full memory trend, crash and restart records and
the applicable resource budgets. The checker cannot infer the actual workload,
network availability, power state or natural Doze from elapsed and awake time.
USB power, a dark screen or forced idle alone cannot establish natural Doze.
Avoid a polling or wakeup schedule that would itself prevent sleep.

[NFR-05](spec/TECHNICAL_SPEC_RU.md) needs separate matched measurements on the
same device. Record screen state, network and battery optimization conditions.
Compare added idle RSS against the client without diagnostics (target at most
30 MiB) and CPU during stable idle over one hour (less than one additional
percentage point). Compare battery loss against minimal checks over eight
hours of controlled idle on battery (at most three additional percentage
points). A single resource series cannot establish these differences.

GitHub Actions runs the synthetic parser tests via `unittest` discovery. They
cover data integrity and chronology only. The physical runs remain separate.
