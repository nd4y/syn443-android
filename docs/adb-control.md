# Android operator access over ADB

## Read VPN, route and NetBird status and logs from the release app

On the phone, open **Диагностический архив**. Under **Чтение через ADB**,
tap **Разрешить на 15 минут**. From the computer already paired with Android,
run `python3 tools/syn443ctl.py --serial <adb-serial> --local-read status`
or replace `status` with `logs` or `capabilities`. To inspect NetBird on a
compatible release, run `python3 tools/syn443ctl.py --serial <adb-serial> --local-read overlay-status --provider netbird`.
It reports the current control connection and its direct or VLESS transport.
When the underlying state cannot be confirmed the result is `unknown`.
This read neither contacts peers nor includes peer names, addresses or proxy
settings. Older clients continue to receive the original capability list. Logs also support
`--follow-seconds 60`. An unknown engine state omits `engineActive`.

To diagnose a sign-in problem, run
`python3 tools/syn443ctl.py --serial <adb-serial> --local-read auth-status`.
It returns the current login phase, a finite reason code, and available busy
and reauthentication flags. For example, `NEEDS_REAUTH` with `ACCESS_DENIED`
means access was refused. A cold controller returns `unknown`. An older
release reports an unsupported operation. On a debug pilot the same command
without `--local-read` uses the existing private provider and filters its output.
The current reason belongs to the running controller. After a restart, use
`logs` or the local support ZIP to look for an earlier `auth_access_denied`
event in the provisioning channel. It records the denial without an account
identifier and leaves the VPN state and its current reason intact.

To inspect the latest route checks, run
`python3 tools/syn443ctl.py --serial <adb-serial> --local-read routes-status`.
Each row identifies a route by its position in the current configuration.
It reports whether the route is required, its state, and the age in milliseconds
of a fresh success or failure. Adaptive routes can also report search progress.
An empty list means the current process has no route rows to report.
Reading the snapshot does not schedule probes. Device and proxy addresses,
route names and policy contents stay on the phone.

To include the stability of each fresh, verified adaptive path, run
`python3 tools/syn443ctl.py --serial <adb-serial> --local-read routes-stability-status`.
The command requires a current local diagnostics grant. It checks the optional
capability before reading the device. A compatible device can add `stability`
with `quality` (`DEGRADED`, `STEADY` or `INSUFFICIENT`) and `samples` (0 to 5).
The count covers at most ten minutes. Zero means no usable history.
A degraded route can still be working. The field disappears when the
selection or check is no longer current. The command never starts a probe.
See [route stability](route-search-status.md#stability-of-a-usable-route).

Use `python3 tools/syn443ctl.py --serial <adb-serial> --local-read config-render`
to inspect the running configuration. The command returns protocol counts,
whether adaptive routing is active, and available DNS and route-rule counts
for the current VPN generation. An idle controller or a replaced engine
returns `unavailable`. The command reads the same redacted configuration used
by the diagnostic archive after the engine starts.

The grant expires after fifteen minutes. The owner can revoke it on the same
screen. A controller restart also ends it. Exit code 4 with
`local_consent_required` means the phone needs a fresh local grant.
The separate read endpoint checks Android shell UID and returns a closed
projection of VPN health, overlay connectivity and technical events. The CLI lists exactly the
operations available through this grant.

The Android 15 installer workflow starts a separate ordinary app UID while the
owner's grant is active. It requires access denials for all eleven read methods
(including network timing) and five private calls on that UID. Before consent
and after revocation the shell must receive a consent error for all ten CLI
reads and the separate network timing query. During the grant the shell can
read and VPN intent stays unchanged.
The app used to run this check is present only in the Android test APK.

See the [installer result](https://github.com/nd4y/syn443-android/actions/runs/45187983487).

## CLI validation

Use `capabilities` in the selected access mode. The render, cooldown and
stability views require `--local-read`. The debug list excludes them.
Both one-time and follow reads require a real event list with up to 64
entries. Unknown free text is redacted. A malformed reply produces
`invalid_reply` (exit 5), including after earlier valid follow snapshots.

The debug plan and apply commands validate the complete version 1 receipt,
including the expected previous revision, submitted digest and observed
write state. If the receipt is invalid, check the current revision before
retrying an apply. The device may already have committed it.

## Command receipts

Add `--receipt` to any command to opt in to schema version 2. Existing
scripts receive version 1 by default. Each JSON line, including a follow
snapshot or error, has an operation, state and revision. The revision is
the confirmed configuration digest when the operation exposes it. It is
`null` when unknown, including all local-read replies. There is no extra
request to fill this field. A job ID appears only for supported operations.

- `accepted` means the device acknowledged the request. Poll for the outcome.
- `completed` means the command returned a result. Check the result before
  treating a path as reachable.
- `rejected` means the request was refused.
- `unknown` means the outcome cannot be confirmed. Reconcile the current
  state before repeating a command that could change it.

Exit 0 means a valid reply was returned, including a job status reporting a
refused request. Exit 2 signals invalid arguments, 3 transport failure,
4 device refusal or unsupported access, 5 an invalid response and 130 an
interruption. A transport timeout or an interrupt can follow a successful
write. Neither triggers a second write.

Both output formats require an unambiguous UTF-8 JSON object from the
device. Duplicate keys, invalid bytes and numbers that overflow to infinity
produce `invalid_reply` with exit 5. The CLI omits the original response and
does not repeat the command. For a write, check the device state before
deciding whether to try again.

## Addressed route checks in debug builds

First check for `route-job-start` in debug capabilities. Choose an
individually checkable route from `routes-status`. Pass its route ID and
the top-level `checkContext` from that same result. If the owner or
configuration changes, read the routes again and confirm the selection.
Use the returned 32-character job ID for subsequent commands.

```text
python3 tools/syn443ctl.py --serial <adb-serial> --receipt route-job-start --route route-1 --stamp <checkContext>
python3 tools/syn443ctl.py --serial <adb-serial> --receipt route-job-status --job-id <job-id>
python3 tools/syn443ctl.py --serial <adb-serial> --receipt route-job-cancel --job-id <job-id>
```

The controller retains one manual job in memory. The receipt includes the
captured configuration revision when available. The engine has up to five
seconds from the original request to begin. A check can be `queued`,
`running` or `cancelling`. Stop polling when it becomes `finished`,
`cancelled`, `rejected` or `stale`. A finished measurement can still
report a failed route. Read `routes-status` for route health. The controller
withdraws a running static measurement only after the engine acknowledges
cancellation of its exact request. A completed measurement wins a late race.
The adaptive scheduler can reject a busy, unsupported or ineligible group.
It uses the existing check budget. A background batch has no public job ID.

An owner change, lost controller, replaced job or expired observation
window can produce `stale`. Wait at most 35 seconds for an active job.
Never use the unscoped legacy `routes-cancel` as a fallback. Job operations
are unavailable through the release local-read grant.

## Development controls

Use `python3 tools/syn443ctl.py --serial <adb-serial> capabilities` to check
access. The serial is mandatory so a command never targets whichever phone
happens to be connected first. The client calls the existing debug provider
through ADB shell. It does not open a management port.

| Operation | Result |
| --- | --- |
| `status` | VPN intent, current runtime and route status |
| `logs` | Bounded technical event history; `--follow-seconds 60` emits changed snapshots as JSON Lines |
| `diagnostic-bundle` | Redacted state, captive-portal events, current transport and IP-family availability, activation-check freshness, route totals and process counters; no peer names, profiles, config or credentials |
| `routes-status`, `routes-check`, `routes-cancel` | Current results, request checks, or cancel; add `--route route-2` to check just one route |
| `overlay-health --provider NAME` | Read the [current overlay path](managed-overlay.md#read-provider-health), network assignment, peer sample scope and assigned route check. This command uses the same consent as `overlay-status`. |
| `overlay-status --provider NAME` | Accepts `netbird`, `tailscale` and `zerotier`. Planned modules return `not_implemented`. NetBird reports management and signal status. Read peer data paths with `netbird-view`. |
| `netbird-status`, `netbird-diagnose` | Read overlay status or request one peer check on the current network. A pending reply acknowledges the queue. Read the next status to see a result. |
| `netbird-cancel --job-id <id>` | Request cancellation of the diagnostic job shown by status |
| `netbird-view --section peers --page 1` | Select a read-only peer page; `--section diagnostics` selects result pages, page0..63 |
| `vpn-start`, `vpn-stop`, `vpn-resume` | Submit a command to the durable VPN intent controller |
| `mode-get` | Current observed mode, automatic/assigned/manual source, allowed alternatives and their maximum duration. An inactive controller returns `unavailable`. |
| `mode-set --stamp <stamp> --mode WIFI --minutes 15` | Submit one temporary choice from the latest `mode-get`. Use `--mode AUTO --minutes 0` to clear a manual choice. Read `mode-get` again for the effective mode. |
| `config-plan`, `config-apply` | Validate and optionally write an unmanaged local config while the VPN is fully Off |

Read `status` to confirm the connection after submitting a command.
See [Command receipts](#command-receipts) for the exit codes.

To update a local config, run `config-plan --file <config.json>`, inspect
the returned `baseRevision` and `candidateRevision`, then supply both to
`config-apply --file <config.json> --expected-revision <baseRevision>
--expected-candidate <candidateRevision>`. The provider validates the file
again and compares both hashes before any write. The config travels over
ADB stdin into a private staging file, never as a shell argument. A timeout
does not imply that the operation failed; read the current revision before
retrying.

Debug shell supports unmanaged local configuration planning and application.
If the managed policy locks a debug `config-apply` request, `--receipt` reports
`managed_policy_locked`, state `rejected`, revision `null` and exit code 4.
Keep the assigned policy in place. Use the control panel for a managed change.
Version 1 preserves the generic `command_rejected` response.
The ordinary release supports the passive reads listed above after local
consent. Keep device output private.

The [legacy debug import](m1-vpn.md) takes a single private file. The unlocked
debug provider claims it only for a no-argument `import-file` call from shell.
The provider verifies the opened file and unlinks it before reading its
contents. Operators should still remove their input in a cleanup step if the
provider could not be reached. An active VPN or a
managed assignment rejects the import with `command_rejected`. The enrolled
emulator scenario checks both refusals, removal of the staged and claimed
files, and unchanged VPN intent, signed assignment and encrypted local config.

If the managed VPN is Off and its committed policy needs a foreground refresh,
`vpn-start` returns `policy_refresh_requires_foreground` with exit status 4.
Open SYN443 to refresh its policy, then connect. A rejected ADB command leaves
the VPN Off. An explicit connection in the app or its Quick Settings tile can
wait for that refresh and finish through the unlocked app.

## Offline archive in debug builds

Use `diagnostic-bundle` for the bounded JSON snapshot. To use a local ZIP, run
`support-bundle --output FILE`, `support-bundle-collect`,
`support-bundle-status --bundle-id ID`, `support-bundle-cancel --bundle-id ID`
and `support-bundle-export --bundle-id ID --output FILE`. Only an explicit
export creates an output file, after full hash/ZIP/manifest validation, and
never overwrites an existing path. Job IDs support polling and cancellation;
short binary grants are not printed. See [scope and protocol](offline-support-bundle.md).
The existing DEBUG shell UID restriction is unchanged; release opt-in remains
a separate requirement. No archive is uploaded automatically.

NetBird view selection returns `pending`, section, requested page and a fresh
request ID. The CLI compares all four fields with the submitted request.
A wrong page, section or request ID, a missing field or an extra field gives
exit code 5. The CLI suppresses the untrusted reply and sends no retry.
An acknowledgement confirms submission. A subsequent `netbird-status`
must contain that ID in the corresponding section's `view.request` before its
page can be treated as the response. The actual page may be clamped when the
roster shrinks. The CLI does not start diagnostics or poll automatically.
Reports show at most 16 rows per section and retain at most 1024. Explicit
omitted/unknown/partial coverage prevents a truncated roster from looking like
a completed check of every peer. See [report bounds](netbird-report-views.md).
