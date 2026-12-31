# Observing a known-good handover over USB

This host-side AC12 check observes an existing pilot VPN. It never changes
the phone's network settings, starts a VPN, enrolls a device or renews a
session. It makes a real HTTPS request through the Android shell on the
initial network and during recovery. It is for a consenting physical test
device with a policy that includes the shell UID and the public 204 endpoint.

## Before a run

1. Check the installed build and existing device binding against private
   installation records. Independently confirm a newly committed policy on
   the server and device. Confirm both approved paths are known to work.
   Do not classify a cold search as a known-good recovery.
2. Use a single authorized USB device with the pilot diagnostics provider.
   Set `SYN443_USB_SERIAL` and `SYN443_CONFIG_SHA256` privately in the host
   process. The latter must be the expected lowercase SHA-256 of the signed
   engine configuration from a trusted receipt. Never learn it from the
   device under test. Supply the matching committed policy revision explicitly.
3. With the VPN already online on Wi-Fi, run the following command from the
   Android checkout. Replace the example revision and choose the denominator
   before starting. Use Python 3.11 or newer with adb on PATH.

```sh
python tools/measure_handover.py --cycles 1 --first-target CELLULAR --revision 7
```

Switch networks when the tool emits `switchTo`. For a run that starts on LTE,
use `--first-target WIFI`. Keep USB connected. Use a dedicated test phone
with no competing default network and with the same signed policy throughout.
If the policy changes, keep the incomplete result and start a separate run.
The observer never changes an approved revision in the middle of a measurement.

## Interpreting results

The observer fixes a plan of 1 to 50 full cycles before sampling. It waits
up to 90 seconds for each physical network. Each recovery clock starts at
the first observed usable target network in Android diagnostics. It includes
retries and ends on return of the verified HTTPS request, with a 65 second
deadline. Later USB checks must validate that request before its timestamp
can count. Time spent
waiting for the operator or underlay is excluded. USB polling can detect
physical readiness later than the OS event. These are host-observed times.

The initial path and each recovered path require a real TLS-verified IPv4
HTTP 204 without a proxy environment or redirects, the same VPN intent,
a fresh stable network epoch, the expected signed configuration and current
measurement revision, an authorized committed assignment, shell UID coverage
and a matching route to the actual remote address on the owned TUN at both
ends of the probe. Android must report a connected VPN with the same network
ID, owning UID and interface across that request. The VPN must also name
one connected underlying network of the expected type. Its ID must remain
stable and agree with the physical default when Android reports one. A
usable LTE default starts the clock even if the VPN still points at Wi-Fi.
Before and after each request the observer uses a fresh Android connectivity
snapshot to check both ownership and physical readiness. Separate snapshots
could describe different networks during a switch. After the policy and
physical checks, a third joint snapshot must still show the same VPN, owner,
interface, underlying network and transport. If routes changed, the observer
confirms that the same remote address is still covered. Switching to another
network of the same type also requires a fresh probe on the original clock.
The owner UID must match the
baseline across the entire run. This demonstrates routing of that request. It cannot
prove the remote exit country or the path of traffic from every other app.

The final report groups rejected HTTPS attempts in `rejectedProbes`. For each
transition index and reason, `count` is the number of completed probes that
failed confirmation. `elapsedMs` marks when the first such request finished
on the original recovery clock. A new attempt never resets that clock.

| Reason | Observation after the request |
| --- | --- |
| `owner_changed` | A post-request snapshot no longer showed the same VPN and underlying network. |
| `after_not_ready` | The client no longer reported a ready path for the intended policy. |
| `epoch_changed` | The client reported a different network epoch. |
| `confirmation_failed` | The response, TLS or route did not meet the probe criteria. |
| `physical_changed` | The final physical network check failed. |

Only the first applicable reason is reported per attempt. These codes identify
failed checks and cannot establish a network root cause. Waiting for initial
readiness or aborting before confirmation does not produce a rejection.
Rejected probes never create an extra transition or a passing measurement.

An incomplete run retains missing attempts and cannot pass, even if the
last result was measured before an output interruption. Each direction gets its own
nearest-rank p95 only after all its planned attempts succeeded. Exit 0
requires both p95 values at or below 15 seconds. Exit 1 reports a failed
or incomplete measurement. Exit 2 indicates a setup or argument error.
Keep output and device information in private operator storage. If the
process is killed, preserve the initial plan and partial output as incomplete.

GitHub Actions runs deterministic host tests without USB or real user data.
Full AC12 also requires two physical devices, 50 cycles, 20 rapid changes,
and independent checks for crashes, ANRs and deadlocks. A passing smoke
run or CI result leaves that physical acceptance open.

## Optional transport timings

Pass `--timings` to record transport timings and correlate the request with
the most recent policy checks already available in the device status.
The switch plan declares this before the campaign. The initial probe checks that
curl can supply these timings before the first switch. The baseline is excluded
from both transition timings and percentiles.
Every transition that reached a usable physical network has one bounded row.
The timestamps firstReadyMs, firstOwnedMs, startMs, responseMs and validatedMs
are relative to observing that usable network. They record the host's first
observation, including USB latency. validatedMs is present only after a matching
post-response check. It does not replace the original responseMs for p95.

Each row retains the attempt count, the first request and the last request.
An invalid or interrupted final attempt leaves the last request null, even if
an earlier attempt returned a valid timing frame.
Within each request, dnsMs, tcpMs, tlsMs, ttfbMs and totalMs are cumulative
curl milestones from the start of that request, rounded up to milliseconds.
Null marks an unreached stage. Do not add the milestones together or infer a
root cause from a timeout alone. HTTP and curl errors use numeric codes.
The report omits addresses, names, identities, probe contents and raw errors.
Invalid timing output fails the campaign. There is no second, unmeasured probe
to replace an error. The deadlines, sample count and nearest-rank method remain
the same with or without this option.

The optional `policyChecksBefore` field describes the last in-app check
batch seen before that attempt. It contains its age in milliseconds and up
to eight ordered outcomes. Each includes a TLS handshake retry flag and,
when available, the category of the first failed handshake. A policy check
can succeed after retry even when the separate HTTPS request fails.

The observer requires a current batch no older than 30 seconds, matching
intent, network and policy activation generations, the same tunnel owner
and a ready status on both sides of the request. Missing, stale or malformed
evidence leaves this field absent. Correlation does not identify a server
or establish the cause of an HTTPS failure. No additional probe runs.
