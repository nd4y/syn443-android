# Pending native dispatch ownership

`NativeDispatchOwner` supplies an in-process `DispatchReceipt` for the ordinary
VPN supervisor. It reserves pending work before restart-budget admission and
binding, follows the exact `HostFence.Token`, and transfers before oneway Binder
dispatch. A transport exception cannot prove that the host did not receive it.
It does not start a local-trial candidate or authorize configuration bytes.

The dispatcher fences the receipt before retirement. Every delayed connection
and start callback checks that same receipt plus the existing intent generation.
The ordinary final dispatch keeps its existing current underlay selection: a
new network during bind is permitted, but a stale captured epoch is rejected.
The existing policy lease, restart budget, 15-second start and 3-second stop
timeouts remain unchanged. Ordinary READY still uses HostFence and its existing
network-update path; it cannot revive a revoked receipt.

Receipt release requires an explicit acknowledgment that pending dispatcher
work is permanently fenced. A bound host additionally requires confirmed exit
and released native identity. The controller uses the existing actual-process
and file-lock check, so an unreadable `/proc` identity is not an exit proof.
Timer expiry, no observed PID, a free lock, revocation, a durable budget charge
or READY alone cannot release pending work. Proof consumption is idempotent and
cannot affect a newer receipt. The receipt monitor invokes no callbacks, disk
operations, Binder calls or native effects. StateStore and the controller retain
their existing ordering; the receipt is never held while calling back into them.

Twelve exact JVM roots are required in the existing hosted host-lifecycle job;
its 95% line and 90% branch coverage requirements are preserved. Four Python
gate tests reject missing, substituted or duplicated outcomes/source roots.
One mandatory actual-host emulator case injects an unreadable handshake identity
before native start. It proves unbind permits actual exit despite unavailable PID
verification, a newer Stop wins, and a subsequent ordinary owner can carry TUN
traffic. The synthetic fault uses only the existing debug/emulator/self-UID gate.
Existing host/TUN, renewal-observation and fair-round priority emulator tests
remain mandatory in this standalone protected-main composition. Local Python
checks are not Kotlin/Android acceptance.

This is the ordinary dispatcher foundation for a later shared handoff. This
standalone composition imports no dormant trial admission, reservation, supervisor
or baseline probe. No candidate executor, handoff authority, trial lease, TUN
takeover or restoration is installed. A future trial must join this same owner
before its durable charge and retain it until
explicit abort/owned exit; it must not construct an independent coordinator.

EDIT-11 candidate management-path preflight remains unverified. A baseline
native probe or physical control transport would not prove the proposed candidate
path. A separately authorized bounded candidate preflight, actual
candidate-to-baseline TUN evidence and physical acceptance remain open.
