# Portable assigned-route diagnostic permit

This source stage verifies the POLICY assertion for
`runtime.diagnostics.route.v1`. It installs no delivery, UI, native dispatch,
endpoint input, scheduler or health result path. A verified permit is a
prerequisite, not execution authority or evidence of foreground consent.

`VerifiedAssignedRouteDiagnosticPermit.verify` requires the original closed
11-field command, including the five-field `routeRef`, and the 13-field POLICY
permit. The permit does not repeat `routeRef`: its `requestHash` binds the
recursive canonical encoding of the entire command, including that reference.
Only `syn443-support-route-diagnostic+jws`, audience
`syn443-support-route-diagnostic` and this fixed action are accepted. CONFIG
approval and requester grant validation stay on the server.

The current POLICY roots, exact device/key and conservative trusted interval
are caller inputs. Canonical base64url hashes, positive safe integers, a
60..900 second whole-second original TTL, contained permit lifetime and the
entire trusted interval are checked. Equality at expiry fails. Nested IDs,
hashes and revisions reuse `AssignedRouteReference` limits.

Before any future execution, the caller must also pass `matchesActivePolicy`
with an independently verified *current active* publication and fresh time.
This checks its device/key, exact policy revision/content hash, required
capabilities, epoch/floor and offline cutoff. The whole permit must expire no
later than that policy. The caller must then resolve the exact configured
whole static profile and actual engine, and enforce session, network/intent
generation, foreground owner, local consent and the existing bounded native
lease. Neither method supplies those later execution checks or renews a lease.

The exact shared fixture from Control Plane `1052e61` is
`contracts/v1/support-assigned-route-diagnostic-vectors.json`, SHA-256
`282bb937db399170588a60bd5f75d9c204bb73fc9ca0fc1c39490b9b59b108ef`.
Its three unsigned vectors cover minimum/maximum TTL and safe-integer-limit
nested revisions. JVM tests sign only with generated ephemeral keys. The
realistic active-policy case separately signs and calls `Policy.verifyBound`.
The fixed evidence inventory requires seven named JVM roots and actual report
coverage for the verifier; source mutations or foreign outcomes cannot satisfy
it. This is source and synthetic-vector preparation; compilation, execution,
cross-language signed issuance, foreground UI and physical acceptance remain
separate GitHub Actions/integration work.
