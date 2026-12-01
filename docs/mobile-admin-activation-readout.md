# Native administrative activation readout

This source-pending M3 slice presents metadata already returned by the existing
explicit authorized device-page and configuration reads. It adds no endpoint,
permission, automatic refresh, post-publication action, policy application,
rollback command or connectivity check. Existing administrative generation,
recipient binding, server DTO/time validation and foreground RAM clearing remain
unchanged. The full configuration stays collapsed and byte-for-byte intact.

The list and selected configuration distinguish these independent domains:

- Desired **configuration** revision: the saved configuration head for the
  recipient, not a signed-policy revision.
- Issued **policy** revision: the policy issued by the server. Issuance alone
  does not establish delivery or activation.
- Reported **policy** revision: the policy named by the last activation report.
- Active **policy** revision **according to that report**: may be older after
  rollback. Zero is retained explicitly; it does not infer the current VPN state.

Only the server's explicit `publicationSource` describes whether the issued
policy corresponds to the desired configuration. Equal or unequal revision
numbers across the configuration/policy domains cannot establish this link.
`committed`, `degraded` and `rolled_back` have distinct fixed Russian labels.
A historical report stays historical even when its revision equals the issued
revision. Awaiting a report does not establish non-delivery. Missing, unsupported
or malformed metadata displays unknown, with no invented active revision and no
remote status/error text. Receipt metadata is never a claim of current health,
connectivity, latency or successful publication.

`AdminActivationReadout` and `AdminConfigurationReadout` are immutable
presentation models. Their decoder mirrors only the bounded metadata shape,
safe integer domain and state/outcome relationships needed by this display.
It does not replace `core:identity` validation or establish trusted time. The
existing full-body parser/chunk limits and runtime-report display are preserved.
All parsing at real call sites remains on the existing IO worker. The UI has no
new action callback; recomposition cannot dispatch a read or VPN operation.

## Required synthetic hosted outcomes

`AdminActivationReadoutTest` contains eight additive mandatory instrumentation
roots on each existing API29/35/37 runner:

- `reportedOutcomesRetainIssuedReportedAndActivePolicyRevisionDomains`
- `missingAwaitingUnissuedAndHistoricalReportsNeverBecomeCurrentSuccess`
- `malformedMetadataStaysUnknownWithoutCoercionOrRemoteText`
- `publicationLinkUsesExplicitServerProvenanceRatherThanComparingRevisionNumbers`
- `existingReadDecodersRetainStructuredMetadataAndExactRawDocumentWithoutNewReads`
- `deviceRowShowsRollbackAndLastReportedRevisionWithoutInvokingVpnOrReadCallbacks`
- `configurationCardKeepsHistoricalOutcomeDesiredAndIssuedDomainsWithRawTextCollapsed`
- `unknownCardRemainsExplicitAfterRecompositionWithoutInventingDeliveryOrHealth`

The evidence gate requires every exact unique outcome and the exact annotated
source inventory. It preserves all previous floors and required roots. Two
Python meta-tests reject missing/foreign/renamed/duplicate outcomes and changed,
unannotated or extra source roots. These lightweight checks do not execute the
Kotlin decoder or Compose UI. Compilation and emulator outcomes still require
the exact GitHub Actions revision; no physical Xperia, LTE, live administrative
session or delivery/activation acceptance is claimed by this source slice.

MOB-02, EDIT-09 and AC32 remain partial. This does not complete the local trial,
publication-to-recipient reconciliation, non-delivery proof, rollback action,
online state or physical mobile UX requirements.
