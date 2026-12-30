package io.syn443.android.admin

// A completed invitation identifies a candidate, never a directory grant.
// Each read starts only after the previous reply and the local session have
// been checked. Both documents stay private until the final membership read.
internal suspend fun AdminUiBridge.readInvitedDevice(
    generation: Long,
    owner: String,
    device: String,
    verified: suspend () -> Boolean,
    show: (AdminDevicesPage, AdminDocument, AdminDocument) -> Unit,
) {
    if (!editorDigest(owner) || !editorDigest(device)) throw AdminUiFailure("INVALID_REPLY")
    if (!verified()) return
    val users = users(generation, after = "", prefix = owner)
    if (!verified()) return
    val account = users.requireExact(owner)
    val before = devicesForOwner(generation, account, after = "", prefix = device)
    if (!verified()) return
    val row = before.requireExact(device)
    val configuration = document(generation, AdminReadAction.CONFIGURATION, device)
    if (!verified()) return
    if (configuration.owner != account) throw AdminUiFailure("INVALID_REPLY")
    val runtime = document(generation, AdminReadAction.RUNTIME, device)
    if (!verified()) return

    // Runtime has no account field. Check membership again even if the
    // administrator still has permission to read the device under a new owner.
    val after = devicesForOwner(generation, account, after = "", prefix = device)
    if (!verified()) return
    val latest = after.requireExact(device)
    if (latest.policyRevision != row.policyRevision || latest.desiredRevision != row.desiredRevision ||
        configuration.issuedRevision?.let { it != latest.policyRevision } == true ||
        configuration.assignment?.let { it.device != device || it.revision != latest.desiredRevision } == true ||
        configuration.publicationRef?.let { it.device != device || it.revision != latest.desiredRevision } == true)
        throw AdminUiFailure("CONFLICT")
    show(after, configuration, runtime)
}
