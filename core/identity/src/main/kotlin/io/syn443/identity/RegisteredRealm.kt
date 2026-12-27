package io.syn443.identity

import io.syn443.policy.Canonical
import io.syn443.policy.Policy
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString

/** Offline, device-specific operator authorization. Never accepted as a URL or as a login. */
@Serializable
class RegisteredRealm private constructor(
    private val sourceAuthority: String,
    private val sourceOwner: String,
    private val deviceId: String,
    private val thumbprint: String,
    private val generation: Long,
    private val targetIssuer: String,
    private val targetOwner: String,
    private val issuedAt: Long,
    private val expires: Long
) {
    override fun toString() = "RegisteredRealm([redacted])"

    companion object {
        private val realm = Regex("/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        fun alreadyCommitted(raw: String, anchor: TrustAnchor, login: LoginIntent, profile: Bootstrap): Boolean {
            val text = BootstrapTrust.signed(raw, "syn443-registered-realm+jws", anchor)
            val operation = Canonical.json.decodeFromString<RegisteredRealm>(text)
            return login.maybeRegistered && login.method == "oidc" && login.reauthRevision > 0 &&
                login.authority == Identity.bootstrapAuthority(profile) && login.authority != operation.sourceAuthority &&
                login.ownerTag == operation.targetOwner && profile.issuer == operation.targetIssuer &&
                login.deviceId == operation.deviceId && login.thumbprint == operation.thumbprint &&
                login.generation == operation.generation
        }

        fun verify(raw: String, anchor: TrustAnchor, original: Bootstrap,
                   login: LoginIntent, now: Long): RegisteredRealm {
            val text = BootstrapTrust.signed(raw, "syn443-registered-realm+jws", anchor)
            val operation = Canonical.json.decodeFromString<RegisteredRealm>(text)
            operation.checkSource(original, login, now)
            return operation
        }
    }

    private fun checkSource(original: Bootstrap, login: LoginIntent, now: Long) {
        LoginRecovery.validate(login)
        require(issuedAt > 0 && expires > issuedAt && expires - issuedAt <= 900 &&
            now in issuedAt until expires)
        require(login.method == "oidc" && login.maybeRegistered && login.deviceId.isNotEmpty() &&
            login.phase in setOf(LoginPhase.NEEDS_REAUTH, LoginPhase.BROWSER, LoginPhase.EXCHANGING))
        require(login.generation == generation && login.authority == sourceAuthority &&
            Identity.bootstrapAuthority(original) == sourceAuthority && login.serviceId == original.serviceId &&
            login.ownerTag == sourceOwner && login.deviceId == deviceId && login.thumbprint == thumbprint)
        require(login.tombstones.none { it.ownerTag == targetOwner || it.thumbprint == thumbprint })
        require(sourceOwner != targetOwner && targetOwner.length == 43 && Policy.decode64(targetOwner).size == 32)
        val old = Identity.https(original.issuer)
        val next = Identity.https(targetIssuer)
        require(old.rawAuthority == next.rawAuthority && original.issuer != targetIssuer &&
            original.tlsCaDer.isEmpty() && old.host != "127.0.0.1")
        for (u in listOf(old, next)) {
            require(realm.matches(u.rawPath) && u.rawPath !in setOf("/realms/.", "/realms/..") &&
                u.toString() == "https://" + u.rawAuthority + u.rawPath)
        }
    }

    fun target(original: Bootstrap) = original.copy(issuer = targetIssuer).also {
        require(Identity.bootstrapAuthority(original) == sourceAuthority)
        it.validate()
    }

    fun checkUser(original: Bootstrap, current: LoginIntent, user: UserCredential, now: Long) {
        checkSource(original, current, now)
        val next = target(original)
        require(current.phase == LoginPhase.EXCHANGING && current.reauthRevision > 0 &&
            user.authority == Identity.bootstrapAuthority(next) && user.keyThumbprint == thumbprint &&
            LoginRecovery.ownerTag(next, user.subject) == targetOwner)
    }

    fun provision(original: Bootstrap, current: LoginIntent, user: UserCredential,
                  reply: SessionReply, now: Long): LoginIntent {
        checkUser(original, current, user, now)
        require(reply.authority == user.authority && reply.keyThumbprint == thumbprint &&
            reply.session.generation == 0L && reply.session.deviceId == deviceId)
        return current.copy(phase = LoginPhase.PROVISIONING, authority = reply.authority, ownerTag = targetOwner,
            sessionGeneration = 0L).also(LoginRecovery::validate)
    }
}
