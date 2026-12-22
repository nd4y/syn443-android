package io.syn443.policy

import io.syn443.decision.AdaptiveRuntime
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.*
import java.math.BigInteger
import java.net.URI
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

@Serializable data class Check(val id: String, val type: String, val target: String, val port: Int = 0,
    val expected: String = "", val required: Boolean = true) {
    fun https204Uri(): URI {
        require(type == "https_204" && port == 0 && expected.isEmpty())
        require(target.length <= 2048 && target.all { it.code in 32..126 })
        val uri = try { URI(target) } catch (_: java.net.URISyntaxException) {
            throw IllegalArgumentException("invalid_https_target")
        }
        require(uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.userInfo == null && uri.fragment == null)
        // URI reports -1 for both an absent port and a trailing colon.
        // Colons inside an IPv6 literal are part of the host.
        val explicitPort = ':' in uri.rawAuthority.substringAfterLast(']')
        require(if (explicitPort) uri.port in 1..65535 else uri.port == -1)
        return uri
    }
}
@Serializable data class Gate(val timeoutSeconds: Int, val allowDegraded: Boolean, val checks: List<Check>)
@OptIn(ExperimentalSerializationApi::class)
@Serializable data class Payload(val schemaVersion: Int, val revision: Long, val securityEpoch: Long,
    val revocationFloor: Long, val targetDevice: String, val audience: String, val issuedAtMs: Long,
    val notBeforeMs: Long, val refreshAfterMs: Long, val offlineUntilMs: Long,
    val requiredCapabilities: List<String>, val algorithmRevision: String,
    val engineConfigB64: String, val contentHash: String, val activation: Gate, val operation: String = "configure",
    @EncodeDefault(EncodeDefault.Mode.NEVER) val keyThumbprint: String = "",
    @EncodeDefault(EncodeDefault.Mode.NEVER) val decisionBundle: String = "")
data class Verified(val envelope: String, val payload: Payload, val engineConfig: String, val homeProof:HomeWiFiProof?=null, val modeSelection:NetworkModePolicy?=null, val decisionProgram: VerifiedFailoverProgram? = null,
    val cellularDetection: CellularDetectionPolicy? = null, val restrictedNetBird: RestrictedNetBirdPolicy? = null)
enum class Preparation { WAIT, REVOKE_OWNER, BEGIN_WITHOUT_BASELINE, CHECK_BASELINE }
@Serializable data class Journal(val phase: String = "idle", val desired: String? = null,
    val active: String? = null, val lastGood: String? = null, val candidate: String? = null,
    val maxRevision: Long = 0, val epoch: Long = 0, val floor: Long = 0,
    val activationGeneration: Long = 0, val failedRevisions: List<Long> = emptyList(),
    val failedSnapshots: List<String> = emptyList(),
    // Empty means unmeasured. A non-empty vector contains only completed checks,
    // in the exact order of the signed candidate, run on the previous engine.
    val baseline: List<Boolean> = emptyList(), val reason: String = "")

/** A comparison cannot cross a user restart, network change or different check plan.
 * This witness stays in memory only. The candidate's engine/session may legitimately
 * replace the baseline engine between the two batches. */
class MeasuredBaseline private constructor(
    private val intent: Long, private val network: Long, private val activation: Long,
    private val previous: String, private val candidate: String, val values: List<Boolean>,
) {
    fun matches(j: Journal, currentIntent: Long, currentNetwork: Long): Boolean =
        currentIntent == intent && currentNetwork == network && j.phase == "applying" &&
            j.activationGeneration == activation && j.active == previous && j.candidate == candidate &&
            j.baseline == values

    override fun toString() = "MeasuredBaseline([redacted])"

    companion object {
        /** The caller supplies a currently authorized previous version and only a
         * complete batch measured against the candidate's own signed targets. */
        fun capture(j: Journal, previous: Verified?, runningHash: String, candidate: Verified,
                    intent: Long, network: Long, results: List<Boolean>): MeasuredBaseline? {
            if (j.phase != "prepared" || previous == null || previous.envelope != j.active ||
                previous.payload.contentHash != runningHash || candidate.envelope != j.candidate ||
                results.isEmpty() || results.size != candidate.payload.activation.checks.size) return null
            return MeasuredBaseline(intent, network, j.activationGeneration, previous.envelope,
                candidate.envelope, results.toList())
        }
    }
}

/** JCS subset: safe integers only; engine JSON is an opaque, hashed UTF-8 string. */
object Canonical {
    val json = Json { encodeDefaults = true; explicitNulls = true }
    private enum class Scope { OTHER, ENGINE, ROUTE, RULES }

    fun parse(text: String): JsonElement = parseDocument(text, Scope.OTHER, 524_288)

    /** Read the hashed engine, never the signed envelope. The compiler may append
     * one transport guard after all 128 portable rules in root.route.rules. */
    fun parseEngine(text: String): JsonObject =
        parseDocument(text, Scope.ENGINE, 262_144) as? JsonObject
            ?: throw IllegalArgumentException("invalid_engine")

    private fun transportDrop(value: JsonElement): Boolean {
        if (value !is JsonObject || value.size != 3 ||
            value["action"] != JsonPrimitive("reject") || value["method"] != JsonPrimitive("drop")) return false
        val network = (value["network"] as? JsonArray)?.singleOrNull()
        return network == JsonPrimitive("tcp") || network == JsonPrimitive("udp")
    }

    private fun parseDocument(text: String, root: Scope, limit: Int): JsonElement {
        require(text.length <= limit && text.toByteArray(Charsets.UTF_8).size <= limit)
        class Parser {
            var i = 0
            fun ws() { while (i < text.length && text[i] in " \t\r\n") i++ }
            fun take(c: Char) { ws(); require(i < text.length && text[i++] == c) }
            fun peek(): Char { ws(); require(i < text.length); return text[i] }
            fun string(): String {
                ws(); val start = i; take('"')
                while (i < text.length) {
                    val c = text[i++]; require(c >= ' ')
                    if (c == '"') {
                        val s = json.decodeFromString<String>(text.substring(start, i))
                        var k = 0
                        while (k < s.length) {
                            if (s[k].isHighSurrogate()) { require(k + 1 < s.length && s[k+1].isLowSurrogate()); k++ }
                            else require(!s[k].isLowSurrogate())
                            k++
                        }
                        return s
                    }
                    if (c == '\\') { require(i < text.length); i++ }
                }
                error("json_string")
            }
            fun value(depth: Int, scope: Scope = Scope.OTHER): JsonElement {
                require(depth <= 24)
                return when (peek()) {
                    '{' -> { take('{'); val map = linkedMapOf<String, JsonElement>()
                        if (peek() != '}') while (true) {
                            require(map.size < 64); val key = string(); require(!map.containsKey(key)); take(':')
                            val child = when {
                                scope == Scope.ENGINE && key == "route" -> Scope.ROUTE
                                scope == Scope.ROUTE && key == "rules" -> Scope.RULES
                                else -> Scope.OTHER
                            }
                            map[key] = value(depth + 1, child); if (peek() == '}') break; take(',')
                        }; take('}'); JsonObject(map) }
                    '[' -> { take('['); val list = arrayListOf<JsonElement>()
                        if (peek() != ']') while (true) {
                            if (list.size == 128) {
                                require(scope == Scope.RULES && list.all { it is JsonObject })
                                val guard = value(depth + 1)
                                require(transportDrop(guard) && peek() == ']')
                                list.add(guard)
                                break
                            }
                            list.add(value(depth + 1)); if (peek() == ']') break; take(',')
                        }
                        take(']'); JsonArray(list) }
                    '"' -> JsonPrimitive(string())
                    't', 'f', 'n' -> { val word = when (peek()) { 't' -> "true"; 'f' -> "false"; else -> "null" }
                        require(text.startsWith(word, i)); i += word.length
                        when (word) { "true" -> JsonPrimitive(true); "false" -> JsonPrimitive(false); else -> JsonNull } }
                    else -> { val start = i; if (text[i] == '-') i++
                        require(i < text.length && text[i] in '0'..'9')
                        if (text[i] == '0') i++ else while (i < text.length && text[i] in '0'..'9') i++
                        val n = text.substring(start, i).toLong(); require(n in -9_007_199_254_740_991L..9_007_199_254_740_991L)
                        JsonPrimitive(n) }
                }
            }
        }
        val parser = Parser(); val value = parser.value(0, root); parser.ws(); require(parser.i == text.length); return value
    }
    fun encode(value: JsonElement): String = when (value) {
        is JsonObject -> value.keys.sorted().joinToString(",", "{", "}") { json.encodeToString(JsonPrimitive.serializer(), JsonPrimitive(it)) + ":" + encode(value.getValue(it)) }
        is JsonArray -> value.joinToString(",", "[", "]") { encode(it) }
        else -> value.toString()
    }
}

object Policy {
    /** Select from a worker-verified, still-authorized policy for the running
     * engine. A managed failure cannot silently revert to a public default URL. */
    fun internetChecks(managed:Boolean, verified:Verified?, runningHash:String, synthetic:Boolean=false):List<Check> {
        if(!managed)return listOf(Check("internet","https_204",if(synthetic)"https://health.example.org/generate_204" else "https://www.gstatic.com/generate_204"))
        requireNotNull(verified)
        require(verified.payload.contentHash==runningHash)
        return verified.payload.activation.checks.filter {it.required && it.type=="https_204"}.also {require(it.size in 1..8)}
    }
    /** Local scheduling is not evidence of a defective signed candidate. */
    fun preparation(desiredOn: Boolean, activeExists: Boolean, activeAuthorized: Boolean,
        ownerPresent: Boolean, ownerReady: Boolean, replacementRequired: Boolean, restartReady: Boolean,
        unsignedBaselineAllowed: Boolean = true): Preparation {
        if (!desiredOn) return Preparation.WAIT
        if (!activeExists && !unsignedBaselineAllowed) return when {
            ownerPresent -> Preparation.REVOKE_OWNER
            restartReady -> Preparation.BEGIN_WITHOUT_BASELINE
            else -> Preparation.WAIT
        }
        if (activeExists && !activeAuthorized) return when {
            ownerPresent -> Preparation.REVOKE_OWNER
            restartReady -> Preparation.BEGIN_WITHOUT_BASELINE
            else -> Preparation.WAIT
        }
        if (replacementRequired && !restartReady) return Preparation.WAIT
        return if (ownerReady) Preparation.CHECK_BASELINE else Preparation.WAIT
    }
    val json = Canonical.json
    const val RESERVE_PROBE_COOLDOWN = "route.reserve-cooldown.v1"
    const val ROUTE_EXIT_IP = "route.exit-ip.v1"
    const val ROUTE_EXIT_COUNTRY = "route.exit-country.v1"
    const val NETWORK_MODE_SELECTION = "network.mode-selection.v1"
    const val CELLULAR_DETECTION = CellularDetectionPolicy.CAPABILITY
    // Only verifyRestrictedBound opts in. Do not advertise through the default inventory.
    const val NETBIRD_RESTRICTED = RestrictedNetBirdPolicy.CAPABILITY
    const val HOME_WIFI_PROOF = "network.home-proof.v1"
    const val ROUTE_HTTPS_STATUS = "route.https-status.v1"
    const val ROUTE_HTTPS_BODY = "route.https-body.v1"
    const val ROUTE_CHECK_PLAN = "route.check-plan.v2"
    const val DECISION_BUNDLE = "decision.bundle.v1"
    const val ROUTE_DECISION = "route.decision.v1"
    const val ROUTE_ADAPTIVE_TCP = "route.adaptive-tcp.v1"
    const val ROUTE_XHTTP_XMUX = "route.xhttp.xmux.v1"
    const val BASELINE_ALGORITHM = "m1-local-v1"
    const val CONFIRMED_ALGORITHM = "m4-confirmed-v1"
    const val ADAPTIVE_ALGORITHM = "m4-graph-tcp-v1"
    val capabilities = setOf("engine-config.v1", "policy.es256.v1", "policy.keybound.v2", "tun.lease.v1", "netbird.direct", "netbird.vless", "overlay.credentials.v1", "route.health.v1", "route.failover.v1", RESERVE_PROBE_COOLDOWN, ROUTE_EXIT_IP, ROUTE_EXIT_COUNTRY, ROUTE_DECISION, DECISION_BUNDLE, ROUTE_ADAPTIVE_TCP, ROUTE_CHECK_PLAN, ROUTE_HTTPS_STATUS, ROUTE_HTTPS_BODY, HOME_WIFI_PROOF, NETWORK_MODE_SELECTION, ROUTE_XHTTP_XMUX, CELLULAR_DETECTION)
    fun hash(raw: String): String = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    fun decode64(value: String): ByteArray {
        require(value.matches(Regex("[A-Za-z0-9_-]+")))
        val bytes = Base64.getUrlDecoder().decode(value)
        require(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) == value)
        return bytes
    }
    fun utf8(bytes: ByteArray): String = Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()

    private fun adaptiveUsesXhttpXmux(engine: JsonObject): Boolean {
        val wire = engine.getValue("adaptive_routes").jsonObject
        val catalogue = wire["catalogueB64"] as? JsonPrimitive
        require(catalogue != null && catalogue.isString)
        var usesXmux = AdaptiveRuntime.catalogueUsesXhttpXmux(catalogue.content)
        for (value in engine.getValue("outbounds").jsonArray) {
            val outbound = value.jsonObject
            if (outbound["type"] != JsonPrimitive("vless")) continue
            val transport = outbound["transport"]?.jsonObject ?: continue
            if (transport["type"] != JsonPrimitive("xhttp")) continue
            transport["xmux"]?.let {
                require(it is JsonObject)
                usesXmux = true
            }
        }
        return usesXmux
    }

    internal fun signedDocument(raw: String, keys: Map<String, String>, type: String, limit: Int): JsonObject {
        require(raw.length in 1..limit && raw.all { it.code < 128 })
        val parts = raw.split('.', limit = 4); require(parts.size == 3 && parts[0].length <= 1024 && parts[2].length == 86)
        val headerText = utf8(decode64(parts[0])); val header = Canonical.parse(headerText).jsonObject
        require(header.keys == setOf("alg", "kid", "typ") && headerText == Canonical.encode(header))
        require(header.values.all { it is JsonPrimitive && it.isString })
        require(header.getValue("alg").jsonPrimitive.content == "ES256" && header.getValue("typ").jsonPrimitive.content == type)
        val kid = header.getValue("kid").jsonPrimitive.content; require(kid.matches(Regex("[a-zA-Z0-9_-]{1,64}")))
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(keys.getValue(kid)))) as ECPublicKey
        require(key.params.order == BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16) && key.params.cofactor == 1 && key.params.curve.field.fieldSize == 256)
        val signature = decode64(parts[2]); require(signature.size == 64)
        fun integer(bytes: ByteArray): ByteArray {
            val n = BigInteger(1, bytes); require(n.signum() > 0 && n < key.params.order)
            val v = n.toByteArray(); return byteArrayOf(2, v.size.toByte()) + v
        }
        val integers = integer(signature.copyOfRange(0, 32)) + integer(signature.copyOfRange(32, 64))
        val der = byteArrayOf(0x30, integers.size.toByte()) + integers
        require(Signature.getInstance("SHA256withECDSA").run { initVerify(key); update((parts[0] + "." + parts[1]).toByteArray(Charsets.US_ASCII)); verify(der) })
        val text = utf8(decode64(parts[1])); val element = Canonical.parse(text); require(Canonical.encode(element) == text)
        return element.jsonObject
    }
    internal fun restrictedNetBirdPlan(payload: Payload, engine: String): RestrictedNetBirdPolicy? {
        val plan = RestrictedNetBirdPolicy.fromEngine(engine)
        val required = payload.requiredCapabilities
        require((plan != null) == (NETBIRD_RESTRICTED in required))
        if (plan != null) {
            require(payload.schemaVersion == 2 && payload.operation == "configure" &&
                payload.algorithmRevision == ADAPTIVE_ALGORITHM &&
                required.containsAll(setOf("netbird.direct", "netbird.vless", "overlay.credentials.v1",
                    CELLULAR_DETECTION, ROUTE_ADAPTIVE_TCP, ROUTE_DECISION, "route.health.v1", "policy.keybound.v2")))
        }
        return plan
    }

    fun verify(raw: String, keys: Map<String, String>, device: String, now: Long): Verified =
        verifySigned(raw, keys, device, now, allowRestricted = false)

    private fun verifySigned(
        raw: String, keys: Map<String, String>, device: String, now: Long, allowRestricted: Boolean,
    ): Verified {
        val element = signedDocument(raw, keys, "syn443-policy+jws", 524_288)
        val objectValue=element.jsonObject
        fun integer(value:JsonElement?) {require(value is JsonPrimitive && !value.isString && value.longOrNull!=null)}
        fun string(value:JsonElement?) {require(value is JsonPrimitive && value.isString)}
        fun boolean(value:JsonElement?) {require(value is JsonPrimitive && !value.isString && value.booleanOrNull!=null)}
        listOf("schemaVersion","revision","securityEpoch","revocationFloor","issuedAtMs","notBeforeMs","refreshAfterMs","offlineUntilMs").forEach {integer(objectValue[it])}
        listOf("targetDevice","audience","algorithmRevision","engineConfigB64","contentHash","operation").forEach {string(objectValue[it])}
        objectValue["keyThumbprint"]?.let {string(it)}
        objectValue.getValue("requiredCapabilities").jsonArray.forEach {string(it)}
        val activation=objectValue.getValue("activation").jsonObject
        integer(activation["timeoutSeconds"]);boolean(activation["allowDegraded"])
        element.jsonObject.getValue("activation").jsonObject.getValue("checks").jsonArray.forEach {
            require(it.jsonObject.keys == setOf("id", "type", "target", "port", "expected", "required"))
            listOf("id","type","target","expected").forEach {name->string(it.jsonObject[name])}
            integer(it.jsonObject["port"]);boolean(it.jsonObject["required"])
        }
        val p = json.decodeFromJsonElement<Payload>(element)
        require(element.jsonObject.containsKey("operation") && p.operation in setOf("configure", "release"))
        require(p.schemaVersion in 1..2 && p.audience == "syn443-device" && p.targetDevice == device)
        if(p.schemaVersion==1)require("keyThumbprint" !in element.jsonObject && "policy.keybound.v2" !in p.requiredCapabilities)
        else require(p.keyThumbprint.length==43 && decode64(p.keyThumbprint).size==32 && "policy.keybound.v2" in p.requiredCapabilities)
        require(p.targetDevice.matches(Regex("[a-zA-Z0-9_-]{8,64}")))
        require(p.revision in 1..9_007_199_254_740_991L && p.securityEpoch in 0..9_007_199_254_740_991L && p.revocationFloor in 0..p.revision)
        require(p.issuedAtMs in 1..now + 300_000 && p.notBeforeMs >= p.issuedAtMs && p.notBeforeMs <= now)
        require(p.refreshAfterMs in p.notBeforeMs..p.offlineUntilMs && p.offlineUntilMs > now && p.offlineUntilMs - p.issuedAtMs <= 604_800_000)
        require(p.algorithmRevision in setOf(BASELINE_ALGORITHM, CONFIRMED_ALGORITHM, ADAPTIVE_ALGORITHM) &&
            p.requiredCapabilities.containsAll(setOf("engine-config.v1", "tun.lease.v1")) &&
            p.requiredCapabilities.size <= 16 && p.requiredCapabilities.toSet().size == p.requiredCapabilities.size &&
            p.requiredCapabilities.all { it in capabilities || (allowRestricted && it == NETBIRD_RESTRICTED) })
        val engine = utf8(decode64(p.engineConfigB64)); require(engine.toByteArray().size in 1..262_144 && hash(engine) == p.contentHash)
        val engineConfig = json.parseToJsonElement(engine) as? JsonObject
        val decisionVariant = p.algorithmRevision == CONFIRMED_ALGORITHM
        val adaptiveVariant = p.algorithmRevision == ADAPTIVE_ALGORITHM
        require((decisionVariant || adaptiveVariant) == (ROUTE_DECISION in p.requiredCapabilities))
        val hasAdaptive = engineConfig?.containsKey("adaptive_routes") == true
        require(hasAdaptive == adaptiveVariant && hasAdaptive == (ROUTE_ADAPTIVE_TCP in p.requiredCapabilities))
        val modeSelection = engineConfig?.get("network_mode")?.let { NetworkModePolicy.parse(it,engineConfig.containsKey("home_proof")) }
        require((modeSelection!=null)==(NETWORK_MODE_SELECTION in p.requiredCapabilities))
        if(modeSelection!=null) require(adaptiveVariant && p.schemaVersion==2 && p.operation=="configure")
        val homeProof = engineConfig?.get("home_proof")?.let { HomeWiFiProof.parse(it) }
        require((homeProof!=null) == (HOME_WIFI_PROOF in p.requiredCapabilities))
        if (homeProof!=null) require(adaptiveVariant && p.schemaVersion==2 && p.operation=="configure")
        val cellularDetection = if (engineConfig?.containsKey("cellular_detection") == true)
            requireNotNull(CellularDetectionPolicy.fromEngine(engine)) else null
        require((cellularDetection != null) == (CELLULAR_DETECTION in p.requiredCapabilities))
        if (cellularDetection != null) require(adaptiveVariant && p.schemaVersion == 2 && p.operation == "configure")
        val restrictedNetBird = restrictedNetBirdPlan(p, engine)
        if (restrictedNetBird != null) {
            require(allowRestricted && restrictedNetBird.directReturnIPv4 != null && cellularDetection != null)
            // Validate the original signed graph and catalogue before admitting the plan.
            // The engine still validates both transport projections before launch.
            val wire = requireNotNull(RouteCheckProfiles.extract(engine, "adaptive_routes"))
            AdaptiveRuntime.decode(wire.toByteArray(Charsets.UTF_8))
        }
        if (adaptiveVariant) {
            require(p.schemaVersion == 2 && p.operation == "configure" &&
                "route.health.v1" in p.requiredCapabilities &&
                "route.failover.v1" !in p.requiredCapabilities && RESERVE_PROBE_COOLDOWN !in p.requiredCapabilities &&
                "route_failover" !in engineConfig.orEmpty() &&
                engineConfig?.get("adaptive_routes") is JsonObject)
        }
        val requiresXmux = adaptiveVariant && adaptiveUsesXhttpXmux(requireNotNull(engineConfig))
        require(requiresXmux == (ROUTE_XHTTP_XMUX in p.requiredCapabilities))
        if (decisionVariant) {
            require(p.schemaVersion == 2 && p.operation == "configure" &&
                p.requiredCapabilities.containsAll(setOf("route.health.v1", "route.failover.v1")) &&
                engineConfig?.get("route_failover") is JsonObject)
        }
        val routeChecks = RouteCheckProfiles.inspectEngine(engine)
        val hasProfiles = routeChecks.profileCount > 0
        require(hasProfiles == (ROUTE_CHECK_PLAN in p.requiredCapabilities))
        if (hasProfiles) require(p.schemaVersion == 2 && p.operation == "configure" && "route.health.v1" in p.requiredCapabilities)
        val hasExitCheck = routeChecks.hasMethod("https_exit_ip")
        val hasCountryCheck = routeChecks.hasMethod("https_exit_country")
        val hasStatusCheck = routeChecks.hasMethod("https_status")
        val hasBodyCheck = routeChecks.hasMethod("https_body")
        require(hasExitCheck == (ROUTE_EXIT_IP in p.requiredCapabilities))
        require(hasCountryCheck == (ROUTE_EXIT_COUNTRY in p.requiredCapabilities))
        require(hasStatusCheck == (ROUTE_HTTPS_STATUS in p.requiredCapabilities))
        require(hasBodyCheck == (ROUTE_HTTPS_BODY in p.requiredCapabilities))
        if (hasExitCheck || hasCountryCheck || hasStatusCheck || hasBodyCheck) require(p.schemaVersion == 2 && p.operation == "configure" && "route.health.v1" in p.requiredCapabilities)
        if(RESERVE_PROBE_COOLDOWN in p.requiredCapabilities) {
            require(p.schemaVersion==2 && p.operation=="configure" &&
                p.requiredCapabilities.containsAll(setOf("route.health.v1","route.failover.v1")))
            require(engineConfig?.get("route_failover") is JsonObject)
        }
        val g = p.activation; require(g.timeoutSeconds in 30..120 && g.checks.size in 1..8 && g.checks.map { it.id }.toSet().size == g.checks.size)
        require(g.checks.any { it.required && it.type == "https_204" })
        g.checks.forEach { c ->
            require(c.id.matches(Regex("[a-zA-Z0-9_-]{1,48}")))
            when (c.type) {
                "https_204" -> c.https204Uri()
                "tcp_banner" -> { require(c.target.matches(Regex("[a-zA-Z0-9.:-]{1,253}")) && c.port in 1..65535 && c.expected.length in 1..64 && c.expected.all { it.code in 32..126 }) }
                else -> error("unsupported_check")
            }
        }
        require(("decisionBundle" in objectValue) == (DECISION_BUNDLE in p.requiredCapabilities))
        val program = if ("decisionBundle" in objectValue) {
            string(objectValue["decisionBundle"])
            require(p.schemaVersion == 2 && p.operation == "configure" && p.algorithmRevision == CONFIRMED_ALGORITHM &&
                ROUTE_DECISION in p.requiredCapabilities)
            VerifiedFailoverProgram.verify(p, keys, now)
        } else null
        return Verified(raw, p, engine, homeProof, modeSelection, program, cellularDetection, restrictedNetBird)
    }
    private fun Verified.requireBinding(ownThumbprint: String): Verified = also {
        require(payload.schemaVersion == 2 && payload.keyThumbprint == ownThumbprint)
    }

    fun verifyBound(raw: String, keys: Map<String, String>, device: String, ownThumbprint: String, now: Long): Verified =
        verify(raw, keys, device, now).requireBinding(ownThumbprint)

    /** Opt in only for a key-bound reader that can also enforce the restricted overlay plan. */
    fun verifyRestrictedBound(
        raw: String, keys: Map<String, String>, device: String, ownThumbprint: String, now: Long,
    ): Verified = verifySigned(raw, keys, device, now, allowRestricted = true).requireBinding(ownThumbprint)
    fun stage(j: Journal, v: Verified): Journal {
        val p = v.payload
        require(j.phase !in setOf("prepared", "applying"))
        require(p.revision > j.maxRevision && p.securityEpoch >= j.epoch && p.revocationFloor >= j.floor)
        require(snapshot(p) !in j.failedSnapshots)
        return j.copy(phase = "prepared", desired = v.envelope, candidate = v.envelope, maxRevision = p.revision,
            epoch = p.securityEpoch, floor = p.revocationFloor, activationGeneration = j.activationGeneration + 1,
            baseline = emptyList(), reason = "candidate_prepared")
    }
    fun begin(j: Journal, baseline: List<Boolean>): Journal {
        require(j.phase == "prepared" && j.candidate != null)
        return j.copy(phase = "applying", baseline = if (j.active == null) emptyList() else baseline.toList(),
            reason = "candidate_applying")
    }
    fun allowsDegraded(j: Journal, v: Verified, actual: List<Boolean>): Boolean =
        v.payload.operation == "configure" && toleratesPriorOutages(j, v, actual)

    private fun toleratesPriorOutages(j: Journal, v: Verified, actual: List<Boolean>): Boolean {
        val gate = v.payload.activation
        if (!gate.allowDegraded || j.active == null ||
            j.phase != "applying" || j.candidate != v.envelope || j.baseline.size != gate.checks.size ||
            actual.size != gate.checks.size) return false
        val failed = gate.checks.indices.filter { gate.checks[it].required && !actual[it] }
        return failed.isNotEmpty() && failed.all { !j.baseline[it] }
    }
    fun finish(j: Journal, v: Verified, actual: List<Boolean>, engineStarted: Boolean): Journal {
        val checks = v.payload.activation.checks
        require(j.phase == "applying" && j.candidate == v.envelope && actual.size == checks.size &&
            (j.baseline.isEmpty() || j.baseline.size == checks.size))
        val failed = checks.indices.filter { checks[it].required && !actual[it] }
        if (!engineStarted || (failed.isNotEmpty() && !toleratesPriorOutages(j, v, actual)))
            return rollback(j, v.payload.revision, "activation_failed")
        if (v.payload.operation == "release" && failed.isNotEmpty()) return rollback(j, v.payload.revision, "release_checks_failed")
        return j.copy(phase = if (v.payload.operation == "release") "released" else if (failed.isEmpty()) "committed" else "degraded", active = v.envelope,
            lastGood = if (failed.isEmpty()) v.envelope else j.lastGood, candidate = null, baseline = emptyList(), reason = if (failed.isEmpty()) "checks_passed" else "baseline_also_unavailable")
    }
    fun snapshot(p: Payload) = hash(p.operation + ":" + p.contentHash + ":" + p.algorithmRevision + ":" +
        Canonical.encode(json.encodeToJsonElement(p.activation)) +
        (if (RESERVE_PROBE_COOLDOWN in p.requiredCapabilities) ":$RESERVE_PROBE_COOLDOWN" else "") +
        (if (p.decisionBundle.isEmpty()) "" else ":" + VerifiedFailoverProgram.journalProgramHash(p.decisionBundle)))
    fun rollback(j: Journal, revision: Long, reason: String): Journal {
        val fingerprint = j.candidate?.let { snapshot(json.decodeFromString<Payload>(utf8(decode64(it.split('.')[1])))) }
        return j.copy(phase = "rolled_back", candidate = null, active = j.lastGood,
            failedRevisions = (j.failedRevisions + revision).takeLast(16), failedSnapshots = (j.failedSnapshots + listOfNotNull(fingerprint)).distinct().takeLast(16), baseline = emptyList(), reason = reason)
    }
}
