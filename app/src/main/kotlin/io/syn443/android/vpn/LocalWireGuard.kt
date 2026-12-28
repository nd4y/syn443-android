package io.syn443.android.vpn

import android.net.InetAddresses
import java.net.Inet6Address
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/** The reviewed local format has a userspace endpoint, never a system interface or a listener.
 * The transport graph needs only these facts. Do not copy credentials into diagnostic objects. */
internal class LocalWireGuard private constructor(
    val tag: String,
    val ipv6: Boolean,
    val peerRequiresIPv6: Boolean,
    val resolvePeer: Boolean,
    val resolver: String,
    private val allowedPrefixes: List<Pair<ByteArray, Int>>,
) {
    fun allows(address: ByteArray): Boolean = allowedPrefixes.any { (base, bits) ->
        base.size == address.size && (0 until bits).all { bit ->
            ((base[bit / 8].toInt() xor address[bit / 8].toInt()) and (128 ushr (bit % 8))) == 0
        }
    }

    companion object {
        private const val INVALID = "invalid_local_wireguard"
        private val fields = setOf("type", "tag", "address", "mtu", "detour", "private_key", "peers", "domain_resolver")
        private val peerFields = setOf("address", "port", "public_key", "pre_shared_key",
            "persistent_keepalive_interval", "allowed_ips")
        private val strategies = setOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only", "as_is")
        private val label = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
        private val length = Regex("0|[1-9][0-9]{0,2}")

        private fun JSONObject.text(key: String): String {
            val value = opt(key)
            require(value is String && value.isNotBlank() && value.length <= 256 &&
                Charsets.UTF_8.newEncoder().canEncode(value) && value.toByteArray(Charsets.UTF_8).size <= 256 &&
                value.none { it.isISOControl() }) { INVALID }
            return value
        }

        private fun JSONObject.number(key: String, range: IntRange): Int {
            val value = opt(key)
            require(value is Int || value is Long) { INVALID }
            val number = (value as Number).toLong()
            require(number in range.first.toLong()..range.last.toLong()) { INVALID }
            return number.toInt()
        }

        private fun JSONObject.array(key: String, maximum: Int): JSONArray {
            val value = optJSONArray(key)
            require(value != null && value.length() in 1..maximum) { INVALID }
            return value
        }

        private fun JSONObject.keyMaterial(key: String) {
            val encoded = text(key)
            require(encoded.length == 44) { INVALID }
            val bytes = requireNotNull(runCatching { Base64.getDecoder().decode(encoded) }.getOrNull()) { INVALID }
            try {
                require(bytes.size == 32 && bytes.any { it != 0.toByte() } &&
                    Base64.getEncoder().encodeToString(bytes) == encoded) { INVALID }
            } finally {
                bytes.fill(0)
            }
        }

        private const val IPV4 = 1
        private const val IPV6 = 2

        // Interface addresses retain their host bits. Peer prefixes are networks.
        private fun prefixes(
            values: JSONArray, seen: MutableSet<String>, networks: MutableList<Pair<ByteArray, Int>>? = null,
        ): Int {
            var families = 0
            for (index in 0 until values.length()) {
                val value = values.opt(index)
                require(value is String && value.length <= 64 && '%' !in value) { INVALID }
                val host = value.substringBefore('/')
                val suffix = value.substringAfter('/', "")
                require(length.matches(suffix) && InetAddresses.isNumericAddress(host)) { INVALID }
                val ip = InetAddresses.parseNumericAddress(host)
                val bytes = ip.address
                val bits = suffix.toInt()
                require((ip is Inet6Address) == (':' in host) && (':' in host || host == ip.hostAddress) &&
                    bits <= bytes.size * 8 &&
                    seen.add(ip.hostAddress + "/" + bits)) { INVALID }
                if (networks != null) {
                    for (bit in bits until bytes.size * 8) {
                        require(bytes[bit / 8].toInt() and (128 ushr (bit % 8)) == 0) { INVALID }
                    }
                    networks.add(bytes to bits)
                } else {
                    require(!ip.isAnyLocalAddress && !ip.isLoopbackAddress && !ip.isMulticastAddress) { INVALID }
                }
                families = families or if (ip is Inet6Address) IPV6 else IPV4
            }
            return families
        }

        fun read(config: JSONObject): LocalWireGuard? {
            if (!config.has("endpoints")) return null
            val endpoints = config.optJSONArray("endpoints")
            require(endpoints != null && endpoints.length() <= 1) { INVALID }
            if (endpoints.length() == 0) return null
            val node = requireNotNull(endpoints.optJSONObject(0)) { INVALID }
            require(node.keys().asSequence().all { it in fields } && node.opt("type") == "wireguard") { INVALID }
            val tag = node.text("tag")
            require(node.text("detour") != tag) { INVALID }
            node.keyMaterial("private_key")
            val assigned = prefixes(node.array("address", 16), mutableSetOf())
            val mtu = node.number("mtu", 576..65535)
            if (assigned and IPV6 != 0) require(mtu >= 1280) { INVALID }
            val peers = node.array("peers", 16)
            var allowed = 0
            var resolvePeer = false
            var peerRequiresIPv6 = false
            val networks = mutableSetOf<String>()
            val allowedPrefixes = mutableListOf<Pair<ByteArray, Int>>()
            val publicKeys = mutableSetOf<String>()
            for (index in 0 until peers.length()) {
                val peer = requireNotNull(peers.optJSONObject(index)) { INVALID }
                require(peer.keys().asSequence().all { it in peerFields }) { INVALID }
                peer.number("port", 1..65535)
                peer.keyMaterial("public_key")
                require(publicKeys.add(peer.text("public_key"))) { INVALID }
                if (peer.has("pre_shared_key")) peer.keyMaterial("pre_shared_key")
                if (peer.has("persistent_keepalive_interval")) peer.number("persistent_keepalive_interval", 0..65535)
                allowed = allowed or prefixes(peer.array("allowed_ips", 64), networks, allowedPrefixes)
                val host = peer.text("address")
                if (InetAddresses.isNumericAddress(host)) {
                    val ip = InetAddresses.parseNumericAddress(host)
                    require('%' !in host && (ip is Inet6Address) == (':' in host) && (':' in host || host == ip.hostAddress) &&
                        !ip.isAnyLocalAddress && !ip.isLoopbackAddress && !ip.isMulticastAddress) { INVALID }
                    peerRequiresIPv6 = peerRequiresIPv6 || ip is Inet6Address
                } else {
                    require(host.length <= 253 && host.any { it !in "0123456789." } &&
                        host.removeSuffix(".").split('.').all(label::matches)) { INVALID }
                    resolvePeer = true
                }
            }
            // The local path model promises IPv4. An IPv6 AllowedIPs entry alone
            // cannot add IPv6 to a tunnel with only an IPv4 interface address.
            val usable = assigned and allowed
            require(usable and IPV4 != 0) { INVALID }
            val resolver = if (node.has("domain_resolver")) {
                val binding = requireNotNull(node.optJSONObject("domain_resolver")) { INVALID }
                require(binding.keys().asSequence().toSet() == setOf("server", "strategy") &&
                    binding.text("strategy") in strategies) { INVALID }
                if (resolvePeer && binding.opt("strategy") == "ipv6_only") peerRequiresIPv6 = true
                binding.text("server")
            } else {
                require(!resolvePeer) { INVALID }
                ""
            }
            return LocalWireGuard(tag, usable and IPV6 != 0, peerRequiresIPv6, resolvePeer, resolver, allowedPrefixes)
        }
    }
}
