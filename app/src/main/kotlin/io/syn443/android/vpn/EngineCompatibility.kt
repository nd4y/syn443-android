package io.syn443.android.vpn

/** This host accepts only the tuple built and tested with this APK.
 * The release gate checks this identity against the AIDL and native source locks.
 * APK signatures and the separate binary inventory establish artifact integrity.
 */
internal object EngineCompatibility {
    private const val EXPECTED = "syn443/3/1/1/1/92cd5fd6ef0936c371a520f4514b57acca705cbf4ccf6cdc9331375b95ba9438"

    fun accepts(identity: String?): Boolean = identity == EXPECTED

    fun verify(identity: () -> String?): Boolean = try {
        accepts(identity())
    } catch (_: LinkageError) {
        // An older JNI binding may have no identity method at all.
        false
    } catch (_: Exception) {
        false
    }
}
