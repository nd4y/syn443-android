package io.syn443.android.vpn

/** This host accepts only the tuple built and tested with this APK.
 * The release gate checks this identity against the AIDL and native source locks.
 * APK signatures and the separate binary inventory establish artifact integrity.
 */
internal object EngineCompatibility {
    private const val EXPECTED = "syn443/2/1/1/1/100ee049212660a1188cdd36acd6f6454a012cac4de5dcf7fb99eb4951f449b0"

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
