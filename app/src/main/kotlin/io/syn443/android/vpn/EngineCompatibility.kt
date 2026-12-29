package io.syn443.android.vpn

/** This host accepts only the tuple built and tested with this APK.
 * The release gate checks this identity against the AIDL and native source locks.
 * APK signatures and the separate binary inventory establish artifact integrity.
 */
internal object EngineCompatibility {
    private const val EXPECTED = "syn443/7/1/1/2/1295490895e46003a500c8b96ec6836ea970046d051a7545f75ee60fcf1a75a3"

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
