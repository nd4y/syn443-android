package io.syn443.android.vpn

/** This host accepts only the tuple built and tested with this APK.
 * The release gate checks this identity against the AIDL and native source locks.
 * APK signatures and the separate binary inventory establish artifact integrity.
 */
internal object EngineCompatibility {
    private const val EXPECTED = "syn443/10/1/1/3/99bee0c8453936e13a8fe5e5a5908218ecb188840c2738c3113d0e943619e411"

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
