package io.syn443.host

/**
 * One instance per engine process. Only a winning expiry may retire the
 * pre-start process. Accepting the TUN permanently disarms both deadlines.
 */
class NativeLaunchGuard {
    private var attached: Any? = null
    private var closed = false

    @Synchronized fun attach(service: Any): Boolean {
        if (closed || attached != null) return false
        attached = service
        return true
    }

    fun expireUnattached(): Boolean = finish(null)

    fun acceptStart(service: Any): Boolean = finish(service)

    fun expireBeforeStart(service: Any): Boolean = finish(service)

    // The Binder thread and lifecycle callbacks must claim the same transition.
    @Synchronized private fun finish(expected: Any?): Boolean {
        if (closed || attached !== expected) return false
        closed = true
        attached = null
        return true
    }
}
