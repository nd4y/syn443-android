package io.syn443.android

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder

/** Start the engine process without constructing EngineHostService or opening a TUN. */
class EarlyEngineProbeService : Service() {
    private val binder = Binder()

    override fun onBind(intent: Intent): IBinder = binder
}
