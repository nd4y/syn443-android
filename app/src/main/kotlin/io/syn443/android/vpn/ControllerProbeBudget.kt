package io.syn443.android.vpn

import android.app.Application
import android.content.Context
import android.os.Handler
import android.os.Looper

/** The controller process owns one lazy actor. Obtaining it performs no file or
 * settings I/O on Main/Binder. Other probe subsystems are outside this budget. */
internal object ControllerProbeBudget {
    @Volatile private var admission:DurableAdaptiveProbeBudget?=null
    fun get(context:Context):DurableAdaptiveProbeBudget=admission ?: synchronized(this) {
        admission ?: DurableAdaptiveProbeBudget(context.applicationContext as Application,
            Handler(Looper.getMainLooper())).also {admission=it}
    }
}
