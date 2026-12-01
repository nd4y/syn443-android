package io.syn443.android.admin

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import org.json.JSONObject

internal enum class AdminActivationState { UNKNOWN, NOT_ISSUED, AWAITING_REPORT, REPORTED, HISTORICAL }
internal enum class AdminActivationOutcome { UNKNOWN, COMMITTED, DEGRADED, ROLLED_BACK }
internal enum class AdminPublicationLink { UNKNOWN, NOT_ISSUED, UNLINKED, DIFFERENT_REVISION, MATCHES_DESIRED }

/** Presentation of an already-authorized read, not a fresh delivery or health check.
 * Policy revisions and desired configuration revisions belong to separate domains.
 * Core validation remains authoritative; missing/unsupported metadata stays unknown. */
internal class AdminActivationReadout private constructor(
    val state:AdminActivationState,
    val outcome:AdminActivationOutcome,
    val reportedPolicyRevision:Long?,
    val activePolicyRevision:Long?
) {
    val statusText:String get()=when(state) {
        AdminActivationState.UNKNOWN->"Применение политики: состояние неизвестно."
        AdminActivationState.NOT_ISSUED->"Политика ещё не выдана."
        AdminActivationState.AWAITING_REPORT->"Ожидается отчёт о применении выданной политики."
        AdminActivationState.REPORTED,AdminActivationState.HISTORICAL->{
            val prefix=if(state==AdminActivationState.HISTORICAL)"Исторический отчёт: " else "Применение по отчёту: "
            prefix+when(outcome) {
                AdminActivationOutcome.COMMITTED->"выполнено."
                AdminActivationOutcome.DEGRADED->"с ограничениями."
                AdminActivationOutcome.ROLLED_BACK->"выполнен откат."
                AdminActivationOutcome.UNKNOWN->"состояние неизвестно."
            }
        }
    }
    val revisionsText:String get() {
        val active = when (activePolicyRevision) {
            null -> "неизвестна"
            0L -> "отсутствует"
            else -> activePolicyRevision.toString()
        }
        return "Ревизия отчёта: ${reportedPolicyRevision ?: "неизвестна"}. Активная политика по отчёту: $active."
    }
    override fun toString()="AdminActivationReadout([redacted])"

    companion object {
        private fun unknown()=AdminActivationReadout(AdminActivationState.UNKNOWN,AdminActivationOutcome.UNKNOWN,null,null)
        fun decode(issuedPolicyRevision:Long?,value:JSONObject?):AdminActivationReadout {
            if(issuedPolicyRevision==null || value==null)return unknown()
            return try {
                require(issuedPolicyRevision in 0..9_007_199_254_740_991L)
                val keys=value.keys().asSequence().toSet()
                require(keys.containsAll(setOf("state","activePolicyRevision")) &&
                    keys.all {it in setOf("state","activePolicyRevision","policyRevision","outcome","receivedAtMs")})
                val state=when(value.get("state")) {
                    "not_issued"->AdminActivationState.NOT_ISSUED
                    "awaiting_report"->AdminActivationState.AWAITING_REPORT
                    "reported"->AdminActivationState.REPORTED
                    "historical"->AdminActivationState.HISTORICAL
                    else->throw IllegalArgumentException()
                }
                val policy=if(value.has("policyRevision"))revision(value.get("policyRevision")) else 0L
                val active=revision(value.get("activePolicyRevision"))
                val received=if(value.has("receivedAtMs"))revision(value.get("receivedAtMs")) else 0L
                val rawOutcome=if(value.has("outcome"))value.get("outcome") else ""
                val outcome=when(rawOutcome) {
                    ""->AdminActivationOutcome.UNKNOWN
                    "committed"->AdminActivationOutcome.COMMITTED
                    "degraded"->AdminActivationOutcome.DEGRADED
                    "rolled_back"->AdminActivationOutcome.ROLLED_BACK
                    else->throw IllegalArgumentException()
                }
                when(state) {
                    AdminActivationState.NOT_ISSUED->require(issuedPolicyRevision==0L && policy==0L && active==0L && received==0L && outcome==AdminActivationOutcome.UNKNOWN)
                    AdminActivationState.AWAITING_REPORT->require(issuedPolicyRevision>0 && policy==0L && active==0L && received==0L && outcome==AdminActivationOutcome.UNKNOWN)
                    AdminActivationState.REPORTED,AdminActivationState.HISTORICAL->{
                        require(policy>0 && received>0 && outcome!=AdminActivationOutcome.UNKNOWN)
                        if(state==AdminActivationState.REPORTED)require(policy==issuedPolicyRevision)
                        if(outcome==AdminActivationOutcome.ROLLED_BACK)require(active<policy) else require(active==policy)
                    }
                    AdminActivationState.UNKNOWN->throw IllegalArgumentException()
                }
                val reported=state in setOf(AdminActivationState.REPORTED,AdminActivationState.HISTORICAL)
                AdminActivationReadout(state,outcome,policy.takeIf {reported},active.takeIf {reported})
            } catch(_:Exception) {unknown()}
        }
        internal fun revision(value:Any):Long {
            require(value is Int || value is Long)
            return (value as Number).toLong().also {require(it in 0..9_007_199_254_740_991L)}
        }
    }
}

internal class AdminConfigurationReadout private constructor(
    val desiredConfigurationRevision:Long?,
    val issuedPolicyRevision:Long?,
    val publicationLink:AdminPublicationLink,
    val activation:AdminActivationReadout
) {
    val publicationText:String get()=when(publicationLink) {
        AdminPublicationLink.UNKNOWN->"Связь выданной политики с желаемой конфигурацией неизвестна."
        AdminPublicationLink.NOT_ISSUED->"Политика для адресата ещё не выдана."
        AdminPublicationLink.UNLINKED->"У выданной политики нет связи с этой конфигурацией."
        AdminPublicationLink.DIFFERENT_REVISION->"Выданная политика относится к другой ревизии конфигурации."
        AdminPublicationLink.MATCHES_DESIRED->"Выданная политика соответствует желаемой конфигурации."
    }
    override fun toString()="AdminConfigurationReadout([redacted])"
    companion object {
        fun decode(value:JSONObject):AdminConfigurationReadout {
            fun number(key:String)=try {AdminActivationReadout.revision(value.get(key))} catch(_:Exception) {null}
            val issued=number("policyRevision")
            val link=when(value.opt("publicationSource")) {
                "not_issued"->if(issued==0L)AdminPublicationLink.NOT_ISSUED else AdminPublicationLink.UNKNOWN
                "unlinked"->if(issued!=null && issued>0)AdminPublicationLink.UNLINKED else AdminPublicationLink.UNKNOWN
                "different_revision"->if(issued!=null && issued>0)AdminPublicationLink.DIFFERENT_REVISION else AdminPublicationLink.UNKNOWN
                "matches_desired"->if(issued!=null && issued>0)AdminPublicationLink.MATCHES_DESIRED else AdminPublicationLink.UNKNOWN
                else->AdminPublicationLink.UNKNOWN
            }
            return AdminConfigurationReadout(number("revision"),issued,link,
                AdminActivationReadout.decode(issued,value.optJSONObject("activation")))
        }
    }
}

/** No callbacks: recomposition never reads, publishes, probes or changes a VPN. */
@Composable internal fun AdminConfigurationStatus(value:AdminConfigurationReadout) {
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)) {
        Text("Желаемая конфигурация: ${value.desiredConfigurationRevision?:"неизвестна"}",Modifier.testTag("admin-desired-revision"))
        val issued = when (value.issuedPolicyRevision) {
            null -> "неизвестна"
            0L -> "отсутствует"
            else -> value.issuedPolicyRevision.toString()
        }
        Text("Выданная политика: $issued",Modifier.testTag("admin-issued-revision"))
        Text(value.publicationText,Modifier.testTag("admin-publication-link"))
        Text(value.activation.statusText,Modifier.testTag("admin-activation-outcome"))
        Text(value.activation.revisionsText,Modifier.testTag("admin-activation-revisions"))
    }
}
