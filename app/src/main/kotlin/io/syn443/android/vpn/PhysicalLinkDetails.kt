package io.syn443.android.vpn

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import org.json.JSONObject

@Composable
internal fun NetBirdWifiOverlapWarning(modifier: Modifier) {
    Text(
        "Маршруты NetBird и Wi-Fi пересекаются. Некоторые устройства в локальной сети могут быть недоступны.",
        modifier,
    )
}

@Composable
internal fun PhysicalLinkDetails(link: JSONObject?, showOverlapWarning: Boolean = true) {
    val transport = when (link?.optString("transport")) {
        "WIFI" -> "Wi-Fi"
        "CELLULAR" -> "Мобильная сеть"
        "OTHER" -> "Другая сеть"
        else -> null
    }
    if (transport == null || link == null) {
        Text("Ожидание данных о сети VPN", Modifier.testTag("physical-link-pending"))
        return
    }
    Text("Сеть подключения VPN - $transport", Modifier.testTag("physical-link-transport"))
    if (link.opt("transport") == "WIFI") {
        (link.opt("androidValidated") as? Boolean)?.let { validated ->
            Text(
                if (validated) "Android подтвердил доступ в интернет по Wi-Fi"
                else "Android пока не подтвердил доступ в интернет по Wi-Fi",
                Modifier.testTag("physical-wifi-validation"),
            )
        }
        (link.opt("metered") as? Boolean)?.let { metered ->
            Text(
                if (metered) "Android считает эту сеть лимитной" else "Android не считает эту сеть лимитной",
                Modifier.testTag("physical-wifi-metered"),
            )
        }
        if (showOverlapWarning && link.opt("netBirdWifiOverlap") == true) {
            NetBirdWifiOverlapWarning(Modifier.testTag("physical-netbird-overlap"))
        }
        val home=when(link.optString("homeProof")) {
            "verified" -> "Домашний узел подтверждён по TLS"
            "unconfirmed" -> "Домашний узел не подтверждён"
            else -> null
        }
        if(home!=null)Text(home, Modifier.testTag("physical-home-proof"))
    }
    for ((family, prefix) in listOf("IPv4" to "ipv4", "IPv6" to "ipv6")) {
        val address = link.opt(prefix + "Address") as? Boolean
        val route = link.opt(prefix + "Default") as? Boolean
        val description = when {
            address == null || route == null -> "нет данных"
            address && route -> "есть адрес и маршрут по умолчанию"
            address -> "есть адрес, нет маршрута по умолчанию"
            route -> "есть маршрут по умолчанию, нет адреса"
            else -> "нет адреса и маршрута по умолчанию"
        }
        Text("$family - $description", Modifier.testTag("physical-link-$prefix"))
    }
}
