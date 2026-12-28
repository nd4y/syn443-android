# Device subscription fetch over Wi-Fi

An authorized policy response may advertise device fetch. The login worker
remembers that capability for the current device session. While the VPN is On,
it may claim one addressed subscription job on the same validated physical
Wi-Fi route used for the download and result upload. It uses the existing worker
and a bounded poll interval. Stop, logout or a route change invalidates the work.

The device uses TLS hostname verification and the source's authorized private
prefixes and CA if present. It checks DNS addresses before each dial. Loopback,
link-local and metadata addresses and configured control-plane origins are
unavailable to subscription fetch. Redirects need an allowed HTTPS origin and
never forward credentials after crossing origins. Conditional headers are
confined to the original URL, even when a redirect stays on the same origin.

The response is bounded to 10 MiB after decompression. The device sends the
provider bytes with a DPoP proof covering the full job/lease frame. It neither
imports the provider configuration into the running engine nor publishes it.
The source worker normalizes profiles and the regular signed assignment flow
applies approved selections. When the server advertises support, a version 2
lease can carry validators for an existing working snapshot. A provider 304
returns metadata without a profile body. Quota and fixed provider error statuses
also travel inside the proof; provider error bodies and headers are never sent.

For a zero-byte 200 or a 204, v2 reports the provider status, an explicit
`empty: true` and the optional quota header. The proof covers this metadata.
The device sends no replacement bytes or validators. The worker checks for
expiry and exhausted quota before reporting an empty subscription. A 304
remains a separate response that requires a previous usable snapshot.

Deploy the updated worker and enrollment API before enabling this client.
Earlier v2 servers reject the new empty frame and leave the existing snapshot
unchanged. The original v1 exchange still requires a nonempty body. Physical
acceptance and device fetch in other network contexts remain open.

## Обновление адресов локального профиля

При импорте по умолчанию работает режим через панель. Для каждого явно
добавленного источника выберите режим отдельно в разделе «Подписки» при
остановленном VPN. Прямой запрос показывает поставщику сетевой адрес
устройства. Вернуться к панели можно в том же разделе. При ошибке панель
и телефон никогда не заменяют выбранный режим другим.

Поле `local_routes.subscriptions` содержит для каждого источника:

- `minutes` от 60 до 10080, интервал проверки. Android WorkManager планирует
  работу при наличии сети. Система может отложить её во время сна.
- `panel` с HTTPS URL, заканчивающимся на `/v1/local/addresses`, и случайным
  токеном в 32 байта (base64url без дополнения). В панели хранится только
  его SHA-256. Один токен даёт чтение только одного набора адресов.
- `direct` с одобренным HTTPS URL поставщика. Необязательный `clientId`
  задаёт выделенный поставщиком или согласованный с ним UUID v4 клиента
  SYN443 для одного источника. Смартфон и панель используют одно значение
  в рамках разрешённых условий. Аппаратные ID телефона не считываются.
  Различия публичных IP и TLS между устройствами не скрываются.
- У обоих объектов допускается `networks` с точечными исключениями для
  частного DNS по одному узлу (/32 или /128). Перенаправления запрещены.
- `slots` связывает `index` выхода VLESS с `key`. Помощник
  `tools/prepare_local_subscriptions.py` принимает уже проверенный ответ
  через функцию `select`. В SHA-256 участвует вся исходная ASCII-ссылка
  с заменой хоста на один символ подчёркивания. Сверьте остальные параметры
  поставщика с действующим профилем до вычисления отпечатков.

Информация источников помещается только в защищённый локальный документ.
Сначала показывается сводка. Прямой режим включается явно на телефоне после
импорта. Обновление меняет адрес существующего выхода в пределах его типа
при совпадении всех отпечатков одной подписки и повторной проверке путей.
Смена метки, параметров TLS, порта, UUID или транспорта требует повторного
согласования. Новые узлы не добавляются. При отсутствии или неоднозначности
выхода сохраняется последний проверенный набор. Адреса вступают в силу при
следующем запуске движка. Подтверждённый отказ или истечение срока исключает
повторное применение адресов из кеша. Временная ошибка HTTP, включая 401,
403 и 404, сохраняет последние проверенные адреса. Статус 410 останавливает
обновления этого источника. Превышение квоты или истечение срока требует
подтверждения продления. Сбой одного источника не меняет расписание других.
Клиент не подбирает другой идентификатор.
