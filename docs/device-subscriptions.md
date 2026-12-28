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

Для локального профиля панель может сообщить состояние доступа одним
заголовком `SYN443-Feed-Access`. Пример значения - `v1;quota=ok;expires=1750000000`.
Время задано в целых секундах Unix от 0 до 9007199254740991 без ведущих
нулей. Ноль сохраняет ранее подтверждённый срок. Значение `ok` подтверждает
наличие доступной квоты, `spent` означает исчерпание, `unknown` не подтверждает
продление квоты. Панель не передаёт счётчики использованного трафика.

Когда поставщик не указал новый срок, панель может сообщить известную
верхнюю границу в ответе HTTP 200. Например, `v1;quota=unknown;expires=0;ceiling=1750000000`.
Поле `ceiling` допустимо только при нулевом `expires`. Оно задаёт положительное
число секунд Unix в тех же пределах. Новый клиент применяет эту границу
даже без истории запросов. Если телефон уже знает более ранний срок,
он сохраняет его. В момент истечения адреса исключаются из следующего
запуска движка, даже если плановая проверка ещё не наступила.

При HTTP 200 обновление требует полной проверенной проекции адресов.
Вместе с `SYN443-Feed-Access` панель передаёт `SYN443-Feed-Age-Ms` -
возраст данных с начала последнего успешного запроса к поставщику.
Для ответов HTTP 204 и HTTP 503 со сроком или ограничением учитывается
возраст подтверждения этого ограничения. Повторный отказ без свежих
сведений не меняет момент подтверждения.
Допустимо одно целое число миллисекунд от 0 до 2147483647 без ведущих
нулей. Телефон вычитает возраст из времени начала своего запроса к панели.
Это исключает завышение свежести из-за задержки передачи ответа.

При переходе с прямого режима клиент сохраняет время последнего
подтверждённого обновления или ограничения в зашифрованном журнале.
Если на панели пока нет более свежих данных, клиент показывает это
отдельно от ошибки загрузки. Если возраст ответа неизвестен или время на
устройстве изменилось и даты нельзя сравнить, клиент сообщает, что не смог
проверить актуальность. В обоих случаях он сохраняет подтверждённые адреса
в пределах прежнего срока и повторяет запрос по расписанию.
Кнопка «Обновить статус» перечитывает состояние телефона и не вызывает
дополнительных запросов к провайдеру.

После загрузки Android, установки обновления или перезапуска контроллера
клиент сверяет расписание с источниками из сохранённой конфигурации.
Если смена режима прервалась до назначения нового задания, первое обновление
не должно ждать старого интервала. Активная загрузка, ожидание сети и
интервал повторов после ошибки сохраняются.

Даже свежая копия без нового
срока не продлевает известный срок. Старая отметка об исчерпанной
квоте или отказ с давним сроком также не отменяют более свежие прямые
данные. Если прямых данных нет, поддерживаются
прежние версии панели без заголовка возраста.

При исчерпании квоты или истечении срока панель возвращает HTTP 204
без тела с указанием ограничения. Если оба ограничения действуют,
для возобновления нужны и доступная квота, и новый срок. Смена режима
обновления не снимает ограничений. HTTP 410 отзывает доступ независимо
от заголовков. Если при HTTP 204 время на телефоне немного отстаёт,
подтверждённая дата может только сократить срок. При HTTP 503
действующие адреса сохраняются до конца
срока. Если у панели есть подтверждённая граница срока, она может
передать её в пустом ответе HTTP 503 с `quota=unknown` и положительным
`expires`. Такой ответ фиксируется как сбой. Он может установить первый
срок или сократить прежний, но не продлить его или снять ограничение квоты.

Клиент отклоняет повторный или некорректный заголовок, сочетание
`SYN443-Feed-Access` с `Subscription-Userinfo` и попытку передать панельный
заголовок в прямом режиме. При отсутствии `SYN443-Feed-Access` действуют
прежние правила обработки `Subscription-Userinfo`.
