# Native administrative inventory

This source slice adds a dark-by-default Material3 administrative screen,
separate administrative browser/callback navigation and a same-UID controller
bridge. It requires the independently integrated manifest/controller/API gates.
No live login, mobile client registration, MFA, server ACL, physical UI or
configuration publication is established by preparing these files.

## Открыть управление

На настроенном телефоне с доступом к панели нажмите «Администрирование»
на главном экране или в меню. Выберите «Управление в приложении» для
быстрой работы с устройствами. Если приложение запросит вход, используйте
учётную запись администратора. Для остальных настроек выберите «Полная
веб-панель». Кнопка «Отмена» закрывает окно без запроса к серверу.

Если текущая учётная запись не показывает эти кнопки, после получения
конфигурации откройте «Дополнительные настройки аккаунта» и выберите
«Войти как администратор». Права этой учётной записи проверяет сервер.

На телефоне без привязки откройте подписанный файл сервиса. Сверьте сервис
и нажмите «Сохранить сервис». В разделе «Управление» выберите нужный вход.

- «Панель администратора» открывает веб-панель по адресу из подписанного файла.
- «Войти как администратор в приложении» открывает экран управления устройствами.
  Эта кнопка появляется, если файл содержит и адрес панели, и настройки
  мобильного входа. На экране входа нажмите «Войти как администратор».
  Когда вход будет подготовлен, нажмите «Продолжить вход в браузере».

Завершите вход в Keycloak и вернитесь в приложение. После сообщения
«Административный вход подтверждён» загрузится список. Если приложение
показало «Выбор сервиса устарел», нажмите «Назад» и повторно откройте вход
в разделе «Управление». Если кнопки нет, откройте действующий файл сервиса.

Если доступ остался только к другим ресурсам, полный список устройств
будет пустым. Если сервер запретил просмотр списка, приложение уберёт
карточку и избранное и покажет сообщение о нехватке прав. При частичном
поиске отсутствие строки само по себе не удаляет её из избранного.

Для выхода из мобильной сессии нажмите «Выйти из административной сессии».
Сеанс веб-панели завершается отдельно.

## Узнать, что применил телефон

В карточке устройства откройте «Конфигурация». Здесь отдельно показаны
назначенная версия и номер политики, которую сервер выдал устройству.
Их номера могут различаться. Связь между ними подтверждает сервер.
Если сервер выдал политику по другой версии, на экране будет это указано.

Сообщение о применении появляется только для действующего назначения
и актуального отчёта по нужной политике. Проверьте, сообщил ли телефон
об ограничениях или откате. При откате показана политика, оставшаяся
активной по данным отчёта. Если старый сервер не указал связь или время,
карточка показывает снимок и не подтверждает применение назначенной
версии. Чтобы получить новые данные, нажмите «Обновить карточку».

## Сравнить опубликованные настройки

1. Откройте нужное устройство. Перед действием проверьте его идентификатор.
2. Выберите «Сведения о публикации», чтобы узнать автора и время публикации.
   Сравнение можно запросить отдельно кнопкой «Сравнить с предыдущей версией».
   У первой публикации нет предыдущей версии.
3. Проверьте номера версий. Сводка показывает изменения полей, их источников
   и ограничений, отдельно режим сети и срок действия. В ней видны до восьми
   строк и общее число изменений. Одно поле и его ограничение могут занять
   две строки. В списке разрешённых вариантов важна точная запись числа.
   Например, замена `60` на `60.0` меняет ограничение, даже если текущее
   значение не изменилось. Значения самих полей сводка не показывает.
4. Чтобы узнать, применил ли телефон настройки, посмотрите отчёт устройства.
   Сравнение не запускает публикацию, откат или переключение VPN.

После «Обновить карточку» сравнение нужно запросить заново. Если версия успела
смениться, обновите карточку и ещё раз проверьте адресата. Для просмотра
истории нужны права на обе публикации и их источники.

## Пригласить устройство

1. Войдите как администратор. Откройте список устройств и выберите
   «Приглашения устройств». Если в списке уже выбран пользователь,
   приложение подставит его ID. Перед выпуском проверьте получателя.
2. Для первого телефона введите ID получателя из 43 символов. Выберите
   срок от 1 до 10 минут и нажмите «Проверить назначение». Приложение
   запросит у сервера действующие права. Ссылка ещё не создана.
3. Сверьте получателя, отпечаток прав, сервис, версию и фактический срок
   в UTC. Сервер может сократить срок. Если проверка на старом сервере
   недоступна, нажмите «Ввести отпечаток вручную», укажите действующий
   отпечаток прав и выберите «Проверить перед выпуском». Отпечаток ключа
   телефона понадобится позже для подтверждения привязки.
4. Нажмите «Выпустить приглашение». Покажите получателю QR-код на экране.
   Если код не помещается, скопируйте ссылку отдельной кнопкой и передайте
   её по приватному каналу. Ссылка одноразовая. Приложение не отправляет
   её в чат. При сворачивании ссылка исчезает. Скопированная ссылка может
   остаться в системном буфере обмена.
5. На телефоне получателя проверьте сервис и подтвердите привязку.
   Нажмите «Показать код и отпечаток ключа». При сворачивании приложения
   или по истечении срока окно закроется. Если подтверждение ещё доступно,
   после возврата нажмите кнопку снова.
   В административном окне нажмите «Проверить состояние». Сравните отпечаток
   ключа с экраном получателя. Введите все шесть цифр с его телефона,
   включая начальные нули, и подтвердите привязку. Проверьте состояние
   ещё раз. Готовность конфигурации предшествует завершению регистрации.
6. Если для отправки ссылки вы открывали другое приложение, вернитесь
   в «Приглашения устройств» и выберите «Проверить последнее приглашение».
   Кнопка доступна в той же сессии, пока действует приглашение и выбранный
   пользователь совпадает с получателем или фильтр снят. Приложение запросит
   состояние только после нажатия. Ссылка и QR-код повторно не появятся.
   Если кнопки нет, выберите «Проверить приглашение по ID» и введите ID
   приглашения. Для отзыва перечитайте текущее состояние, нажмите «Отозвать
   приглашение» и подтвердите действие.
7. Когда регистрация завершится, нажмите «Открыть карточку устройства».
   Приложение найдёт точного получателя, проверит принадлежность устройства
   до и после чтения конфигурации и состояния VPN, затем сверит версии.
   При смене владельца или сеанса оно не покажет данные из прежнего запроса.
   Если нужно заблокировать потерянное устройство, откройте соответствующее
   действие в карточке и отдельно подтвердите его.

Если сервер не подтвердил выпуск, повторите тот же запрос в открытом окне.
При потере ответа на подтверждение или отзыв сначала проверьте состояние.
Если права изменились или нужен новый вход, закройте старое окно, обновите
настройки сервиса при необходимости и заново войдите в административную сессию.

## Find a user and their devices

Open **Найти пользователя** and enter the start of an account ID or leave
the field empty. Tap **Найти пользователей** or the keyboard search action.
The service lists up to 32 accessible account IDs at a time. It does not
supply real names or email addresses. Only accounts with an accessible,
approved device appear. Opening the form or typing does not send a request.

Select one returned ID. Each device page, search and refresh stays within
the exact account. A card read checks the device again and compares the
account in its configuration before reading the VPN report. No device
shortcuts can take you outside this selection. **Все устройства пользователя**
clears the device prefix. **Сбросить выбор пользователя** restores the full
authorized inventory. An access denial clears the results. Signing out or
leaving the foreground discards the selection and both search fields.

## Check device registration

Choose «Проверить регистрацию и статус NetBird» on a device card.
If the device has left the active inventory, enter its complete ID
in the device search field and choose «Проверить доступ по точному ID».
The ordinary «Найти» button still searches by prefix. A user filter
limits the exact check to the displayed user's devices.

A dated result separates SYN443 registration from the last recorded
NetBird operation. Missing permission leaves registration unknown.
A confirmed registration withdrawal closes the card, removes its
favorite and retires its displayed documents. An untracked peer may
still exist outside managed enrollment. This check cannot prove the
VPN stopped, cached configuration was erased, or an external proxy
provider disabled a credential. Closing the result discards it.

## Block a lost device

Open the device card and check its registration. For an active registration
choose «Заблокировать потерянное устройство». Read the warning, enter the
full device ID again with the same letter case, and choose «Отозвать
регистрацию». Closing the dialog discards the review. An expired review
or a request for fresh authentication requires a new check.

A confirmed withdrawal stops new access to SYN443 through that registration
and ends its sessions. The phone may still have a cached configuration.
Use «Проверить доступ» to see the last recorded NetBird operation. Check
external proxy credentials with their provider. A missing reply leaves the
result unknown. The same button then reads the status once without sending
a second withdrawal request.

## Read a diagnostic result

Open a device card and use «Проверить запрос» to see whether a diagnostic
window exists. For an active or expired request, use «Проверить результат»
to read its seven event counters. Opening the card causes no diagnostic
request or new collection on the target. An unavailable result does
not disclose why it is missing. A summary is evidence from the past,
independent of the current VPN state.

The app drops the counters when their display period ends, the
administrator leaves the screen, the session changes, or a new operation
starts. Expiration of a request does not invalidate a previously received
report within the 24-hour limit. These timers run without network polling.
The raw response and identifiers are excluded from the diagnostic widget.

## Restore individual device settings

On a fully loaded card, choose **Вернуть предыдущие настройки**. Verify the
device ID, the published revision and its predecessor. Cancel leaves the
card unchanged. **Создать локальный черновик** prepares a local copy with
the preceding overrides. A replacement card or a session change dismisses
the old confirmation. The action requires an authenticated operator, an
identified account and a published revision of at least two.

The editor does not displace open work. Resolve or close it first. Inspect
the proposed layers, save the draft, request the server preview and review
the effective changes for the single recipient. Select **Опубликовать после
подтверждения** and then **Опубликовать желаемую конфигурацию** to publish. Check the subsequent device report to confirm
application. A published version alone gives no evidence that the phone
applied it.

## Find a device

Use the device ID field to search the selected account or the entire inventory visible to the current administrator. Tap Find or use the keyboard search action. Prefixes are case-insensitive. Underscores and hyphens match literally. Each request returns up to 32 devices and the next page uses the same prefix. Typing makes no network request. Select All devices to clear the search. Leaving the foreground clears both the text and the result.

The screen offers administrative login/logout, a 32-device authorized page with
an explicit after cursor, device selection, sequential configuration/runtime
reads and the existing full web-panel shortcut. Pages replace previous pages;
the UI does not accumulate an unbounded inventory. Configuration is read-only
literal text, collapsed initially, then lazily rendered in chunks of at most2048
UTF-16 units without splitting surrogate pairs. UTF-8 bodies are capped at524288
bytes. Decoding, JSON parsing and chunking run on IO, never the main thread.
The VPN summary shows when the phone took its last sample and when the
server received it. It reports the Android build, policy, VPN phase, engine
state and network at sample time. The earlier of the two timestamps starts a
three-minute window. Expired samples carry an archive label. No sample means
that the connection state is unknown. A policy receipt and a runtime sample
are independent observations.

When the server supplies a recently checked selection for the same issued
policy, the card also shows the time, group and selected outbound as
one-based positions in the issued settings. The Android screen hides this
summary independently of the longer VPN report. It never uses the desired
configuration to infer which route was active. A route observation is
optional. Opening the card neither starts a remote check nor changes
the reporting choices on the other phone.

The issues filter counts only reported rollbacks or restrictions that the
server can date and bound. A legacy response without timing and a receipt
newer than its list observation appear as dated snapshots. When the receipt
expires, the app archives it and clears the active revision indicator.
A zero revision after a rollback means that no policy was active at the
time of the report.

The app subtracts the entire read time, starting before Binder, from the
server interval. It uses elapsed time on the phone and schedules one alarm
for the earliest deadline among the page, policy details and VPN report. It checks again on
resume, before handling a card action and when a suspended read completes.
This requires no background polling. An expired issue leaves the filtered
list and its card closes. Search, page position, favorites and an independent
editor session survive this transition.

Choose **Обновить карточку** to keep the current page, search and filter.
The app clears both documents and any publication details before reading
the selected ID again. It accepts only an exact match on the returned page,
then requests configuration and runtime in sequence. Both must succeed under
the same active account and foreground visit before editing is available.
A brief wait for the local controller to become idle never repeats a network
request. An incomplete prefix result cannot establish that access was revoked.

If an updated device no longer matches the issue filter, the app closes its
card, explains why and keeps the row for the unfiltered view. Choose
**Обновить список** to return to the first page under the active prefix.
These actions do not publish a policy.

The selected configuration also offers an explicit
[publication provenance read](mobile-publication-provenance.md). Its exact
device/revision/hash reference and author/time are separate from issued and
active policy facts; leaving the selected review discards that RAM-only result.

The bridge dispatches `admin-status`, `admin-login`, `admin-logout` and
`admin-callback` through `content://io.syn443.control`.
Reads use a fresh 32-hex operation ID and the captured administrative generation.
`admin-read-start` carries generation/action/target; `admin-read-result` returns
finite state JSON and a UTF-8 `body` byte array; `admin-read-cancel` addresses only
that operation/generation. The controller retains its own single-worker,
authority and cancellation guarantees. UI polling exists only while foreground
and an operation is pending, at one-second intervals with a 60-second bound.
Leaving the foreground cancels that UI job and clears RAM device/documents.
No body is logged, automatically copied, saved in state or passed as an Intent
extra. An explicit text-selection gesture is the only configuration copy path.

On a phone with an enrolled VPN, the full web-panel shortcut captures
the ordinary device login generation,
checks `auth-admin-panel` and requests at most one `auth-admin-poll`, then polls
only that captured generation while foreground. It does not borrow the native
administrative generation or session. Origins are never carried in status.

Before enrollment the native screen uses the selected service instead.
It compares the current service generation and selection on each status
read, and again before and after the portal lookup. A retired selection
leaves only the Back action. A pause without a stop during an idle browser
handoff causes a single status refresh on resume. It can load a list only
for that same login. An ordinary stop and start already refresh the screen.

An explicit browser tap starts one fresh 32-hex `admin-browser-start` handoff,
then polls `admin-browser-result` at one-second intervals for at most 30 seconds
while foreground. The controller revalidates current signed discovery and
authorization on its worker before exposing the one-use URL. There is no cached
`admin-browser` fallback. The UI carries the controller's original
`expiresAtElapsedMs` unchanged, checks it after cancellation/status roundtrips
and immediately before Custom Tab launch, and never restarts its five-second
window at receipt. A dedicated
`admin-browser-cancel` in finally addresses only that handoff; it never logs out
the session, cancels a read or consumes the OAuth pending attempt.
Shape validation requires a canonical HTTPS
endpoint ending in `/realms/<realm>/protocol/openid-connect/auth`, including a
canonical issuer path prefix such as `/auth`, the exact fixed client,
scope, callback, response type, S256, ACR and four canonical43-character proof
values. Unknown/duplicate parameters, device callbacks, fragments, userinfo,
unsafe origins and token fields are rejected. AndroidX Custom Tabs keeps the
dark toolbar/title and browser-owned session; app-supplied header extras are
removed. There is no WebView or alternate-URL fallback. The callback Activity
immediately clears Intent data, forwards only the bounded administrative route
to the controller on IO and returns to the administrative screen. It invokes
no VPN command or ordinary device-login callback.

`AdminNativeUiTest` uses immutable synthetic models and callback injection only;
`AdminLoginBrowserTest` checks URI/intent semantics without launching a browser.
Decoder cases cover the full byte limit, invalid UTF-8, surrogate-safe chunking,
foreign-device bodies and32-row pagination. These cases need Actions execution
and mandatory evidence registration; they do not prove a real administrative
session or phone acceptance. The [native editor](native-layered-editor.md)
supports preview and publication, including the first assignment of an existing
device draft. Creating the first draft still uses the full panel.
