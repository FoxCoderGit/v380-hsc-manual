# 5. Транспорт

[Оглавление](../README.md)

VERIFIED на HSC V3L4GXHR в исходном проекте. TCP relay после dispatch и
call; служебные keepalive на уровне IOTC. Подробный [формат](03-relay-and-iotc.md).
Клиент раздельно обрабатывает relay forwarding, media и SD.

STATIC, V380 Pro 2.2.81, `DeviceLanUDPScanner`. В APK есть отдельный
механизм поиска устройств локальным UDP broadcast. Обычный запрос
содержит ASCII `NVDEVSEARCH^100`, порт назначения 10008,
приёмник приложения привязывается к 10009. В ветке legacy
`Functions.parseResult` извлекает адрес и порт из ответа.
Сканирование локальной сети в этом выпуске не запускалось.

UNKNOWN. Работает ли этот поиск на 4G HSC V3L4GXHR и какой протокол
используется для прямой авторизованной IOTC-сессии. Наличие discovery
не подтверждает доступность прямого видеопотока или ONVIF.
[ONVIF Profile T](https://www.onvif.org/profiles/profile-t/).
