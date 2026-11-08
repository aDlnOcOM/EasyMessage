# Встроенный Tor

Windows-сборка v0.3.0-alpha.1 содержит выбранные файлы официального Tor Expert Bundle 16.0 для Windows x86_64, Tor 0.4.9.15. При запуске мессенджер не скачивает исполняемые файлы. Для разработки и сборки используется `uv run python scripts/fetch_tor.py`.

## Источник и проверка

- [Архив Tor Project](https://dist.torproject.org/torbrowser/16.0/tor-expert-bundle-windows-x86_64-16.0.tar.gz).
- [Отделённая подпись](https://dist.torproject.org/torbrowser/16.0/tor-expert-bundle-windows-x86_64-16.0.tar.gz.asc).
- SHA-256 архива: `2ee123e9167318a3742778ff704e75f01d4780f05a14522d451fe011011077c4`.
- Основной ключ Tor Browser Developers: `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290`.
- Подписавший подключ: `022D A248 432D 2A0E 0F54 E65E 316C 1FAC D62D 07D9`.

При подготовке этого выпуска подпись архива проверена GnuPG: `GOODSIG` и `VALIDSIG` соответствуют указанному подключу и основному ключу. Официальный ключ получен через [WKD Tor Project](https://openpgpkey.torproject.org/.well-known/openpgpkey/torproject.org/hu/kounek7zrdx745qydx6p59t9mqjpuhdf); отпечаток сверен с [инструкцией Tor Project](https://support.torproject.org/tor-browser/getting-started/verifying-tor-browser/).

В репозитории сохранены `packaging/tor-signing-key.asc`, `tor-bundle-signature.asc` и `tor-manifest.json`. Манифест фиксирует URL, хеш архива и хеш каждого из десяти включаемых файлов. Загрузчик ограничивает объём, извлекает только обычные файлы из этого списка и проверяет их хеши. PyInstaller повторяет проверку каждого файла перед сборкой. Отдельная проверка подписи нужна при смене зафиксированного upstream-архива; загрузчик использует уже проверенный SHA-256 и не требует установки GnuPG пользователю.

Повторная проверка в отдельном каталоге ключей:

```powershell
gpg --homedir .cache/tor-verify --import packaging/tor-signing-key.asc
gpg --homedir .cache/tor-verify --status-fd 1 --verify packaging/tor-bundle-signature.asc .cache/tor-download/tor-expert-bundle-windows-x86_64-16.0.tar.gz
```

Каталог `.cache/tor-verify` предварительно создайте. Сравните полный отпечаток с независимым официальным источником: сам по себе ключ из репозитория не является независимым доказательством доверия.

## Работа с профилем

Для каждого открытого профиля создаётся отдельный процесс Tor и loopback SOCKS5/control. SAFECOOKIE проверяет обе стороны управляющего соединения. Мессенджер владеет своим Tor через `TAKEOWNERSHIP`; закрытие управления и завершение приложения останавливают его. Чужие процессы Tor не завершаются.

Onion-сервис создаётся через `ADD_ONION` только после успешного открытия локального слушателя мессенджера. Его приватный ключ сохраняется как аутентифицированная зашифрованная запись SQLite с ключом профиля; открытый файл hidden-service key не создаётся. Сетевой кэш `tor-cache` и временный управляющий cookie находятся в папке профиля и не шифруются приложением. Cookie удаляется при штатной остановке. Приложение не сохраняет stdout Tor в журнал.

Режимы: обычное подключение, obfs4, Snowflake, автоматический выбор. В автоматическом режиме 45 секунд без прогресса переключают следующий транспорт. Настройки мостов берутся из проверенного `pt_config.json`. Доступность публичных мостов зависит от сети; они не являются гарантией обхода любой блокировки.

Оригинальные лицензионные тексты upstream включены в Windows-архив. Состав: [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
