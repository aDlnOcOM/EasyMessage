# Сторонние компоненты

Windows-сборка включает Python и библиотеки из зафиксированного `uv.lock`. Инструменты тестирования и сборки не являются частью работающего мессенджера.

| Компонент | Назначение | Лицензия / источник |
| --- | --- | --- |
| CPython | Среда исполнения | [PSF License](https://docs.python.org/3/license.html) |
| PySide6 / Shiboken6 / Qt | Нативный интерфейс, SVG и изображения | [LGPLv3 / GPLv3 / commercial](https://doc.qt.io/qtforpython-6/licenses.html); [Qt source](https://download.qt.io/official_releases/qt/) |
| Qt PDF | Рендеринг страниц PDF | [Условия Qt PDF и сведения о компонентах](https://doc.qt.io/qt-6/qtpdf-index.html#licenses-and-attributions) |
| Qt Multimedia | Воспроизведение аудио и видео, устройства для звонков | [Qt Multimedia](https://doc.qt.io/qt-6/qtmultimedia-index.html#licenses-and-attributions) |
| PyNaCl | Криптографические привязки | [Apache-2.0](https://github.com/pyca/pynacl) |
| NumPy | DSP и преобразование PCM | [BSD-3-Clause и лицензии включённых компонентов](https://numpy.org/doc/stable/license.html) |
| libopus 1.6.1 | Кодирование голоса | [BSD](https://github.com/xiph/opus/blob/main/COPYING) |
| PyAV | Источник самостоятельной DLL libopus при установке/сборке | [BSD-3-Clause](https://github.com/PyAV-Org/PyAV) |
| libsodium | Криптографические примитивы | [ISC](https://github.com/jedisct1/libsodium) |
| cffi / pycparser | Работа криптографических привязок | [MIT](https://github.com/python-cffi/cffi), [BSD-3-Clause](https://github.com/eliben/pycparser) |
| PyInstaller bootloader | Загрузка Windows-сборки | [GPL with bootloader exception](https://pyinstaller.org/en/stable/license.html) |

Qt поставляется как отдельные динамические библиотеки внутри `_internal`, без намеренного ограничения замены библиотек совместимыми версиями. Копии лицензий поставленных пакетов и Python включены в папку `third-party-licenses` сборки. Приведённые upstream-ссылки позволяют найти исходники компонентов; для публикации и дальнейшей дистрибуции проверьте применимые условия лицензий фактически выбранных модулей Qt.

Windows-архив включает выбранные файлы официального **Tor Expert Bundle 16.0**: Tor 0.4.9.15, lyrebird, конфигурацию мостов и GeoIP. Оригинальные тексты из upstream `docs/tor.txt`, `lyrebird.txt`, `openssl.txt`, `libevent.txt` и `zlib.txt` включены в `third-party-licenses/tor` и `_internal/tor-runtime/docs`. Они перечисляют лицензии Tor и встроенных компонентов; вывод `tor --version` также сообщает условия конкретной сборки. [Официальный архив](https://dist.torproject.org/torbrowser/16.0/), [исходники Tor](https://gitlab.torproject.org/tpo/core/tor), [исходники lyrebird](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird). Проверенные хеши и подпись: [TOR_RUNTIME.md](docs/TOR_RUNTIME.md). При использовании собственного Tor применяются условия его поставки.

Голосовой кодек использует самостоятельную DLL libopus из зафиксированного PyAV wheel через небольшой ctypes binding. Python-модуль PyAV и остальные DLL из `av.libs` не включаются в Windows-архив. Qt Multimedia используется для аудиоустройств и просмотра вложений. Библиотеки Qt и мультимедийные плагины с FFmpeg поставляются динамически. Для кодирования голоса используется libopus напрямую. Исходники libopus: https://downloads.xiph.org/releases/opus/; версия бинарного кодека проверяется при разработке. Оригинальный текст лицензии Opus включён в `third-party-licenses/upstream`.

Лицензия на собственный код проекта владельцем пока не выбрана. Этот файл не назначает проекту лицензию автоматически.
