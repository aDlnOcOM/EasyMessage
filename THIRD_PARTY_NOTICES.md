# Сторонние компоненты

Windows-сборка включает Python и библиотеки из зафиксированного `uv.lock`. Инструменты тестирования и сборки не являются частью работающего мессенджера.

| Компонент | Назначение | Лицензия / источник |
| --- | --- | --- |
| CPython | Среда исполнения | [PSF License](https://docs.python.org/3/license.html) |
| PySide6 / Shiboken6 / Qt | Нативный интерфейс, SVG и изображения | [LGPLv3 / GPLv3 / commercial](https://doc.qt.io/qtforpython-6/licenses.html); [Qt source](https://download.qt.io/official_releases/qt/) |
| PyNaCl | Криптографические привязки | [Apache-2.0](https://github.com/pyca/pynacl) |
| NumPy | DSP и преобразование PCM | [BSD-3-Clause и лицензии включённых компонентов](https://numpy.org/doc/stable/license.html) |
| libopus 1.6.1 | Кодирование голоса | [BSD](https://github.com/xiph/opus/blob/main/COPYING) |
| PyAV | Источник самостоятельной DLL libopus при установке/сборке | [BSD-3-Clause](https://github.com/PyAV-Org/PyAV) |
| libsodium | Криптографические примитивы | [ISC](https://github.com/jedisct1/libsodium) |
| cffi / pycparser | Работа криптографических привязок | [MIT](https://github.com/python-cffi/cffi), [BSD-3-Clause](https://github.com/eliben/pycparser) |
| PyInstaller bootloader | Загрузка Windows-сборки | [GPL with bootloader exception](https://pyinstaller.org/en/stable/license.html) |

Qt поставляется как отдельные динамические библиотеки внутри `_internal`, без намеренного ограничения замены библиотек совместимыми версиями. Копии лицензий поставленных пакетов и Python включены в папку `third-party-licenses` сборки. Приведённые upstream-ссылки позволяют найти исходники компонентов; для публикации и дальнейшей дистрибуции проверьте применимые условия лицензий фактически выбранных модулей Qt.

Tor не поставляется в Windows-архиве. Если используется установленный пользователем Tor, его условия распространяются отдельно.

Голосовой кодек использует самостоятельную DLL libopus из зафиксированного PyAV wheel через небольшой ctypes binding. Python-модуль PyAV и остальные DLL из `av.libs` не включаются в Windows-архив. Qt Multimedia используется для устройств ввода/вывода; его стандартные компоненты и мультимедийные плагины поставляются динамически и могут включать собственный FFmpeg backend. Для кодирования голоса используется libopus напрямую. Исходники libopus: https://downloads.xiph.org/releases/opus/; версия бинарного кодека проверяется при разработке. Оригинальный текст лицензии Opus включён в `third-party-licenses/upstream`.

Лицензия на собственный код проекта владельцем пока не выбрана. Этот файл не назначает проекту лицензию автоматически.
