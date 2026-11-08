# Upstream license texts

Original, unmodified texts downloaded from the official Qt repository:

- https://github.com/qt/qtbase/blob/dev/LICENSES/LGPL-3.0-only.txt
- https://github.com/qt/qtbase/blob/dev/LICENSES/GPL-3.0-only.txt
- https://github.com/qt/qtbase/blob/dev/LICENSES/GPL-2.0-only.txt
- https://github.com/qt/qtbase/blob/dev/LICENSES/Qt-GPL-exception-1.0.txt

Qt and PySide6 modules used by this build: Core, Gui, Widgets, Network (runtime dependency), Svg, Multimedia/MultimediaWidgets (audio devices and standard plugins), and the relevant platform/image-format plugins. The application does not bundle Qt WebEngine, Qt Quick, Qt QML or Qt PDF.

Corresponding upstream sources for the bundled 6.12.0 libraries:

- https://download.qt.io/official_releases/qt/6.12/6.12.0/
- https://code.qt.io/cgit/pyside/pyside-setup.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtbase.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtsvg.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtimageformats.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtmultimedia.git/?h=v6.12.0

The standalone libopus DLL is copied from the locked PyAV wheel. Its license is preserved in OPUS-COPYING.txt; source: https://downloads.xiph.org/releases/opus/.

Qt's standard FFmpeg backend libraries are covered by the included upstream FFmpeg license notices; source and configuration context: https://ffmpeg.org/download.html and the Qt Multimedia source linked above. The separate PyAV/FFmpeg runtime is not included.

Qt third-party attribution notices: https://doc.qt.io/qt-6/licenses-used-in-qt.html

The packaging script also preserves the license notices supplied by each installed wheel. The commercial-license notice present in the upstream wheel is copied unchanged; it does not replace the open-source licensing options declared in that wheel's metadata.

Tor Expert Bundle 16.0 license notices are copied unchanged from its verified `docs` directory to `third-party-licenses/tor`. The included `tor.exe --version` reports GPLv3 for this build; the full GPLv3 text is also preserved here as `GPL-3.0-only.txt`. Runtime provenance, signature and hashes: `docs/TOR_RUNTIME.md` and `packaging/tor-manifest.json`.
