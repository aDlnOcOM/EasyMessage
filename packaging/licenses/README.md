# Qt license texts

Original, unmodified texts downloaded from the official Qt repository:

- https://github.com/qt/qtbase/blob/dev/LICENSES/LGPL-3.0-only.txt
- https://github.com/qt/qtbase/blob/dev/LICENSES/GPL-3.0-only.txt
- https://github.com/qt/qtbase/blob/dev/LICENSES/GPL-2.0-only.txt
- https://github.com/qt/qtbase/blob/dev/LICENSES/Qt-GPL-exception-1.0.txt

Qt and PySide6 modules used by this build: Core, Gui, Widgets, Network (runtime dependency), Svg, and the relevant platform/image-format plugins. The application does not bundle Qt WebEngine, Qt Quick, Qt QML or Qt PDF.

Corresponding upstream sources for the bundled 6.12.0 libraries:

- https://download.qt.io/official_releases/qt/6.12/6.12.0/
- https://code.qt.io/cgit/pyside/pyside-setup.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtbase.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtsvg.git/?h=v6.12.0
- https://code.qt.io/cgit/qt/qtimageformats.git/?h=v6.12.0

Qt third-party attribution notices: https://doc.qt.io/qt-6/licenses-used-in-qt.html

The packaging script also preserves the license notices supplied by each installed wheel. The commercial-license notice present in the upstream wheel is copied unchanged; it does not replace the open-source licensing options declared in that wheel's metadata.
