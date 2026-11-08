# PyInstaller build recipe. Qt DLLs remain dynamically linked beside the executable.
from pathlib import Path
import os
import sys
import json
import hashlib
from importlib.metadata import distribution

project_root = Path(SPECPATH).parent
tor_manifest = json.loads((project_root / "packaging/tor-manifest.json").read_text(encoding="utf-8"))
tor_data = []
for relative, expected in tor_manifest["files"].items():
    source = project_root / ".cache/tor-runtime" / relative
    if not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest() != expected:
        raise RuntimeError("Run: uv run python scripts/fetch_tor.py")
    tor_data.append((str(source), "tor-runtime/" + Path(relative).parent.as_posix()))
# Keep unrelated native toolchains out of DLL discovery (for example Poppler's
# version-suffixed ICU is incompatible with Qt's Windows-system ICU imports).
windows = Path(os.environ["WINDIR"])
os.environ["PATH"] = os.pathsep.join(str(path) for path in (
    Path(sys.executable).parent, Path(sys.base_prefix), Path(sys.base_prefix) / "DLLs",
    windows / "System32", windows,
))

analysis = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root / "src")],
    binaries=[(str(next(Path(str(distribution("av").locate_file("av.libs"))).glob("libopus*.dll"))), "native")],
    datas=tor_data,
    hiddenimports=["_cffi_backend"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets",
        "PySide6.QtWebEngineQuick", "PySide6.QtQml", "PySide6.QtQuick",
        "PySide6.QtQuickWidgets", "PySide6.QtPdf", "PySide6.QtPdfWidgets",
        "PySide6.QtTest", "tkinter", "unittest", "pytest", "mypy", "ruff",
        "av",
    ],
    noarchive=False,
    optimize=1,
)
# Qt's generic plugin hooks pull in PDF/QML via optional image and input plugins.
# Those plugins are not part of this Widgets-only messenger.
unused_qt = {"Qt6Pdf.dll", "Qt6Qml.dll", "Qt6QmlMeta.dll", "Qt6QmlModels.dll",
             "Qt6QmlWorkerScript.dll", "Qt6Quick.dll", "Qt6VirtualKeyboard.dll",
             "qpdf.dll", "qtvirtualkeyboardplugin.dll", "qopensslbackend.dll"}
analysis.binaries = [entry for entry in analysis.binaries
                     if Path(entry[0]).name not in unused_qt]
pyz = PYZ(analysis.pure)
exe = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="EasyMessage",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=str(project_root / "packaging" / "app.ico"),
    version=str(project_root / "packaging" / "version.txt"),
)
collection = COLLECT(
    exe, analysis.binaries, analysis.datas,
    strip=False, upx=False, name="EasyMessage",
)
