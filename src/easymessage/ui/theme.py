"""Visual tokens and small vector icons for the native desktop interface."""

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from easymessage.models import Appearance

ICONS = {
    "lan": '<rect x="8" y="3" width="8" height="6" rx="1"/><path d="M12 9v4m-7 4v-4h14v4"/><rect x="2" y="17" width="6" height="4" rx="1"/><rect x="16" y="17" width="6" height="4" rx="1"/>',
    "phone": '<path d="m5 3 4 5-2 3a15 15 0 0 0 6 6l3-2 5 4-2 3C8 22 2 16 2 5Z"/>',
    "mic": '<rect x="8" y="2" width="8" height="13" rx="4"/><path d="M5 10v2a7 7 0 0 0 14 0v-2M12 19v3M8 22h8"/>',
    "mic_off": '<path d="m3 3 18 18M8 8v3a4 4 0 0 0 7 3M8 4a4 4 0 0 1 8 2v5M5 11v1a7 7 0 0 0 11 6M19 11v1M12 19v3M8 22h8"/>',
    "headphones": '<path d="M3 14v-3a9 9 0 0 1 18 0v3"/><rect x="2" y="12" width="5" height="9" rx="2"/><rect x="17" y="12" width="5" height="9" rx="2"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/>',
    "camera": '<path d="M8 6 10 3h4l2 3h5v15H3V6Z"/><circle cx="12" cy="13" r="4"/>',
    "chat": '<path d="M21 11.5a8.5 8.5 0 0 1-8.5 8.5H4l-2 2V11.5a9.5 9.5 0 0 1 19 0Z"/><path d="M7 9h9M7 13h6"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "search": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
    "shield": '<path d="m12 3 8 3v6c0 5-8 9-8 9S4 17 4 12V6Z"/><path d="m8 12 3 3 5-6"/>',
    "lock": '<rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    "settings": '<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="3"/><circle cx="16" cy="17" r="3"/>',
    "send": '<path d="m3 3 19 9-19 9 4-9Z"/><path d="M7 12h15"/>',
    "attach": '<path d="m8 12 6-6a4 4 0 0 1 6 6l-9 9a6 6 0 0 1-8-8l9-9M6 14l9-9M7 16l9-9"/>',
    "copy": '<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M15 8V3H3v13h5"/>',
    "file": '<path d="M14 2H5v20h14V7Zm0 0v5h5M8 12h8M8 16h6"/>',
    "download": '<path d="M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5"/>',
    "arrow": '<path d="M4 12h16m-6-6 6 6-6 6"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7v1"/>',
    "network": '<circle cx="5" cy="12" r="3"/><circle cx="19" cy="5" r="3"/><circle cx="19" cy="19" r="3"/><path d="m8 11 8-5M8 13l8 5"/>',
    "image": '<rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8" cy="8" r="1"/><path d="m3 17 6-6 4 4 3-3 5 6"/>',
    "close": '<path d="m6 6 12 12M6 18 18 6"/>',
}


def icon(name: str, color: str = "#8b9b98", size: int = 22) -> QIcon:
    """Render a crisp vector icon using the interface's shared stroke style."""
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.6" '
        f'stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</svg>'
    )
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(QByteArray(svg.encode())).render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(2)
    return QIcon(pixmap)


STYLESHEET = """
* { font-family: 'Segoe UI'; font-size: 13px; color: #e4ede9; }
QWidget { background: transparent; }
QMainWindow, QDialog { background: #101716; }
QDialog#ProfileEditor { background: #101916; }
QWidget#Root { background: #101916; }
QFrame#Rail { background: #0b1210; border-right: 1px solid #24302b; }
QFrame#Sidebar { background: #121c18; border-right: 1px solid #26332d; }
QFrame#Details { background: #121c18; border-left: 1px solid #26332d; }
QFrame#Header { border-bottom: 1px solid #26332d; }
QFrame#CallPanel { background: #1a2620; border-bottom: 1px solid #396b4a; }
QPushButton#Danger { background: #5a2d2c; color: #f8d2cd; border-radius: 9px; }
QPushButton#Danger:hover { background: #77403c; }
QProgressBar { background: #334639; border: none; border-radius: 4px; }
QProgressBar::chunk { background: #b4df93; border-radius: 4px; }
QFrame#Composer { background: #1a2520; border: 1px solid #35483c; border-radius: 16px; }
QFrame#Card { background: #1a2620; border: 1px solid #304037; border-radius: 12px; }
QFrame#BubbleIn { background: #202d25; border: 1px solid #304037; border-radius: 14px; }
QFrame#BubbleOut { background: #284d38; border: 1px solid #396b4a; border-radius: 14px; }
QLabel#Muted { color: #8a9e92; }
QLabel#Eyebrow { color: #82998a; font-size: 10px; font-weight: 600; letter-spacing: 2px; }
QLabel#Title { font-size: 23px; font-weight: 600; letter-spacing: -0.5px; }
QLabel#Hero { font-size: 34px; font-weight: 600; letter-spacing: -1px; }
QLabel#Green { color: #a8d78c; }
QLabel#Pill { background: #253b2b; color: #b6df9d; border: 1px solid #3c5941;
    border-radius: 11px; padding: 4px 9px; font-size: 10px; font-weight: 600; }
QLabel#Toast { background: #2b3c2f; border: 1px solid #648358; border-radius: 9px; padding: 10px; }
QLabel#Error { color: #e8ae94; background: #36251e; border-radius: 8px; padding: 10px; }
QPushButton { background: transparent; border: 1px solid transparent; border-radius: 9px;
    padding: 9px 12px; font-weight: 500; }
QPushButton:hover { background: #28372d; }
QPushButton:pressed { background: #334936; }
QPushButton:disabled { color: #53645a; background: transparent; }
QPushButton#Primary { background: #b4df93; color: #142013; font-weight: 600; padding: 11px 18px; }
QPushButton#Primary:hover { background: #c8edac; }
QPushButton#Primary:disabled { background: #354c32; color: #75896e; }
QPushButton#Outline { border: 1px solid #3c5141; color: #c3d7c5; padding: 9px 14px; }
QPushButton#RailButton { padding: 12px; border-radius: 12px; }
QPushButton#RailButton:checked { background: #2b4230; border: 1px solid #45603f; }
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox { background: #19241e; border: 1px solid #334639;
    border-radius: 9px; padding: 10px; selection-background-color: #56784a; }
QLineEdit:focus, QTextEdit:focus, QSpinBox:focus { border-color: #92ba75; }
QTextEdit#Input { border: none; background: transparent; padding: 5px; font-size: 14px; }
QListWidget { background: transparent; border: none; outline: none; }
QListWidget::item { border-radius: 12px; margin: 2px 10px; padding: 0; }
QListWidget::item:selected { background: #293f2e; }
QListWidget::item:hover:!selected { background: #1f2f24; }
QScrollArea { border: none; background: transparent; }
QScrollBar:vertical { width: 6px; background: transparent; margin: 4px 0; }
QScrollBar::handle:vertical { background: #3a4d3e; border-radius: 3px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
QToolTip { background: #26382b; color: #e4ede9; border: 1px solid #4b6547; padding: 6px; }
QCheckBox { spacing: 9px; padding: 5px 0; }
QCheckBox::indicator { width: 17px; height: 17px; border-radius: 4px; border: 1px solid #638358; background: #19241e; }
QCheckBox::indicator:checked { background: #a8ce89; border: 4px solid #445f3b; }
QDialogButtonBox QPushButton { min-width: 85px; }
QGroupBox { border: 1px solid #334639; border-radius: 10px; margin-top: 15px; padding: 16px; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; color: #aac69d; padding: 0 4px; }
QTabWidget::pane { border: none; padding-top: 12px; }
QTabBar::tab { color: #8a9e92; padding: 12px 16px; border-bottom: 2px solid transparent; }
QTabBar::tab:selected { color: #b4df93; border-bottom-color: #b4df93; }
QComboBox { background: #19241e; border: 1px solid #334639; border-radius: 8px; padding: 9px; }
QComboBox QAbstractItemView { background: #19241e; selection-background-color: #293f2e; }
QSlider::groove:horizontal { height: 5px; background: #334639; border-radius: 2px; }
QSlider::handle:horizontal { width: 16px; margin: -6px 0; background: #b4df93; border-radius: 8px; }
"""

THEMES = {
    "forest": {"background": "#101916", "panel": "#121c18", "rail": "#0b1210"},
    "midnight": {"background": "#101622", "panel": "#151e2d", "rail": "#0c111c"},
    "graphite": {"background": "#19191d", "panel": "#202025", "rail": "#121215"},
}


def contrast_text(color: str) -> str:
    """Choose readable text for an arbitrary user-selected accent."""
    from PySide6.QtGui import QColor

    value = QColor(color)
    brightness = (299 * value.red() + 587 * value.green() + 114 * value.blue()) / 1000
    return "#142013" if brightness > 145 else "#f4f7f6"


def stylesheet(appearance: Appearance) -> str:
    """Build a stylesheet from validated preferences without accepting arbitrary CSS."""
    import re

    from PySide6.QtGui import QColor

    palette = THEMES[appearance.theme]
    accent = QColor(appearance.accent)
    surface = QColor(palette["panel"])

    def blend(ratio: float) -> str:
        return QColor(
            round(surface.red() * (1 - ratio) + accent.red() * ratio),
            round(surface.green() * (1 - ratio) + accent.green() * ratio),
            round(surface.blue() * (1 - ratio) + accent.blue() * ratio),
        ).name()

    tokens = {
        "#101716": palette["background"],
        "#101916": palette["background"],
        "#121c18": palette["panel"],
        "#0b1210": palette["rail"],
        "#1a2520": blend(0.05),
        "#1a2620": blend(0.06),
        "#19241e": blend(0.04),
        "#202d25": blend(0.10),
        "#284d38": blend(0.24),
        "#396b4a": blend(0.38),
        "#293f2e": blend(0.18),
        "#253b2b": blend(0.16),
        "#2b4230": blend(0.18),
        "#b4df93": appearance.accent,
        "#c8edac": accent.lighter(112).name(),
        "#142013": contrast_text(appearance.accent),
    }
    result = re.sub(r"#[0-9a-fA-F]{6}", lambda match: tokens.get(match[0], match[0]), STYLESHEET)
    radius = {"rounded": 14, "soft": 8, "square": 3}[appearance.bubble_style]
    result += (
        f"QFrame#BubbleIn, QFrame#BubbleOut {{ border-radius: {radius}px; }}"
        f"QLabel#MessageBody, QTextEdit#Input {{ font-size: {appearance.font_size}px; }}"
    )
    return result
