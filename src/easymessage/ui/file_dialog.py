"""Nonblocking system file pickers that leave audio timers running."""

from collections.abc import Callable
from pathlib import Path
from typing import cast

from PySide6.QtWidgets import QDialog, QFileDialog, QWidget


def choose_file(
    parent: QWidget,
    title: str,
    selected: Callable[[Path], None] | Callable[[list[Path]], None],
    *,
    name_filter: str = "Все файлы (*)",
    save: bool = False,
    multiple: bool = False,
    suggested_name: str = "",
) -> QFileDialog:
    """Open the platform picker asynchronously and return only an accepted local path."""
    if save and multiple:
        raise ValueError("Сохранение поддерживает один файл.")
    dialog = QFileDialog(parent, title)
    dialog.setSupportedSchemes(["file"])
    dialog.setAcceptMode(
        QFileDialog.AcceptMode.AcceptSave if save else QFileDialog.AcceptMode.AcceptOpen
    )
    dialog.setFileMode(
        QFileDialog.FileMode.AnyFile
        if save
        else QFileDialog.FileMode.ExistingFiles
        if multiple
        else QFileDialog.FileMode.ExistingFile
    )
    dialog.setNameFilter(name_filter)
    if suggested_name:
        dialog.selectFile(suggested_name)

    def finished(result: int) -> None:
        if result == QDialog.DialogCode.Accepted:
            urls = dialog.selectedUrls()
            if not urls or not all(url.isLocalFile() for url in urls):
                return
            paths = [Path(url.toLocalFile()) for url in urls]
            if multiple:
                cast(Callable[[list[Path]], None], selected)(paths)
            elif len(paths) == 1:
                cast(Callable[[Path], None], selected)(paths[0])

    dialog.finished.connect(finished)
    dialog.finished.connect(dialog.deleteLater)
    # Qt's Windows static getOpen/SaveFileName helpers block QTimer dispatch.
    # Keep a real, parent-owned QFileDialog and use its asynchronous open().
    dialog.open()
    return dialog
