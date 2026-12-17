"""Exercise memory-only previews, file drops and validation in the real Qt widgets."""

import io
import os
import time
import wave
from collections.abc import Iterator
from pathlib import Path

import av
import numpy as np
import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QMimeData, QPointF, QSize, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QMovie, QTextDocument
from PySide6.QtMultimedia import QMediaPlayer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QTextEdit, QWidget

from easymessage.app import _demo_landscape, _demo_pdf
from easymessage.attachments import (
    MAX_BATCH,
    Selection,
    local_drop_path,
    media_header,
    preview_kind,
)
from easymessage.limits import AttachmentPacer
from easymessage.models import MAX_FILE_SIZE
from easymessage.ui.attachments import AttachmentReview, DropArea
from easymessage.ui.previews import MARKDOWN_LIMIT, LocalDocument, PreviewDialog, raster_image
from easymessage.ui.theme import STYLESHEET


@pytest.fixture(scope="module")
def app() -> QApplication:
    """Run genuine Qt readers and multimedia under the headless platform."""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    instance = QApplication.instance() or QApplication([])
    assert isinstance(instance, QApplication)
    instance.setStyleSheet(STYLESHEET)
    return instance


@pytest.fixture
def parent(app: QApplication) -> Iterator[QWidget]:
    """Detach each decoder and process deferred deletion before the next test."""
    window = QWidget()
    window.show()
    yield window
    for viewer in window.findChildren(PreviewDialog):
        if viewer.isVisible():
            viewer.reject()
    window.close()
    window.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()


def test_pdf_page_navigation_and_fit(parent: QWidget) -> None:
    viewer = PreviewDialog("схема.PDF", _demo_pdf(), parent)
    viewer.show()
    QTest.qWait(40)
    assert viewer.pdf and viewer.pdf.pageCount() == 2
    assert viewer.counter.text() == "1 / 2" and not viewer.previous.isEnabled()
    first = viewer.image.toImage()
    assert not first.isNull() and max(first.width(), first.height()) <= 1800
    assert viewer.canvas.height() <= viewer.viewport_area.viewport().height()
    viewer.forward.click()
    assert viewer.counter.text() == "2 / 2" and not viewer.forward.isEnabled()
    assert viewer.image.toImage() != first
    viewer.previous.click()
    viewer.actual.click()
    assert viewer.page == 0 and viewer.canvas.size() == viewer.image.size()
    viewer.close()
    assert viewer.source and not viewer.source.isOpen()


def test_markdown_no_external_resources(parent: QWidget, tmp_path: Path) -> None:
    photo = tmp_path / "private.png"
    photo.write_bytes(_demo_landscape())
    url = QUrl.fromLocalFile(str(photo))
    data = (
        "# Заголовок\n\n**Текст**\n\n"
        f"![private]({url.toString()})\n\n[site](https://example.invalid)\n\n"
        "<img src='https://example.invalid/image.png'>"
    )
    viewer = PreviewDialog("документ.Markdown", data.encode(), parent)
    viewer.show()
    edit = viewer.findChild(QTextEdit)
    assert edit and edit.isReadOnly()
    assert "Заголовок" in edit.toPlainText() and "**" not in edit.toPlainText()
    assert edit.document().firstBlock().blockFormat().headingLevel() == 1
    assert not edit.textInteractionFlags() & Qt.TextInteractionFlag.LinksAccessibleByMouse
    doc = edit.document()
    assert isinstance(doc, LocalDocument)
    for location in (url, QUrl("https://example.invalid"), QUrl("data:image/png;base64,AA==")):
        image = doc.resource(QTextDocument.ResourceType.ImageResource.value, location)
        assert image.size() == QSize(1, 1) and image.pixelColor(0, 0).alpha() == 0
    assert not edit.acceptDrops()


def test_markdown_limit_handles_split_utf8(parent: QWidget) -> None:
    data = b"note\n\n" * (MARKDOWN_LIMIT // 6) + "дом".encode() * 5
    viewer = PreviewDialog("large.md", data, parent)
    assert "128" in viewer.info.text() and not viewer.error.text()


def test_raster_bound_and_no_format_fallback(parent: QWidget) -> None:
    png = _demo_landscape()
    assert raster_image("pic.png", png, QSize(90, 90)).size() == QSize(90, 45)
    assert raster_image("pic.jpg", png, QSize(90, 90)).isNull()
    assert raster_image("pic.png", _demo_pdf(), QSize(90, 90)).isNull()
    assert raster_image("pic.svg", b"<svg/>", QSize(90, 90)).isNull()
    viewer = PreviewDialog("pic.PNG", png, parent)
    assert viewer.image.size() == QSize(640, 320)


def test_animated_gif_stops_on_close(parent: QWidget) -> None:
    data = bytes.fromhex(
        "47494638396101000100800000000000ffffff"
        "21ff0b4e45545343415045322e300301000000"
        "21f904000a0000002c0000000001000100000202440100"
        "21f904000a0000002c00000000010001000002024c01003b"
    )
    viewer = PreviewDialog("loop.gif", data, parent)
    viewer.show()
    assert viewer.movie and viewer.movie.state() == QMovie.MovieState.Running
    assert viewer.movie.frameCount() == 2
    pause = next(b for b in viewer.findChildren(QPushButton) if b.text() == "Пауза")
    pause.click()
    assert viewer.movie.state() == QMovie.MovieState.Paused
    pause.click()
    assert viewer.movie.state() == QMovie.MovieState.Running
    viewer.reject()
    assert viewer.movie.state() == QMovie.MovieState.NotRunning


def _wave() -> bytes:
    stream = io.BytesIO()
    with wave.open(stream, "wb") as audio:
        audio.setnchannels(1)
        audio.setsampwidth(2)
        audio.setframerate(16000)
        audio.writeframes(bytes(64000))
    return stream.getvalue()


def _video() -> bytes:
    stream = io.BytesIO()
    with av.open(stream, "w", format="mp4") as container:
        track = container.add_stream("mpeg4", rate=10)
        track.width, track.height = 96, 64
        track.pix_fmt = "yuv420p"
        for index in range(20):
            pixels = np.full((64, 96, 3), 30 + index * 10, dtype=np.uint8)
            frame = av.VideoFrame.from_ndarray(pixels, format="rgb24")
            container.mux(track.encode(frame))
        container.mux(track.encode())
    return stream.getvalue()


@pytest.mark.parametrize("name", ["test.wav", "test.mp4"])
def test_playback_from_buffer_is_manual_and_stops(parent: QWidget, name: str) -> None:
    data = _wave() if name.endswith("wav") else _video()
    viewer = PreviewDialog(name, data, parent)
    viewer.show()
    player = viewer.player
    assert player and player.sourceDevice() == viewer.source and player.source().isEmpty()
    deadline = time.monotonic() + 5
    while not viewer.play.isEnabled() and not viewer.error.text() and time.monotonic() < deadline:
        QTest.qWait(20)
    assert viewer.play.isEnabled(), viewer.error.text()
    assert player.duration() > 1000 and not player.isPlaying()
    assert viewer.seek.isEnabled()
    if name.endswith(".mp4"):
        deadline = time.monotonic() + 3
        while not player.videoSink().videoFrame().isValid() and time.monotonic() < deadline:
            QTest.qWait(20)
        assert player.videoSink().videoFrame().isValid() and not player.isPlaying()
        assert viewer.play.text() == "Смотреть"
    player.audioOutput().setMuted(True)
    viewer.play.click()
    QTest.qWait(120)
    assert player.isPlaying()
    viewer.play.click()
    assert player.playbackState() == QMediaPlayer.PlaybackState.PausedState
    viewer.seek.sliderMoved.emit(600)
    assert player.position() >= 500
    viewer.close()
    assert not player.isPlaying() and not viewer.source.isOpen()


@pytest.mark.parametrize("name", ["bad.mp3", "bad.mkv", "bad.gif", "bad.jpg", "bad.pdf", "bad.md"])
def test_invalid_data_keeps_save_available(parent: QWidget, name: str) -> None:
    saved = []
    viewer = PreviewDialog(
        name, b"\xff\x00#EXTM3U\nhttps://example.invalid", parent, lambda: saved.append(1)
    )
    viewer.show()
    assert viewer.error.isVisible() and not viewer.player
    next(b for b in viewer.findChildren(QPushButton) if "Сохранить" in b.text()).click()
    assert saved == [1]


def test_playlist_rejected_and_extension_filters() -> None:
    assert not media_header(b"#EXTM3U\nhttps://example.invalid/stream")
    assert preview_kind("release.pdf.exe") == "file"
    assert preview_kind("clip.WeBm") == "video"
    assert preview_kind("recording.FLAC") == "audio"
    assert preview_kind("loop.GIF") == "gif"


def _drag(mime: QMimeData, *, move: bool = False) -> tuple[QDragEnterEvent, QDropEvent]:
    actions = Qt.DropAction.MoveAction
    if not move:
        actions |= Qt.DropAction.CopyAction
    args = (
        QPointF(10, 10),
        actions,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    return QDragEnterEvent(*args), QDropEvent(*args)


@pytest.mark.parametrize("count", [1, 3])
def test_drop_pins_recipient_and_copies(parent: QWidget, tmp_path: Path, count: int) -> None:
    paths = [tmp_path / f"{index}.md" for index in range(count)]
    for path in paths:
        path.write_bytes(b"# test")
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path)) for path in paths])
    recipient = "alice"
    sent = []
    area = DropArea(lambda: recipient, lambda peer, batch: sent.append((peer, batch)))
    area.setParent(parent)
    area.show()
    enter, drop = _drag(mime)
    area.dragEnterEvent(enter)
    assert enter.isAccepted() and area.hint.isVisible()
    recipient = "bob"
    area.dropEvent(drop)
    assert not sent and not drop.isAccepted() and not area.hint.isVisible()
    enter, drop = _drag(mime)
    area.dragEnterEvent(enter)
    area.dropEvent(drop)
    assert drop.dropAction() == Qt.DropAction.CopyAction
    assert sent == [("bob", paths)]
    assert all(path.exists() for path in paths)


def test_reject_unsafe_drops_before_io(parent: QWidget, tmp_path: Path) -> None:
    area = DropArea(lambda: "alice", lambda *_: pytest.fail("unexpected review"))
    area.setParent(parent)
    mime = QMimeData()
    local = QUrl.fromLocalFile(str(tmp_path / "test.txt"))
    for urls in (
        [QUrl("https://example.invalid/foo")],
        [QUrl("file://server/share/file.txt")],
        [local] * (MAX_BATCH + 1),
        [local, QUrl("data:text/plain,hello")],
        [],
    ):
        mime.setUrls(urls)
        enter, _ = _drag(mime)
        area.dragEnterEvent(enter)
        assert not enter.isAccepted()
    mime.setUrls([local])
    enter, _ = _drag(mime, move=True)
    area.dragEnterEvent(enter)
    assert not enter.isAccepted()
    assert not local_drop_path(Path(r"\\server\share\file"))
    assert not local_drop_path(tmp_path / "data:secret")


def test_batch_review_removal_preview_and_cancel(parent: QWidget, tmp_path: Path) -> None:
    files = [tmp_path / name for name in ("test.md", "trip.png", "too-big.mp4")]
    files[0].write_text("# Test", encoding="utf-8")
    files[1].write_bytes(_demo_landscape())
    with files[2].open("wb") as stream:
        stream.truncate(MAX_FILE_SIZE + 1)
    dialog = AttachmentReview("Анна", [*files, files[1], tmp_path], parent)
    dialog.open()
    assert [item.path for item in dialog.items] == files[:2]
    assert dialog.warning.isVisible() and "2" in dialog.warning.text()
    next(b for b in dialog.findChildren(QPushButton) if b.text() == "Просмотр").click()
    assert dialog.viewer and dialog.viewer.isVisible()
    dialog.viewer.reject()
    assert not dialog.viewer
    next(
        b for b in dialog.findChildren(QPushButton) if b.accessibleName() == "Убрать test.md"
    ).click()
    assert [item.path for item in dialog.items] == [files[1]]
    dialog.reject()
    assert dialog.result() == 0 and all(path.is_file() for path in files)


def test_changed_local_file_rejected(tmp_path: Path) -> None:
    file = tmp_path / "selected.md"
    file.write_bytes(b"original")
    selected = Selection.inspect(file)
    assert selected.read() == b"original"
    file.write_bytes(b"different")
    with pytest.raises(ValueError, match="изменился"):
        selected.read()
    with pytest.raises(ValueError):
        Selection.inspect(tmp_path / "shortcut.lnk")


def test_batch_pacing_by_volume_and_count(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    monkeypatch.setattr("easymessage.limits.time.monotonic", lambda: now)
    pacer = AttachmentPacer()
    for _ in range(8):
        assert pacer.available(256)
        pacer.record(256)
    assert not pacer.available(1)
    now = 61.1
    for _ in range(2):
        assert pacer.available(MAX_FILE_SIZE)
        pacer.record(MAX_FILE_SIZE)
    assert not pacer.available(MAX_FILE_SIZE)
    now += 62
    assert pacer.available(MAX_FILE_SIZE)
