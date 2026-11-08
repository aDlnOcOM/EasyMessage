"""Compact call controls that remain visible independently of the selected conversation."""

import time
from typing import Any

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QVBoxLayout

from easymessage.ui.audio_runtime import AudioRuntime
from easymessage.ui.dialogs import label
from easymessage.ui.theme import icon


class CallBar(QFrame):
    """Show consent actions, duration, hard mute, deafen and measured link quality."""

    accept_requested = Signal()
    hangup_requested = Signal()
    settings_requested = Signal()

    def __init__(self, runtime: AudioRuntime) -> None:
        super().__init__()
        self.runtime = runtime
        self.setObjectName("CallPanel")
        self.started = 0.0
        self.state = "ended"
        self.peer_name = ""
        self.remote_muted = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 14, 24, 14)
        row = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(5)
        self.title = label("Голосовой звонок")
        self.title.setStyleSheet("font-size: 15px; font-weight: 600;")
        self.subtitle = label("", "Muted")
        titles.addWidget(self.title)
        titles.addWidget(self.subtitle)
        row.addLayout(titles, 1)
        self.accept_button = QPushButton("Принять")
        self.accept_button.setObjectName("Primary")
        self.accept_button.clicked.connect(self.accept_requested.emit)
        row.addWidget(self.accept_button)
        self.mute_button = QPushButton()
        self.mute_button.setIcon(icon("mic"))
        self.mute_button.setToolTip("Выключить микрофон · Ctrl+Shift+M")
        self.mute_button.clicked.connect(lambda: runtime.set_muted(not runtime.muted))
        row.addWidget(self.mute_button)
        self.deafen_button = QPushButton()
        self.deafen_button.setIcon(icon("headphones"))
        self.deafen_button.setToolTip("Отключить звук и микрофон")
        self.deafen_button.clicked.connect(lambda: runtime.set_deafened(not runtime.deafened))
        row.addWidget(self.deafen_button)
        settings = QPushButton()
        settings.setIcon(icon("settings"))
        settings.setToolTip("Настроить голос и звук")
        settings.clicked.connect(self.settings_requested.emit)
        row.addWidget(settings)
        self.end_button = QPushButton("Завершить")
        self.end_button.setObjectName("Danger")
        self.end_button.clicked.connect(self.hangup_requested.emit)
        row.addWidget(self.end_button)
        outer.addLayout(row)
        self.quality = label("E2EE · отдельный медиаканал · Opus", "Muted")
        self.quality.setStyleSheet("font-size: 10px; color: #9bac9e;")
        outer.addWidget(self.quality)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_duration)
        self.timer.start(1000)
        runtime.controls_changed.connect(self.update_controls)
        self.hide()

    def show_call(self, data: dict[str, Any], name: str) -> None:
        """Display the actual control state without ever opening a microphone here."""
        previous = self.state
        self.state, self.peer_name = data["state"], name
        self.remote_muted = bool(data.get("remote_muted"))
        if self.state == "ended":
            self.hide()
            self.started = 0
            return
        if self.state == "active" and previous != "active":
            self.started = time.monotonic()
        self.title.setText(f"{name} · голосовой звонок")
        self.accept_button.setVisible(self.state == "incoming")
        self.end_button.setText(
            "Отклонить"
            if self.state == "incoming"
            else "Отменить"
            if self.state in {"outgoing", "connecting"}
            else "Завершить"
        )
        self.mute_button.setEnabled(self.state == "active")
        self.deafen_button.setEnabled(self.state == "active")
        self.quality.setText(
            "E2EE · отдельный медиаканал · Opus"
            + (" · собеседник выключил микрофон" if data.get("remote_muted") else "")
        )
        self.update_duration()
        self.update_controls()
        self.show()

    def update_duration(self) -> None:
        if self.state == "active":
            elapsed = max(0, int(time.monotonic() - self.started))
            self.subtitle.setText(
                f"{elapsed // 60:02d}:{elapsed % 60:02d} · зашифрованное соединение"
            )
        else:
            self.subtitle.setText(
                {
                    "incoming": "Входящий звонок · микрофон выключен до принятия",
                    "outgoing": "Вызываем собеседника…",
                    "connecting": "Устанавливаем защищённый медиаканал…",
                }.get(self.state, "")
            )

    def update_controls(self) -> None:
        self.mute_button.setIcon(
            icon(
                "mic_off" if self.runtime.muted or self.runtime.deafened else "mic",
                "#edac9a" if self.runtime.muted or self.runtime.deafened else "#b4df93",
            )
        )
        self.deafen_button.setIcon(
            icon("headphones", "#edac9a" if self.runtime.deafened else "#b4df93")
        )

    def show_stats(self, data: dict[str, Any]) -> None:
        """Present actual network diagnostics, including TCP/Tor-related stalls."""
        self.quality.setText(
            f"E2EE · Opus · RTT {data['rtt_ms']:.0f} мс · "
            f"джиттер {data['jitter_ms']:.0f} мс · отброшено {data['dropped']}"
            + (" · микрофон собеседника выключен" if self.remote_muted else "")
        )
