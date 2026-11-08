"""Voice control centre with explicit local tests, device selection and live DSP controls."""

from dataclasses import replace
from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtMultimedia import QMediaDevices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSlider,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from easymessage.audio import AudioSettings
from easymessage.ui.audio_runtime import AudioRuntime, device_id
from easymessage.ui.dialogs import label


class AudioDialog(QDialog):
    """Stage private settings, preview DSP live, and restore the original settings on Cancel."""

    def __init__(self, runtime: AudioRuntime, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.runtime = runtime
        self.original = replace(runtime.settings)
        self.settings = replace(runtime.settings)
        self._updating = True
        self.setObjectName("ProfileEditor")
        self.setWindowTitle("Голос и звук · EasyMessage")
        self.resize(960, 800)
        self.setMinimumSize(860, 680)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 26, 28, 24)
        layout.setSpacing(12)
        layout.addWidget(label("ГОЛОСОВОЕ ПРОСТРАНСТВО", "Eyebrow"))
        layout.addWidget(label("Пусть вас слышат лучше", "Title"))
        layout.addWidget(
            label("Устройства, чистота голоса и качество связи — под вашим контролем.", "Muted")
        )
        columns = QHBoxLayout()
        columns.setSpacing(24)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        form = QVBoxLayout(body)
        form.setContentsMargins(0, 10, 12, 10)
        form.setSpacing(12)
        form.addWidget(label("МИКРОФОН И НАУШНИКИ", "Eyebrow"))
        form.addWidget(label("Микрофон"))
        self.input_device = QComboBox()
        form.addWidget(self.input_device)
        form.addWidget(label("Вывод звука"))
        self.output_device = QComboBox()
        form.addWidget(self.output_device)
        self._populate_devices()
        tests = QHBoxLayout()
        self.test_button = QPushButton("Проверить микрофон")
        self.test_button.setObjectName("Outline")
        self.test_button.clicked.connect(self.test_microphone)
        tests.addWidget(self.test_button)
        self.speaker_button = QPushButton("Проверить наушники")
        self.speaker_button.clicked.connect(self.test_speaker)
        tests.addWidget(self.speaker_button)
        form.addLayout(tests)
        self.monitor = QCheckBox("Слышать себя во время проверки · используйте наушники")
        self.monitor.toggled.connect(self._monitor_changed)
        form.addWidget(self.monitor)
        self.gain = self._slider(form, "Усиление микрофона", 0, 300, self.settings.input_gain, "%")
        self.volume = self._slider(
            form, "Громкость собеседника", 0, 100, self.settings.output_volume, "%"
        )
        form.addWidget(label("ОБРАБОТКА ГОЛОСА", "Eyebrow"))
        presets = QHBoxLayout()
        for title, name in [
            ("Естественный", "natural"),
            ("Речь", "speech"),
            ("Шумная комната", "noisy"),
        ]:
            preset = QPushButton(title)
            preset.setObjectName("Outline")
            preset.clicked.connect(lambda checked=False, name=name: self.preset(name))
            presets.addWidget(preset)
        form.addLayout(presets)
        form.addWidget(label("Снижение фонового шума"))
        self.noise = QComboBox()
        for text, value in [("Выключено", 0), ("Мягкое", 1), ("Сильное", 2)]:
            self.noise.addItem(text, value)
        self.noise.setCurrentIndex(self.settings.noise_reduction)
        form.addWidget(self.noise)
        self.calibrate_button = QPushButton("Калибровать фон · 2 секунды тишины")
        self.calibrate_button.clicked.connect(self.calibrate)
        form.addWidget(self.calibrate_button)
        self.high_pass = QCheckBox("Убрать низкочастотный гул")
        self.high_pass.setChecked(self.settings.high_pass)
        self.auto_gain = QCheckBox("Автоматически выравнивать громкость голоса")
        self.auto_gain.setChecked(self.settings.auto_gain)
        self.compressor = QCheckBox("Смягчать резкие перепады громкости")
        self.compressor.setChecked(self.settings.compressor)
        for control in (self.high_pass, self.auto_gain, self.compressor):
            form.addWidget(control)
        self.gate = self._spin(form, "Порог тишины", -70, -25, self.settings.gate_db, " dB")
        self.clarity = self._spin(form, "Разборчивость речи", 0, 6, self.settings.clarity, " dB")
        form.addWidget(label("Защита от цифрового перегруза включена всегда.", "Muted", True))
        form.addWidget(label("ПЕРЕДАЧА И УПРАВЛЕНИЕ", "Eyebrow"))
        self.ptt = QCheckBox("Говорить по удержанию F8 · только пока приложение в фокусе")
        self.ptt.setChecked(self.settings.push_to_talk)
        form.addWidget(self.ptt)
        self.bitrate = QComboBox()
        for value in (16_000, 24_000, 32_000, 48_000):
            self.bitrate.addItem(f"Opus · {value // 1000} кбит/с", value)
        self.bitrate.setCurrentIndex(self.bitrate.findData(self.settings.bitrate))
        form.addWidget(label("Качество кодирования"))
        form.addWidget(self.bitrate)
        self.jitter = QComboBox()
        for text, value in [
            ("Быстрее · 40 мс", 40),
            ("Баланс · 60 мс", 60),
            ("Плавнее · 100 мс", 100),
            ("Нестабильная сеть · 160 мс", 160),
        ]:
            self.jitter.addItem(text, value)
        self.jitter.setCurrentIndex(self.jitter.findData(self.settings.jitter_ms))
        form.addWidget(label("Буфер воспроизведения"))
        form.addWidget(self.jitter)
        form.addStretch()
        scroll.setWidget(body)
        columns.addWidget(scroll, 1)
        side = QFrame()
        side.setObjectName("Card")
        side.setFixedWidth(290)
        meters = QVBoxLayout(side)
        meters.setContentsMargins(18, 22, 18, 22)
        meters.setSpacing(9)
        meters.addWidget(label("ПРОВЕРКА В РЕАЛЬНОМ ВРЕМЕНИ", "Eyebrow"))
        self.status = label("Микрофон выключен", "Green", True)
        meters.addWidget(self.status)
        self.raw_meter, self.raw_label = self._meter(meters, "До обработки")
        self.processed_meter, self.processed_label = self._meter(meters, "После обработки")
        self.output_meter, self.output_label = self._meter(meters, "Собеседник / выход")
        self.clipping = label("Уровни появятся после запуска проверки.", "Muted", True)
        meters.addWidget(self.clipping)
        meters.addWidget(label("КАЧЕСТВО СОЕДИНЕНИЯ", "Eyebrow"))
        self.network = label("RTT  —\nДжиттер  —\nПропуски  —", "Muted")
        meters.addWidget(self.network)
        self.buffer = label("Буфер  —", "Muted")
        meters.addWidget(self.buffer)
        meters.addStretch()
        meters.addWidget(label("ТОЛЬКО НА ВАШЕМ УСТРОЙСТВЕ", "Eyebrow"))
        meters.addWidget(
            label(
                "Проверка локальна: без записи и передачи. "
                "Настройки хранятся в зашифрованном профиле.",
                "Muted",
                True,
            )
        )
        meters.addWidget(
            label(
                "Наушники помогают избежать эха. Автоматического эхоподавления пока нет.",
                "Muted",
                True,
            )
        )
        permissions = QPushButton("Разрешения микрофона Windows ↗")
        permissions.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("ms-settings:privacy-microphone"))
        )
        meters.addWidget(permissions)
        columns.addWidget(side)
        layout.addLayout(columns, 1)
        self.error = label("", "Error", True)
        self.error.hide()
        layout.addWidget(self.error)
        buttons = QHBoxLayout()
        buttons.addWidget(
            label("Обработка меняется сразу. Отмена вернёт прежние настройки.", "Muted", True)
        )
        buttons.addStretch()
        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)
        buttons.addWidget(cancel)
        save = QPushButton("Сохранить")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        buttons.addWidget(save)
        layout.addLayout(buttons)
        for combo in (self.input_device, self.output_device, self.noise, self.bitrate, self.jitter):
            combo.currentIndexChanged.connect(self.changed)
        for control in (self.high_pass, self.auto_gain, self.compressor, self.ptt):
            control.toggled.connect(self.changed)
        for number in (self.gain, self.volume, self.gate, self.clarity):
            number.valueChanged.connect(self.changed)
        self.runtime.levels.connect(self.show_levels)
        self.runtime.controls_changed.connect(self.runtime_state)
        self.runtime.network_stats.connect(self.show_network)
        self._updating = False
        self.runtime_state()

    def _populate_devices(self) -> None:
        for combo, devices, selected in [
            (self.input_device, QMediaDevices.audioInputs(), self.settings.input_device),
            (self.output_device, QMediaDevices.audioOutputs(), self.settings.output_device),
        ]:
            combo.addItem("Системное устройство" if devices else "Устройства не найдены", "")
            for device in devices:
                combo.addItem(device.description(), device_id(device))
            if selected and combo.findData(selected) < 0:
                combo.addItem("Ранее выбранное устройство · сейчас недоступно", selected)
            combo.setCurrentIndex(max(0, combo.findData(selected)))

    @staticmethod
    def _slider(
        layout: QVBoxLayout, title: str, low: int, high: int, value: int, suffix: str
    ) -> QSlider:
        row = QHBoxLayout()
        row.addWidget(label(title), 1)
        number = label(f"{value}{suffix}", "Muted")
        row.addWidget(number)
        layout.addLayout(row)
        slider = QSlider(Qt.Orientation.Horizontal)
        slider.setRange(low, high)
        slider.setValue(value)
        slider.setAccessibleName(title)
        slider.valueChanged.connect(lambda value: number.setText(f"{value}{suffix}"))
        layout.addWidget(slider)
        return slider

    @staticmethod
    def _spin(
        layout: QVBoxLayout, title: str, low: int, high: int, value: int, suffix: str
    ) -> QSpinBox:
        row = QHBoxLayout()
        row.addWidget(label(title), 1)
        spin = QSpinBox()
        spin.setRange(low, high)
        spin.setValue(value)
        spin.setSuffix(suffix)
        spin.setAccessibleName(title)
        row.addWidget(spin)
        layout.addLayout(row)
        return spin

    @staticmethod
    def _meter(layout: QVBoxLayout, title: str) -> tuple[QProgressBar, QLabel]:
        row = QHBoxLayout()
        row.addWidget(label(title), 1)
        value = label("— dB", "Muted")
        row.addWidget(value)
        layout.addLayout(row)
        bar = QProgressBar()
        bar.setRange(0, 96)
        bar.setValue(0)
        bar.setFixedHeight(8)
        bar.setTextVisible(False)
        layout.addWidget(bar)
        return bar, value

    def collect(self) -> AudioSettings:
        """Validate a private settings draft, never serializing live microphone state."""
        result = AudioSettings(
            input_device=self.input_device.currentData(),
            output_device=self.output_device.currentData(),
            input_gain=self.gain.value(),
            output_volume=self.volume.value(),
            noise_reduction=self.noise.currentData(),
            high_pass=self.high_pass.isChecked(),
            auto_gain=self.auto_gain.isChecked(),
            compressor=self.compressor.isChecked(),
            gate_db=self.gate.value(),
            clarity=self.clarity.value(),
            bitrate=self.bitrate.currentData(),
            jitter_ms=self.jitter.currentData(),
            push_to_talk=self.ptt.isChecked(),
        )
        result.validate()
        return result

    def changed(self) -> None:
        """Preview controls without persisting anything until Save is pressed."""
        if self._updating:
            return
        try:
            self.runtime.configure(self.collect())
            self.error.hide()
        except (ValueError, OSError) as exc:
            self.error.setText(str(exc))
            self.error.show()

    def preset(self, name: str) -> None:
        """Apply a voice-processing preset without changing selected devices or volume."""
        values = AudioSettings.preset(name)
        self._updating = True
        for field, control in [
            ("high_pass", self.high_pass),
            ("auto_gain", self.auto_gain),
            ("compressor", self.compressor),
        ]:
            control.setChecked(values[field])
        self.noise.setCurrentIndex(values["noise_reduction"])
        self.gate.setValue(values["gate_db"])
        self.clarity.setValue(values["clarity"])
        self._updating = False
        self.changed()

    def test_microphone(self) -> None:
        """Start or stop a local-only microphone test on an explicit button press."""
        try:
            if self.runtime.mode == "test":
                self.runtime.stop()
            elif self.runtime.mode != "call":
                self.runtime.start("test")
        except (ValueError, OSError) as exc:
            self.error.setText(str(exc))
            self.error.show()

    def test_speaker(self) -> None:
        """Play a local tone without accessing the microphone."""
        try:
            self.runtime.test_speaker()
        except (ValueError, OSError) as exc:
            self.error.setText(str(exc))
            self.error.show()

    def calibrate(self) -> None:
        """Start background learning only on a microphone already opened by the user."""
        try:
            self.runtime.calibrate()
        except ValueError as exc:
            self.error.setText(str(exc))
            self.error.show()

    def _monitor_changed(self, checked: bool) -> None:
        self.runtime.monitor = checked

    def runtime_state(self) -> None:
        mode = self.runtime.mode
        self.test_button.setEnabled(mode in {"idle", "test"})
        self.test_button.setText("Остановить проверку" if mode == "test" else "Проверить микрофон")
        self.speaker_button.setEnabled(mode == "idle")
        self.monitor.setEnabled(mode == "test")
        self.calibrate_button.setEnabled(self.runtime.source is not None)
        self.status.setText(
            {
                "idle": "Микрофон выключен",
                "call": "Звонок · обработка в реальном времени",
                "test": "Локальная проверка · без передачи",
                "speaker": "Проверка наушников · микрофон выключен",
            }[mode]
        )

    def show_levels(self, data: dict[str, Any]) -> None:
        """Display measured levels rather than synthetic activity."""
        for key, bar, text in [
            ("input_db", self.raw_meter, self.raw_label),
            ("processed_db", self.processed_meter, self.processed_label),
            ("output_db", self.output_meter, self.output_label),
        ]:
            db = data.get(key, -96.0)
            bar.setValue(int(max(0, min(96, db + 96))))
            text.setText(f"{db:.0f} dB")
        self.clipping.setText(
            "Калибровка: сохраняйте тишину…"
            if data.get("calibrating")
            else "Перегруз: уменьшите усиление микрофона"
            if data.get("clipping")
            else "Уровень в пределах нормы"
        )
        self.buffer.setText(
            f"Буфер {data.get('buffer_ms', 0)} мс · паузы {data.get('underruns', 0)}"
        )

    def show_network(self, data: dict[str, Any]) -> None:
        """Display authenticated media-channel round trip and measured arrival jitter."""
        self.network.setText(
            f"RTT  {data['rtt_ms']:.0f} мс\nДжиттер  {data['jitter_ms']:.0f} мс\n"
            f"Отброшено кадров  {data['dropped']}"
        )

    def save(self) -> None:
        """Accept validated settings for encrypted persistence by the application."""
        self.settings = self.collect()
        self.accept()

    def done(self, result: int) -> None:
        """Stop local tests on close; Cancel restores settings without interrupting a call."""
        if self.runtime.mode in {"test", "speaker"}:
            self.runtime.stop()
        self.runtime.monitor = False
        if result != QDialog.DialogCode.Accepted:
            try:
                self.runtime.configure(self.original)
            except (ValueError, OSError) as exc:
                self.runtime.fault.emit(str(exc))
        for signal, callback in [
            (self.runtime.levels, self.show_levels),
            (self.runtime.controls_changed, self.runtime_state),
            (self.runtime.network_stats, self.show_network),
        ]:
            signal.disconnect(callback)
        super().done(result)
