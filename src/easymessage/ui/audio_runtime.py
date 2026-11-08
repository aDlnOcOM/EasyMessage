"""Qt audio hardware boundary: explicit capture lifecycle and bounded live playback."""

import time
from collections.abc import Callable
from dataclasses import replace

import numpy as np
from numpy.typing import NDArray
from PySide6.QtCore import QEvent, QIODevice, QObject, Qt, QTimer, Signal
from PySide6.QtMultimedia import (
    QAudio,
    QAudioDevice,
    QAudioFormat,
    QAudioSink,
    QAudioSource,
    QMediaDevices,
)
from PySide6.QtWidgets import QApplication

from easymessage.audio import (
    FRAME_BYTES,
    RATE,
    SAMPLES,
    AudioSettings,
    OpusCodec,
    PlayoutBuffer,
    VoiceProcessor,
    dbfs,
)


def device_id(device: QAudioDevice) -> str:
    """Encode an opaque device ID for encrypted local preferences."""
    return bytes(device.id().toHex().data()).decode("ascii")


def select_device(identifier: str, *, input_device: bool) -> QAudioDevice:
    """Resolve an explicit device without silently switching a missing saved microphone."""
    devices = QMediaDevices.audioInputs() if input_device else QMediaDevices.audioOutputs()
    if identifier:
        for device in devices:
            if device_id(device) == identifier:
                return device
        raise ValueError("Выбранное аудиоустройство отключено. Выберите другое в настройках звука.")
    device = (
        QMediaDevices.defaultAudioInput() if input_device else QMediaDevices.defaultAudioOutput()
    )
    if device.isNull():
        raise ValueError(
            "Микрофон не найден" if input_device else "Устройство воспроизведения не найдено"
        )
    return device


class RateConverter:
    """Continuous linear conversion between a device rate and the 48 kHz voice clock."""

    def __init__(self, source_rate: int, destination_rate: int) -> None:
        self.step = source_rate / destination_rate
        self.position = 0.0
        self.tail = np.empty(0, np.float64)

    def convert(self, samples: NDArray[np.float64]) -> NDArray[np.float64]:
        """Preserve fractional positions across arbitrary device read boundaries."""
        data = np.concatenate((self.tail, samples))
        if len(data) < 2:
            self.tail = data
            return np.empty(0, np.float64)
        positions = np.arange(self.position, len(data) - 1, self.step)
        result = np.interp(positions, np.arange(len(data)), data).astype(np.float64)
        next_position = self.position + len(positions) * self.step
        consumed = min(len(data) - 1, int(next_position))
        self.position = next_position - consumed
        self.tail = data[consumed:]
        return result


def unpack_device(data: bytes, fmt: QAudioFormat) -> NDArray[np.float64]:
    """Decode native device samples and downmix to mono without recording them."""
    types = {
        QAudioFormat.SampleFormat.Int16: ("<i2", 32768.0, 0),
        QAudioFormat.SampleFormat.Int32: ("<i4", 2147483648.0, 0),
        QAudioFormat.SampleFormat.Float: ("<f4", 1.0, 0),
        QAudioFormat.SampleFormat.UInt8: ("u1", 128.0, 128),
    }
    dtype, scale, offset = types[fmt.sampleFormat()]
    array = np.frombuffer(data, dtype=dtype).astype(np.float64)
    return (
        ((array.reshape(-1, fmt.channelCount()) - offset) / scale).mean(axis=1).astype(np.float64)
    )


def pack_device(samples: NDArray[np.float64], fmt: QAudioFormat) -> bytes:
    """Convert mono float samples into the output device's negotiated packed format."""
    samples = np.repeat(np.clip(samples, -1, 1), fmt.channelCount())
    if fmt.sampleFormat() == QAudioFormat.SampleFormat.Float:
        return samples.astype("<f4").tobytes()
    if fmt.sampleFormat() == QAudioFormat.SampleFormat.Int16:
        return (samples * 32767).astype("<i2").tobytes()
    if fmt.sampleFormat() == QAudioFormat.SampleFormat.Int32:
        return (samples.astype(np.float64) * 2147483647).astype("<i4").tobytes()
    return (samples * 127 + 128).astype("u1").tobytes()


class AudioRuntime(QObject):
    """Own audio devices in the Qt thread, opening the mic only on a deliberate action."""

    packet = Signal(bytes)
    levels = Signal(object)
    fault = Signal(str)
    controls_changed = Signal()
    network_stats = Signal(object)

    def __init__(
        self, settings: AudioSettings, receive: Callable[[], list[bytes]] | None = None
    ) -> None:
        super().__init__()
        self.settings = replace(settings)
        self.receive = receive or (lambda: [])
        self.processor = VoiceProcessor(settings)
        self.codec: OpusCodec | None = None
        self.playout = PlayoutBuffer(settings.jitter_ms)
        self.source: QAudioSource | None = None
        self.sink: QAudioSink | None = None
        self.input_io: QIODevice | None = None
        self.output_io: QIODevice | None = None
        self.input_format = QAudioFormat()
        self.output_format = QAudioFormat()
        self.input_converter = RateConverter(RATE, RATE)
        self.output_converter = RateConverter(RATE, RATE)
        self._input = bytearray()
        self._pcm = bytearray()
        self._decoded = bytearray()
        self.mode = "idle"
        self.muted = False
        self.deafened = False
        self.monitor = False
        self.ptt_pressed = False
        self._last_levels = 0.0
        self._tone_left = 0
        self._tone_phase = 0
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.setInterval(20)
        self._timer.timeout.connect(self._tick)
        app = QApplication.instance()
        if app:
            app.installEventFilter(self)

    def check_devices(self) -> None:
        """Validate device selection without opening or listening to the microphone."""
        select_device(self.settings.input_device, input_device=True)
        select_device(self.settings.output_device, input_device=False)

    def configure(self, settings: AudioSettings) -> None:
        """Apply processing changes live; reopen hardware only if its selection changes."""
        settings.validate()
        restart = (settings.input_device, settings.output_device) != (
            self.settings.input_device,
            self.settings.output_device,
        )
        mode = self.mode
        previous = self.settings
        self.settings = replace(settings)
        self.processor.settings = self.settings
        if self.codec and previous.bitrate != settings.bitrate:
            self.codec.set_bitrate(settings.bitrate)
        if previous.jitter_ms != settings.jitter_ms:
            self.playout = PlayoutBuffer(settings.jitter_ms)
        if self.sink:
            self.sink.setVolume(0 if self.deafened else settings.output_volume / 100)
        if restart and mode != "idle":
            muted, deafened = self.muted, self.deafened
            self.stop()
            if mode in {"call", "test"}:
                try:
                    self.start(mode, muted=muted, deafened=deafened)
                except (ValueError, OSError) as exc:
                    if mode == "call":
                        self.fault.emit(str(exc))
                    raise
        self.controls_changed.emit()

    def start(self, mode: str, *, muted: bool = False, deafened: bool = False) -> None:
        """Open hardware only for an accepted call or a user-requested local microphone test."""
        if mode not in {"call", "test"}:
            raise ValueError("Неизвестный режим аудио")
        self.stop()
        try:
            self.check_devices()
            self.codec = OpusCodec(self.settings.bitrate) if mode == "call" else None
            self.processor = VoiceProcessor(self.settings)
            self.playout = PlayoutBuffer(self.settings.jitter_ms)
            self.mode = mode
            self.muted, self.deafened, self.ptt_pressed = muted, deafened, False
            self._open_output()
            self._open_input()
            self._timer.start()
            self.controls_changed.emit()
        except Exception:
            self.stop()
            raise

    def _open_input(self) -> None:
        if self.muted or self.deafened or self.mode == "idle":
            return
        device = select_device(self.settings.input_device, input_device=True)
        self.input_format = self._format(device)
        self.input_converter = RateConverter(self.input_format.sampleRate(), RATE)
        self.source = QAudioSource(device, self.input_format, self)
        self.source.setBufferSize(self.input_format.bytesForDuration(100_000))
        self.source.stateChanged.connect(self._device_state)
        self.input_io = self.source.start()
        if self.input_io is None or self.source.error() != QAudio.Error.NoError:
            raise ValueError(
                "Микрофон недоступен. Проверьте разрешения Windows и выбранное устройство."
            )
        self.input_io.readyRead.connect(self._capture)

    def _open_output(self) -> None:
        device = select_device(self.settings.output_device, input_device=False)
        self.output_format = self._format(device)
        self.output_converter = RateConverter(RATE, self.output_format.sampleRate())
        self.sink = QAudioSink(device, self.output_format, self)
        self.sink.setBufferSize(self.output_format.bytesForDuration(80_000))
        self.sink.setVolume(0 if self.deafened else self.settings.output_volume / 100)
        self.sink.stateChanged.connect(self._device_state)
        self.output_io = self.sink.start()
        if self.output_io is None or self.sink.error() != QAudio.Error.NoError:
            raise ValueError("Не удалось открыть устройство воспроизведения")

    @staticmethod
    def _format(device: QAudioDevice) -> QAudioFormat:
        fmt = QAudioFormat()
        fmt.setSampleRate(RATE)
        fmt.setChannelCount(1)
        fmt.setSampleFormat(QAudioFormat.SampleFormat.Int16)
        if not device.isFormatSupported(fmt):
            fmt = device.preferredFormat()
        if not fmt.isValid() or fmt.sampleFormat() not in {
            QAudioFormat.SampleFormat.Int16,
            QAudioFormat.SampleFormat.Int32,
            QAudioFormat.SampleFormat.Float,
            QAudioFormat.SampleFormat.UInt8,
        }:
            raise ValueError("Аудиоустройство не поддерживает доступные форматы PCM")
        return fmt

    def _capture(self) -> None:
        try:
            if not self.input_io or self.mode == "idle":
                return
            self._input.extend(self.input_io.readAll().data())
            stride = self.input_format.bytesPerFrame()
            size = len(self._input) // stride * stride
            if not size:
                return
            data = bytes(self._input[:size])
            del self._input[:size]
            samples = self.input_converter.convert(unpack_device(data, self.input_format))
            self._pcm.extend((np.clip(samples, -1, 1) * 32767).astype("<i2").tobytes())
            if len(self._pcm) > FRAME_BYTES * 10:
                self._pcm = self._pcm[-FRAME_BYTES * 3 :]
            while len(self._pcm) >= FRAME_BYTES:
                pcm = self.processor.process(bytes(self._pcm[:FRAME_BYTES]))
                del self._pcm[:FRAME_BYTES]
                if self.mode == "test" and self.monitor:
                    self.playout.put(pcm)
                if (
                    self.mode == "call"
                    and self.codec
                    and not self.muted
                    and not self.deafened
                    and (not self.settings.push_to_talk or self.ptt_pressed)
                ):
                    for packet in self.codec.encode(pcm):
                        self.packet.emit(packet)
        except Exception:
            self._fail("Не удалось обработать микрофон. Проверьте аудиоустройство и настройки.")

    def _tick(self) -> None:
        try:
            if self.mode == "speaker":
                if self._tone_left <= 0:
                    self.stop()
                    return
                positions = np.arange(SAMPLES) + self._tone_phase
                tone = (0.10 * np.sin(2 * np.pi * 440 * positions / RATE)).astype(np.float64)
                self._tone_phase += SAMPLES
                self._tone_left -= 1
                self.playout.put((tone * 32767).astype("<i2").tobytes())
            if self.mode == "call" and self.codec:
                for packet in self.receive():
                    self._decoded.extend(self.codec.decode(packet))
                    while len(self._decoded) >= FRAME_BYTES:
                        if not self.deafened:
                            self.playout.put(bytes(self._decoded[:FRAME_BYTES]))
                        del self._decoded[:FRAME_BYTES]
            pcm = self.playout.take()
            samples = np.frombuffer(pcm, dtype="<i2").astype(np.float64) / 32768
            if self.sink and self.output_io and not self.deafened:
                data = pack_device(self.output_converter.convert(samples), self.output_format)
                if self.sink.bytesFree() >= len(data):
                    self.output_io.write(data)
            if time.monotonic() - self._last_levels >= 0.1:
                self._last_levels = time.monotonic()
                self.levels.emit(
                    {
                        "input_db": self.processor.input_db,
                        "processed_db": self.processor.output_db,
                        "output_db": dbfs(samples),
                        "clipping": self.processor.clipping,
                        "calibrating": self.processor.calibrating,
                        "buffer_ms": len(self.playout.frames) * 20,
                        "dropped": self.playout.dropped,
                        "underruns": self.playout.underruns,
                    }
                )
        except Exception:
            self._fail("Ошибка аудиопотока. Звонок остановлен; микрофон освобождён.")

    def set_muted(self, value: bool) -> None:
        """Hard-mute by stopping capture instead of merely displaying a muted icon."""
        self.muted = value
        self._input.clear()
        self._pcm.clear()
        self.processor.reset_stream()
        if self.source:
            self.input_io = None
            source, self.source = self.source, None
            source.stop()
            source.deleteLater()
        if not value and not self.deafened:
            try:
                self._open_input()
            except (ValueError, OSError) as exc:
                self._fail(str(exc))
        self.controls_changed.emit()

    def set_deafened(self, value: bool) -> None:
        """Disable playback and capture together, restoring the user's mute choice afterward."""
        self.deafened = value
        self.playout = PlayoutBuffer(self.settings.jitter_ms)
        self._decoded.clear()
        self.set_muted(self.muted)
        if self.sink:
            self.sink.setVolume(0 if value else self.settings.output_volume / 100)
        self.controls_changed.emit()

    def calibrate(self) -> None:
        """Calibrate only an already explicitly opened microphone."""
        if not self.source or self.mode == "idle":
            raise ValueError("Сначала включите проверку микрофона или примите звонок")
        self.processor.calibrate()

    def test_speaker(self) -> None:
        """Play a brief quiet tone locally without opening an input device."""
        if self.mode != "idle":
            raise ValueError("Сначала остановите проверку микрофона или завершите звонок")
        try:
            self.mode = "speaker"
            self.playout = PlayoutBuffer(40)
            self._tone_left, self._tone_phase = 30, 0
            self._open_output()
            self._timer.start()
            self.controls_changed.emit()
        except Exception:
            self.stop()
            raise

    def _device_state(self, state: QAudio.State) -> None:
        if (
            self.mode != "idle"
            and state == QAudio.State.StoppedState
            and any(
                device and device.error() not in {QAudio.Error.NoError, QAudio.Error.UnderrunError}
                for device in (self.source, self.sink)
            )
        ):
            self._fail("Аудиоустройство отключено или недоступно. Выберите другое в настройках.")

    def _fail(self, message: str) -> None:
        self.stop()
        self.fault.emit(message)

    def stop(self) -> None:
        """Stop the hardware and discard every remaining audio sample on hangup or lock."""
        self.mode = "idle"
        self._timer.stop()
        self.input_io = self.output_io = None
        for device in (self.source, self.sink):
            if device:
                device.stop()
                device.deleteLater()
        self.source = self.sink = None
        if self.codec:
            self.codec.close()
        self.codec = None
        self._input.clear()
        self._pcm.clear()
        self._decoded.clear()
        self.playout = PlayoutBuffer(self.settings.jitter_ms)
        self.ptt_pressed = False
        self.processor = VoiceProcessor(self.settings)
        self.levels.emit(
            {
                "input_db": -96,
                "processed_db": -96,
                "output_db": -96,
                "buffer_ms": 0,
                "dropped": 0,
                "underruns": 0,
            }
        )
        self.controls_changed.emit()

    def shutdown(self) -> None:
        """Detach application-wide callbacks before the owning window is destroyed."""
        self.stop()
        app = QApplication.instance()
        if app:
            app.removeEventFilter(self)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Use F8 for push-to-talk inside the application and release it on focus loss."""
        if self.settings.push_to_talk and self.mode == "call":
            if event.type() in {QEvent.Type.KeyPress, QEvent.Type.KeyRelease}:
                if event.key() == Qt.Key.Key_F8:  # type: ignore[attr-defined]
                    if event.isAutoRepeat():  # type: ignore[attr-defined]
                        return True
                    self.processor.reset_stream()
                    self._pcm.clear()
                    self._input.clear()
                    if self.input_io:
                        self.input_io.readAll()
                    self.ptt_pressed = event.type() == QEvent.Type.KeyPress
                    self.controls_changed.emit()
                    return True
            elif event.type() in {QEvent.Type.ApplicationDeactivate, QEvent.Type.WindowDeactivate}:
                self.ptt_pressed = False
                self.controls_changed.emit()
        return super().eventFilter(watched, event)
