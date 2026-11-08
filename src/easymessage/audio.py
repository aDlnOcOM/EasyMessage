"""Device-independent audio preferences, streaming DSP, Opus and bounded playout."""

import math
from collections import deque
from dataclasses import dataclass
from typing import Any

import numpy as np
from numpy.typing import NDArray

from easymessage.opus import OpusCodec as OpusCodec

RATE = 48_000
SAMPLES = 960
FRAME_BYTES = SAMPLES * 2
MAX_OPUS_PACKET = 1275
FloatArray = NDArray[np.float64]


@dataclass
class AudioSettings:
    """Private per-profile settings, never included in shared contact cards."""

    input_device: str = ""
    output_device: str = ""
    input_gain: int = 100
    output_volume: int = 80
    noise_reduction: int = 1
    high_pass: bool = True
    auto_gain: bool = True
    compressor: bool = True
    gate_db: int = -52
    clarity: int = 2
    bitrate: int = 32_000
    jitter_ms: int = 60
    push_to_talk: bool = False

    def validate(self) -> None:
        """Reject corrupted preferences before touching audio devices or DSP."""
        for value, low, high in [
            (self.input_gain, 0, 300),
            (self.output_volume, 0, 100),
            (self.noise_reduction, 0, 2),
            (self.gate_db, -70, -25),
            (self.clarity, 0, 6),
        ]:
            if type(value) is not int or not low <= value <= high:
                raise ValueError("Недопустимая настройка звука")
        if self.bitrate not in {16_000, 24_000, 32_000, 48_000}:
            raise ValueError("Недопустимый битрейт Opus")
        if self.jitter_ms not in {40, 60, 100, 160}:
            raise ValueError("Недопустимый размер аудиобуфера")
        for value in (self.high_pass, self.auto_gain, self.compressor, self.push_to_talk):
            if type(value) is not bool:
                raise ValueError("Недопустимый переключатель звука")
        if any(
            not isinstance(value, str) or len(value) > 1024
            for value in (self.input_device, self.output_device)
        ):
            raise ValueError("Недопустимый идентификатор аудиоустройства")

    @classmethod
    def preset(cls, name: str) -> dict[str, Any]:
        """Return processing controls only, preserving devices and volume preferences."""
        presets: dict[str, dict[str, Any]] = {
            "natural": {
                "noise_reduction": 0,
                "high_pass": True,
                "auto_gain": False,
                "compressor": False,
                "gate_db": -65,
                "clarity": 0,
            },
            "speech": {
                "noise_reduction": 1,
                "high_pass": True,
                "auto_gain": True,
                "compressor": True,
                "gate_db": -52,
                "clarity": 2,
            },
            "noisy": {
                "noise_reduction": 2,
                "high_pass": True,
                "auto_gain": True,
                "compressor": True,
                "gate_db": -42,
                "clarity": 3,
            },
        }
        if name not in presets:
            raise ValueError("Неизвестный аудиопрофиль")
        return dict(presets[name])


def dbfs(samples: FloatArray) -> float:
    """Measure bounded RMS level without logging or retaining audio."""
    if not samples.size:
        return -96.0
    return max(-96.0, 20 * math.log10(max(float(np.sqrt(np.mean(samples * samples))), 1e-6)))


class VoiceProcessor:
    """Streaming overlap-add spectral denoising, voice EQ, AGC and peak protection."""

    def __init__(self, settings: AudioSettings) -> None:
        settings.validate()
        self.settings = settings
        self._window = np.sqrt(np.hanning(SAMPLES + 1)[:-1]).astype(np.float64)
        self._previous = np.zeros(SAMPLES // 2, np.float64)
        self._overlap = np.zeros(SAMPLES // 2, np.float64)
        self._noise = np.full(SAMPLES // 2 + 1, 1e-6, np.float64)
        self._spectral_gain = np.ones(SAMPLES // 2 + 1, np.float64)
        self._agc = 1.0
        self._gate = 1.0
        self._calibration = 0
        self._calibration_total = np.zeros_like(self._noise)
        self.input_db = -96.0
        self.output_db = -96.0
        self.clipping = False
        self._hp_state = (0.0, 0.0, 0.0, 0.0)

    def _high_pass(self, samples: FloatArray) -> FloatArray:
        omega = 2 * math.pi * 85 / RATE
        cosine, alpha = math.cos(omega), math.sin(omega) / (2 * math.sqrt(0.5))
        b0 = (1 + cosine) / (2 * (1 + alpha))
        b1, b2 = -2 * b0, b0
        a1, a2 = -2 * cosine / (1 + alpha), (1 - alpha) / (1 + alpha)
        x1, x2, y1, y2 = self._hp_state
        output = np.empty_like(samples)
        for index, sample in enumerate(samples):
            value = b0 * sample + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2
            x2, x1, y2, y1 = x1, float(sample), y1, float(value)
            output[index] = value
        self._hp_state = x1, x2, y1, y2
        return output

    @property
    def calibrating(self) -> bool:
        """Whether the explicit two-second background calibration is running."""
        return self._calibration > 0

    def calibrate(self) -> None:
        """Learn background for two seconds; emit silence while the user stays quiet."""
        self._calibration = 200  # 10 ms hops.
        self._calibration_total.fill(0)

    def reset_stream(self) -> None:
        """Discard buffered speech at a mute/PTT boundary while keeping learned background."""
        self._previous.fill(0)
        self._overlap.fill(0)
        self._hp_state = (0.0, 0.0, 0.0, 0.0)
        self._agc = self._gate = 1.0
        self._calibration = 0
        self.input_db = self.output_db = -96.0
        self.clipping = False

    def process(self, pcm: bytes) -> bytes:
        """Process exactly 20 ms of mono PCM16 and return equally bounded PCM16."""
        if len(pcm) != FRAME_BYTES:
            raise ValueError("Ожидается 20 мс моно PCM16, 48 кГц")
        source = np.frombuffer(pcm, dtype="<i2").astype(np.float64) / 32768
        self.input_db = dbfs(source)
        self.clipping = bool(np.max(np.abs(source)) >= 0.99)
        if self.settings.high_pass:
            source = self._high_pass(source)
        output = []
        for hop in np.split(source, 2):
            block = np.concatenate((self._previous, hop))
            self._previous = hop.copy()
            spectrum = np.fft.rfft(block * self._window)
            power = np.abs(spectrum) ** 2
            learning = self._calibration > 0
            if learning:
                self._calibration_total += power
                self._calibration -= 1
                if not self._calibration:
                    self._noise = np.maximum(self._calibration_total / 200, 1e-6)
            elif dbfs(hop) < self.settings.gate_db + 9:
                self._noise = 0.97 * self._noise + 0.03 * power
            if self.settings.noise_reduction:
                strength = 1.3 if self.settings.noise_reduction == 1 else 2.3
                floor = 0.28 if self.settings.noise_reduction == 1 else 0.12
                gain = np.sqrt(
                    np.maximum(floor**2, 1 - strength * self._noise / np.maximum(power, 1e-9))
                )
                gain = np.convolve(gain, [0.2, 0.6, 0.2], mode="same")
                self._spectral_gain = 0.6 * self._spectral_gain + 0.4 * gain
                spectrum *= self._spectral_gain
            frequencies = np.fft.rfftfreq(SAMPLES, 1 / RATE)
            if self.settings.clarity:
                spectrum *= 10 ** (
                    (self.settings.clarity / 20) * np.exp(-(((frequencies - 2600) / 1800) ** 2))
                )
            filtered = np.fft.irfft(spectrum, n=SAMPLES).astype(np.float64) * self._window
            chunk = filtered[: SAMPLES // 2] + self._overlap
            self._overlap = filtered[SAMPLES // 2 :].copy()
            target_gate = 1.0 if dbfs(hop) > self.settings.gate_db else 0.0
            self._gate += (target_gate - self._gate) * (0.8 if target_gate else 0.06)
            chunk *= self._gate * (self.settings.input_gain / 100)
            if self.settings.auto_gain:
                level = float(np.sqrt(np.mean(chunk * chunk)))
                if target_gate and level > 0.003:
                    target = min(8.0, max(0.25, 0.10 / level))
                    self._agc += (target - self._agc) * (0.05 if target < self._agc else 0.008)
                chunk *= self._agc
            if self.settings.compressor:
                rms = max(float(np.sqrt(np.mean(chunk * chunk))), 1e-6)
                threshold = 10 ** (-18 / 20)
                if rms > threshold:
                    chunk *= (threshold / rms) ** (2 / 3)
            self.clipping |= bool(np.max(np.abs(chunk)) >= 0.98)
            output.append(np.zeros_like(chunk) if learning else np.clip(chunk, -0.98, 0.98))
        result = np.concatenate(output)
        self.output_db = dbfs(result)
        return (result * 32767).astype("<i2").tobytes()


class PlayoutBuffer:
    """Bounded jitter buffer that discards stale speech instead of accumulating delay."""

    def __init__(self, target_ms: int = 60) -> None:
        self.target = max(2, min(8, target_ms // 20))
        self.frames: deque[bytes] = deque()
        self.started = False
        self.dropped = 0
        self.underruns = 0

    def put(self, pcm: bytes) -> None:
        """Queue one exact frame, bounding both memory and latency."""
        if len(pcm) != FRAME_BYTES:
            raise ValueError("Некорректный размер кадра воспроизведения")
        if len(self.frames) >= self.target + 3:
            self.frames.popleft()
            self.dropped += 1
        self.frames.append(pcm)

    def take(self) -> bytes:
        """Return the next frame or silence; rebuffer after a complete underrun."""
        if not self.started:
            self.started = len(self.frames) >= self.target
            if not self.started:
                return bytes(FRAME_BYTES)
        if self.frames:
            return self.frames.popleft()
        self.underruns += 1
        self.started = False
        return bytes(FRAME_BYTES)
