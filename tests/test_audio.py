"""Measured DSP behavior, Opus roundtrip and strict bounded buffering without microphones."""

from dataclasses import replace

import numpy as np
import pytest

from easymessage.audio import (
    FRAME_BYTES,
    RATE,
    SAMPLES,
    AudioSettings,
    OpusCodec,
    PlayoutBuffer,
    VoiceProcessor,
)


def tone(frequency: float, amplitude: float = 0.15, frames: int = 1) -> bytes:
    """Generate synthetic PCM, never using recorded speech."""
    samples = amplitude * np.sin(2 * np.pi * frequency * np.arange(SAMPLES * frames) / RATE)
    return (samples * 32767).astype("<i2").tobytes()


def rms(pcm: bytes) -> float:
    """Measure normalized PCM power."""
    samples = np.frombuffer(pcm, "<i2").astype(float) / 32768
    return float(np.sqrt(np.mean(samples * samples)))


def test_opus_roundtrip_and_bounds() -> None:
    codec = OpusCodec()
    packets = codec.encode(tone(440))
    assert packets and all(0 < len(packet) <= 1275 for packet in packets)
    assert rms(codec.decode(packets[0])) > 0.01
    codec.set_bitrate(16_000)
    assert len(codec.decode(codec.encode(tone(440))[0])) == FRAME_BYTES
    with pytest.raises(ValueError):
        codec.encode(b"bad")
    with pytest.raises(ValueError):
        codec.decode(b"x" * 1276)


def test_high_pass_attenuates_hum_preserves_voice() -> None:
    settings = AudioSettings(
        noise_reduction=0, auto_gain=False, compressor=False, clarity=0, gate_db=-70
    )
    processor = VoiceProcessor(settings)
    raw_hum = tone(25, frames=20)
    hum = b"".join(
        processor.process(raw_hum[i : i + FRAME_BYTES]) for i in range(0, len(raw_hum), FRAME_BYTES)
    )
    processor = VoiceProcessor(settings)
    voice = b"".join(processor.process(tone(1000)) for _ in range(20))
    assert rms(hum[FRAME_BYTES * 2 :]) < rms(voice[FRAME_BYTES * 2 :]) * 0.15


def test_calibration_noise_reduction_and_limiter() -> None:
    rng = np.random.default_rng(42)
    noise = (rng.normal(0, 0.014, SAMPLES) * 32767).astype("<i2").tobytes()
    processor = VoiceProcessor(
        AudioSettings(
            noise_reduction=2,
            high_pass=False,
            auto_gain=False,
            compressor=False,
            clarity=0,
            gate_db=-70,
        )
    )
    processor.calibrate()
    for _ in range(100):
        assert rms(processor.process(noise)) == 0
    assert not processor.calibrating
    cleaned = b"".join(processor.process(noise) for _ in range(20))
    assert rms(cleaned[-FRAME_BYTES * 10 :]) < rms(noise) * 0.5
    processor = VoiceProcessor(
        AudioSettings(
            input_gain=300,
            noise_reduction=0,
            auto_gain=False,
            compressor=False,
            high_pass=False,
            clarity=0,
        )
    )
    boosted = b"".join(processor.process(tone(500, 0.95)) for _ in range(4))
    assert np.abs(np.frombuffer(boosted, "<i2").astype(int)).max() <= 32113
    assert processor.clipping


def test_agc_and_compressor_behave_as_controls() -> None:
    natural = AudioSettings(
        noise_reduction=0,
        high_pass=False,
        clarity=0,
        gate_db=-70,
        auto_gain=False,
        compressor=False,
    )
    quiet = VoiceProcessor(natural)
    automatic = VoiceProcessor(replace(natural, auto_gain=True))
    baseline = adjusted = b""
    for _ in range(200):
        baseline = quiet.process(tone(500, 0.012))
        adjusted = automatic.process(tone(500, 0.012))
    assert rms(adjusted) > rms(baseline) * 3
    compressor = VoiceProcessor(replace(natural, compressor=True))
    loud = VoiceProcessor(natural)
    for _ in range(4):
        compressed = compressor.process(tone(500, 0.8))
        original = loud.process(tone(500, 0.8))
    assert rms(compressed) < rms(original) * 0.6


def test_playout_cannot_accumulate_unbounded_latency() -> None:
    buffer = PlayoutBuffer(60)
    for _ in range(50):
        buffer.put(bytes(FRAME_BYTES))
    assert len(buffer.frames) <= 6
    assert buffer.dropped > 0
    for _ in range(10):
        assert len(buffer.take()) == FRAME_BYTES
    assert buffer.underruns > 0
    with pytest.raises(ValueError):
        buffer.put(b"bad")


@pytest.mark.parametrize(
    "values",
    [
        {"input_gain": 301},
        {"bitrate": 123},
        {"noise_reduction": 8},
        {"jitter_ms": 999},
        {"push_to_talk": "yes"},
    ],
)
def test_invalid_audio_preferences_rejected(values: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        AudioSettings(**values).validate()  # type: ignore[arg-type]
