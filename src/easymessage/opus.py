"""Small direct libopus binding using the standalone DLL shipped by the PyAV wheel."""

import ctypes
import ctypes.util
import sys
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

RATE = 48_000
SAMPLES = 960
FRAME_BYTES = 1920
MAX_PACKET = 1275
_library: Any = None


def _load() -> Any:
    global _library
    if _library is not None:
        return _library
    if getattr(sys, "frozen", False):
        folder = Path(vars(sys)["_MEIPASS"]) / "native"
    else:
        folder = Path(str(distribution("av").locate_file("av.libs")))
    candidates = list(folder.glob("libopus*.dll")) + list(folder.glob("libopus*.so*"))
    path = str(candidates[0].resolve()) if candidates else None
    if path is None and sys.platform != "win32":
        path = ctypes.util.find_library("opus")
    if not path:
        raise ValueError("Кодек Opus не найден. Переустановите приложение целиком.")
    lib = ctypes.CDLL(path)
    pointer = ctypes.c_void_p
    integer = ctypes.c_int
    short_pointer = ctypes.POINTER(ctypes.c_int16)
    byte_pointer = ctypes.POINTER(ctypes.c_ubyte)
    for name in ("opus_encoder_get_size", "opus_decoder_get_size"):
        getattr(lib, name).argtypes = [integer]
        getattr(lib, name).restype = integer
    lib.opus_encoder_init.argtypes = [pointer, integer, integer, integer]
    lib.opus_decoder_init.argtypes = [pointer, integer, integer]
    lib.opus_encoder_ctl.argtypes = [pointer, integer]
    lib.opus_encoder_ctl.restype = integer
    lib.opus_encode.argtypes = [pointer, short_pointer, integer, byte_pointer, integer]
    lib.opus_decode.argtypes = [pointer, byte_pointer, integer, short_pointer, integer, integer]
    lib.opus_packet_get_nb_samples.argtypes = [byte_pointer, integer, integer]
    _library = lib
    return lib


class OpusCodec:
    """One-call mono Opus state with exact 20 ms packets and bounded native allocations."""

    def __init__(self, bitrate: int = 32_000) -> None:
        self.lib = _load()
        encoder_size = self.lib.opus_encoder_get_size(1)
        decoder_size = self.lib.opus_decoder_get_size(1)
        if not 0 < encoder_size < 1_000_000 or not 0 < decoder_size < 1_000_000:
            raise ValueError("Несовместимая библиотека Opus")
        self._encoder = ctypes.create_string_buffer(encoder_size)
        self._decoder = ctypes.create_string_buffer(decoder_size)
        if (
            self.lib.opus_encoder_init(self._encoder, RATE, 1, 2048) != 0
            or self.lib.opus_decoder_init(self._decoder, RATE, 1) != 0
        ):
            raise ValueError("Не удалось инициализировать Opus")
        self._closed = False
        self.set_bitrate(bitrate)

    def set_bitrate(self, bitrate: int) -> None:
        """Apply bitrate through libopus's supported live control API."""
        if bitrate not in {16_000, 24_000, 32_000, 48_000}:
            raise ValueError("Недопустимый битрейт Opus")
        if (
            self._closed
            or self.lib.opus_encoder_ctl(self._encoder, 4002, ctypes.c_int(bitrate)) != 0
        ):
            raise ValueError("Не удалось настроить Opus")

    def encode(self, pcm: bytes) -> list[bytes]:
        """Encode one bounded PCM16 frame without a media container or recording."""
        if self._closed or len(pcm) != FRAME_BYTES:
            raise ValueError("Некорректный PCM-кадр")
        source = (ctypes.c_int16 * SAMPLES).from_buffer_copy(pcm)
        target = (ctypes.c_ubyte * MAX_PACKET)()
        count = self.lib.opus_encode(self._encoder, source, SAMPLES, target, MAX_PACKET)
        if not 1 <= count <= MAX_PACKET:
            raise ValueError("Не удалось закодировать Opus-кадр")
        return [bytes(target[:count])]

    def decode(self, packet: bytes) -> bytes:
        """Reject oversized or wrong-duration packets before invoking native decoding."""
        if self._closed or not 1 <= len(packet) <= MAX_PACKET:
            raise ValueError("Некорректный Opus-пакет")
        source = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
        if self.lib.opus_packet_get_nb_samples(source, len(packet), RATE) != SAMPLES:
            raise ValueError("Недопустимая длительность Opus-кадра")
        target = (ctypes.c_int16 * SAMPLES)()
        count = self.lib.opus_decode(self._decoder, source, len(packet), target, SAMPLES, 0)
        if count != SAMPLES:
            raise ValueError("Не удалось декодировать Opus-кадр")
        return bytes(target)

    def close(self) -> None:
        """Overwrite the native codec's buffers when a call is stopped."""
        ctypes.memset(self._encoder, 0, ctypes.sizeof(self._encoder))
        ctypes.memset(self._decoder, 0, ctypes.sizeof(self._decoder))
        self._closed = True
