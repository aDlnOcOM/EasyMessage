"""Validated domain records shared by UI, storage and transport."""

import base64
import hashlib
import json
import math
import re
import struct
import time
import uuid
import zlib
from dataclasses import asdict, dataclass, field, replace
from ipaddress import IPv4Address
from typing import Any, Self

from easymessage.lan import PRIVATE, local_interface, same_lan

MAX_FILE_SIZE = 8 * 1024 * 1024
MAX_TEXT_SIZE = 32_000
ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
MAX_AVATAR_BYTES = 192 * 1024
MAX_ABOUT_LENGTH = 240


def validate_color(value: str) -> None:
    """Accept only literal RGB colors, never stylesheet fragments."""
    if not isinstance(value, str) or not re.fullmatch(r"#[0-9a-fA-F]{6}", value):
        raise ValueError("Цвет должен быть задан в формате #RRGGBB")


def validate_avatar(value: str) -> None:
    """Bound PNG avatar size and dimensions before any image decoder sees it."""
    if not isinstance(value, str) or len(value) > (MAX_AVATAR_BYTES + 2) // 3 * 4:
        raise ValueError("Аватар слишком большой")
    if not value:
        return
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ValueError("Повреждённый аватар") from exc
    if len(data) > MAX_AVATAR_BYTES or len(data) < 33:
        raise ValueError("Недопустимый размер аватара")
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError("Аватар должен быть PNG-изображением")
    width, height = struct.unpack("!II", data[16:24])
    if not 1 <= width == height <= 256:
        raise ValueError("Аватар должен быть квадратным, не более 256×256")
    if data[24] != 8 or data[25] not in {2, 6} or data[26:29] != b"\x00\x00\x00":
        raise ValueError("Нужен нормализованный PNG-аватар без чересстрочной развёртки")
    offset, compressed, ended = 8, bytearray(), False
    while offset + 12 <= len(data):
        length = struct.unpack("!I", data[offset : offset + 4])[0]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError("PNG-аватар обрезан")
        tag = data[offset + 4 : offset + 8]
        chunk = data[offset + 8 : end - 4]
        checksum = struct.unpack("!I", data[end - 4 : end])[0]
        if zlib.crc32(tag + chunk) != checksum:
            raise ValueError("PNG-аватар повреждён")
        if tag not in {b"IHDR", b"IDAT", b"IEND", b"pHYs", b"sRGB", b"gAMA", b"cHRM"}:
            raise ValueError("В PNG-аватаре есть неподдерживаемые данные")
        if tag == b"IHDR" and (offset != 8 or length != 13):
            raise ValueError("Некорректный заголовок PNG-аватара")
        if tag == b"IDAT":
            compressed.extend(chunk)
        if tag == b"IEND":
            if length or end != len(data):
                raise ValueError("Некорректное завершение PNG-аватара")
            ended = True
            break
        offset = end
    if not ended or not compressed:
        raise ValueError("PNG-аватар обрезан")
    expected = height * (1 + width * (4 if data[25] == 6 else 3))
    try:
        decoder = zlib.decompressobj()
        pixels = decoder.decompress(compressed, expected + 1)
    except zlib.error as exc:
        raise ValueError("Повреждённые данные PNG-аватара") from exc
    if len(pixels) != expected or not decoder.eof or decoder.unused_data:
        raise ValueError("Недопустимый объём данных PNG-аватара")


@dataclass
class PublicProfile:
    """Small public card sent only inside an authenticated encrypted session."""

    name: str = "Я"
    about: str = ""
    avatar: str = ""
    color: str = "#b4df93"
    cover: str = "orbits"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not 1 <= len(self.name.strip()) <= 80:
            raise ValueError("Имя должно содержать от 1 до 80 символов")
        if not isinstance(self.about, str) or len(self.about) > MAX_ABOUT_LENGTH:
            raise ValueError(f"Описание должно быть не длиннее {MAX_ABOUT_LENGTH} символов")
        if any(ord(c) < 32 and c not in "\n\t" for c in self.name + self.about):
            raise ValueError("В профиле есть недопустимые управляющие символы")
        self.name = self.name.strip()
        validate_color(self.color)
        validate_avatar(self.avatar)
        if self.cover not in {"orbits", "waves", "grid", "solid"}:
            raise ValueError("Неизвестный стиль обложки")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Parse just the allowed public fields of a remote profile."""
        if not isinstance(data, dict):
            raise ValueError("Некорректный профиль")
        try:
            return cls(
                **{
                    key: data[key]
                    for key in ("name", "about", "avatar", "color", "cover")
                    if key in data
                }
            )
        except TypeError as exc:
            raise ValueError("Некорректный профиль") from exc


@dataclass
class Appearance:
    """Device-local customization, never included in public cards or frames."""

    theme: str = "forest"
    accent: str = "#b4df93"
    font_size: int = 14
    compact: bool = False
    bubble_style: str = "rounded"

    def __post_init__(self) -> None:
        validate_color(self.accent)
        if self.theme not in {"forest", "midnight", "graphite"}:
            raise ValueError("Неизвестная тема")
        if type(self.font_size) is not int or not 12 <= self.font_size <= 18:
            raise ValueError("Размер текста должен быть от 12 до 18")
        if type(self.compact) is not bool:
            raise ValueError("Некорректная настройка компактности")
        if self.bubble_style not in {"rounded", "soft", "square"}:
            raise ValueError("Неизвестный стиль сообщений")


@dataclass
class LocalProfile:
    """Encrypted local profile, public identity presentation and private preferences."""

    public: PublicProfile = field(default_factory=PublicProfile)
    appearance: Appearance = field(default_factory=Appearance)
    share_details: bool = True

    def __post_init__(self) -> None:
        if type(self.share_details) is not bool:
            raise ValueError("Некорректная настройка видимости профиля")

    def shared(self) -> PublicProfile:
        """Return only fields allowed by the user's explicit visibility preference."""
        return self.public if self.share_details else PublicProfile(name=self.public.name)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Load profile preferences while keeping old profiles usable without migration."""
        return cls(
            public=PublicProfile.from_dict(data.get("public", {})),
            appearance=Appearance(**data.get("appearance", {})),
            share_details=data.get("share_details", True),
        )


def canonical(value: Any) -> bytes:
    """Serialize a protocol object deterministically."""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def decode_object(data: bytes | str) -> dict[str, Any]:
    """Decode a JSON object without ambiguous keys or non-finite numbers."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("Повторяющееся поле JSON")
            result[key] = value
        return result

    def invalid_constant(value: str) -> Any:
        raise ValueError(f"Недопустимое значение JSON: {value}")

    def finite_float(value: str) -> float:
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("Недопустимое число JSON")
        return result

    try:
        result = json.loads(
            data, object_pairs_hook=pairs, parse_constant=invalid_constant, parse_float=finite_float
        )
        if not isinstance(result, dict):
            raise ValueError("Ожидается объект JSON")
        return result
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("Повреждённый JSON") from exc


def safe_filename(name: str) -> str:
    """Turn an untrusted attachment name into a Windows-safe suggested basename."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"/\\|?*')
    name = name[:240].strip().rstrip(". ") or "attachment"
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    if stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} or re.fullmatch(
        r"(?:COM|LPT)[1-9¹²³]", stem
    ):
        name = "_" + name
    return name[:240]


def fingerprint(public_key: str) -> str:
    """Return a readable SHA-256 fingerprint of an Ed25519 public key."""
    digest = hashlib.sha256(bytes.fromhex(public_key)).hexdigest().upper()
    return " ".join(digest[i : i + 4] for i in range(0, len(digest), 4))


@dataclass
class Endpoint:
    """A directly reachable TCP endpoint or a Tor v3 onion endpoint."""

    host: str
    port: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.host, str)
            or not self.host
            or len(self.host) > 253
            or any(c.isspace() for c in self.host)
        ):
            raise ValueError("Некорректный адрес узла")
        if (
            not isinstance(self.port, int)
            or isinstance(self.port, bool)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("Порт должен быть от 1 до 65535")

    @property
    def onion(self) -> bool:
        """Whether this endpoint belongs to a Tor onion service."""
        return bool(ONION_RE.fullmatch(self.host))


@dataclass
class Contact:
    """Pinned peer identity and user-approved connection addresses."""

    public_key: str
    name: str
    direct: Endpoint | None = None
    tor: Endpoint | None = None
    verified: bool = False
    profile: PublicProfile | None = None
    retired_keys: list[str] = field(default_factory=list)
    lan: Endpoint | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.public_key, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", self.public_key
        ):
            raise ValueError("Некорректный публичный ключ")
        bytes.fromhex(self.public_key)
        self.public_key = self.public_key.lower()
        if (
            not isinstance(self.retired_keys, list)
            or len(self.retired_keys) > 256
            or any(
                not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key)
                for key in self.retired_keys
            )
            or len(set(self.retired_keys)) != len(self.retired_keys)
            or self.public_key in self.retired_keys
        ):
            raise ValueError("Некорректная история ключей контакта")
        if not self.name.strip() or len(self.name) > 80:
            raise ValueError("Имя должно содержать от 1 до 80 символов")
        if self.direct and self.direct.host.endswith(".onion"):
            raise ValueError("Onion-адрес должен быть указан в поле Tor")
        if self.tor and not self.tor.onion:
            raise ValueError("Нужен корректный адрес Tor v3 (.onion)")
        if self.lan and not any(IPv4Address(self.lan.host) in net for net in PRIVATE):
            raise ValueError("В карточке указан внешний адрес для локальной сети")

    @property
    def id(self) -> str:
        """Stable contact identifier independent of display name."""
        return self.public_key

    def card(self) -> str:
        """Export a public invitation without private keys or verification state."""
        data = asdict(self)
        data.pop("verified")
        data.pop("profile")
        data.pop("retired_keys")
        if not self.lan:
            data.pop("lan")
        else:
            data["direct"] = data["tor"] = None
        data["version"] = 1
        return "easymessage:" + base64.urlsafe_b64encode(canonical(data)).decode().rstrip("=")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Load a contact, applying domain validation."""
        return cls(
            public_key=data["public_key"],
            name=data["name"],
            direct=Endpoint(**data["direct"]) if data.get("direct") else None,
            tor=Endpoint(**data["tor"]) if data.get("tor") else None,
            verified=bool(data.get("verified", False)),
            profile=PublicProfile.from_dict(data["profile"]) if data.get("profile") else None,
            retired_keys=data.get("retired_keys", []),
            lan=Endpoint(**data["lan"]) if data.get("lan") else None,
        )

    def preserve_routes(self, old: Self) -> None:
        """Keep the other connection mode when replacing a card for the same key."""
        if old.id != self.id:
            raise ValueError("Ключ собеседника изменился")
        if self.lan and not self.direct and not self.tor:
            self.direct, self.tor = old.direct, old.tor
        elif not self.lan:
            self.lan = old.lan

    @classmethod
    def parse_card(cls, text: str) -> Self:
        """Parse an untrusted public invitation and reset manual verification."""
        if not text.strip().startswith("easymessage:") or len(text) > 4096:
            raise ValueError("Вставьте карточку, начинающуюся с easymessage:")
        raw = text.strip().split(":", 1)[1]
        try:
            data = decode_object(
                base64.b64decode(raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True)
            )
            if not isinstance(data, dict):
                raise ValueError("Карточка должна содержать объект")
            if type(data.get("version")) is not int or data["version"] != 1:
                raise ValueError("Неподдерживаемая версия карточки")
            if data.get("lan") and (data.get("direct") or data.get("tor")):
                raise ValueError("Карточка LAN содержит другие маршруты")
            data["verified"] = False
            data.pop("profile", None)
            data.pop("retired_keys", None)
            return cls.from_dict(data)
        except (TypeError, KeyError, AttributeError, UnicodeError) as exc:
            raise ValueError("Карточка повреждена") from exc


@dataclass
class Message:
    """An encrypted-at-rest outbox/inbox record."""

    peer_id: str
    text: str = ""
    kind: str = "text"
    filename: str = ""
    size: int = 0
    blob_id: str = ""
    content_hash: str = ""
    original_peer_id: str = ""
    mailbox_id: str = ""
    lan_only: bool = False
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created: float = field(default_factory=time.time)
    outgoing: bool = True
    status: str = "queued"


@dataclass
class NetworkSettings:
    """Local listener, advertised routes and Tor proxy configuration."""

    name: str = "Я"
    bind_host: str = "0.0.0.0"
    port: int = 45820
    advertised_host: str = ""
    onion_host: str = ""
    onion_port: int = 45820
    socks_host: str = "127.0.0.1"
    socks_port: int = 9050
    tor_enabled: bool = True
    tor_only: bool = False
    managed_tor: bool = False
    tor_bridge_mode: str = "auto"
    inbox_peer_mib: int = 256
    inbox_total_mib: int = 1024
    inbox_peer_messages: int = 2000
    inbox_total_messages: int = 10000
    lan_address: str = ""
    lan_prefix: int = 0
    lan_folder: str = ""
    lan_router: bool = False
    lan_adapter: str = ""
    lan_box_id: str = ""

    def active(self) -> Self:
        """Apply LAN isolation without overwriting saved Internet routes."""
        self.validate()
        if not self.lan_address:
            return replace(self)
        return replace(
            self,
            bind_host=self.lan_address,
            advertised_host=self.lan_address,
            tor_enabled=False,
            managed_tor=False,
            onion_host="",
        )

    def allows_host(self, host: str) -> bool:
        """Check a direct endpoint before connecting or accepting a socket."""
        return not self.lan_address or same_lan(self.lan_address, self.lan_prefix, host)

    def invitation(self, key: str) -> Contact:
        """Export only addresses for the currently selected transport."""
        if self.lan_address:
            self.validate()
            return Contact(key, self.name, lan=Endpoint(self.lan_address, self.port))
        return Contact(
            key,
            self.name,
            direct=Endpoint(self.advertised_host, self.port)
            if self.advertised_host and not self.tor_only
            else None,
            tor=Endpoint(self.onion_host, self.onion_port) if self.onion_host else None,
        )

    def validate(self) -> None:
        """Reject unusable settings before a listener is restarted."""
        if self.lan_address:
            local_interface(self.lan_address, self.lan_prefix)
            if self.tor_only:
                raise ValueError("Сначала отключите «Только Tor» в настройках соединения.")
        if self.lan_adapter and not (
            self.lan_address and re.fullmatch("[0-9a-f]{32}", self.lan_adapter)
        ):
            raise ValueError("Выберите Wi-Fi или Ethernet для прямого доступа к LAN.")
        if (self.lan_folder or self.lan_box_id) and not (
            self.lan_address and self.lan_folder and re.fullmatch("[0-9a-f]{32}", self.lan_box_id)
        ):
            raise ValueError("Сначала проверьте папку хранилища.")
        if type(self.managed_tor) is not bool or self.tor_bridge_mode not in {
            "auto",
            "direct",
            "obfs4",
            "snowflake",
        }:
            raise ValueError("Недопустимая настройка встроенного Tor")
        for value, maximum in (
            (self.inbox_peer_mib, 16384),
            (self.inbox_total_mib, 16384),
            (self.inbox_peer_messages, 100000),
            (self.inbox_total_messages, 100000),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("Недопустимый лимит входящей истории")
        if (
            self.inbox_peer_mib > self.inbox_total_mib
            or self.inbox_peer_messages > self.inbox_total_messages
        ):
            raise ValueError("Лимит собеседника не может превышать общий лимит")
        if not self.name.strip() or len(self.name) > 80:
            raise ValueError("Укажите имя длиной до 80 символов")
        Endpoint(self.bind_host, self.port)
        Endpoint(self.socks_host, self.socks_port)
        if self.advertised_host:
            direct = Endpoint(self.advertised_host, self.port)
            if direct.host.endswith(".onion"):
                raise ValueError("Укажите Onion-адрес отдельно")
        if self.onion_host and not Endpoint(self.onion_host, self.onion_port).onion:
            raise ValueError("Нужен адрес Tor v3: 56 символов и .onion")
        if self.tor_only and not self.tor_enabled:
            raise ValueError("В режиме «Только Tor» транспорт Tor должен быть включён")
        if self.tor_only and self.bind_host not in {"127.0.0.1", "::1"}:
            raise ValueError("В режиме «Только Tor» слушайте 127.0.0.1 или ::1")
