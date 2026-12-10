"""Common authenticated message format for live and asynchronous delivery."""

import base64
import hashlib
import uuid
from typing import Any

from easymessage.crypto import encode_file
from easymessage.models import MAX_FILE_SIZE, MAX_TEXT_SIZE, Message, safe_filename
from easymessage.storage import Store


def encode_message(store: Store, message: Message) -> dict[str, Any]:
    """Build the same message body regardless of the transport."""
    payload: dict[str, Any] = {
        "type": "message",
        "id": message.id,
        "kind": message.kind,
        "text": message.text,
        "filename": message.filename,
        "size": message.size,
    }
    if message.blob_id:
        data = store.read_blob(message.blob_id, message.content_hash)
        payload["data"] = encode_file(data)
        payload["sha256"] = hashlib.sha256(data).hexdigest()
    return payload


def decode_message(peer: str, payload: dict[str, Any]) -> tuple[Message, bytes | None]:
    """Validate message fields, bounds and attachment hashes before storing anything."""
    message_id = str(uuid.UUID(payload["id"]))
    kind = payload["kind"]
    text = payload.get("text", "")
    if (
        kind not in {"text", "file", "image"}
        or not isinstance(text, str)
        or len(text) > MAX_TEXT_SIZE
    ):
        raise ValueError("Некорректное сообщение")
    message = Message(peer, text=text, kind=kind, id=message_id, outgoing=False, status="delivered")
    data = None
    if kind in {"file", "image"}:
        encoded = payload["data"]
        if not isinstance(encoded, str) or len(encoded) > (MAX_FILE_SIZE + 2) // 3 * 4:
            raise ValueError("Слишком большой файл")
        data = base64.b64decode(encoded, validate=True)
        if (
            type(payload.get("size")) is not int
            or len(data) > MAX_FILE_SIZE
            or len(data) != payload["size"]
        ):
            raise ValueError("Недопустимый размер файла")
        digest = hashlib.sha256(data).hexdigest()
        if not isinstance(payload.get("sha256"), str) or payload["sha256"] != digest:
            raise ValueError("Повреждённый файл")
        name = payload["filename"]
        if not isinstance(name, str) or not 1 <= len(name) <= 240:
            raise ValueError("Недопустимое имя файла")
        # A remote filename is display text only, never a local destination path.
        message.filename = safe_filename(name)
        message.size = len(data)
        message.content_hash = digest
    elif not text.strip():
        raise ValueError("Пустое сообщение")
    return message, data
