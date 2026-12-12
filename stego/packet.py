import os
import struct
import zlib
import hashlib
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

MAGIC = b"STG1"
HEADER_FORMAT = "!4sB16s12sI"  # 4 + 1 + 16 + 12 + 4 = 37 bytes
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

FLAG_TEXT = 0x01
FLAG_FILE = 0x02
KDF_ITERATIONS = 200_000


class StegoProtocolError(Exception):
    """Raised when magic bytes are missing, password is wrong, or data is corrupted."""


@dataclass
class HeaderMeta:
    flags: int
    salt: bytes
    nonce: bytes
    ciphertext_len: int


def derive_seeds_and_key(password: str, salt: bytes) -> tuple[bytes, int, int]:
    """
    Derives:
      1. 32-byte AES-256 key (via PBKDF2-HMAC-SHA256)
      2. 64-bit deterministic header_seed (from password alone so header can be found first)
      3. 64-bit dynamic payload_seed (from password + random salt so pixel positions never repeat)
    """
    pw_bytes = password.encode("utf-8")

    # 1. Header seed depends only on password (allows locating the 37-byte header)
    header_digest = hashlib.sha256(b"HEADER_SEED_V1:" + pw_bytes).digest()
    header_seed = int.from_bytes(header_digest[:8], "big")

    # 2. Payload seed mixes password + random 16-byte salt (unique pixel scatter per encode)
    payload_digest = hashlib.sha256(b"PAYLOAD_SEED_V1:" + pw_bytes + salt).digest()
    payload_seed = int.from_bytes(payload_digest[:8], "big")

    # 3. Strong 256-bit AES key using PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    aes_key = kdf.derive(pw_bytes)

    return aes_key, header_seed, payload_seed


def get_header_seed_only(password: str) -> int:
    """Fast helper used during decoding before the 37-byte header (and its salt) is extracted."""
    header_digest = hashlib.sha256(b"HEADER_SEED_V1:" + password.encode("utf-8")).digest()
    return int.from_bytes(header_digest[:8], "big")


def pack_payload(raw_data: bytes, password: str, is_file: bool = False, filename: str = "") -> tuple[bytes, bytes, int, int]:
    """
    Compresses and encrypts raw_data into (header_bytes, ciphertext_bytes, header_seed, payload_seed).
    If is_file=True, prepends [2-byte filename length][filename UTF-8 bytes] before compression.
    """
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aes_key, header_seed, payload_seed = derive_seeds_and_key(password, salt)

    if is_file:
        fname_bytes = os.path.basename(filename).encode("utf-8")
        if len(fname_bytes) > 65535:
            raise ValueError("Filename too long.")
        framed_inner = struct.pack("!H", len(fname_bytes)) + fname_bytes + raw_data
        flags = FLAG_FILE
    else:
        framed_inner = raw_data
        flags = FLAG_TEXT

    # Compress with zlib (level 6) to save pixel capacity
    compressed = zlib.compress(framed_inner, level=6)

    # Encrypt + authenticate (AES-256-GCM appends a 16-byte auth tag automatically)
    aesgcm = AESGCM(aes_key)
    # Bind flags + salt as Associated Data (AAD) so tampering with header flags fails decryption
    aad = struct.pack("!4sB16s", MAGIC, flags, salt)
    ciphertext = aesgcm.encrypt(nonce, compressed, aad)

    header = struct.pack(HEADER_FORMAT, MAGIC, flags, salt, nonce, len(ciphertext))
    return header, ciphertext, header_seed, payload_seed


def unpack_header(header_bytes: bytes) -> HeaderMeta:
    """Validates and parses the 37-byte header extracted from the image."""
    if len(header_bytes) != HEADER_SIZE:
        raise StegoProtocolError("Corrupted header length.")

    magic, flags, salt, nonce, ciphertext_len = struct.unpack(HEADER_FORMAT, header_bytes)
    if magic != MAGIC:
        raise StegoProtocolError("No hidden payload found (or wrong password).")
    if flags not in (FLAG_TEXT, FLAG_FILE):
        raise StegoProtocolError("Unsupported payload flag.")
    if ciphertext_len < 16 or ciphertext_len > 100_000_000:
        raise StegoProtocolError("Invalid payload length in header.")

    return HeaderMeta(flags=flags, salt=salt, nonce=nonce, ciphertext_len=ciphertext_len)


def unpack_payload(meta: HeaderMeta, ciphertext: bytes, password: str) -> tuple[bytes, bool, str]:
    """
    Decrypts and decompresses ciphertext.
    Returns (raw_data, is_file, filename).
    """
    aes_key, _, _ = derive_seeds_and_key(password, meta.salt)
    aesgcm = AESGCM(aes_key)
    aad = struct.pack("!4sB16s", MAGIC, meta.flags, meta.salt)

    try:
        compressed = aesgcm.decrypt(meta.nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise StegoProtocolError("Decryption failed: Wrong password or image pixels were tampered with.") from exc

    try:
        framed_inner = zlib.decompress(compressed)
    except zlib.error as exc:
        raise StegoProtocolError("Decompression failed: Data stream corrupted.") from exc

    if meta.flags == FLAG_FILE:
        if len(framed_inner) < 2:
            raise StegoProtocolError("Corrupted file metadata.")
        (fname_len,) = struct.unpack("!H", framed_inner[:2])
        if len(framed_inner) < 2 + fname_len:
            raise StegoProtocolError("Truncated filename in payload.")
        filename = framed_inner[2 : 2 + fname_len].decode("utf-8", errors="replace")
        raw_data = framed_inner[2 + fname_len :]
        return raw_data, True, filename

    return framed_inner, False, ""