import os
import numpy as np
from PIL import Image
import stego_cpp
from stego.packet import (
    HEADER_SIZE,
    StegoProtocolError,
    derive_seeds_and_key,
    get_header_seed_only,
    pack_payload,
    unpack_header,
    unpack_payload,
)


def _load_image_as_rgb_array(image_path: str) -> np.ndarray:
    """Loads an image and guarantees a contiguous 3-channel RGB uint8 NumPy array."""
    with Image.open(image_path) as img:
        rgb_img = img.convert("RGB")
        return np.ascontiguousarray(np.array(rgb_img, dtype=np.uint8))


def calculate_capacity_bytes(image_path: str) -> int:
    """Returns max usable payload bytes (excluding the 37-byte header and 16-byte GCM tag)."""
    with Image.open(image_path) as img:
        w, h = img.size
        total_channels = w * h * 3
        usable_bits = total_channels - (HEADER_SIZE * 8) - (16 * 8)
        return max(0, usable_bits // 8)


def encode_message(cover_path: str, output_path: str, secret_text: str, password: str) -> dict:
    if not output_path.lower().endswith(".png"):
        raise ValueError("Output file MUST be a .png (lossless) to preserve hidden LSB bits.")

    img_arr = _load_image_as_rgb_array(cover_path)
    header, ciphertext, header_seed, payload_seed = pack_payload(
        secret_text.encode("utf-8"), password, is_file=False
    )

    total_bits_needed = (len(header) + len(ciphertext)) * 8
    if total_bits_needed > img_arr.size:
        raise ValueError(
            f"Cover image too small! Needs {total_bits_needed // 8} bytes capacity, "
            f"but image only holds {img_arr.size // 8} bytes."
        )

    # Stage 1: Inject 37-byte header via C++17 zero-copy engine
    stego_cpp.embed_bytes(img_arr, header, seed=header_seed)

    # Stage 2: Inject encrypted payload skipping header pixel locations
    stego_cpp.embed_bytes(
        img_arr,
        ciphertext,
        seed=payload_seed,
        skip_bits=HEADER_SIZE * 8,
        skip_seed=header_seed,
    )

    Image.fromarray(img_arr, mode="RGB").save(output_path, format="PNG", optimize=False)

    return {
        "output": output_path,
        "embedded_bytes": len(header) + len(ciphertext),
        "capacity_used_pct": round((total_bits_needed / img_arr.size) * 100, 4),
    }


def encode_file(cover_path: str, output_path: str, secret_file_path: str, password: str) -> dict:
    if not output_path.lower().endswith(".png"):
        raise ValueError("Output file MUST be a .png (lossless) to preserve hidden LSB bits.")
    if not os.path.isfile(secret_file_path):
        raise FileNotFoundError(f"Secret file not found: {secret_file_path}")

    with open(secret_file_path, "rb") as f:
        raw_bytes = f.read()

    img_arr = _load_image_as_rgb_array(cover_path)
    header, ciphertext, header_seed, payload_seed = pack_payload(
        raw_bytes, password, is_file=True, filename=secret_file_path
    )

    total_bits_needed = (len(header) + len(ciphertext)) * 8
    if total_bits_needed > img_arr.size:
        raise ValueError(
            f"Cover image too small! Needs {total_bits_needed // 8} bytes capacity, "
            f"but image only holds {img_arr.size // 8} bytes."
        )

    stego_cpp.embed_bytes(img_arr, header, seed=header_seed)
    stego_cpp.embed_bytes(
        img_arr,
        ciphertext,
        seed=payload_seed,
        skip_bits=HEADER_SIZE * 8,
        skip_seed=header_seed,
    )

    Image.fromarray(img_arr, mode="RGB").save(output_path, format="PNG", optimize=False)

    return {
        "output": output_path,
        "embedded_bytes": len(header) + len(ciphertext),
        "capacity_used_pct": round((total_bits_needed / img_arr.size) * 100, 4),
    }


def decode(stego_path: str, password: str, output_dir: str = ".") -> dict:
    img_arr = _load_image_as_rgb_array(stego_path)
    header_seed = get_header_seed_only(password)

    # Stage 1: Extract 37-byte header
    raw_header = stego_cpp.extract_bytes(img_arr, HEADER_SIZE, seed=header_seed)
    meta = unpack_header(raw_header)

    # Stage 2: Re-derive payload_seed using extracted salt and pull ciphertext
    _, _, payload_seed = derive_seeds_and_key(password, meta.salt)
    ciphertext = stego_cpp.extract_bytes(
        img_arr,
        meta.ciphertext_len,
        seed=payload_seed,
        skip_bits=HEADER_SIZE * 8,
        skip_seed=header_seed,
    )

    raw_data, is_file, filename = unpack_payload(meta, ciphertext, password)

    if is_file:
        os.makedirs(output_dir, exist_ok=True)
        out_file = os.path.join(output_dir, filename)
        with open(out_file, "wb") as f:
            f.write(raw_data)
        return {"type": "file", "saved_to": out_file, "size_bytes": len(raw_data)}

    return {"type": "text", "message": raw_data.decode("utf-8")}