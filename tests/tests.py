import numpy as np
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import stego_cpp

# Simulate a 100x100 RGB image (30,000 byte channels)
img = np.random.randint(0, 256, size=(100, 100, 3), dtype=np.uint8)
header = b"STG1_HEADER_37_BYTES_TEST_BLOCK_12345"  # 37 bytes
secret = b"Top secret message from C++17 + Python hybrid engine!"

# Stage 1: Embed 37-byte header using header_seed = 999
stego_cpp.embed_bytes(img, header, seed=999)

# Stage 2: Embed secret payload skipping header's 296 bits, using payload_seed = 77777
stego_cpp.embed_bytes(img, secret, seed=77777, skip_bits=len(header)*8, skip_seed=999)

# Extract both back
rec_header = stego_cpp.extract_bytes(img, len(header), seed=999)
rec_secret = stego_cpp.extract_bytes(img, len(secret), seed=77777, skip_bits=len(header)*8, skip_seed=999)

assert rec_header == header, "Header mismatch!"
assert rec_secret == secret, "Payload mismatch!"
print("SUCCESS! Recovered:", rec_secret.decode())