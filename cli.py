import argparse
import sys
from stego.engine import calculate_capacity_bytes, decode, encode_file, encode_message
from stego.packet import StegoProtocolError


def main():
    parser = argparse.ArgumentParser(
        prog="hybrid-stego",
        description="C++17 + Python AES-256-GCM LSB Steganography Engine",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Capacity check
    cap_p = subparsers.add_parser("capacity", help="Check max hidden data capacity of an image")
    cap_p.add_argument("-i", "--image", required=True, help="Path to cover image")

    # Encode text or file
    enc_p = subparsers.add_parser("encode", help="Hide a secret message or file inside an image")
    enc_p.add_argument("-i", "--image", required=True, help="Cover image path (PNG/JPG/BMP)")
    enc_p.add_argument("-o", "--output", required=True, help="Output stego image path (.png)")
    enc_p.add_argument("-p", "--password", required=True, help="Encryption password")
    group = enc_p.add_mutually_exclusive_group(required=True)
    group.add_argument("-m", "--message", help="Secret text message to hide")
    group.add_argument("-f", "--file", help="Secret file path to hide (PDF, ZIP, TXT, etc.)")

    # Decode
    dec_p = subparsers.add_parser("decode", help="Extract hidden message or file from a stego PNG")
    dec_p.add_argument("-i", "--image", required=True, help="Stego PNG image path")
    dec_p.add_argument("-p", "--password", required=True, help="Decryption password")
    dec_p.add_argument("-d", "--out-dir", default=".", help="Directory to save extracted file")

    args = parser.parse_args()

    try:
        if args.command == "capacity":
            cap = calculate_capacity_bytes(args.image)
            print(f"Max usable capacity: {cap:,} bytes ({cap / 1024:.2f} KB)")

        elif args.command == "encode":
            if args.message:
                res = encode_message(args.image, args.output, args.message, args.password)
            else:
                res = encode_file(args.image, args.output, args.file, args.password)
            print(f"[OK] Saved stego image -> {res['output']}")
            print(f"     Embedded: {res['embedded_bytes']} bytes ({res['capacity_used_pct']}% of pixels)")

        elif args.command == "decode":
            res = decode(args.image, args.password, output_dir=args.out_dir)
            if res["type"] == "text":
                print(f"[OK] Secret Message:\n{res['message']}")
            else:
                print(f"[OK] Extracted File -> {res['saved_to']} ({res['size_bytes']} bytes)")

    except (StegoProtocolError, ValueError, FileNotFoundError) as err:
        print(f"[ERROR] {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()