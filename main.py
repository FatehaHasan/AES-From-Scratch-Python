"""Usage: python main.py encrypt|decrypt <hex-key> <16-byte-hex-block>"""
import sys

from aes import AES


def hex_bytes(value: str) -> bytes:
    try:
        if len(value) % 2:
            raise ValueError
        return bytes.fromhex(value)
    except ValueError as error:
        raise ValueError("Input must be an even number of hexadecimal characters.") from error


def main() -> None:
    if len(sys.argv) != 4 or sys.argv[1].lower() not in ("encrypt", "decrypt"):
        print("Usage: python main.py encrypt|decrypt <32/48/64-hex-key> <32-hex-block>")
        return
    aes = AES(hex_bytes(sys.argv[2]))
    block = hex_bytes(sys.argv[3])
    result = aes.encrypt_block(block) if sys.argv[1].lower() == "encrypt" else aes.decrypt_block(block)
    print(result.hex().upper())


if __name__ == "__main__":
    main()
