# References:
# https://engineering.purdue.edu/kak/compsec/NewLectures/Lecture8.pdf
# https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf

import argparse
import base64
from typing import Generator


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def mul(a: int, b: int) -> int:
    # Base cases for multiplication
    if a == 0 or b == 0:
        return 0
    if a == 1:
        return b
    if b == 1:
        return a

    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        high_bit = a & 0x80
        a <<= 1
        if high_bit:
            a ^= 0x1b  # x^8 + x^4 + x^3 + x + 1
        b >>= 1
    return p % 256
  
s_box = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]
def sub_bytes(word: bytes) -> bytes:   
    return bytes(s_box[b] for b in word)

inv_s_box = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92, 
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84, 
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
]
def inv_sub_bytes(word: bytes) -> bytes:
    return bytes(inv_s_box[b] for b in word)

def shift_rows(state: bytes) -> bytes:
    return bytes([
        state[0], state[5], state[10], state[15],
        state[4], state[9], state[14], state[3],
        state[8], state[13], state[2], state[7],
        state[12], state[1], state[6], state[11]
    ])

def inv_shift_rows(state: bytes) -> bytes:
    return bytes([
        state[0], state[13], state[10], state[7],
        state[4], state[1], state[14], state[11],
        state[8], state[5], state[2], state[15],
        state[12], state[9], state[6], state[3]
    ])

def mix_cols(state: bytes) -> bytes:
    return bytes().join(
        bytes([
            mul(0x02, col[0]) ^ mul(0x03, col[1]) ^ mul(0x01, col[2]) ^ mul(0x01, col[3]),
            mul(0x01, col[0]) ^ mul(0x02, col[1]) ^ mul(0x03, col[2]) ^ mul(0x01, col[3]),
            mul(0x01, col[0]) ^ mul(0x01, col[1]) ^ mul(0x02, col[2]) ^ mul(0x03, col[3]),
            mul(0x03, col[0]) ^ mul(0x01, col[1]) ^ mul(0x01, col[2]) ^ mul(0x02, col[3])
        ]) 
        for col in [state[i:i+4] for i in range(0, 16, 4)]
    )
    
def inv_mix_cols(state: bytes) -> bytes:
    return bytes().join(
        bytes([
            mul(0x0e, col[0]) ^ mul(0x0b, col[1]) ^ mul(0x0d, col[2]) ^ mul(0x09, col[3]),
            mul(0x09, col[0]) ^ mul(0x0e, col[1]) ^ mul(0x0b, col[2]) ^ mul(0x0d, col[3]),
            mul(0x0d, col[0]) ^ mul(0x09, col[1]) ^ mul(0x0e, col[2]) ^ mul(0x0b, col[3]),
            mul(0x0b, col[0]) ^ mul(0x0d, col[1]) ^ mul(0x09, col[2]) ^ mul(0x0e, col[3])
        ]) 
        for col in [state[i:i+4] for i in range(0, 16, 4)]
    )

def split_blocks(data: bytes, block_size: int = 16) -> Generator[bytes, None, None]:
    """Split data into blocks of the specified size, padding the last block if necessary."""
    
    for i in range(0, len(data), block_size):
        
        # If the last block is shorter than block_size, pad it with PKCS#7 padding
        padding = block_size - (len(data) - i)
        if padding > 0:
            yield data[i:].ljust(block_size, padding.to_bytes(1))
        
        # Otherwise, yield the block as is
        else:
            yield data[i:i+block_size]

def key_expand(key: bytes) -> list[bytes]:
    """Generate the round keys for AES from the given key."""
    
    rcons = [
        bytes([rc, 0x00, 0x00, 0x00])
        for rc in [
            0x01, 0x02, 0x04, 0x08, 0x10,
            0x20, 0x40, 0x80, 0x1B, 0x36
        ]
    ]

    # Split initial key into words
    schedule = [key[i:i+4] for i in range(0, len(key), 4)]
    
    nk = len(schedule)
    if nk not in (4, 6, 8) or len(schedule[-1]) != 4:
        raise ValueError("Key must be 128, 192, or 256 bits")

    for i in range(nk, 4 * nk + 28):
        temp = schedule[-1]
        
        if i % nk == 0:
            temp = xor_bytes(sub_bytes(temp[1:] + temp[:1]), rcons[i//nk-1])
        elif nk > 6 and i % nk == 4:
            temp = sub_bytes(temp)
        
        schedule.append(xor_bytes(schedule[-nk], temp))

    return [bytes().join(schedule[s:s+4]) for s in range(0, len(schedule), 4)]

def enc_blk(block: bytes, round_keys: list[bytes]) -> bytes:
    """Encrypt a 16-byte plaintext using the provided round keys."""
    
    if len(block) != 16:
        raise ValueError("Plaintext block must be 16 bytes long")

    state = xor_bytes(block, round_keys[0])

    for rk in round_keys[1:-1]:
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_cols(state)
        state = xor_bytes(state, rk)

    state = sub_bytes(state)
    state = shift_rows(state)
    state = xor_bytes(state, round_keys[-1])

    return state

def dec_blk(block: bytes, round_keys: list[bytes]) -> bytes:
    """Decrypt a 16-byte ciphertext using AES and the provided round keys."""
    
    if len(block) != 16:
        raise ValueError("Ciphertext block must be 16 bytes long")

    state = xor_bytes(block, round_keys[-1])
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)

    for rk in round_keys[-2:0:-1]:
        state = xor_bytes(state, rk)
        state = inv_mix_cols(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)

    state = xor_bytes(state, round_keys[0])

    return state

def ecb_enc(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt plaintext using AES in ECB mode."""
    
    round_keys = key_expand(key)
    ciphertext = bytes()

    for block in split_blocks(plaintext):
        ciphertext += enc_blk(block, round_keys)

    return ciphertext 

def ecb_dec(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt ciphertext using AES in ECB mode."""
    
    round_keys = key_expand(key)
    plaintext = bytes()

    for block in split_blocks(ciphertext):
        plaintext += dec_blk(block, round_keys)
    
    # Remove PKCS#7 padding if present
    if plaintext[-1] < 16:
        plaintext = plaintext.rstrip(plaintext[-1].to_bytes(1))

    return plaintext

def cbc_enc(plaintext: bytes, key: bytes, iv: bytes = None) -> bytes:
    """Encrypt plaintext using AES in CBC mode."""
    
    round_keys = key_expand(key)
    prev_block = iv if iv is not None else b'\x00' * 16
    ciphertext = bytes()

    for block in split_blocks(plaintext):
        block = xor_bytes(block, prev_block)
        encrypted_block = enc_blk(block, round_keys)
        ciphertext += encrypted_block
        prev_block = encrypted_block

    return ciphertext

def cbc_dec(ciphertext: bytes, key: bytes, iv: bytes = None) -> bytes:
    """Decrypt ciphertext using AES in CBC mode."""
    
    round_keys = key_expand(key)
    prev_block = iv if iv is not None else b'\x00' * 16
    plaintext = bytes()

    for block in split_blocks(ciphertext):
        decrypted_block = dec_blk(block, round_keys)
        plaintext += xor_bytes(decrypted_block, prev_block)
        prev_block = block

    # Remove PKCS#7 padding if present
    if plaintext[-1] < 16:
        plaintext = plaintext.rstrip(plaintext[-1].to_bytes(1))

    return plaintext

if __name__ == "__main__":

    # Set up command line interface
    parser = argparse.ArgumentParser(description="AES Encryption/Decryption Demo")

    # The key used in encryption/decryption.
    parser.add_argument("key", type=str, help="The key used in encryption/decryption (base64 encoded)")

    # Add subparsers for encryption/decryption.
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Encrypt command
    enc_parser = subparsers.add_parser("encrypt", help="Encrypt a message using a given key")
    enc_parser.add_argument("message", type=str, help="Message to encrypt")

    # Decrypt command
    dec_parser = subparsers.add_parser("decrypt", help="Decrypt a message using a private key")
    dec_parser.add_argument("ciphertext", type=str, help="Ciphertext to decrypt (base64 encoded)")

    parser.add_argument("--iv", "-i", type=str, default=None, help="Use to use CBC mode rather than ECB (base64 encoded string)")

    # Parse arguments and clean up base64 encoded args.
    args = parser.parse_args()
    key = base64.b64decode(args.key)
    if args.iv:
        iv = base64.b64decode(args.iv)
    else:
        iv = None

    match args.command:
        
        case "encrypt":
            plaintext = args.message.encode()
            if iv:
                ciphertext = cbc_enc(plaintext, key, iv)
            else:
                ciphertext = ecb_enc(plaintext, key)
            print(base64.b64encode(ciphertext).decode())
        
        case "decrypt":
            ciphertext = base64.b64decode(args.ciphertext)
            if iv:
                plaintext = cbc_dec(ciphertext, key, iv)
            else:
                plaintext = ecb_dec(ciphertext, key)
            print(plaintext.decode())