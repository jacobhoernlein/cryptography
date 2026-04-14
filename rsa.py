# References:
# https://macs4200.org/chapters/11/intro-to-public-key
# https://sshref.dev/#bkdn_rsa_priv_v1_plain

import argparse
import base64
from dataclasses import dataclass
import random
import re


def sieve(n, start=2):
    """Performs the Sieve of Eratosthenes to find all primes up to n, 
    starting from a given number.
    """

    # Define beginning array
    s = [
        False if i < 2 else True
        for i in range(n + 1)
    ]

    # Perform the sieve
    for p in range(2, int(n**0.5) + 1):
        if s[p]:
            for m in range(p**2, n + 1, p):
                s[m] = False

    # Return the array of primes within the range
    return [
        i for i in range(n + 1)
        if s[i] and i >= start
    ]

def egcd(a, b):
    """Performs the Extended Euclidean Algorithm on a and b, 
    returning a tuple of (gcd, x, y) such that ax + by = gcd(a, b)
    """

    prev = (a, 1, 0)
    cur = (b, 0, 1)

    while cur[0] != 0:
        m = prev[0] // cur[0]
        g = prev[0] - cur[0] * m
        x = prev[1] - cur[1] * m
        y = prev[2] - cur[2] * m

        prev = cur
        cur = (g, x, y)

    return prev

def modinv(e, n):
    """Uses the Extended Euclidean Algorithm to compute the 
    modular inverse of e mod n.
    """

    g, x, _ = egcd(e, n)
    if g != 1:
        raise ValueError("Inputs not coprime")
    return x % n

def enc_dec(message: bytes, key: int, n: int) -> bytes:
    """Encrypts or decrypts a message using the given key and modulo."""

    m = int.from_bytes(message)
    if m >= n:
        raise ValueError("Message too long!")

    c = pow(m, key, n)

    c_alloc = (c.bit_length() + 7) // 8
    return c.to_bytes(c_alloc)
    

class ByteStream:

    def __init__(self, key: str = ""):

        # Decode if in base64. Ensure buf is bytes object.
        p = r'((?<=\s)|^)(?=(?:[A-Za-z0-9+\/\n=]{4})+(?:\s|$))[A-Za-z0-9+\/\n]{1,}={,3}'
        if match := re.search(p, key):
            kb = base64.b64decode(match.group(0))
        else:
            kb = key.encode()

        self._idx = 0
        self.buf = kb

    def get_int(self, l: int = None) -> int:
        """Get integer from current position in stream"""

        if l is None:
            l = self.get_int(4)
        n = int.from_bytes(self.buf[self._idx:self._idx+l])
        self._idx += l
        return n

    def get_str(self, l: int = None) -> str:
        "Get string from current position in stream"

        if l is None:
            l = self.get_int(4)
        s = self.buf[self._idx:self._idx+l]
        self._idx += l
        return s.decode()
    
    def add_int(self, n: int, size: int = None):
        """Add an integer to end of stream"""

        # Allow adding fixed size integers
        if size is not None:
            self.buf += n.to_bytes(size)
            return

        # Get shortest number of bytes 
        n_alloc = (n.bit_length() + 7) // 8

        # Add byte of padding if high-order bit is set
        n_bytes = n.to_bytes(n_alloc)
        if n_bytes[0] & 0x80:
            n_alloc += 1
            n_bytes = b'\x00' + n_bytes

        self.buf += n_alloc.to_bytes(4) + n_bytes

    def add_str(self, s: str, alloc=True):
        """Add a string to end of stream"""

        s_bytes = s.encode()
        s_alloc = len(s_bytes)

        if alloc:
            self.buf += s_alloc.to_bytes(4)
        self.buf += s_bytes

    def __add__(self, e: int | str) -> "ByteStream":
        
        bs = ByteStream()
        bs.buf = self.buf
        bs._idx = self._idx
        
        if isinstance(e, int):
            bs.add_int(e)
        elif isinstance(e, str):
            bs.add_str(e)    
        else:
            raise TypeError("Unsupported addition type")
            
        return bs
    
    def compile(self) -> str:
        """Compiles the bytes to base64 and return"""

        return base64.b64encode(self.buf).decode()


@dataclass
class RSAPub:
    e: int
    n: int
    comment: str

    def encrypt(self, message: str) -> bytes:
        return enc_dec(message.encode(), self.e, self.n)

    @classmethod
    def decode_openssh(cls, key: str):
        """Decodes an openssh public key."""

        bs = ByteStream(key)

        bs.get_str()       # Consume 'ssh-rsa' string
        e = bs.get_int()   # Public exponent
        n = bs.get_int()   # Modulo
        comment = key.split(" ", 2)[-1] # Get comment from end of key

        return cls(e, n, comment)

    def encode_openssh(self) -> str:
        """Encodes the key into openssh format."""

        bs = ByteStream()

        bs.add_str("ssh-rsa")
        bs.add_int(self.e)
        bs.add_int(self.n)

        return f"ssh-rsa {bs.compile()} {self.comment}"


@dataclass
class RSAPrv:
    e: int
    n: int
    d: int
    crt: int    
    p: int
    q: int
    comment: str
    chksm: int

    def decrypt(self, message: bytes) -> str:
        return enc_dec(message, self.d, self.n).decode()

    @classmethod
    def decode_openssh(cls, key: str):
        """Decodes an openssh private key."""

        bs = ByteStream(key)

        # Introduction portion
        openssh_str = bs.get_str(15) # This should always be "openssh-key-v1"
        cipher_str  = bs.get_str()   # Should be "none"
        kdf_str     = bs.get_str()   # Should be "none"
        kdf_opt_str = bs.get_str()   # Should be empty
        num_keys    = bs.get_int(4)  # We will only handle case with one key

        # Public key portion
        pub_len  = bs.get_int(4) # Size
        pub_type = bs.get_str()  # Type. Always "ssh-rsa"
        pub_exp  = bs.get_int()  # Public exponent "e"      
        pub_mod  = bs.get_int()  # Modulo "n"

        # Private key portion
        prv_len   = bs.get_int(4) # Size
        chksm_1   = bs.get_int(4) # Should match second checksum
        chksm_2   = bs.get_int(4) # Should match first checksum
        assert chksm_1 == chksm_2
        prv_type  = bs.get_str()  # Type. Always "ssh-rsa"
        prv_mod   = bs.get_int()  # Modulo "n". Should match n defined in pub key   
        pub_exp_2 = bs.get_int()  # Public exponent "e" again
        prv_exp   = bs.get_int()  # Private exponent "d"
        prv_crt   = bs.get_int()  # Chinese Remainder Theorem field
        prv_p     = bs.get_int()  # First prime factor of modulo
        prv_q     = bs.get_int()  # Second prime factor of modulo
        prv_cmnt  = bs.get_str()  # Comment

        return cls(
            pub_exp,
            pub_mod,
            prv_exp,
            prv_crt,
            prv_p,
            prv_q,
            prv_cmnt,
            chksm_1
        )

    def encode_openssh(self) -> str:
        
        bs = ByteStream()

        bs.add_str("openssh-key-v1\x00", alloc=False)
        bs.add_str("none")
        bs.add_str("none")
        bs.add_str("")
        bs.add_int(1, size=4)

        # Temp stream to build public key section
        pub_bs = ByteStream()
        pub_bs.add_str("ssh-rsa")
        pub_bs.add_int(self.e)
        pub_bs.add_int(self.n)

        # Add allocator for public key then add pub key section
        bs.add_int(len(pub_bs.buf), size=4)
        bs.buf += pub_bs.buf

        # Temp stream to build private key section
        prv_bs = ByteStream()
        prv_bs.add_str("ssh-rsa")
        prv_bs.add_int(self.n)
        prv_bs.add_int(self.e)
        prv_bs.add_int(self.d)
        prv_bs.add_int(self.crt)
        prv_bs.add_int(self.p)
        prv_bs.add_int(self.q)
        prv_bs.add_str(self.comment)

        # Add enough padding to make key length divisible by 8
        last_block_len = len(prv_bs.buf) % 8
        if last_block_len > 0:
            bytes_needed = 8 - last_block_len
            prv_bs.buf += b''.join(i.to_bytes() for i in range(1, bytes_needed+1))

        # Add allocator for private key, including size for checksums.
        bs.add_int(len(prv_bs.buf) + 8, size=4)
        bs.add_int(self.chksm, size=4)   # Need to add checksum twice
        bs.add_int(self.chksm, size=4)   # for some reason idk.
        bs.buf += prv_bs.buf

        s = bs.compile()
        k = 70
        s = "\n".join(s[i:i+k] for i in range(0, len(s), k))

        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + s + "\n-----END OPENSSH PRIVATE KEY-----\n"

    @property
    def pub(self) -> RSAPub:
        return RSAPub(self.e, self.n, self.comment)


def generate_keypair(
    p=None,
    q=None,
    e=65537,
    p_min=1_000_000, 
    p_max=10_000_000, 
    seed=42,
    comment="PyRSA"
) -> tuple[RSAPub, RSAPrv]:
    """Generates an RSA keypair with given parameters."""
    
    if p is None or q is None:
        primes = sieve(p_max, p_min)
        random.seed(seed)
    if p is None:
        p = random.choice(primes)
    if q is None:
        q = random.choice(primes)

    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    crt = modinv(q, p)

    pub = RSAPub(e, n, comment)
    prv = RSAPrv(e, n, d, crt, p, q, comment, 0)

    return pub, prv


if __name__ == "__main__":    
    
    # Set up command line interface
    parser = argparse.ArgumentParser(description="RSA Key Generation and Encryption/Decryption Demo")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Generate command
    gen_parser = subparsers.add_parser("generate", help="Generate an RSA keypair")
    gen_parser.add_argument("--p", type=int, default=None, help="First prime (optional)")
    gen_parser.add_argument("--q", type=int, default=None, help="Second prime (optional)")
    gen_parser.add_argument("--comment", "-c", type=str, default="PyRSA", help="Comment for the key (optional)")

    # Encrypt command
    enc_parser = subparsers.add_parser("encrypt", help="Encrypt a message using a public key")
    enc_parser.add_argument("message", type=str, help="Message to encrypt")

    # Decrypt command
    dec_parser = subparsers.add_parser("decrypt", help="Decrypt a message using a private key")
    dec_parser.add_argument("ciphertext", type=str, help="Ciphertext to decrypt (base64 encoded)")

    # Miscellaneous arguments
    parser.add_argument("--keyfile", "-k", type=str, default="keys/id_rsa", help="Path to key file (default: keys/id_rsa)")

    # Parse arguments and execute command
    args = parser.parse_args()

    match args.command:
        
        case "generate":
            pub, prv = generate_keypair(p=args.p, q=args.q, comment=args.comment)
            with open(args.keyfile + ".pub", "w") as fp:
                fp.write(pub.encode_openssh())
            with open(args.keyfile, "w") as fp:
                fp.write(prv.encode_openssh())
        
        case "encrypt":
            with open(args.keyfile + ".pub") as fp:
                pub_key = fp.read()
            pub = RSAPub.decode_openssh(pub_key)
            ciphertext = pub.encrypt(args.message)
            print(base64.b64encode(ciphertext).decode())
        
        case "decrypt":
            with open(args.keyfile) as fp:
                prv_key = fp.read()
            prv = RSAPrv.decode_openssh(prv_key)
            ciphertext = base64.b64decode(args.ciphertext)
            decrypted = prv.decrypt(ciphertext)
            print(decrypted)