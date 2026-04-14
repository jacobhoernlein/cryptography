# Cryptography
Implementations of various cryptographic algorithms. Right now, I have implemented the RSA and AES algorithms.

## RSA
This implementation began with me wondering if I could engineer a "custom" RSA key to use with OpenSSH. I inspected the structure of OpenSSH RSA keys, as well as the algorithm for RSA encryption and decryption, to create a script allowing me to generate these custom keys. In the "keys" folder are a public and private key I generated using the script based on the 16th and 17th Mersenne Primes. While not cryptographically secure, I was able to use the keys to remotely access a different machine on my local network with OpenSSH. I would like to expand my RSA implementation by implementing Miller-Rabin primality tests for generating larger primes.

# AES
After exploring Asymmetric encryption, I decided that I would like to understand the prevalent Symmetric encryption algorithm as well. Most of the steps of the algorithm were easy to understand, but I struggled a bit with understanding Galois-field multiplication. Because of this, I would like to expand my AES implementation by implementing the Galois-Counter Mode of operation in the future, to hopefully expand my understanding.

## Future Plans
In the future, I would like to implement the Diffie-Helman Key-Exchange and to investigate Elliptic-Curve Cryptography such as the Ed25519 curve. Also, I would like to integrate my Asymmetric and Symmetric algorithms to implement the OpenPGP standard.