# Cryptographic Communication Channel

This project implements a client-server protocol for the Foundations of Cybersecurity course. Its main focus is the cryptographic channel: an authenticated ephemeral key exchange establishes a session key, and AES-GCM protects application messages against disclosure and tampering.

The timestamping service provides a concrete use case for this channel. The client sends a document’s SHA-256 hash, and the Time Stamping Authority (TSA) returns a timestamp token signed with a dedicated RSA key. The token can then be verified offline.

## Cryptographic goals

The implementation demonstrates:

- **Server authentication:** the server signs the handshake transcript with its RSA connection key. The client verifies the signature using the server’s public key.
- **Ephemeral key agreement:** client and server exchange ephemeral ECDH public keys on the P-256 curve. Each side derives the same shared secret.
- **Session-key derivation:** the shared secret and both handshake nonces are combined and hashed with SHA-256 to derive the AES-256 session key.
- **Confidentiality and integrity:** application messages are encrypted and authenticated with AES-GCM.
- **Replay and reordering detection:** each direction has its own sequence counter. The expected counter value is included in the nonce and authenticated data, and the receiver rejects unexpected values.
- **Forward secrecy:** fresh ephemeral ECDH keys are used for each connection; the RSA connection key authenticates the handshake and does not encrypt the session key.
- **Digital signatures:** a separate RSA key pair signs timestamp tokens, which can be verified without reconnecting to the server.

## Protocol outline

1. The client sends a `CLIENT_HELLO` containing a random nonce and its ephemeral ECDH public key.
2. The server responds with a `SERVER_HELLO` containing its nonce and ephemeral public key, together with an RSA signature over the handshake transcript.
3. The client verifies the signature using the server’s connection public key. Both sides derive the shared secret and session key.
4. Client authentication and subsequent application messages are exchanged inside the AES-GCM protected channel.
5. For a timestamp request, the TSA signs the document hash and UTC time with its separate timestamp key. The client can verify this signature offline.

Messages use length-prefixed JSON. Binary values such as nonces, public keys, signatures, and ciphertext are encoded in Base64. Canonical JSON serialization ensures both sides sign or authenticate the same byte representation.

## Project structure

- `common.py` contains message framing, JSON and Base64 encoding, session-key derivation, and the AES-GCM secure channel.
- `tss_client.py` implements the client handshake, server-signature verification, client authentication, protected requests, document hashing, and offline timestamp verification.
- `tss_server.py` implements the server handshake, account and quota handling, protected message processing, timestamp signing, and RSA key generation.
- `demo.py` runs the protocol demonstration.

## Requirements and running the demo

Python 3 and the `cryptography` package are required. Install the dependency with:

```bash
python -m pip install cryptography
```

From the `Scripts` directory, run:

```bash
python demo.py
```

The demo starts a local server, authenticates the client, displays the quota balance, obtains and verifies a signed timestamp, then demonstrates a rejected request after the one-timestamp quota is exhausted.

The demonstration account is `stefano`, with password `foc-demo-password`.