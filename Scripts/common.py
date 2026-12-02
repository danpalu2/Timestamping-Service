# Common functions used by the client and server:
# - Data encoding;
# - Sending and receiving messages;
# - Session key derivation;
# - Authenticated encryption of the communication.

# Converts binary data into strings that can be transmitted through JSON.
import base64
import hashlib
import json
import socket
# Converts integers into byte sequences.
# Used to prepend the message length to its contents.
import struct

# Creates classes that mainly contain data without
# requiring a manually written constructor.
from dataclasses import dataclass

# Imports AES-GCM (provides confidentiality, integrity, and authenticity).
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Maximum accepted message size.
# Helps prevent denial-of-service attacks using oversized messages.
MAX_MESSAGE = 1024 * 1024


# Converts binary data to a Base64 string.
def b64e(data):
    return base64.b64encode(data).decode("ascii")


# Converts a Base64 string back to its original bytes.
def b64d(text):
    return base64.b64decode(text)


# Produces a deterministic JSON representation.
# For digital signatures, the same message must always produce the same bytes.
def canonical_json(message):
    return json.dumps(message, sort_keys=True, separators=(",", ":")).encode()


# Receives exactly length bytes from the socket.
def recv_exact(sock, length):
    # Starts with an empty buffer.
    data = b""

    # Continues receiving until all requested bytes have arrived.
    while len(data) < length:
        block = sock.recv(length - len(data))
        if not block:
            raise ConnectionError("connection closed")
        data += block  # Adds the received block to the buffer.
    return data


# Sends a JSON message over the socket.
def send_json(sock, message):
    # Converts the JSON message to bytes using deterministic encoding.
    data = canonical_json(message)
    # Checks that the message does not exceed the maximum allowed size.
    if len(data) > MAX_MESSAGE:
        raise ValueError("message too large")

    # Sends the message length (4 bytes) followed by the JSON contents.
    sock.sendall(
        struct.pack("!I", len(data)) + data
    )


# Receives a JSON message.
def recv_json(sock):
    # Reads the first 4 bytes, which contain the message length.
    length = struct.unpack("!I", recv_exact(sock, 4))[0]

    # Rejects messages larger than the maximum accepted size.
    if length > MAX_MESSAGE:
        raise ValueError("message too large")

    # Receives the exact number of bytes, decodes them as text,
    # and parses the JSON object.
    return json.loads(recv_exact(sock, length).decode())


# Derives the symmetric session key from the ECDH secret.
def derive_session_key(shared_secret, client_nonce, server_nonce):
    # Combines the ECDH shared secret, client nonce, and server nonce.
    # The nonces make the key different for each handshake.
    material = shared_secret + client_nonce + server_nonce

    # Computes SHA-256 over the combined material.
    # The result is a 32-byte AES-256 key.
    return hashlib.sha256(material).digest()


# Implements a secure channel (TLS-like) over TCP.
# Uses AES-GCM to encrypt and authenticate all messages after the handshake.
@dataclass
class SecureChannel:
    sock: socket.socket
    # AES-256 key derived during the ECDH handshake.
    key: bytes
    # Identifier for the sending direction.
    send_direction: bytes
    # Identifier for the receiving direction.
    receive_direction: bytes
    # Sequence number of sent messages.
    send_sequence: int = 0
    # Sequence number of received messages.
    receive_sequence: int = 0

    # Generates the nonce used by AES-GCM.
    def nonce(self, direction, sequence):
        # The 12-byte AES-GCM nonce consists of:
        # 4 bytes: direction identifier
        # 8 bytes: counter
        return direction + sequence.to_bytes(8, "big")

    # Generates the associated authenticated data (AAD).
    def aad(self, direction, sequence):
        return direction + sequence.to_bytes(8, "big")

    # Encrypts and sends a message.
    def send(self, message):
        # Saves the current sequence number.
        sequence = self.send_sequence

        # Generates AES-GCM ciphertext.
        # Inputs: key, unique nonce, JSON message, and AAD.
        # Output: ciphertext and authentication tag.
        ciphertext = AESGCM(self.key).encrypt(
            self.nonce(self.send_direction, sequence),
            canonical_json(message),
            self.aad(self.send_direction, sequence),
        )

        # Sends the encrypted message.
        # The sequence number is sent in plaintext.
        send_json(self.sock, {
            "type": "PROTECTED",
            "seq": sequence,
            "ciphertext": b64e(ciphertext),
        })
        # Increments the counter.
        self.send_sequence += 1

    # Receives and decrypts a message.
    def receive(self):
        envelope = recv_json(self.sock)
        # Checks that this is an encrypted message.
        if envelope["type"] != "PROTECTED":
            raise ValueError("expected protected message")

        # Extracts the sequence number.
        sequence = envelope["seq"]

        # Accepts only the expected sequence number.
        # A different number could indicate a replay attack.
        if sequence != self.receive_sequence:
            raise ValueError("possible replay")

        # Decrypts the message.
        # AES-GCM automatically verifies:
        # - that the key is correct;
        # - the integrity of the ciphertext;
        # - authenticity through the tag.
        plaintext = AESGCM(self.key).decrypt(
            self.nonce(self.receive_direction, sequence),
            b64d(envelope["ciphertext"]),
            self.aad(self.receive_direction, sequence),
        )
        # Updates the counter.
        self.receive_sequence += 1
        return json.loads(plaintext.decode())