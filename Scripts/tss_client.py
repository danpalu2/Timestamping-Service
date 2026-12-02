# Timestamping Service client
# Establishes a secure channel, authenticates, and requests timestamps for documents.

# Used to calculate SHA-256 document fingerprints.
import hashlib
# Used to generate secure random data, such as the nonce used during the ECDH handshake.
import os
import socket

# ec is used for ECDH (Elliptic Curve Diffie-Hellman).
# padding is used for RSA signatures.
# hashes contains hash algorithms such as SHA-256.
from cryptography.exceptions import InvalidSignature

# serialization loads and converts public/private keys in different formats.
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding

# Import functions defined in the common module:
# SecureChannel manages encrypted communication after the handshake.
# b64d decodes Base64 data.
# b64e encodes data in Base64.
# canonical_json creates a deterministic JSON representation for signatures.
# derive_session_key derives a symmetric key from the ECDH secret.
# recv_json receives JSON messages from the socket.
# send_json sends JSON messages over the socket.
from common import (
    SecureChannel, b64d, b64e, canonical_json,
    derive_session_key, recv_json, send_json,
)


# Represents the timestamping service client.
class TimestampClient:

    # Class constructor.
    def __init__(self, host, port, pubKc):
        # Opens a TCP connection to the server at the specified address and port.
        self.sock = socket.create_connection((host, port))
        # Loads the server's RSA public key from a PEM file for server authentication.
        self.pubKc = serialization.load_pem_public_key(pubKc.read_bytes())
        # Performs the cryptographic handshake to create a secure channel.
        self.channel = self.handshake()


    # Uses ECDH to create a shared secret and RSA to authenticate the server.
    def handshake(self):
        private_key = ec.generate_private_key(ec.SECP256R1())  # Generates an ephemeral ECDH private key.
        # Generates a random 16-byte nonce to prevent replay attacks.
        client_nonce = os.urandom(16)
        # Extracts the client's ephemeral public key.
        client_public = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

        # First handshake message.
        client_hello = {
            "type": "CLIENT_HELLO",
            "client_nonce": b64e(client_nonce),
            "client_ephemeral_key": b64e(client_public),
        }

        send_json(self.sock, client_hello)  # Sends CLIENT_HELLO to the server.
        server_hello = recv_json(self.sock)  # Receives the server's response.
        # Checks that the server sent the expected message.
        if server_hello["type"] != "SERVER_HELLO":
            raise ValueError("Expected SERVER_HELLO")

        # Extracts the server's digital signature.
        signature = b64d(server_hello.pop("signature"))
        # Reconstructs the handshake transcript signed by the server.
        transcript = canonical_json(client_hello) + canonical_json(server_hello)

        # Verifies the server's RSA signature.
        self.pubKc.verify(
            signature,
            transcript,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        # Reconstructs the server's ephemeral ECDH public key
        # (used only for the handshake).
        server_public = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),
            b64d(server_hello["server_ephemeral_key"])
        )

        # Computes the shared ECDH secret.
        shared_secret = private_key.exchange(ec.ECDH(), server_public)

        # Derives a symmetric session key from the ECDH secret.
        session_key = derive_session_key(
            shared_secret,
            # The nonces prevent the same key from being reused.
            client_nonce,
            b64d(server_hello["server_nonce"])
        )

        # Returns a secure encrypted channel.
        # C2S! identifies the Client -> Server direction.
        # S2C! identifies the Server -> Client direction.
        return SecureChannel(self.sock, session_key, b"C2S!", b"S2C!")


    # Authenticates the client with the TSA.
    def authenticate(self, username, password):
        # Sends the username and password through the encrypted channel.
        self.channel.send({
            "type": "AUTH_REQUEST",
            "username": username,
            "password": password,
        })
        # Returns True if authentication succeeds.
        return self.channel.receive()["ok"]

    # Requests information about the available quota.
    def balance(self):
        self.channel.send({"type": "BALANCE_REQUEST"})
        return self.channel.receive()  # Receives the number of available timestamps.


    # Requests a timestamp for a document.
    def timestamp(self, digest):
        # Sends the document hash to the TSA.
        self.channel.send({
            "type": "TIMESTAMP_REQUEST",
            "hash": digest
        })
        return self.channel.receive()  # Receives the signed timestamp token.


    # Closes the connection to the server.
    def close(self):
        self.channel.send({"type": "CLOSE"})
        self.channel.receive()  # Receives the server's acknowledgment.
        self.sock.close()

# End of the TimestampClient class.

# Calculates the SHA-256 hash of a document.
def sha256_file(path):
    digest = hashlib.sha256()  # Creates a new SHA-256 object.
    with path.open("rb") as file:
        digest.update(file.read())
    # Returns the hash as a hexadecimal string.
    return digest.hexdigest()

# Verifies whether a timestamp token is valid.
def verify_timestamp(token, document, timestamp_public_key):
    # Recalculates the document hash. If it differs from the hash in the token,
    # the document has been modified.
    if sha256_file(document) != token["hash"]:
        return False

    # Reconstructs the data signed by the TSA.
    signed_data = {
        "hash": token["hash"],
        "time": token["time"],
    }

    # Loads the TSA's RSA public key.
    public_key = serialization.load_pem_public_key(
        timestamp_public_key.read_bytes()
    )
    # Verifies the TSA's digital signature.
    # If valid, this means the token was created by the TSA.
    try:
        public_key.verify(
            b64d(token["signature"]),
            canonical_json(signed_data),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False