# Timestamping Service server.
# Manages user accounts, authenticates clients, establishes a secure channel,
# and generates digitally signed timestamps.

# Used to calculate SHA-256 password hashes.
import hashlib
# Used to generate secure random data, such as password salts.
import os
import socket
import threading
from datetime import datetime, timezone

# serialization loads and saves cryptographic keys
# in standard formats such as PEM.
from cryptography.hazmat.primitives import hashes, serialization

# rsa generates RSA key pairs.
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

# Imports functions defined in the common module:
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


# Represents a simple in-memory user database.
class AccountStore:

    # Class constructor.
    def __init__(self, username, password, volume):
        # Stores the authorized username.
        self.username = username
        # Generates a random 16-byte salt. The salt is concatenated with
        # the password before hashing. This gives different hashes to users
        # who have the same password.
        self.salt = os.urandom(16)
        # Calculates and stores the password hash.
        self.password_hash = self.hash_password(password)
        # Maximum number of timestamps purchased by the user.
        self.volume = volume
        # Counter for timestamps already used.
        self.used = 0
        # Ensures that only one thread at a time can modify
        # the number of timestamps used.
        self.lock = threading.Lock()

    # Calculates the password hash.
    def hash_password(self, password):
        # Concatenates salt || password and hashes the result.
        return hashlib.sha256(self.salt + password.encode()).digest()

    # Authenticates the client.
    def authenticate(self, username, password):
        return (
            username == self.username
            and self.hash_password(password) == self.password_hash
        )

    # Returns the number of timestamps used and still available.
    def balance(self):
        # Reads both values under the same lock so the returned balance
        # represents one consistent snapshot.
        with self.lock:
            return self.used, self.volume - self.used

    # Consumes one timestamp from the user's quota.
    def consume_one(self):
        # Acquires the lock automatically.
        with self.lock:
            # Checks whether the user has exhausted the purchased quota.
            if self.used >= self.volume:
                return False
            # Otherwise, increments the number of timestamps used.
            self.used += 1
            # Confirms that the timestamp quota was assigned successfully.
            return True

# End of the AccountStore class.


# Represents the Time Stamping Authority (TSA) server.
class TimestampServer:
    # Constructor.
    # key_directory: directory containing the TSA keys.
    # account: AccountStore object that manages authentication and quota.
    def __init__(self, key_directory, account):
        # Stores the AccountStore reference.
        self.account = account

        # Loads the connection private key (privKc). It is NOT used to encrypt
        # messages. It signs SERVER_HELLO so the client can verify the
        # server's identity.
        self.privKc = serialization.load_pem_private_key(
            (key_directory / "connection_private.pem").read_bytes(),
            password=None
        )

        # Loads the TSA's second private key (privKts).
        # It is used to digitally sign timestamp tokens.
        self.privKts = serialization.load_pem_private_key(
            (key_directory / "timestamp_private.pem").read_bytes(),
            password=None
        )

    # Performs the authenticated handshake.
    def handshake(self, sock):
        # Receives the CLIENT_HELLO message sent by the client.
        client_hello = recv_json(sock)
        if client_hello["type"] != "CLIENT_HELLO":
            raise ValueError("Expected CLIENT_HELLO")

        # Extracts the client's nonce.
        client_nonce = b64d(client_hello["client_nonce"])

        # Reconstructs the client's ephemeral public key.
        client_public = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(),
            b64d(client_hello["client_ephemeral_key"])
        )

        # Generates the server's ephemeral key pair.
        private_key = ec.generate_private_key(ec.SECP256R1())
        # Generates a random 16-byte nonce.
        server_nonce = os.urandom(16)
        # Extracts the ephemeral public key.
        server_public = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

        # Creates the second handshake message.
        server_hello = {
            "type": "SERVER_HELLO",
            "server_nonce": b64e(server_nonce),
            "server_ephemeral_key": b64e(server_public),
        }

        # Builds the handshake transcript:
        # CLIENT_HELLO || SERVER_HELLO
        transcript = canonical_json(client_hello) + canonical_json(server_hello)

        # By signing the transcript, the server authenticates all ECDH
        # exchange parameters and prevents man-in-the-middle attacks.
        signature = self.privKc.sign(
            transcript,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        # Adds the signature to SERVER_HELLO.
        server_hello["signature"] = b64e(signature)
        # Sends SERVER_HELLO to the client.
        send_json(sock, server_hello)

        # Computes the shared ECDH secret using the server's ephemeral
        # private key and the client's ephemeral public key.
        shared_secret = private_key.exchange(ec.ECDH(), client_public)

        # Derives the session key from the shared ECDH secret,
        # the client nonce, and the server nonce.
        session_key = derive_session_key(
            shared_secret,
            client_nonce,
            server_nonce
        )

        # Creates and returns a SecureChannel object.
        # All subsequent messages will be encrypted using the session key.
        return SecureChannel(sock, session_key, b"S2C!", b"C2S!")

    # Generates a digitally signed timestamp token.
    def create_timestamp(self, digest):
        # Attempts to consume one available timestamp.
        if not self.account.consume_one():
            # Gets the number of timestamps already used.
            # At this point, remaining is always 0.
            consumed, remaining = self.account.balance()
            return {
                "type": "ERROR",
                "code": "QUOTA_EXHAUSTED",
                "consumed": consumed,
                "remaining": remaining,
            }

        # The account has an available timestamp quota.
        signed_data = {
            # Stores the document hash received from the client.
            "hash": digest,
            # Gets the current date and time in UTC.
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

        # Digitally signs the document hash and timestamp with privKts.
        signature = self.privKts.sign(
            canonical_json(signed_data),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return {
            "type": "TIMESTAMP_RESPONSE",
            "hash": signed_data["hash"],
            "time": signed_data["time"],
            "signature": b64e(signature),
        }

    # Handles a single client connection.
    # Each client runs in a dedicated thread.
    def handle_client(self, sock):
        # Ensures that the socket is closed automatically
        # when this function ends.
        with sock:
            try:
                # Performs the authenticated handshake.
                channel = self.handshake(sock)

                # Receives the AUTH_REQUEST message containing the username
                # and password.
                auth = channel.receive()
                # Checks the credentials.
                ok = self.account.authenticate(
                    auth["username"],
                    auth["password"]
                )
                # Tells the client whether authentication succeeded.
                channel.send({"type": "AUTH_RESPONSE", "ok": ok})
                # If the credentials are invalid, immediately ends
                # the connection.
                if not ok:
                    return

                # Waits for client requests.
                while True:
                    # Receives an encrypted message.
                    request = channel.receive()

                    # Handles a request for the remaining quota.
                    if request["type"] == "BALANCE_REQUEST":
                        consumed, remaining = self.account.balance()
                        # Sends the number of timestamps used and available.
                        channel.send({
                            "type": "BALANCE_RESPONSE",
                            "consumed": consumed,
                            "remaining": remaining,
                        })

                    # Handles a request for a new timestamp.
                    elif request["type"] == "TIMESTAMP_REQUEST":
                        # Generates a timestamp and returns it to the client.
                        channel.send(
                            self.create_timestamp(request["hash"])
                        )

                    # Handles a request to close the connection.
                    elif request["type"] == "CLOSE":
                        channel.send({"type": "CLOSE_ACK"})  # Sends acknowledgment.
                        return

            # If a received message is malformed or altered, or the
            # connection is interrupted, the server ends the communication.
            except (ConnectionError, ValueError, KeyError):
                return

    # Starts the TCP server.
    def serve(self, ready):
        # Creates an IPv4 TCP socket.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            # Reports the port assigned by the operating system.
            ready(listener.getsockname()[1])

            # Waits for new clients.
            while True:
                client, _ = listener.accept()
                # Starts a dedicated thread to handle the client.
                threading.Thread(
                    target=self.handle_client,
                    args=(client,),
                    daemon=True
                ).start()

# End of the TimestampServer class.


# Generates and saves the TSA's two permanent RSA key pairs to disk.
# This function is intended to be run only once.
def generate_keys(key_directory):
    # Creates the key directory if it does not already exist.
    key_directory.mkdir(exist_ok=True)

    # Runs twice to generate one RSA key pair for each purpose.
    for name in ("connection", "timestamp"):
        # Generates a 2048-bit RSA key.
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        # Saves the private key in PEM format.
        (key_directory / f"{name}_private.pem").write_bytes(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),  # The file is not encrypted
                                                # with a password.
            )
        )

        # Extracts the public key corresponding to the newly generated
        # private key and saves it in PEM format.
        (key_directory / f"{name}_public.pem").write_bytes(
            private_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )