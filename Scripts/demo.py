# Required demo:
# - successful timestamp issuance;
# - exhaustion of the available quota;
# - offline verification of the received timestamp.

from __future__ import annotations

import json
import tempfile
import threading
from pathlib import Path
from tss_client import TimestampClient, sha256_file, verify_timestamp
from tss_server import AccountStore, TimestampServer, generate_keys


def main() -> None:
    # Gets the directory containing this file.
    # The TSA keys will be stored in a "keys" subdirectory.
    root = Path(__file__).resolve().parent
    keys = root / "keys"

    # If the key pairs do not exist, the TSA has not been initialized yet.
    if not (keys / "connection_private.pem").exists():
        print("[setup] Generating the two RSA key pairs...")
        generate_keys(keys)

    # Creates the Timestamping Authority server.
    server = TimestampServer(
        keys,
        AccountStore(
            "stefano",
            "foc-demo-password",
            volume=1
        )
    )

    # Synchronizes the main thread with the server thread.
    # This signals when the server has completed startup and is ready
    # to accept connections.
    port_ready = threading.Event()

    # Stores the TCP port selected automatically by the operating system.
    selected_port = []

    # The server passes this function the port on which it is listening.
    def ready(port: int) -> None:
        # Saves the port selected by the operating system.
        selected_port.append(port)
        # Signals the main thread that the server is ready.
        port_ready.set()

    # Starts the server in a separate thread.
    threading.Thread(
        target=server.serve,
        kwargs={"ready": ready},
        daemon=True
    ).start()

    # Waits up to 5 seconds for the server to report its port.
    if not port_ready.wait(timeout=5):
        raise TimeoutError("The timestamp server did not become ready within 5 seconds.")

    # Creates a temporary document to be timestamped.
    with tempfile.TemporaryDirectory() as directory:
        document = Path(directory) / "document.txt"

        # Writes the document contents.
        document.write_text(
            "Document to be timestamped.\n",
            encoding="utf-8"
        )

        # Creates the TSA client.
        # Parameters: 127.0.0.1, the selected port, connection_public.pem.
        client = TimestampClient(
            "127.0.0.1",
            selected_port[0],
            keys / "connection_public.pem"
        )

        # Authenticates the client with the TSA.
        # Communication already uses the secure channel established
        # during the handshake:
        # - ECDH generates a shared secret;
        # - an AES-GCM key is derived;
        # - subsequent messages are encrypted.
        assert client.authenticate(
            "stefano",
            "foc-demo-password"
        )

        print("[1] Authenticated and protected channel: OK")

        # Requests the number of timestamps already used
        # and the number still available.
        print(
            "[2] Initial balance:",
            client.balance()
        )

        # Calculates the document's SHA-256 hash.
        # The TSA signs the hash and timestamp to create the token.
        token = client.timestamp(sha256_file(document))

        print(
            "[3] Timestamp issued successfully:\n"
            + json.dumps(token, indent=2)
        )

        # Verifies the timestamp offline.
        # The client:
        # 1) recalculates the document's SHA-256 hash;
        # 2) checks that it matches the hash in the token;
        # 3) verifies the TSA's RSA signature using pubKts.
        valid = verify_timestamp(
            token,
            document,
            keys / "timestamp_public.pem"
        )

        print(
            "[4] Offline verification:",
            "VALID" if valid else "INVALID"
        )

        # Makes a second timestamp request.
        # The initial quota was 1, so this request should fail.
        failed = client.timestamp(
            sha256_file(document)
        )

        print(
            "[5] Second request (quota exhausted):",
            failed
        )

        # Shows the balance after the quota has been used.
        # Expected result:
        # consumed = 1
        # remaining = 0
        print(
            "[6] Final balance:",
            client.balance()
        )

        # Closes the secure channel.
        client.close()


if __name__ == "__main__":
    main()