"""Generate the secrets this app needs.

    python -m app.keygen

Copy the output into .env (local) or your Render environment variables.
Never commit the result.
"""

import secrets

from cryptography.fernet import Fernet


def main() -> None:
    print(f"FERNET_KEY={Fernet.generate_key().decode()}")
    print(f"JWT_SECRET={secrets.token_urlsafe(48)}")


if __name__ == "__main__":
    main()
