import os
from getpass import getpass
from pathlib import Path
import sqlite3

import logging

from loggingConfig import configure_logging
from security import create_analyst, initialize_auth_database

configure_logging()
logger = logging.getLogger(__name__)


DB_PATH = Path(os.environ.get("VECTORONE_DB_PATH") or Path(__file__).resolve().parent / "vectorone_brain.db")


def main() -> None:
    initialize_auth_database(DB_PATH)
    email = input("Analyst email: ").strip()
    full_name = input("Analyst full name: ").strip()
    company_name = input("Company name: ").strip()
    password = getpass("Password (minimum 12 characters): ")
    confirmation = getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match")

    try:
        create_analyst(DB_PATH, email, password, full_name, company_name)
    except (ValueError, sqlite3.IntegrityError) as exc:
        raise SystemExit(f"Could not create analyst: {exc}") from exc
    logger.info(
        "Analyst account created",
        extra={"event_type": "analyst.created"},
    )


if __name__ == "__main__":
    main()
