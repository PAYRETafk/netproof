"""Admin commands: python -m netproof.admin create-key NAME ROLE"""

from __future__ import annotations

import argparse
import hashlib
import secrets

from netproof.db import ApiKey, Role, make_sessionmaker
from netproof.settings import get_settings


def create_key(sessions, name: str, role: Role) -> str:
    """The key itself is shown once and never stored."""
    key = secrets.token_urlsafe(32)
    with sessions() as s:
        s.query(ApiKey).filter_by(name=name).delete()
        s.add(ApiKey(name=name, role=role, key_sha256=hashlib.sha256(key.encode()).hexdigest()))
        s.commit()
    return key


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-key")
    c.add_argument("name")
    c.add_argument("role", choices=[r.value for r in Role])
    a = ap.parse_args()
    print(create_key(make_sessionmaker(get_settings().database_url), a.name, Role(a.role)))


if __name__ == "__main__":
    main()
