"""SQLAlchemy database engine and session management for PhishGuard."""

import os
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DEFAULT_DB_PATH = DATA_DIR / "phishguard.db"

Base = declarative_base()

_engine = None
_SessionLocal = None


def get_default_database_url() -> str:
    env_url = os.getenv("PHISHGUARD_DATABASE_URL", "").strip()
    if env_url:
        return env_url
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"


def configure_database(database_url: str | None = None):
    """Initialize or reconfigure the SQLAlchemy engine and create tables."""
    global _engine, _SessionLocal

    url = database_url or get_default_database_url()
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}

    if _engine is not None:
        _engine.dispose()

    _engine = create_engine(url, connect_args=connect_args, future=True)
    _SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)

    # Import models so metadata is registered before create_all
    from . import models  # noqa: F401

    Base.metadata.create_all(bind=_engine)
    return _engine


def is_configured() -> bool:
    return _engine is not None and _SessionLocal is not None


def get_session():
    if _SessionLocal is None:
        configure_database()
    return _SessionLocal()


def get_db():
    """FastAPI dependency yielding a scoped database session."""
    db = get_session()
    try:
        yield db
    finally:
        db.close()
