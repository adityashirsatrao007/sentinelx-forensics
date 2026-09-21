"""SQLAlchemy database engine and session management.

Provides synchronous engine, session factory, and a FastAPI dependency
that yields a transactional session per request.
"""

from typing import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

settings = get_settings()

engine = create_engine(
    settings.DATABASE_URL,
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,
    pool_recycle=300,
    echo=False,
)

SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""

    pass


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that provides a database session.

    The session is automatically closed after the request completes.
    If an exception occurs, the session is rolled back.

    Yields:
        SQLAlchemy Session bound to the configured database.

    Example:
        @router.get("/items")
        def list_items(db: Session = Depends(get_db)):
            return db.query(Item).all()
    """
    db = SessionLocal()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db() -> None:
    """Create all tables defined by models that inherit from Base.

    Called once at application startup. In production, prefer Alembic
    migrations for schema management — this function is for development
    convenience only.
    """
    Base.metadata.create_all(bind=engine)
