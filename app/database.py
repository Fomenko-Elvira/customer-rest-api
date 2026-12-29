from pathlib import Path

from sqlalchemy import create_engine, String, Integer
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    sessionmaker
)


BASE_DIR = Path(__file__).resolve().parent.parent

DATABASE_URL = f"sqlite:///{(BASE_DIR / 'customers.db').as_posix()}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False
)


class Base(DeclarativeBase):
    pass


class CustomerRecord(Base):
    __tablename__ = "customers"
    __table_args__ = {"sqlite_autoincrement": True}

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )

    email: Mapped[str] = mapped_column(
        String(254),
        nullable=False
    )

    phone: Mapped[str] = mapped_column(
        String(16),
        nullable=False
    )

    segment: Mapped[str] = mapped_column(
        String(20),
        nullable=False
    )


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()