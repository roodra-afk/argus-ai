from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = "sqlite:///./argus.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


def init_db():
    from app.db.models import Analysis

    Base.metadata.create_all(bind=engine)

    inspector = inspect(engine)
    columns = {
        column["name"]
        for column in inspector.get_columns("analyses")
    }

    if "yara_info" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE analyses ADD COLUMN yara_info TEXT")
            )

    if "fuzzy_hash" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE analyses ADD COLUMN fuzzy_hash VARCHAR(70)")
            )

    if "similarity_info" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE analyses ADD COLUMN similarity_info TEXT")
            )

    if "behavioral_findings" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "ALTER TABLE analyses "
                    "ADD COLUMN behavioral_findings TEXT"
                )
            )

    if "threat_intel_info" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "ALTER TABLE analyses "
                    "ADD COLUMN threat_intel_info TEXT"
                )
            )
