"""Print only UTC daily totals for retained terminal delivery failures."""
import csv
import os
from pathlib import Path
import sys

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url


def main():
    url = make_url(os.environ["AEGIS_MIGRATION_URL"])
    if url.get_backend_name() != "postgresql":
        raise RuntimeError("A PostgreSQL migrator connection is required")
    password_file = os.getenv("AEGIS_MIGRATION_PASSWORD_FILE")
    if password_file:
        url = url.set(password=Path(password_file).read_text(encoding="ascii").strip())
    engine = create_engine(url)
    with engine.begin() as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        connection.exec_driver_sql("SET LOCAL ROLE aegis_owner")
        rows = connection.exec_driver_sql("SELECT * FROM public.aegis_deadletters()")
        writer = csv.writer(sys.stdout)
        writer.writerow(("day_utc", "channel", "category", "total"))
        writer.writerows(rows)


if __name__ == "__main__":
    main()
