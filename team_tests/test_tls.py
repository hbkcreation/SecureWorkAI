import os

from team.smoke import exercise
from team.store import uid


def test_https(tmp_path):
    url = os.environ.get("SW_TEST_EMPTY_PG", "")
    if url:
        import psycopg

        dbname = "tls" + uid()
        with psycopg.connect(url, autocommit=True) as db:
            db.execute("CREATE DATABASE " + dbname)
        url = url.rsplit("/", 1)[0] + "/" + dbname
    exercise(tmp_path, url)
