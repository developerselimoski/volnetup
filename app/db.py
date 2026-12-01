import os
import time
import calendar

import pymysql
import pymysql.cursors


def connect():
    return pymysql.connect(
        host=os.environ.get("DB_HOST", "db"),
        port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "vmmon"),
        password=os.environ.get("DB_PASS", ""),
        database=os.environ.get("DB_NAME", "vmmon"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        init_command="SET time_zone='+00:00'",
        connect_timeout=10,
    )


class DB:

    def __init__(self):
        self.conn = connect()

    def _cur(self):
        try:
            self.conn.ping(reconnect=True)
        except Exception:
            self.conn = connect()
        return self.conn.cursor()

    def q(self, sql, args=None):
        with self._cur() as c:
            c.execute(sql, args)
            return c.fetchall()

    def one(self, sql, args=None):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql, args=None):
        with self._cur() as c:
            n = c.execute(sql, args)
            return c.lastrowid or n

    def many(self, sql, rows):
        if not rows:
            return 0
        with self._cur() as c:
            return c.executemany(sql, rows)

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def get_setting(self, k, default=None):
        r = self.one("SELECT v FROM settings WHERE k=%s", (k,))
        return r["v"] if r and r["v"] is not None else default

    def set_setting(self, k, v):
        self.x("REPLACE INTO settings (k, v) VALUES (%s, %s)", (k, v))


def wait_for_db(timeout=180):
    start = time.time()
    while True:
        try:
            d = DB()
            d.q("SELECT 1")
            return d
        except Exception as e:
            if time.time() - start > timeout:
                raise
            print(f"[db] bekleniyor: {e}", flush=True)
            time.sleep(3)


def epoch_ms(dt):
    return calendar.timegm(dt.timetuple()) * 1000 if dt else None
