"""Idempotent demo schema & synthetic dataset seeder for testing the NL-to-SQL Harness.

Reads DATABASE_URL from .env (never prints credentials), creates the demo e-commerce
tables if missing, and inserts realistic rows only into empty tables.

Usage:
    python scripts/seed_demo_db.py
    python scripts/seed_demo_db.py --dry-run
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running directly via `python scripts/seed_demo_db.py` from repo root.
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.adapters.postgres import load_pg_driver
from app.config import get_settings
from app.security.redact import mask_dsn_preview, sanitize_error
from app.security.ssrf import SSRFGuard

DDL_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS customers (
        id SERIAL PRIMARY KEY,
        full_name VARCHAR(120) NOT NULL,
        email VARCHAR(160) UNIQUE NOT NULL,
        country VARCHAR(80) NOT NULL,
        tier VARCHAR(20) NOT NULL DEFAULT 'standard',
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        password_hash TEXT NOT NULL DEFAULT 'scrypt$redacted$demo',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS products (
        id SERIAL PRIMARY KEY,
        sku VARCHAR(40) UNIQUE NOT NULL,
        name VARCHAR(140) NOT NULL,
        category VARCHAR(80) NOT NULL,
        unit_price NUMERIC(10, 2) NOT NULL CHECK (unit_price >= 0),
        stock_qty INTEGER NOT NULL DEFAULT 0 CHECK (stock_qty >= 0),
        is_archived BOOLEAN NOT NULL DEFAULT FALSE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS orders (
        id SERIAL PRIMARY KEY,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        status VARCHAR(24) NOT NULL DEFAULT 'pending',
        total_amount NUMERIC(12, 2) NOT NULL DEFAULT 0,
        placed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        shipped_at TIMESTAMPTZ
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS order_items (
        id SERIAL PRIMARY KEY,
        order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
        product_id INTEGER NOT NULL REFERENCES products(id),
        quantity INTEGER NOT NULL CHECK (quantity > 0),
        unit_price NUMERIC(10, 2) NOT NULL CHECK (unit_price >= 0)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS payments (
        id SERIAL PRIMARY KEY,
        order_id INTEGER NOT NULL REFERENCES orders(id),
        method VARCHAR(30) NOT NULL,
        amount NUMERIC(12, 2) NOT NULL,
        status VARCHAR(20) NOT NULL,
        paid_at TIMESTAMPTZ
    )
    """,
    "COMMENT ON TABLE customers IS 'Customer accounts; password_hash is sensitive and should be blocked by policy.'",
    "COMMENT ON COLUMN orders.status IS 'Allowed values: pending, paid, shipped, cancelled, refunded'",
)

CUSTOMERS = [
    ("Asha Patel", "asha@example.com", "IN", "pro", True, "2026-01-10T09:00:00+00:00"),
    ("Liam Chen", "liam@example.com", "US", "enterprise", True, "2026-02-14T11:30:00+00:00"),
    ("Maya Gomez", "maya@example.com", "US", "standard", True, "2026-03-05T15:20:00+00:00"),
    ("Noah Brooks", "noah@example.com", "GB", "standard", False, "2026-04-01T08:15:00+00:00"),
    ("Sofia Rossi", "sofia@example.com", "IT", "pro", True, "2026-05-19T14:45:00+00:00"),
    ("Arjun Nair", "arjun@example.com", "IN", "enterprise", True, "2026-06-08T07:10:00+00:00"),
    ("Chloe Martin", "chloe@example.com", "FR", "pro", True, "2026-07-12T16:40:00+00:00"),
    ("Ethan Kim", "ethan@example.com", "KR", "standard", True, "2026-08-21T10:05:00+00:00"),
    ("Priya Sharma", "priya@example.com", "IN", "standard", True, "2026-09-02T12:00:00+00:00"),
    ("Lucas Silva", "lucas@example.com", "BR", "pro", False, "2026-09-25T18:30:00+00:00"),
    ("Hannah Weber", "hannah@example.com", "DE", "enterprise", True, "2026-10-15T09:20:00+00:00"),
    ("Omar Hassan", "omar@example.com", "AE", "standard", True, "2026-11-03T13:55:00+00:00"),
]

PRODUCTS = [
    ("SKU-100", "Mechanical Keyboard", "electronics", 129.99, 45, False),
    ("SKU-101", "USB-C Dock", "electronics", 89.50, 30, False),
    ("SKU-102", "Ergonomic Chair", "furniture", 399.00, 12, False),
    ("SKU-103", "Standing Desk Mat", "furniture", 59.00, 80, False),
    ("SKU-104", "Legacy Webcam", "electronics", 35.00, 0, True),
    ("SKU-105", "4K Monitor 27in", "electronics", 329.00, 18, False),
    ("SKU-106", "Noise Cancelling Headset", "audio", 219.00, 25, False),
    ("SKU-107", "Studio Microphone", "audio", 149.00, 22, False),
    ("SKU-108", "Adjustable Desk Lamp", "furniture", 49.50, 60, False),
    ("SKU-109", "Laptop Riser Stand", "accessories", 44.00, 95, False),
]

# (customer_idx_1based, status, placed_at, shipped_at, items=[(product_idx_1based, qty)])
ORDERS = [
    (1, "shipped", "2026-10-02T10:00:00+00:00", "2026-10-03T16:00:00+00:00", [(1, 1), (2, 1)]),
    (2, "paid", "2026-10-11T12:30:00+00:00", None, [(3, 2)]),
    (2, "shipped", "2026-10-20T09:15:00+00:00", "2026-10-21T10:00:00+00:00", [(1, 1)]),
    (3, "pending", "2026-10-28T18:40:00+00:00", None, [(4, 1), (10, 1)]),
    (5, "cancelled", "2026-11-01T07:10:00+00:00", None, [(3, 1)]),
    (1, "paid", "2026-11-04T14:20:00+00:00", None, [(2, 2)]),
    (6, "shipped", "2026-11-07T08:00:00+00:00", "2026-11-08T15:30:00+00:00", [(6, 2), (10, 2)]),
    (7, "paid", "2026-11-12T11:45:00+00:00", None, [(7, 1), (8, 1)]),
    (8, "shipped", "2026-11-15T16:20:00+00:00", "2026-11-17T09:00:00+00:00", [(9, 2), (4, 1)]),
    (9, "pending", "2026-11-19T13:10:00+00:00", None, [(1, 1), (9, 1)]),
    (11, "shipped", "2026-11-22T09:30:00+00:00", "2026-11-23T17:45:00+00:00", [(3, 3), (6, 3)]),
    (12, "paid", "2026-11-25T19:05:00+00:00", None, [(7, 1)]),
    (6, "shipped", "2026-11-29T10:15:00+00:00", "2026-12-01T11:00:00+00:00", [(8, 2), (2, 1)]),
    (3, "refunded", "2026-12-02T14:00:00+00:00", "2026-12-03T12:00:00+00:00", [(5, 1)]),
    (5, "paid", "2026-12-05T15:25:00+00:00", None, [(6, 1), (10, 1)]),
    (7, "pending", "2026-12-08T08:50:00+00:00", None, [(4, 2)]),
    (11, "paid", "2026-12-12T10:40:00+00:00", None, [(1, 4), (2, 4)]),
    (1, "shipped", "2026-12-16T12:15:00+00:00", "2026-12-17T18:00:00+00:00", [(7, 1), (9, 1)]),
    (9, "paid", "2026-12-20T17:05:00+00:00", None, [(10, 3)]),
    (12, "cancelled", "2026-12-23T09:00:00+00:00", None, [(6, 1)]),
]

PAYMENT_METHODS = ("card", "wire", "upi", "card", "upi", "wire")


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed demo e-commerce tables into DATABASE_URL.")
    parser.add_argument("--dry-run", action="store_true", help="Print plan without modifying DB.")
    args = parser.parse_args()

    get_settings.cache_clear()
    settings = get_settings()
    dsn = settings.default_database_url.strip()
    if not dsn:
        raise SystemExit("DATABASE_URL is not set in .env.")

    print(f"Target DB: {mask_dsn_preview(dsn)}")
    if args.dry_run:
        print(
            f"[dry-run] Would create 5 tables (customers, products, orders, order_items, payments) "
            f"and seed {len(CUSTOMERS)} customers, {len(PRODUCTS)} products, {len(ORDERS)} orders."
        )
        return

    resolved = SSRFGuard().validate_and_resolve(
        dsn,
        allow_private=settings.allow_private_db_hosts,
        default_sslmode=settings.default_sslmode,
    )
    params = SSRFGuard.pin_connection_params(resolved)
    driver_name, driver, _ = load_pg_driver()
    print(f"Connecting via {driver_name} (sslmode={resolved.sslmode})...")

    try:
        conn = driver.connect(**params)
    except Exception as exc:
        raise SystemExit(f"Connection failed: {sanitize_error(exc)}") from exc

    try:
        conn.autocommit = False
        with conn.cursor() as cur:
            for ddl in DDL_STATEMENTS:
                cur.execute(ddl)

            cur.execute("SELECT COUNT(*) FROM customers")
            if cur.fetchone()[0] == 0:
                cur.executemany(
                    """
                    INSERT INTO customers (full_name, email, country, tier, is_active, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    CUSTOMERS,
                )
            cur.execute("SELECT id FROM customers ORDER BY id")
            customer_ids = [r[0] for r in cur.fetchall()]

            cur.execute("SELECT COUNT(*) FROM products")
            if cur.fetchone()[0] == 0:
                cur.executemany(
                    """
                    INSERT INTO products (sku, name, category, unit_price, stock_qty, is_archived)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    PRODUCTS,
                )
            cur.execute("SELECT id, unit_price FROM products ORDER BY id")
            product_rows = [(r[0], float(r[1])) for r in cur.fetchall()]

            cur.execute("SELECT COUNT(*) FROM orders")
            if cur.fetchone()[0] == 0:
                for idx, (c_idx, status, placed_at, shipped_at, items) in enumerate(ORDERS):
                    total = round(sum(product_rows[p_idx - 1][1] * qty for p_idx, qty in items), 2)
                    cur.execute(
                        """
                        INSERT INTO orders (customer_id, status, total_amount, placed_at, shipped_at)
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (customer_ids[c_idx - 1], status, total, placed_at, shipped_at),
                    )
                    order_id = cur.fetchone()[0]
                    for p_idx, qty in items:
                        prod_id, unit_price = product_rows[p_idx - 1]
                        cur.execute(
                            """
                            INSERT INTO order_items (order_id, product_id, quantity, unit_price)
                            VALUES (%s, %s, %s, %s)
                            """,
                            (order_id, prod_id, qty, unit_price),
                        )

                    if status in ("paid", "shipped", "refunded"):
                        pay_status = "refunded" if status == "refunded" else "captured"
                        method = PAYMENT_METHODS[idx % len(PAYMENT_METHODS)]
                        cur.execute(
                            """
                            INSERT INTO payments (order_id, method, amount, status, paid_at)
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (order_id, method, total, pay_status, placed_at),
                        )
                    elif status == "cancelled":
                        cur.execute(
                            """
                            INSERT INTO payments (order_id, method, amount, status, paid_at)
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (order_id, "card", total, "voided", None),
                        )

            conn.commit()

            print("\nSeed complete! Row counts:")
            for tbl in ("customers", "products", "orders", "order_items", "payments"):
                cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                print(f"  - {tbl:<12}: {cur.fetchone()[0]} rows")
    except Exception as exc:
        conn.rollback()
        raise SystemExit(f"Seeding failed: {sanitize_error(exc)}") from exc
    finally:
        conn.close()


if __name__ == "__main__":
    main()
