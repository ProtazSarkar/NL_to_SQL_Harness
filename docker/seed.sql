-- Demo e-commerce schema & synthetic seed data for main_db ONLY.
-- Never seeded into sandbox_db (sandbox uses human-approved synthetic fixtures per run).

CREATE TABLE customers (
    id SERIAL PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(160) UNIQUE NOT NULL,
    country VARCHAR(80) NOT NULL,
    tier VARCHAR(20) NOT NULL DEFAULT 'standard',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    password_hash TEXT NOT NULL DEFAULT 'scrypt$redacted$demo',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE products (
    id SERIAL PRIMARY KEY,
    sku VARCHAR(40) UNIQUE NOT NULL,
    name VARCHAR(140) NOT NULL,
    category VARCHAR(80) NOT NULL,
    unit_price NUMERIC(10, 2) NOT NULL CHECK (unit_price >= 0),
    stock_qty INTEGER NOT NULL DEFAULT 0 CHECK (stock_qty >= 0),
    is_archived BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    status VARCHAR(24) NOT NULL DEFAULT 'pending',
    total_amount NUMERIC(12, 2) NOT NULL DEFAULT 0,
    placed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    shipped_at TIMESTAMPTZ
);

CREATE TABLE order_items (
    id SERIAL PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_price NUMERIC(10, 2) NOT NULL CHECK (unit_price >= 0)
);

CREATE TABLE payments (
    id SERIAL PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES orders(id),
    method VARCHAR(30) NOT NULL,
    amount NUMERIC(12, 2) NOT NULL,
    status VARCHAR(20) NOT NULL,
    paid_at TIMESTAMPTZ
);

COMMENT ON TABLE customers IS 'Customer accounts; password_hash is sensitive and should be blocked by policy.';
COMMENT ON COLUMN orders.status IS 'Allowed values: pending, paid, shipped, cancelled, refunded';

INSERT INTO customers (full_name, email, country, tier, is_active, created_at) VALUES
    ('Asha Patel', 'asha@example.com', 'IN', 'pro', TRUE, '2026-01-10 09:00:00+00'),
    ('Liam Chen', 'liam@example.com', 'US', 'enterprise', TRUE, '2026-02-14 11:30:00+00'),
    ('Maya Gomez', 'maya@example.com', 'US', 'standard', TRUE, '2026-03-05 15:20:00+00'),
    ('Noah Brooks', 'noah@example.com', 'GB', 'standard', FALSE, '2026-04-01 08:15:00+00'),
    ('Sofia Rossi', 'sofia@example.com', 'IT', 'pro', TRUE, '2026-05-19 14:45:00+00');

INSERT INTO products (sku, name, category, unit_price, stock_qty, is_archived) VALUES
    ('SKU-100', 'Mechanical Keyboard', 'electronics', 129.99, 45, FALSE),
    ('SKU-101', 'USB-C Dock', 'electronics', 89.50, 30, FALSE),
    ('SKU-102', 'Ergonomic Chair', 'furniture', 399.00, 12, FALSE),
    ('SKU-103', 'Standing Desk Mat', 'furniture', 59.00, 80, FALSE),
    ('SKU-104', 'Legacy Webcam', 'electronics', 35.00, 0, TRUE);

INSERT INTO orders (customer_id, status, total_amount, placed_at, shipped_at) VALUES
    (1, 'shipped', 219.49, '2026-10-02 10:00:00+00', '2026-10-03 16:00:00+00'),
    (2, 'paid', 798.00, '2026-11-11 12:30:00+00', NULL),
    (2, 'shipped', 129.99, '2026-11-20 09:15:00+00', '2026-11-21 10:00:00+00'),
    (3, 'pending', 59.00, '2026-12-01 18:40:00+00', NULL),
    (5, 'cancelled', 399.00, '2026-12-05 07:10:00+00', NULL),
    (1, 'paid', 179.00, '2026-12-18 14:20:00+00', NULL);

INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES
    (1, 1, 1, 129.99),
    (1, 2, 1, 89.50),
    (2, 3, 2, 399.00),
    (3, 1, 1, 129.99),
    (4, 4, 1, 59.00),
    (5, 3, 1, 399.00),
    (6, 2, 2, 89.50);

INSERT INTO payments (order_id, method, amount, status, paid_at) VALUES
    (1, 'card', 219.49, 'captured', '2026-10-02 10:01:00+00'),
    (2, 'wire', 798.00, 'captured', '2026-11-11 13:00:00+00'),
    (3, 'card', 129.99, 'captured', '2026-11-20 09:16:00+00'),
    (5, 'card', 399.00, 'refunded', '2026-12-05 07:12:00+00'),
    (6, 'upi', 179.00, 'captured', '2026-12-18 14:21:00+00');

-- Create a least-privilege read-only role for safe demos
CREATE ROLE harness_ro LOGIN PASSWORD 'harness_ro_password';
GRANT CONNECT ON DATABASE shop_demo TO harness_ro;
GRANT USAGE ON SCHEMA public TO harness_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO harness_ro;
