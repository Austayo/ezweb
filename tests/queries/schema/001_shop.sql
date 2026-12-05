CREATE TABLE customers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    phone TEXT,
    vip BOOLEAN NOT NULL DEFAULT 0
);

CREATE TABLE jobs (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers (id),
    title TEXT NOT NULL,
    price REAL,
    photo BLOB,
    done BOOLEAN NOT NULL DEFAULT 0
);
