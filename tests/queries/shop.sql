-- Queries for queries_test.c, turned into C by ez_sqlc.

-- name: add_customer :one (name text, phone text?, vip bool)
-- Adds a customer and returns the new id.
INSERT INTO customers (name, phone, vip) VALUES ($1, $2, $3) RETURNING id;

-- name: customer_by_id :one (id int)
SELECT id, name, phone, vip FROM customers WHERE id = $1;

-- name: add_job :exec (customer int, title text, price float?, photo blob?)
INSERT INTO jobs (customer_id, title, price, photo) VALUES ($1, $2, $3, $4);

-- name: open_jobs :many (customer int)
-- A customer's jobs that aren't done, oldest first.
SELECT j.id, j.title, j.price, j.photo, c.name AS customer
FROM jobs j JOIN customers c ON c.id = j.customer_id
WHERE j.customer_id = $1 AND NOT j.done   -- a comment inside the SQL */ stays harmless
ORDER BY j.id;

-- name: finish_jobs :exec (customer int)
UPDATE jobs SET done = 1 WHERE customer_id = $1;

-- name: job_totals :one (customer int)
-- returns: jobs int, total float?
SELECT count(*) AS jobs, sum(price) AS total FROM jobs WHERE customer_id = $1;

-- name: search_customers :many (pattern text)
-- With ? for the parameter, and "??" in a string.
SELECT id, name FROM customers WHERE name LIKE ? AND name != 'a??b' ORDER BY name;

-- name: customer_count :one
-- returns: n int
SELECT count(*) AS n FROM customers;
