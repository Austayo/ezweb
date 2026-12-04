/* The shop's catalogue and money arithmetic. Plain C with no web code, so it can be tested on its
 * own; the pages only call it.
 *
 * Money is always integer cents. Prices are stored excluding GST, and GST is 10%, rounded to the
 * nearest cent. */
#ifndef DEMO_STORE_H
#define DEMO_STORE_H

#include <ez/ez.h>

#include <stdbool.h>
#include <stddef.h>

typedef struct product {
    int id;
    const char *name;
    const char *category;
    long long price_cents; /* excluding GST */
    const char *unit;
    int stock;
    const char *summary;
} product;

extern const product store_products[];
extern const size_t store_nproducts;
extern const char *const store_categories[];
extern const size_t store_ncategories;

/* The product with this id, or NULL. */
const product *store_find(long id);

/* True when every word of q appears in the product's name, category, unit or summary (ignoring
 * case), and category is empty or names the product's category (ignoring case). */
bool store_matches(const product *p, ez_str q, ez_str category);

/* Sorts by "price" or "price-desc" (same price: by name); anything else sorts by name. */
void store_sort(const product **list, size_t n, ez_str by);

/* GST on an amount excluding GST: 10%, rounded to the nearest cent (halves round up). */
long long store_gst(long long ex_cents);

/* Writes cents as "$1,234.50" (or "-$3.00") into buf, which must hold 32 bytes, and returns buf. */
const char *store_money(char *buf, long long cents);

#endif
