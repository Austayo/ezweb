#include "store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Bluegum Hardware is made up, and so are its prices. */
const product store_products[] = {
    { 1, "Galvanised deck screws, 10g × 50 mm", "Fasteners", 1895, "box of 200", 42,
      "Hot-dip galvanised, square drive, for treated pine and hardwood decking." },
    { 2, "Stainless wood screws, 8g × 30 mm", "Fasteners", 1450, "box of 100", 3,
      "Grade 304 stainless, countersunk head, for outdoor joinery near the coast." },
    { 3, "Masonry anchors, 6 mm", "Fasteners", 990, "pack of 25", 0,
      "Nylon plugs with screws, for brick, block and concrete." },
    { 4, "Claw hammer, 450 g", "Hand tools", 2995, "each", 18,
      "Forged steel head, fibreglass handle that soaks up the shock." },
    { 5, "Wood chisel set", "Hand tools", 4490, "set of 4", 7,
      "6, 12, 18 and 25 mm chisels with a roll-up canvas case." },
    { 6, "Tape measure, 8 m", "Hand tools", 1790, "each", 25,
      "25 mm wide blade, metric markings, magnetic hook." },
    { 7, "Cordless drill driver, 18 V", "Power tools", 14900, "each, battery not included", 4,
      "Two speeds, 20 torque settings, 13 mm keyless chuck." },
    { 8, "Random orbital sander, 125 mm", "Power tools", 11900, "each", 9,
      "Variable speed, dust bag included, hook-and-loop pads." },
    { 9, "Exterior acrylic paint, white", "Paint", 8995, "4 L tin", 12,
      "Low-sheen, water-based, for weatherboards and fences." },
    { 10, "Paint roller kit, 230 mm", "Paint", 2450, "kit", 30,
      "Frame, two roller covers and a tray." },
    { 11, "Canvas drop sheet, 3.6 × 2.7 m", "Paint", 1290, "each", 0,
      "Heavy cotton canvas that won't slide around on floors." },
    { 12, "Bypass secateurs", "Garden", 3490, "each", 15,
      "Hardened steel blades for clean cuts on live stems up to 20 mm." },
    { 13, "Garden hose, 18 mm × 20 m", "Garden", 6490, "each", 2,
      "Kink-resistant, with fittings and a spray nozzle." },
    { 14, "Safety glasses, clear", "Safety", 790, "each", 60,
      "Impact-rated lenses with side shields." },
    { 15, "Earmuffs, class 5", "Safety", 3290, "each", 6,
      "For chainsaws, mowers and other loud tools." },
    { 16, "Leather work gloves, large", "Safety", 1490, "pair", 22,
      "Cowhide palms, cotton backs, elastic wrists." },
};
const size_t store_nproducts = sizeof store_products / sizeof store_products[0];

const char *const store_categories[] = { "Fasteners", "Hand tools", "Power tools", "Paint", "Garden", "Safety" };
const size_t store_ncategories = sizeof store_categories / sizeof store_categories[0];

const product *store_find(long id)
{
    for (size_t i = 0; i < store_nproducts; i++)
        if (store_products[i].id == id)
            return &store_products[i];
    return NULL;
}

/* Case-insensitive search for the n bytes at word in s (ASCII case only). */
static bool contains(const char *s, const char *word, size_t n)
{
    for (; *s; s++)
        if (strncasecmp(s, word, n) == 0)
            return true;
    return false;
}

bool store_matches(const product *p, ez_str q, ez_str category)
{
    if (category.len && !ez_str_ieq(category, p->category))
        return false;
    size_t i = 0;
    while (i < q.len) {
        while (i < q.len && q.ptr[i] == ' ')
            i++;
        size_t start = i;
        while (i < q.len && q.ptr[i] != ' ')
            i++;
        size_t n = i - start;
        if (n == 0)
            continue;
        const char *w = q.ptr + start;
        if (!contains(p->name, w, n) && !contains(p->category, w, n) && !contains(p->unit, w, n) &&
            !contains(p->summary, w, n))
            return false;
    }
    return true;
}

static int by_name(const void *a, const void *b)
{
    return strcasecmp((*(const product *const *)a)->name, (*(const product *const *)b)->name);
}

static int by_price(const void *a, const void *b)
{
    long long x = (*(const product *const *)a)->price_cents, y = (*(const product *const *)b)->price_cents;
    return x != y ? (x > y) - (x < y) : by_name(a, b); /* same price: by name, so the order is stable */
}

static int by_price_desc(const void *a, const void *b)
{
    long long x = (*(const product *const *)a)->price_cents, y = (*(const product *const *)b)->price_cents;
    return x != y ? (x < y) - (x > y) : by_name(a, b);
}

void store_sort(const product **list, size_t n, ez_str by)
{
    if (ez_str_eq(by, "price"))
        qsort(list, n, sizeof *list, by_price);
    else if (ez_str_eq(by, "price-desc"))
        qsort(list, n, sizeof *list, by_price_desc);
    else
        qsort(list, n, sizeof *list, by_name);
}

long long store_gst(long long ex_cents)
{
    return ex_cents >= 0 ? (ex_cents + 5) / 10 : -((-ex_cents + 5) / 10);
}

const char *store_money(char *buf, long long cents)
{
    unsigned long long a = cents < 0 ? 0ull - (unsigned long long)cents : (unsigned long long)cents;
    char digits[24];
    int n = snprintf(digits, sizeof digits, "%llu", a / 100);
    size_t o = 0;
    if (cents < 0)
        buf[o++] = '-';
    buf[o++] = '$';
    for (int i = 0; i < n; i++) {
        if (i > 0 && (n - i) % 3 == 0)
            buf[o++] = ',';
        buf[o++] = digits[i];
    }
    snprintf(buf + o, 32 - o, ".%02llu", a % 100);
    return buf;
}
