-- ============================================================================
-- ROCHAR GELATO — POSTGRES SCHEMA (v2: lean, periodic inventory)
--
-- The backend runs this whole file automatically every time it starts up.
-- Every statement is safe to run again and again ("IF NOT EXISTS").
-- To add something later: append a CREATE TABLE IF NOT EXISTS, or an
-- ALTER TABLE ... ADD COLUMN IF NOT EXISTS, at the bottom.
--
-- How inventory works (periodic method): the app does NOT track stock
-- levels day to day. Once a month you count everything; the count × unit
-- cost is the Ending Inventory. Cost of goods sold for the period is
--     Beginning Inventory (previous count) + Purchases − Ending Inventory
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;   -- PIN hashing + random tokens


-- ============================================================================
-- ONE-TIME: archive the v1 tables (perpetual-inventory design). They are
-- renamed to v1_*, never deleted. Runs only while the v1 marker table
-- "recipe_items" still exists under its old name.
-- ============================================================================
DO $$
DECLARE t TEXT;
BEGIN
  IF to_regclass('public.recipe_items') IS NOT NULL THEN
    FOREACH t IN ARRAY ARRAY['alert_log','stock_adjustments','wastage','sale_items','sales',
                             'order_items','orders','production_ingredients','production_batches',
                             'purchases','recipe_items','products','ingredients','expenses']
    LOOP
      IF to_regclass('public.' || t) IS NOT NULL AND to_regclass('public.v1_' || t) IS NULL THEN
        EXECUTE format('ALTER TABLE %I RENAME TO %I', t, 'v1_' || t);
      END IF;
    END LOOP;
  END IF;
END $$;


-- ============================================================================
-- LOGIN (one shared PIN)
-- ============================================================================
CREATE TABLE IF NOT EXISTS admin_auth (
    id         INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    pin_hash   TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);


-- ============================================================================
-- SETTINGS (the copy-paste message texts, editable in the web app)
-- ============================================================================
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
INSERT INTO settings (key, value) VALUES
    ('msg_customer_header', 'This is your order total:'),
    ('msg_customer_footer', 'Please send payment to this QR so that we can send your order.'),
    ('msg_rider_location',  'Hello Boss, palihug ko sulod anang eskina sa Dink Like David, salamat'),
    ('msg_rider_df',        'Mangayo ko daan sa imo gcash Boss para bayran nako ang df, salamat')
ON CONFLICT (key) DO NOTHING;
DELETE FROM settings WHERE key IN ('alert_emails', 'order_alert_days', 'alerts_enabled', 'alert_hour');


-- ============================================================================
-- MASTER PRODUCTS — every item: gelato (sellable), raw materials, packaging.
-- Gelato items appear on the POS grid; every active item appears on the
-- monthly count checklist.
-- ============================================================================
CREATE TABLE IF NOT EXISTS items (
    id             SERIAL PRIMARY KEY,
    name           TEXT NOT NULL,
    category       TEXT NOT NULL DEFAULT 'Pint',   -- Mini / Pint / Cake (sold) or Raw Material / Packaging (count only)
    variant        TEXT NOT NULL DEFAULT '',        -- size / variant / unit, e.g. "Pint 475ml", "1 kg bag"
    unit_cost      NUMERIC(12,2) NOT NULL DEFAULT 0,
    selling_price  NUMERIC(12,2) NOT NULL DEFAULT 0,
    active         BOOLEAN NOT NULL DEFAULT true,
    sort_order     INT NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (name, variant)
);


-- ============================================================================
-- ORDERS — an order is "open" while it's being handled in Messenger, then
-- "completed" (it becomes a sale) or "voided" (kept, struck through,
-- excluded from all totals). Item name/variant/price are copied onto each
-- line so history never changes if a product is renamed or repriced.
-- ============================================================================
CREATE TABLE IF NOT EXISTS orders (
    id             SERIAL PRIMARY KEY,
    status         TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'completed', 'voided')),
    customer_name  TEXT NOT NULL DEFAULT '',
    phone          TEXT NOT NULL DEFAULT '',
    address        TEXT NOT NULL DEFAULT '',
    delivery_fee   NUMERIC(12,2) NOT NULL DEFAULT 0,
    rider_name     TEXT NOT NULL DEFAULT '',
    notes          TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at   TIMESTAMPTZ,
    voided_at      TIMESTAMPTZ,
    void_reason    TEXT,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v2_orders_status ON orders (status, completed_at);

CREATE TABLE IF NOT EXISTS order_items (
    id          SERIAL PRIMARY KEY,
    order_id    INT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    item_id     INT REFERENCES items(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,
    variant     TEXT NOT NULL DEFAULT '',
    qty         INT NOT NULL CHECK (qty > 0),
    unit_price  NUMERIC(12,2) NOT NULL DEFAULT 0,
    UNIQUE (order_id, item_id)
);


-- ============================================================================
-- PAYMENT METHODS used by purchases and expenses
-- ============================================================================
-- (kept as plain text; the app offers: Cash, GCash, Gino, Credit Card, Check)


-- ============================================================================
-- PURCHASES — raw materials & packaging bought. Feeds COGS.
-- ============================================================================
CREATE TABLE IF NOT EXISTS purchases (
    id              SERIAL PRIMARY KEY,
    purchased_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    payment_method  TEXT NOT NULL DEFAULT 'Gino',
    notes           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v2_purchases_at ON purchases (purchased_at);

CREATE TABLE IF NOT EXISTS purchase_lines (
    id           SERIAL PRIMARY KEY,
    purchase_id  INT NOT NULL REFERENCES purchases(id) ON DELETE CASCADE,
    item_id      INT REFERENCES items(id) ON DELETE SET NULL,
    item_name    TEXT NOT NULL,
    qty          NUMERIC(12,3) NOT NULL DEFAULT 1,
    amount       NUMERIC(12,2) NOT NULL DEFAULT 0
);


-- ============================================================================
-- EXPENSES — overheads that are not inventory (electricity, rent, ads…).
-- ============================================================================
CREATE TABLE IF NOT EXISTS expenses (
    id              SERIAL PRIMARY KEY,
    spent_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    payment_method  TEXT NOT NULL DEFAULT 'Gino',
    notes           TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v2_expenses_at ON expenses (spent_at);

CREATE TABLE IF NOT EXISTS expense_lines (
    id           SERIAL PRIMARY KEY,
    expense_id   INT NOT NULL REFERENCES expenses(id) ON DELETE CASCADE,
    particulars  TEXT NOT NULL,
    amount       NUMERIC(12,2) NOT NULL DEFAULT 0
);


-- ============================================================================
-- ATTACHMENTS — proof-of-purchase / proof-of-payment photos and PDFs.
-- Photos are shrunk on the phone before upload (~200 KB each).
-- ============================================================================
CREATE TABLE IF NOT EXISTS attachments (
    id          SERIAL PRIMARY KEY,
    owner_type  TEXT NOT NULL CHECK (owner_type IN ('purchase', 'expense')),
    owner_id    INT NOT NULL,
    filename    TEXT NOT NULL DEFAULT '',
    mime        TEXT NOT NULL,
    data        BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v2_attachments_owner ON attachments (owner_type, owner_id);


-- ============================================================================
-- PRODUCTION LOG — gelato made. Record only; does not touch any stock.
-- ============================================================================
CREATE TABLE IF NOT EXISTS production (
    id           SERIAL PRIMARY KEY,
    produced_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    item_id      INT REFERENCES items(id) ON DELETE SET NULL,
    item_name    TEXT NOT NULL,
    variant      TEXT NOT NULL DEFAULT '',
    qty          NUMERIC(12,3) NOT NULL CHECK (qty > 0),
    notes        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_v2_production_at ON production (produced_at);


-- ============================================================================
-- INVENTORY COUNTS — the monthly physical count. Each line keeps the unit
-- cost used, so the inventory value never changes if a cost is edited later.
-- ============================================================================
CREATE TABLE IF NOT EXISTS inventory_counts (
    id            SERIAL PRIMARY KEY,
    count_date    DATE NOT NULL,
    notes         TEXT NOT NULL DEFAULT '',
    submitted_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v2_counts_date ON inventory_counts (count_date);

CREATE TABLE IF NOT EXISTS count_lines (
    id         SERIAL PRIMARY KEY,
    count_id   INT NOT NULL REFERENCES inventory_counts(id) ON DELETE CASCADE,
    item_id    INT REFERENCES items(id) ON DELETE SET NULL,
    name       TEXT NOT NULL,
    variant    TEXT NOT NULL DEFAULT '',
    category   TEXT NOT NULL,
    qty        NUMERIC(12,3) NOT NULL DEFAULT 0,
    unit_cost  NUMERIC(12,2) NOT NULL DEFAULT 0
);


-- ============================================================================
-- v3: CLIENTS, RESELLER PRICING, RECEIVABLES, RECONCILIATION, LIABILITIES
-- ============================================================================

-- Customers (retail) and resellers (wholesale / stockists) in one list.
CREATE TABLE IF NOT EXISTS customers (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    phone       TEXT NOT NULL DEFAULT '',
    address     TEXT NOT NULL DEFAULT '',
    notes       TEXT NOT NULL DEFAULT '',
    tier        TEXT NOT NULL DEFAULT 'Retail' CHECK (tier IN ('Retail', 'Reseller')),
    active      BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v3_customers_name ON customers (lower(name));

-- A reseller's own price for a product (anything not listed = normal price).
CREATE TABLE IF NOT EXISTS customer_prices (
    customer_id  INT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    item_id      INT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    price        NUMERIC(12,2) NOT NULL CHECK (price >= 0),
    PRIMARY KEY (customer_id, item_id)
);

-- Orders: who bought, and whether it's paid now or on credit (a receivable).
ALTER TABLE orders ADD COLUMN IF NOT EXISTS customer_id INT REFERENCES customers(id) ON DELETE SET NULL;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_status TEXT NOT NULL DEFAULT 'paid';
ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_method TEXT NOT NULL DEFAULT 'GCash';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'orders_payment_status_chk') THEN
    ALTER TABLE orders ADD CONSTRAINT orders_payment_status_chk CHECK (payment_status IN ('paid', 'credit'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'orders_payment_method_chk') THEN
    ALTER TABLE orders ADD CONSTRAINT orders_payment_method_chk CHECK (payment_method IN ('Cash', 'GCash', 'Bank'));
  END IF;
END $$;

-- Payments received against credit orders.
CREATE TABLE IF NOT EXISTS receivable_payments (
    id          SERIAL PRIMARY KEY,
    order_id    INT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    amount      NUMERIC(12,2) NOT NULL CHECK (amount > 0),
    method      TEXT NOT NULL CHECK (method IN ('Cash', 'GCash', 'Bank')),
    paid_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_v3_payments_order ON receivable_payments (order_id);

-- Daily reconciliation: what the system expected vs. what actually landed.
-- Once locked, that day's sales and payments can't be changed.
CREATE TABLE IF NOT EXISTS reconciliations (
    recon_date  DATE PRIMARY KEY,
    expected    JSONB NOT NULL DEFAULT '{}',
    actual      JSONB NOT NULL DEFAULT '{}',
    notes       TEXT NOT NULL DEFAULT '',
    locked      BOOLEAN NOT NULL DEFAULT false,
    locked_at   TIMESTAMPTZ,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Liabilities: purchases/expenses paid by Gino or Credit Card stay UNPAID
-- until reimbursed/settled.
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS settled_at TIMESTAMPTZ;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS settled_method TEXT;
ALTER TABLE expenses  ADD COLUMN IF NOT EXISTS settled_at TIMESTAMPTZ;
ALTER TABLE expenses  ADD COLUMN IF NOT EXISTS settled_method TEXT;


-- ============================================================================
-- v4: product categories. Finished goods are Mini / Pint / Cake (shown on the
-- POS); Raw Material / Packaging live on the separate Materials page and only
-- feed the monthly count. Old "Gelato" items are sorted by their size text.
-- ============================================================================
ALTER TABLE items DROP CONSTRAINT IF EXISTS items_category_check;
UPDATE items SET category = CASE
    WHEN variant ILIKE '%mini%' OR name ILIKE '%mini%' THEN 'Mini'
    WHEN variant ILIKE '%cake%' OR name ILIKE '%cake%' AND name NOT ILIKE '%cheesecake%' THEN 'Cake'
    ELSE 'Pint' END
  WHERE category = 'Gelato';
ALTER TABLE items ALTER COLUMN category SET DEFAULT 'Pint';
ALTER TABLE items ADD CONSTRAINT items_category_check
    CHECK (category IN ('Mini', 'Pint', 'Cake', 'Raw Material', 'Packaging'));


-- ============================================================================
-- v5: RECIPES + automatic costing, PRODUCT PHOTOS
--
-- Materials get a recipe unit: base_unit (g / ml / pc) and content_qty =
-- how many of those are in one purchase unit (a "1 kg bag" = 1000 g).
-- A material's cost follows its latest purchase (amount ÷ qty bought);
-- a product with a recipe gets its unit cost from the recipe automatically.
-- ============================================================================
ALTER TABLE items ADD COLUMN IF NOT EXISTS base_unit   TEXT NOT NULL DEFAULT '';
ALTER TABLE items ADD COLUMN IF NOT EXISTS content_qty NUMERIC(14,4) NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS recipes (
    product_id  INT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
    yield_qty   NUMERIC(12,3) NOT NULL DEFAULT 1 CHECK (yield_qty > 0),   -- units one batch makes
    notes       TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS recipe_lines (
    id           SERIAL PRIMARY KEY,
    product_id   INT NOT NULL REFERENCES recipes(product_id) ON DELETE CASCADE,
    material_id  INT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    qty          NUMERIC(14,4) NOT NULL CHECK (qty > 0),                 -- in the material's base unit
    UNIQUE (product_id, material_id)
);

-- Product photos (kept out of the items table so product lists stay small)
CREATE TABLE IF NOT EXISTS item_images (
    item_id     INT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
    mime        TEXT NOT NULL,
    data        BYTEA NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- v6: delivery date & time on each order (defaults to when the order was rung up; editable)
ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_at TIMESTAMPTZ;
UPDATE orders SET delivery_at = created_at WHERE delivery_at IS NULL;
ALTER TABLE orders ALTER COLUMN delivery_at SET DEFAULT now();
ALTER TABLE orders ALTER COLUMN delivery_at SET NOT NULL;
CREATE INDEX IF NOT EXISTS orders_delivery_at_idx ON orders (delivery_at);

-- v7: second phone number, auto-closed orders, phone push notifications, speed indexes
ALTER TABLE orders    ADD COLUMN IF NOT EXISTS phone2 TEXT NOT NULL DEFAULT '';
ALTER TABLE customers ADD COLUMN IF NOT EXISTS phone2 TEXT NOT NULL DEFAULT '';
ALTER TABLE orders    ADD COLUMN IF NOT EXISTS auto_closed BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS orders_open_delivery_idx ON orders (status, delivery_at);
CREATE INDEX IF NOT EXISTS orders_customer_idx ON orders (customer_id);

CREATE TABLE IF NOT EXISTS app_secrets (          -- never sent to the browser
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS push_subscriptions (   -- one row per phone that turned notifications on
    id          SERIAL PRIMARY KEY,
    endpoint    TEXT NOT NULL UNIQUE,
    p256dh      TEXT NOT NULL,
    auth        TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT '',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    muted       TEXT[] NOT NULL DEFAULT '{}',     -- notification rule ids this phone switched off
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_sent_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS notif_log (            -- so each reminder is sent once
    fire_key  TEXT PRIMARY KEY,
    sent_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
DELETE FROM notif_log WHERE sent_at < now() - interval '60 days';

-- v8: Google sign-in with per-person accounts + quick 4-digit PIN on remembered devices
CREATE TABLE IF NOT EXISTS app_users (            -- people allowed to sign in (by Google email)
    id             SERIAL PRIMARY KEY,
    email          TEXT NOT NULL UNIQUE,          -- stored lowercase
    name           TEXT NOT NULL DEFAULT '',
    picture        TEXT NOT NULL DEFAULT '',
    pin_hash       TEXT,                          -- quick-login PIN (same on all of this person's devices)
    active         BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at  TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS device_logins (        -- a phone/computer that remembers someone after Google sign-in
    id            SERIAL PRIMARY KEY,
    user_id       INT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    failed        INT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS login_codes (          -- one-time hand-off from the Google redirect back to the app
    code_hash   TEXT PRIMARY KEY,
    user_id     INT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL
);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_id INT REFERENCES app_users(id) ON DELETE CASCADE;
DELETE FROM login_codes WHERE expires_at < now();

-- v9: batch recipes (not tied to products) built from a separate ingredient list
CREATE TABLE IF NOT EXISTS recipe_ingredients (
    id           SERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    material_id  INT REFERENCES items(id) ON DELETE SET NULL,   -- optional: cost follows this material's latest purchase
    notes        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS recipe_ingredients_name_idx ON recipe_ingredients (lower(name));
CREATE TABLE IF NOT EXISTS batch_recipes (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS batch_recipe_lines (
    id             SERIAL PRIMARY KEY,
    recipe_id      INT NOT NULL REFERENCES batch_recipes(id) ON DELETE CASCADE,
    ingredient_id  INT NOT NULL REFERENCES recipe_ingredients(id),
    grams          NUMERIC(14,3) NOT NULL CHECK (grams >= 0),
    position       INT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS batch_recipe_lines_recipe_idx ON batch_recipe_lines (recipe_id, position);

-- one-time move of the old per-product recipes into batch recipes (products then keep a hand-set cost)
DO $$
DECLARE r RECORD; new_id INT;
BEGIN
  IF EXISTS (SELECT 1 FROM recipes) THEN
    INSERT INTO recipe_ingredients (name, material_id)
      SELECT DISTINCT ON (lower(lbl)) lbl, mid FROM (
        SELECT CASE WHEN m.variant <> '' THEN m.name || ' (' || m.variant || ')' ELSE m.name END AS lbl, m.id AS mid
        FROM recipe_lines rl JOIN items m ON m.id = rl.material_id) x
      ON CONFLICT DO NOTHING;
    FOR r IN SELECT rc.product_id, rc.notes, i.name, i.variant FROM recipes rc JOIN items i ON i.id = rc.product_id LOOP
      INSERT INTO batch_recipes (name, notes)
        VALUES (CASE WHEN r.variant <> '' THEN r.name || ' (' || r.variant || ')' ELSE r.name END, r.notes)
        RETURNING id INTO new_id;
      INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position)
        SELECT new_id, ri.id, rl.qty, ROW_NUMBER() OVER (ORDER BY m.category, m.name)
        FROM recipe_lines rl JOIN items m ON m.id = rl.material_id
        JOIN recipe_ingredients ri ON lower(ri.name) = lower(CASE WHEN m.variant <> '' THEN m.name || ' (' || m.variant || ')' ELSE m.name END)
        WHERE rl.product_id = r.product_id;
    END LOOP;
    DELETE FROM recipes;
  END IF;
END $$;

-- v10: ingredient brand
ALTER TABLE recipe_ingredients ADD COLUMN IF NOT EXISTS brand TEXT NOT NULL DEFAULT '';

-- v11: one-time load of the 500 g base batch recipes Marc sent (Nov 2026). Runs once; editing/deleting them later is safe.
DO $$
DECLARE d JSONB := '{"ing": [{"k": "water", "brand": "", "name": "Water", "aliases": ["water"], "pats": []}, {"k": "bear", "brand": "Bearbrand", "name": "Milk Powder", "aliases": ["bearbrand milk powder", "bear brand milk powder", "bearbrand"], "pats": ["%bear%brand%"]}, {"k": "arla", "brand": "Arla", "name": "Whipping Cream", "aliases": ["arla whipping cream", "whipping cream"], "pats": ["%whipping%"]}, {"k": "sucrose", "brand": "", "name": "Sucrose", "aliases": ["sucrose", "sugar", "white sugar"], "pats": ["%sucrose%", "white sugar", "sugar", "refined sugar%"]}, {"k": "dex", "brand": "", "name": "Dextrose", "aliases": ["dextrose"], "pats": ["%dextrose%"]}, {"k": "smp", "brand": "", "name": "Skim Milk Powder", "aliases": ["skim milk powder", "smp"], "pats": ["%skim%"]}, {"k": "inulin", "brand": "", "name": "Inulin", "aliases": ["inulin"], "pats": ["%inulin%"]}, {"k": "salt", "brand": "", "name": "Salt", "aliases": ["salt"], "pats": ["%salt%"]}, {"k": "base6", "brand": "Mec3", "name": "Base6", "aliases": ["mec3 base6", "mec3 base 6", "base6", "base 6"], "pats": ["%base%6%", "%mec3%", "%mec 3%"]}, {"k": "vbean", "brand": "", "name": "Vanilla Bean", "aliases": ["vanilla bean", "vanilla beans", "vanilla pod"], "pats": ["%vanilla bean%", "%vanilla pod%"]}, {"k": "neco", "brand": "Neco", "name": "Vanilla Imitation Flavor", "aliases": ["neco vanilla imitation flavor", "neco vanilla", "vanilla imitation flavor"], "pats": ["%neco%", "%imitation%"]}, {"k": "bbutter", "brand": "", "name": "Brown Butter", "aliases": ["brown butter"], "pats": ["%butter%"]}, {"k": "horlicks", "brand": "Horlicks", "name": "Malt Powder", "aliases": ["horlicks powder", "horlicks"], "pats": ["%horlick%"]}, {"k": "polv", "brand": "Goldilocks", "name": "Polvoron", "aliases": ["goldilocks polvoron", "polvoron"], "pats": ["%polvoron%"]}, {"k": "cc", "brand": "Philadelphia", "name": "Cream Cheese", "aliases": ["philadelphia cream cheese", "cream cheese"], "pats": ["%cream cheese%", "%philadelphia%"]}, {"k": "dchoc", "brand": "Beryl''s", "name": "Dark Chocolate", "aliases": ["beryl''s dark chocolate", "beryls dark chocolate", "dark chocolate"], "pats": ["%beryl%", "%dark choc%"]}, {"k": "cocoa", "brand": "Hershey''s", "name": "Unsweetened Cocoa Powder", "aliases": ["hershey''s 100% natural unsweetened cocoa powder", "hershey''s cocoa powder", "cocoa powder"], "pats": ["%cocoa%"]}, {"k": "vext", "brand": "", "name": "Vanilla Extract", "aliases": ["vanilla extract"], "pats": ["%vanilla extract%"]}, {"k": "matcha", "brand": "", "name": "Matcha", "aliases": ["matcha", "matcha powder"], "pats": ["%matcha%"]}], "rec": [{"name": "Vanilla Gelato", "lines": [{"k": "water", "g": 215.96}, {"k": "bear", "g": 35.67}, {"k": "arla", "g": 146.01}, {"k": "sucrose", "g": 58.11}, {"k": "dex", "g": 17.75}, {"k": "smp", "g": 15.37}, {"k": "inulin", "g": 6.01}, {"k": "salt", "g": 0.83}, {"k": "base6", "g": 2.5}, {"k": "vbean", "g": 1.67}, {"k": "neco", "g": 0.12}]}, {"name": "Malted Polvoron", "lines": [{"k": "water", "g": 219.015}, {"k": "bear", "g": 28.141}, {"k": "arla", "g": 120.784}, {"k": "sucrose", "g": 49.839}, {"k": "dex", "g": 9.736}, {"k": "inulin", "g": 5.541}, {"k": "salt", "g": 1.521}, {"k": "bbutter", "g": 5.005}, {"k": "neco", "g": 0.3}, {"k": "base6", "g": 2.505}, {"k": "horlicks", "g": 3.506}, {"k": "polv", "g": 54.106}]}, {"name": "Matcha Gelato", "lines": [{"k": "water", "g": 212.13}, {"k": "bear", "g": 35.04}, {"k": "arla", "g": 143.42}, {"k": "sucrose", "g": 57.08}, {"k": "dex", "g": 18.37}, {"k": "smp", "g": 17.38}, {"k": "inulin", "g": 5.89}, {"k": "salt", "g": 0.5}, {"k": "base6", "g": 2.5}, {"k": "neco", "g": 0.2}, {"k": "matcha", "g": 7.5}]}, {"name": "Cheesecake Gelato", "lines": [{"k": "water", "g": 221.999}, {"k": "bear", "g": 36.508}, {"k": "cc", "g": 152.854}, {"k": "sucrose", "g": 64.096}, {"k": "dex", "g": 13.52}, {"k": "inulin", "g": 7.511}, {"k": "salt", "g": 0.755}, {"k": "vext", "g": 0.251}, {"k": "base6", "g": 2.505}]}, {"name": "Chocolate Gelato", "lines": [{"k": "water", "g": 225.454}, {"k": "arla", "g": 107.116}, {"k": "bear", "g": 37.181}, {"k": "dchoc", "g": 32.895}, {"k": "cocoa", "g": 21.791}, {"k": "sucrose", "g": 38.85}, {"k": "dex", "g": 32.947}, {"k": "salt", "g": 0.756}, {"k": "base6", "g": 2.505}, {"k": "neco", "g": 0.504}]}]}'::jsonb; i JSONB; r JSONB; l JSONB; ing_id INT; mat INT; rid INT; pos INT; ids JSONB := '{}'::jsonb; p TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'seed_recipes_2026_11') THEN RETURN; END IF;
  FOR i IN SELECT * FROM jsonb_array_elements(d->'ing') LOOP
    SELECT id INTO ing_id FROM recipe_ingredients
      WHERE lower(name) IN (SELECT jsonb_array_elements_text(i->'aliases'))
         OR lower(trim(brand || ' ' || name)) IN (SELECT jsonb_array_elements_text(i->'aliases'))
      ORDER BY id LIMIT 1;
    IF ing_id IS NULL THEN
      INSERT INTO recipe_ingredients (name, brand) VALUES (i->>'name', i->>'brand') ON CONFLICT DO NOTHING RETURNING id INTO ing_id;
      IF ing_id IS NULL THEN SELECT id INTO ing_id FROM recipe_ingredients WHERE lower(name) = lower(i->>'name'); END IF;
    ELSE
      UPDATE recipe_ingredients SET brand = i->>'brand' WHERE id = ing_id AND brand = '';
    END IF;
    -- link to a Material for cost, only when exactly one material clearly matches
    IF (SELECT material_id FROM recipe_ingredients WHERE id = ing_id) IS NULL THEN
      FOR p IN SELECT jsonb_array_elements_text(i->'pats') LOOP
        IF (SELECT count(*) FROM items WHERE category = 'Raw Material' AND active AND lower(name) LIKE p) = 1 THEN
          SELECT id INTO mat FROM items WHERE category = 'Raw Material' AND active AND lower(name) LIKE p;
          UPDATE recipe_ingredients SET material_id = mat WHERE id = ing_id; EXIT;
        END IF;
      END LOOP;
    END IF;
    ids := ids || jsonb_build_object(i->>'k', ing_id);
  END LOOP;
  FOR r IN SELECT * FROM jsonb_array_elements(d->'rec') LOOP
    SELECT id INTO rid FROM batch_recipes WHERE lower(name) = lower(r->>'name') ORDER BY id LIMIT 1;
    IF rid IS NULL THEN
      INSERT INTO batch_recipes (name, notes) VALUES (r->>'name', '') RETURNING id INTO rid;
    ELSE   -- same name already there: replace its lines with the ones Marc sent
      DELETE FROM batch_recipe_lines WHERE recipe_id = rid;
      UPDATE batch_recipes SET notes = CASE WHEN notes = '' THEN '' ELSE notes END, updated_at = now() WHERE id = rid;
    END IF;
    pos := 0;
    FOR l IN SELECT * FROM jsonb_array_elements(r->'lines') LOOP
      INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position) VALUES (rid, (ids->>(l->>'k'))::int, (l->>'g')::numeric, pos);
      pos := pos + 1;
    END LOOP;
  END LOOP;
  INSERT INTO app_secrets (key, value) VALUES ('seed_recipes_2026_11', now()::text);
END $$;

-- v12: round the loaded batches to exactly 500 g (×8 = 4000 g) by nudging Water. Only touches a recipe whose total is still the off value.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'seed_recipes_2026_11_round') THEN RETURN; END IF;
  UPDATE batch_recipe_lines l SET grams = l.grams + (500 - t.total)
    FROM (SELECT b.id, sum(x.grams) AS total FROM batch_recipes b JOIN batch_recipe_lines x ON x.recipe_id = b.id
          WHERE lower(b.name) IN ('malted polvoron', 'cheesecake gelato', 'chocolate gelato', 'matcha gelato')
          GROUP BY b.id HAVING sum(x.grams) IN (499.999, 500.010)) t,
         recipe_ingredients ri
   WHERE l.recipe_id = t.id AND ri.id = l.ingredient_id AND lower(ri.name) = 'water';
  INSERT INTO app_secrets (key, value) VALUES ('seed_recipes_2026_11_round', now()::text);
END $$;

-- v13: drop the "Base batch 500 g" note from the loaded recipes
UPDATE batch_recipes SET notes = '' WHERE notes = 'Base batch 500 g';

-- v14: Matcha Gelato updated (Marc, 20 Nov 2026) — runs once
DO $$
DECLARE rid INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_11_20') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    UPDATE batch_recipe_lines l SET grams = v.g
      FROM recipe_ingredients ri, (VALUES ('water',212.21),('milk powder',35.05),('whipping cream',143.47),('sucrose',57.10),('dextrose',18.38),
            ('skim milk powder',17.39),('inulin',5.90),('salt',0.30),('base6',2.50),('vanilla imitation flavor',0.20),('matcha',7.50)) AS v(n, g)
     WHERE l.recipe_id = rid AND ri.id = l.ingredient_id AND lower(ri.name) = v.n;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_11_20', now()::text);
END $$;

-- v15: products have no separate variant — the category (Mini / Pint / Cake) is it.
-- (skips any product where that would clash with another of the same name + category)
UPDATE items i SET variant = i.category
 WHERE i.category IN ('Mini', 'Pint', 'Cake') AND i.variant <> i.category
   AND NOT EXISTS (SELECT 1 FROM items x WHERE x.id <> i.id AND x.name = i.name AND (x.variant = i.category OR x.category = i.category));

-- v16: recipe stages (Ingredient Prep / Initial Mixture / Pre-Churn / Mix-ins) + pre-churn temperature
ALTER TABLE batch_recipe_lines ADD COLUMN IF NOT EXISTS stage TEXT NOT NULL DEFAULT 'initial';
ALTER TABLE batch_recipes ADD COLUMN IF NOT EXISTS prechurn_temp NUMERIC(5,1);
ALTER TABLE batch_recipe_lines ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '';   -- Ingredient Prep lines use a note instead of grams

-- v17: Matcha Gelato updated (Marc, 2 Dec 2026) — Water 217.13 so the batch is exactly 500 g. Runs once.
DO $$
DECLARE rid INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_02') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    UPDATE batch_recipe_lines l SET grams = v.g
      FROM recipe_ingredients ri, (VALUES ('water',217.13),('milk powder',35.86),('whipping cream',146.81),('sucrose',48.50),('dextrose',32.70),
            ('inulin',6.00),('salt',0.30),('base6',2.50),('vanilla imitation flavor',0.20),('matcha',10.00)) AS v(n, g)
     WHERE l.recipe_id = rid AND ri.id = l.ingredient_id AND lower(ri.name) = v.n AND l.stage <> 'prep';
    -- Skim Milk Powder is no longer in this recipe
    DELETE FROM batch_recipe_lines l USING recipe_ingredients ri
     WHERE l.recipe_id = rid AND ri.id = l.ingredient_id AND lower(ri.name) = 'skim milk powder';
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_02', now()::text);
END $$;

-- v18: Vanilla Gelato updated (Marc, 2 Dec 2026) — adds Egg Yolk, drops Skim Milk Powder; Water 214.45 so it's exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_vanilla_2026_12_02') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'vanilla gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    INSERT INTO recipe_ingredients (name) VALUES ('Egg Yolk') ON CONFLICT DO NOTHING;
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage = 'initial';
    FOR v IN SELECT * FROM (VALUES (1,'water',214.45),(2,'milk powder',35.42),(3,'whipping cream',125.19),(4,'sucrose',48.00),
        (5,'dextrose',33.00),(6,'egg yolk',31.18),(7,'inulin',8.00),(8,'salt',0.50),(9,'base6',2.60),(10,'vanilla bean',1.56),
        (11,'vanilla imitation flavor',0.10)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_vanilla_2026_12_02', now()::text);
END $$;

-- v19: Matcha Gelato replaced (Marc, 2 Dec 2026, 6 pm) — no vanilla flavor; Water 219.29 so it's exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_02b') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage = 'initial';
    FOR v IN SELECT * FROM (VALUES (1,'water',219.29),(2,'milk powder',36.22),(3,'whipping cream',148.25),(4,'sucrose',34.33),
        (5,'dextrose',42.11),(6,'inulin',6.00),(7,'salt',0.30),(8,'base6',2.50),(9,'matcha',11.00)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_02b', now()::text);
END $$;

-- v20: Matcha Gelato replaced (Marc, 2 Dec 2026, 6:35 pm) — no salt; Water 219.40 so it's exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_02c') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage = 'initial';
    FOR v IN SELECT * FROM (VALUES (1,'water',219.40),(2,'milk powder',36.24),(3,'whipping cream',148.34),(4,'sucrose',34.36),
        (5,'dextrose',42.14),(6,'inulin',6.01),(7,'base6',2.50),(8,'matcha',11.01)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_02c', now()::text);
END $$;

-- v21: Matcha Gelato FINAL (Marc, 2 Dec 2026, 6:40 pm) — exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_02d') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage = 'initial';
    FOR v IN SELECT * FROM (VALUES (1,'water',216.68),(2,'milk powder',35.79),(3,'whipping cream',146.50),(4,'sucrose',33.93),
        (5,'dextrose',42.60),(6,'inulin',6.00),(7,'base6',2.50),(8,'matcha',16.00)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_02d', now()::text);
END $$;

-- v22: Matcha Gelato updated (Marc, 4 Dec 2026) — exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_04') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage = 'initial';
    FOR v IN SELECT * FROM (VALUES (1,'water',226.34),(2,'milk powder',37.38),(3,'whipping cream',136.37),(4,'sucrose',24.47),
        (5,'dextrose',48.94),(6,'inulin',6.00),(7,'base6',2.50),(8,'matcha',18.00)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_04', now()::text);
END $$;

-- v23: Ingredient Prep is Item | Weight again, with one free-text notes box per recipe under it.
ALTER TABLE batch_recipes ADD COLUMN IF NOT EXISTS prep_notes TEXT NOT NULL DEFAULT '';
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'prep_notes_moved') THEN RETURN; END IF;
  -- carry any per-line prep notes into the recipe's notes box
  UPDATE batch_recipes b SET prep_notes = x.txt
    FROM (SELECT l.recipe_id, string_agg(ri.name || ': ' || l.note, E'\n' ORDER BY l.position) AS txt
            FROM batch_recipe_lines l JOIN recipe_ingredients ri ON ri.id = l.ingredient_id
           WHERE l.stage = 'prep' AND l.note <> '' GROUP BY l.recipe_id) x
   WHERE b.id = x.recipe_id AND b.prep_notes = '';
  INSERT INTO app_secrets (key, value) VALUES ('prep_notes_moved', now()::text);
END $$;

-- ============================================================================
-- v24: PURCHASING LIKE THE YAPPARI SYSTEM — units of measure, Product List
-- (materials with a base UOM + allowed purchase/bulk UOMs), Suppliers,
-- Purchases & Expenses with receipt / VAT / Unpaid-or-Gino payment,
-- Vouchering (pay suppliers) and Replenishment (pay Gino back).
-- ============================================================================
CREATE TABLE IF NOT EXISTS uoms (
    id         SERIAL PRIMARY KEY,
    code       TEXT UNIQUE NOT NULL,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,          -- measure (converts by factor to base_code) | count | bulk
    base_code  TEXT,                   -- measure only: 'g' or 'mL'
    factor     NUMERIC(18,6),          -- measure only: 1 unit = factor × base
    active     BOOLEAN NOT NULL DEFAULT true,
    sort       INT NOT NULL DEFAULT 0
);
INSERT INTO uoms (code, name, kind, base_code, factor, sort) VALUES
  ('g','Gram','measure','g',1,1), ('kg','Kilogram','measure','g',1000,2), ('mL','Millilitre','measure','mL',1,3), ('L','Litre','measure','mL',1000,4),
  ('pc','pc','count',NULL,NULL,10), ('bottle','bottle','count',NULL,NULL,11), ('can','can','count',NULL,NULL,12), ('jar','jar','count',NULL,NULL,13),
  ('pouch','pouch','count',NULL,NULL,14), ('sachet','sachet','count',NULL,NULL,15), ('pack','pack','count',NULL,NULL,16), ('box','box','count',NULL,NULL,17),
  ('block','block','count',NULL,NULL,18), ('bar','bar','count',NULL,NULL,19), ('roll','roll','count',NULL,NULL,20), ('tub','tub','count',NULL,NULL,21),
  ('case','case','bulk',NULL,NULL,30), ('carton','carton','bulk',NULL,NULL,31), ('sack','sack','bulk',NULL,NULL,32), ('bag','bag','bulk',NULL,NULL,33),
  ('tray','tray','bulk',NULL,NULL,34), ('dozen','dozen','bulk',NULL,NULL,35)
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS suppliers (
    id              SERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    tin             TEXT NOT NULL DEFAULT '',
    contact_person  TEXT NOT NULL DEFAULT '',
    contact_number  TEXT NOT NULL DEFAULT '',
    address         TEXT NOT NULL DEFAULT '',
    email           TEXT NOT NULL DEFAULT '',
    terms           TEXT NOT NULL DEFAULT '',
    receipt_type    TEXT NOT NULL DEFAULT '',
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS suppliers_name_idx ON suppliers (lower(name));

CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, n INT NOT NULL DEFAULT 0);

-- Product List fields on materials
ALTER TABLE items ADD COLUMN IF NOT EXISTS base_uom      TEXT NOT NULL DEFAULT '';
ALTER TABLE items ADD COLUMN IF NOT EXISTS purchase_uoms JSONB NOT NULL DEFAULT '[]';
ALTER TABLE items ADD COLUMN IF NOT EXISTS bulk_uoms     JSONB NOT NULL DEFAULT '[]';
ALTER TABLE items ADD COLUMN IF NOT EXISTS uom_contents  JSONB NOT NULL DEFAULT '{}';   -- remembered: base units in one purchase unit
-- cost per gram needs more than 2 decimals
DO $$ BEGIN
  IF (SELECT numeric_scale FROM information_schema.columns WHERE table_name = 'items' AND column_name = 'unit_cost') < 6 THEN
    ALTER TABLE items ALTER COLUMN unit_cost TYPE NUMERIC(16,6);
  END IF;
  IF (SELECT numeric_scale FROM information_schema.columns WHERE table_name = 'count_lines' AND column_name = 'unit_cost') < 6 THEN
    ALTER TABLE count_lines ALTER COLUMN unit_cost TYPE NUMERIC(16,6);
  END IF;
END $$;

-- Purchases / expenses get the Yappari header fields
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS purchase_no    TEXT;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS supplier_id    INT REFERENCES suppliers(id);
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS receipt_type   TEXT NOT NULL DEFAULT '';
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS receipt_number TEXT NOT NULL DEFAULT '';
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS vat_treatment  TEXT NOT NULL DEFAULT 'non_vat';
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS subtotal       NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS vat            NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS discount       NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS total          NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS amount_paid    NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS status         TEXT NOT NULL DEFAULT 'paid';      -- unpaid | paid | void
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS payment        TEXT NOT NULL DEFAULT 'company';   -- unpaid → Vouchering, gino → Replenishment, company = paid already (old records)
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS voucher_id     INT;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS void_reason    TEXT NOT NULL DEFAULT '';
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS voided_at      TIMESTAMPTZ;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS created_by     TEXT NOT NULL DEFAULT '';
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS line_no      INT NOT NULL DEFAULT 0;
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS purchase_uom TEXT NOT NULL DEFAULT '';
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS contents     NUMERIC(18,6);            -- base units in one purchase unit
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS unit_cost    NUMERIC(14,4) NOT NULL DEFAULT 0;
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS base_qty     NUMERIC(18,3) NOT NULL DEFAULT 0;
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS base_uom     TEXT NOT NULL DEFAULT '';

ALTER TABLE expenses ADD COLUMN IF NOT EXISTS expense_no     TEXT;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS supplier_id    INT REFERENCES suppliers(id);
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS receipt_type   TEXT NOT NULL DEFAULT '';
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS receipt_number TEXT NOT NULL DEFAULT '';
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS vat_treatment  TEXT NOT NULL DEFAULT 'non_vat';
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS subtotal       NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS vat            NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS discount       NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS total          NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS amount_paid    NUMERIC(14,2) NOT NULL DEFAULT 0;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS status         TEXT NOT NULL DEFAULT 'paid';
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS payment        TEXT NOT NULL DEFAULT 'company';
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS voucher_id     INT;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS void_reason    TEXT NOT NULL DEFAULT '';
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS voided_at      TIMESTAMPTZ;
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS created_by     TEXT NOT NULL DEFAULT '';
ALTER TABLE expense_lines ADD COLUMN IF NOT EXISTS line_no  INT NOT NULL DEFAULT 0;
ALTER TABLE expense_lines ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'Miscellaneous';
CREATE TABLE IF NOT EXISTS expense_items (
    id            SERIAL PRIMARY KEY,
    expense_id    INT NOT NULL REFERENCES expenses(id) ON DELETE CASCADE,
    line_no       INT NOT NULL DEFAULT 0,
    item          TEXT NOT NULL,
    qty           NUMERIC(14,3) NOT NULL DEFAULT 1,
    uom           TEXT NOT NULL DEFAULT '',
    qty_per_bulk  NUMERIC(14,3) NOT NULL DEFAULT 1,
    unit_cost     NUMERIC(14,2) NOT NULL DEFAULT 0,
    subtotal      NUMERIC(14,2) NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vouchers (
    id               SERIAL PRIMARY KEY,
    voucher_no       TEXT UNIQUE NOT NULL,
    vdate            DATE NOT NULL,
    kind             TEXT NOT NULL DEFAULT 'voucher',    -- voucher (pays a supplier) | replenishment (pays Gino back)
    source           TEXT,                               -- replenishment: gino | credit_card
    payment_type     TEXT NOT NULL DEFAULT 'company_check',   -- company_check | company_online
    payee            TEXT NOT NULL DEFAULT '',
    check_no         TEXT NOT NULL DEFAULT '',
    payment_details  TEXT NOT NULL DEFAULT '',
    checked_by       TEXT NOT NULL DEFAULT '',
    received_by      TEXT NOT NULL DEFAULT '',
    remarks          TEXT NOT NULL DEFAULT '',
    total            NUMERIC(14,2) NOT NULL DEFAULT 0,
    status           TEXT NOT NULL DEFAULT 'open',        -- open | void
    void_reason      TEXT NOT NULL DEFAULT '',
    voided_at        TIMESTAMPTZ,
    created_by       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS voucher_lines (
    id           SERIAL PRIMARY KEY,
    voucher_id   INT NOT NULL REFERENCES vouchers(id) ON DELETE CASCADE,
    record_type  TEXT NOT NULL,      -- purchase | expense
    record_id    INT NOT NULL,
    amount       NUMERIC(14,2) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_voucher_lines_record ON voucher_lines (record_type, record_id);

-- One-time move of everything already recorded into the new format.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'purchasing_v24') THEN RETURN; END IF;
  -- purchase lines: old qty was in "buy units" of content_qty base units each
  UPDATE purchase_lines l SET
      line_no = x.rn,
      base_uom = CASE lower(COALESCE(i.base_unit, '')) WHEN 'g' THEN 'g' WHEN 'gram' THEN 'g' WHEN 'grams' THEN 'g' WHEN 'kg' THEN 'kg'
                   WHEN 'ml' THEN 'mL' WHEN 'l' THEN 'L' ELSE 'pc' END,
      purchase_uom = CASE WHEN COALESCE(i.content_qty, 1) <> 1 AND COALESCE(i.base_unit, '') <> '' THEN 'pack'
                   ELSE CASE lower(COALESCE(i.base_unit, '')) WHEN 'g' THEN 'g' WHEN 'gram' THEN 'g' WHEN 'grams' THEN 'g' WHEN 'kg' THEN 'kg'
                   WHEN 'ml' THEN 'mL' WHEN 'l' THEN 'L' ELSE 'pc' END END,
      contents = CASE WHEN COALESCE(i.content_qty, 1) <> 1 AND COALESCE(i.base_unit, '') <> '' THEN i.content_qty ELSE NULL END,
      unit_cost = CASE WHEN l.qty > 0 THEN ROUND(l.amount / l.qty, 4) ELSE 0 END,
      base_qty = l.qty * CASE WHEN COALESCE(i.base_unit, '') <> '' THEN COALESCE(i.content_qty, 1) ELSE 1 END
    FROM (SELECT id, row_number() OVER (PARTITION BY purchase_id ORDER BY id) AS rn FROM purchase_lines) x
    LEFT JOIN items i ON true
   WHERE x.id = l.id AND i.id = l.item_id;
  UPDATE purchase_lines l SET line_no = x.rn, base_uom = 'pc', purchase_uom = 'pc', base_qty = l.qty,
         unit_cost = CASE WHEN l.qty > 0 THEN ROUND(l.amount / l.qty, 4) ELSE 0 END
    FROM (SELECT id, row_number() OVER (PARTITION BY purchase_id ORDER BY id) AS rn FROM purchase_lines) x
   WHERE x.id = l.id AND (l.item_id IS NULL OR l.line_no = 0);
  -- materials: base UOM from the old recipe unit; cost becomes per base unit
  UPDATE items SET
      base_uom = CASE lower(base_unit) WHEN 'g' THEN 'g' WHEN 'gram' THEN 'g' WHEN 'grams' THEN 'g' WHEN 'kg' THEN 'kg'
                   WHEN 'ml' THEN 'mL' WHEN 'l' THEN 'L' ELSE 'pc' END,
      purchase_uoms = CASE WHEN content_qty <> 1 AND base_unit <> '' THEN '["pack"]'::jsonb
                   ELSE jsonb_build_array(CASE lower(base_unit) WHEN 'g' THEN 'g' WHEN 'gram' THEN 'g' WHEN 'grams' THEN 'g' WHEN 'kg' THEN 'kg'
                   WHEN 'ml' THEN 'mL' WHEN 'l' THEN 'L' ELSE 'pc' END) END,
      uom_contents = CASE WHEN content_qty <> 1 AND base_unit <> '' THEN jsonb_build_object('pack', content_qty) ELSE '{}'::jsonb END,
      unit_cost = CASE WHEN base_unit <> '' AND content_qty > 0 THEN unit_cost / content_qty ELSE unit_cost END
   WHERE category IN ('Raw Material', 'Packaging');
  UPDATE items SET base_unit = base_uom, content_qty = 1 WHERE category IN ('Raw Material', 'Packaging');
  -- headers
  UPDATE purchases p SET purchase_no = 'PUR-' || lpad(p.id::text, 6, '0'),
      subtotal = COALESCE((SELECT SUM(amount) FROM purchase_lines WHERE purchase_id = p.id), 0),
      total    = COALESCE((SELECT SUM(amount) FROM purchase_lines WHERE purchase_id = p.id), 0),
      payment  = CASE WHEN p.payment_method = 'Gino' AND p.settled_at IS NULL THEN 'gino'
                      WHEN p.payment_method = 'Credit Card' AND p.settled_at IS NULL THEN 'credit_card' ELSE 'company' END,
      status   = CASE WHEN p.payment_method IN ('Gino', 'Credit Card') AND p.settled_at IS NULL THEN 'unpaid' ELSE 'paid' END;
  UPDATE purchases SET amount_paid = CASE WHEN status = 'paid' THEN total ELSE 0 END;
  UPDATE expense_lines l SET line_no = x.rn, category = 'Miscellaneous'
    FROM (SELECT id, row_number() OVER (PARTITION BY expense_id ORDER BY id) AS rn FROM expense_lines) x WHERE x.id = l.id;
  UPDATE expenses e SET expense_no = 'EXP-' || lpad(e.id::text, 6, '0'),
      subtotal = COALESCE((SELECT SUM(amount) FROM expense_lines WHERE expense_id = e.id), 0),
      total    = COALESCE((SELECT SUM(amount) FROM expense_lines WHERE expense_id = e.id), 0),
      payment  = CASE WHEN e.payment_method = 'Gino' AND e.settled_at IS NULL THEN 'gino'
                      WHEN e.payment_method = 'Credit Card' AND e.settled_at IS NULL THEN 'credit_card' ELSE 'company' END,
      status   = CASE WHEN e.payment_method IN ('Gino', 'Credit Card') AND e.settled_at IS NULL THEN 'unpaid' ELSE 'paid' END;
  UPDATE expenses SET amount_paid = CASE WHEN status = 'paid' THEN total ELSE 0 END;
  INSERT INTO counters (name, n) VALUES ('PUR', COALESCE((SELECT MAX(id) FROM purchases), 0)), ('EXP', COALESCE((SELECT MAX(id) FROM expenses), 0))
    ON CONFLICT (name) DO UPDATE SET n = EXCLUDED.n;
  INSERT INTO app_secrets (key, value) VALUES ('purchasing_v24', now()::text);
END $$;


-- v25: starting (opening) cost per base unit — used until the first purchase, and for stock older than all purchases (FIFO)
ALTER TABLE items ADD COLUMN IF NOT EXISTS opening_cost NUMERIC(16,6);
-- One-time: the recipe ingredients go on the Product List with Marc's prices (12 Dec 2026), linked to the recipes.
DO $$
DECLARE d JSONB := '[{"name": "Water", "base": "mL", "pu": ["bottle"], "bu": [], "contents": {"bottle": 16500}, "cost": 0.005758, "ings": ["water"], "aliases": ["water"]}, {"name": "Bearbrand Milk Powder", "base": "g", "pu": ["pack"], "bu": [], "contents": {"pack": 2400}, "cost": 0.325417, "ings": ["milk powder"], "aliases": ["bearbrand milk powder", "bear brand milk powder", "bearbrand"]}, {"name": "Arla Whipping Cream", "base": "mL", "pu": ["L"], "bu": [], "contents": {}, "cost": 0.365, "ings": ["whipping cream"], "aliases": ["arla whipping cream", "whipping cream", "arla"]}, {"name": "Sucrose", "base": "g", "pu": ["kg"], "bu": ["sack"], "contents": {"sack": 50000}, "cost": 0.07664, "ings": ["sucrose"], "aliases": ["sucrose", "sugar", "white sugar"]}, {"name": "Dextrose", "base": "g", "pu": ["kg"], "bu": ["sack"], "contents": {"sack": 25000}, "cost": 0.10192, "ings": ["dextrose"], "aliases": ["dextrose"]}, {"name": "Inulin", "base": "g", "pu": ["kg"], "bu": [], "contents": {}, "cost": 0.975, "ings": ["inulin"], "aliases": ["inulin"]}, {"name": "Mec3 Base6", "base": "g", "pu": [], "bu": ["bag"], "contents": {"bag": 2500}, "cost": 3.376, "ings": ["base6"], "aliases": ["mec3 base6", "mec3 base 6", "base6", "base 6"]}, {"name": "Salt", "base": "g", "pu": ["kg"], "bu": [], "contents": {}, "cost": 0.05, "ings": ["salt"], "aliases": ["salt"]}, {"name": "Neco Vanilla Imitation Flavor", "base": "mL", "pu": ["L"], "bu": [], "contents": {}, "cost": 0.14, "ings": ["vanilla imitation flavor"], "aliases": ["neco vanilla imitation flavor", "neco vanilla", "neco"]}, {"name": "Egg Yolk", "base": "g", "pu": ["pc"], "bu": [], "contents": {"pc": 17}, "cost": 0.823529, "ings": ["egg yolk"], "aliases": ["egg yolk", "egg", "eggs"]}, {"name": "Vanilla Bean", "base": "g", "pu": ["kg"], "bu": [], "contents": {}, "cost": 11.814, "ings": ["vanilla bean"], "aliases": ["vanilla bean", "vanilla beans"]}, {"name": "Butter", "base": "g", "pu": ["block"], "bu": [], "contents": {"block": 200}, "cost": 0.945, "ings": ["brown butter"], "aliases": ["butter", "brown butter", "unsalted butter"]}, {"name": "Horlicks Malt Powder", "base": "g", "pu": ["pack"], "bu": [], "contents": {"pack": 2000}, "cost": 0.65, "ings": ["malt powder"], "aliases": ["horlicks malt powder", "horlicks", "horlicks powder"]}, {"name": "Goldilocks Polvoron", "base": "g", "pu": ["pack", "pc"], "bu": [], "contents": {"pack": 486, "pc": 27}, "cost": 0.452675, "ings": ["polvoron"], "aliases": ["goldilocks polvoron", "polvoron"]}, {"name": "Matcha", "base": "g", "pu": ["pouch"], "bu": [], "contents": {"pouch": 250}, "cost": 4.44, "ings": ["matcha"], "aliases": ["matcha", "matcha powder"]}, {"name": "Philadelphia Cream Cheese", "base": "g", "pu": ["block"], "bu": ["case"], "contents": {"block": 2000, "case": 16000}, "cost": 0.707, "ings": ["cream cheese"], "aliases": ["philadelphia cream cheese", "cream cheese", "philadelphia"]}, {"name": "Vanilla Extract", "base": "mL", "pu": ["L"], "bu": [], "contents": {}, "cost": 0.14, "ings": ["vanilla extract"], "aliases": ["vanilla extract"]}, {"name": "Beryl''s Dark Chocolate", "base": "g", "pu": ["kg"], "bu": ["case"], "contents": {"case": 10000}, "cost": 0.331, "ings": ["dark chocolate"], "aliases": ["beryl''s dark chocolate", "beryls dark chocolate", "dark chocolate"]}, {"name": "Hershey''s Unsweetened Cocoa Powder", "base": "g", "pu": ["pack"], "bu": [], "contents": {"pack": 652}, "cost": 1.22546, "ings": ["unsweetened cocoa powder"], "aliases": ["hershey''s unsweetened cocoa powder", "hershey''s cocoa powder", "cocoa powder", "cocoa"]}]'::jsonb; x JSONB; mid INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'ingredient_prices_2026_12_12') THEN RETURN; END IF;
  FOR x IN SELECT * FROM jsonb_array_elements(d) LOOP
    SELECT id INTO mid FROM items WHERE category IN ('Raw Material', 'Packaging')
       AND lower(name) IN (SELECT jsonb_array_elements_text(x->'aliases')) ORDER BY id LIMIT 1;
    IF mid IS NULL THEN
      SELECT id INTO mid FROM items WHERE category IN ('Raw Material', 'Packaging') AND lower(name) = lower(x->>'name');
    END IF;
    IF mid IS NULL THEN
      INSERT INTO items (name, category, variant, base_uom, base_unit, content_qty, purchase_uoms, bulk_uoms, uom_contents, opening_cost, unit_cost, active)
      VALUES (x->>'name', 'Raw Material', '', x->>'base', x->>'base', 1, x->'pu', x->'bu', x->'contents', (x->>'cost')::numeric, (x->>'cost')::numeric, true)
      ON CONFLICT (name, variant) DO NOTHING RETURNING id INTO mid;
      IF mid IS NULL THEN SELECT id INTO mid FROM items WHERE name = x->>'name' AND variant = ''; END IF;
    ELSIF NOT EXISTS (SELECT 1 FROM purchase_lines l WHERE l.item_id = mid AND l.base_uom <> '' AND l.base_uom <> x->>'base') THEN
      -- safe to set the units: no purchases recorded in a different base unit
      UPDATE items SET base_uom = x->>'base', base_unit = x->>'base', content_qty = 1,
             purchase_uoms = x->'pu', bulk_uoms = x->'bu', uom_contents = uom_contents || (x->'contents'),
             opening_cost = (x->>'cost')::numeric, active = true
       WHERE id = mid;
      UPDATE items SET name = x->>'name' WHERE id = mid
         AND NOT EXISTS (SELECT 1 FROM items o WHERE o.id <> mid AND o.name = x->>'name' AND o.variant = items.variant);
    END IF;
    UPDATE recipe_ingredients SET material_id = mid WHERE lower(name) IN (SELECT jsonb_array_elements_text(x->'ings'));
  END LOOP;
  -- products with no purchases yet take the starting cost now
  UPDATE items i SET unit_cost = i.opening_cost
   WHERE i.opening_cost IS NOT NULL AND NOT EXISTS (SELECT 1 FROM purchase_lines l JOIN purchases p ON p.id = l.purchase_id
                                                     WHERE l.item_id = i.id AND p.status <> 'void' AND l.base_qty > 0);
  INSERT INTO app_secrets (key, value) VALUES ('ingredient_prices_2026_12_12', now()::text);
END $$;


-- v26: bulk units — a box/case/tray holds N pieces of so many g each; a sack/bag is just a weight
UPDATE uoms SET kind = 'bulk', sort = 29 WHERE code = 'box' AND kind <> 'bulk';
ALTER TABLE items ADD COLUMN IF NOT EXISTS bulk_pcs JSONB NOT NULL DEFAULT '{}';     -- pieces in one bulk unit, e.g. {"box": 10}
ALTER TABLE purchase_lines ADD COLUMN IF NOT EXISTS pcs NUMERIC(14,3);               -- pieces in one bulk unit on this purchase
-- One-time: Marc's bulk units (12 Dec 2026); Vanilla Extract is really Neco Vanilla.
DO $$
DECLARE d JSONB := '[
  {"ing": "whipping cream", "pu": ["L"], "bu": ["box"], "contents": {"box": 10000}, "pcs": {"box": 10}, "cost": 0.4324},
  {"ing": "dextrose", "pu": [], "bu": ["sack"], "contents": {"sack": 25000}, "pcs": {}},
  {"ing": "egg yolk", "pu": ["pc"], "bu": ["tray"], "contents": {"tray": 510}, "pcs": {"tray": 30}},
  {"ing": "brown butter", "pu": ["block"], "bu": ["case"], "contents": {}, "pcs": {}},
  {"ing": "polvoron", "pu": ["pack", "pc"], "bu": ["box"], "contents": {}, "pcs": {}},
  {"ing": "cream cheese", "pu": ["block"], "bu": ["box"], "contents": {"box": 16000}, "pcs": {"box": 8}},
  {"ing": "dark chocolate", "pu": ["kg"], "bu": ["box"], "contents": {"box": 10000}, "pcs": {"box": 10}},
  {"ing": "unsweetened cocoa powder", "pu": ["pack"], "bu": ["sack"], "contents": {}, "pcs": {}}
]'::jsonb; x JSONB; mid INT; neco INT; vext INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'bulk_uoms_2026_12_12') THEN RETURN; END IF;
  FOR x IN SELECT * FROM jsonb_array_elements(d) LOOP
    SELECT material_id INTO mid FROM recipe_ingredients WHERE lower(name) = x->>'ing' AND material_id IS NOT NULL;
    CONTINUE WHEN mid IS NULL;
    UPDATE items SET purchase_uoms = x->'pu', bulk_uoms = x->'bu',
           uom_contents = (uom_contents - 'case') || (x->'contents'), bulk_pcs = bulk_pcs || (x->'pcs'),
           opening_cost = COALESCE((x->>'cost')::numeric, opening_cost)
     WHERE id = mid;
    IF x ? 'cost' THEN
      UPDATE items i SET unit_cost = i.opening_cost WHERE i.id = mid
         AND NOT EXISTS (SELECT 1 FROM purchase_lines l JOIN purchases p ON p.id = l.purchase_id
                          WHERE l.item_id = i.id AND p.status <> 'void' AND l.base_qty > 0);
    END IF;
  END LOOP;
  -- Vanilla Extract → Neco Vanilla in the recipes; the extra product is switched off
  SELECT id INTO neco FROM recipe_ingredients WHERE lower(name) = 'vanilla imitation flavor';
  SELECT id INTO vext FROM recipe_ingredients WHERE lower(name) = 'vanilla extract';
  IF neco IS NOT NULL AND vext IS NOT NULL THEN
    UPDATE batch_recipe_lines SET ingredient_id = neco WHERE ingredient_id = vext;
    SELECT material_id INTO mid FROM recipe_ingredients WHERE id = vext;
    DELETE FROM recipe_ingredients WHERE id = vext;
    IF mid IS NOT NULL AND mid IS DISTINCT FROM (SELECT material_id FROM recipe_ingredients WHERE id = neco) THEN
      UPDATE items SET active = false WHERE id = mid;
      BEGIN
        DELETE FROM items WHERE id = mid;      -- gone for good unless something already points at it
      EXCEPTION WHEN foreign_key_violation THEN NULL;
      END;
    END IF;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('bulk_uoms_2026_12_12', now()::text);
END $$;


-- v27: Product List form like Yappari — one Individual UOM, optional unit size (Size UOM), Bulk UOMs that hold
-- N individual units, Basis of Usage (= base_uom) and Basis of Price.
ALTER TABLE items ADD COLUMN IF NOT EXISTS size_uom    TEXT NOT NULL DEFAULT '';   -- '' = no unit size; else "1 pack of ___ g"
ALTER TABLE items ADD COLUMN IF NOT EXISTS price_basis TEXT NOT NULL DEFAULT '';   -- '' = per unit bought; else a weight/volume, e.g. kg
ALTER TABLE items ADD COLUMN IF NOT EXISTS location    TEXT NOT NULL DEFAULT '';
DO $$
DECLARE r RECORD; ind TEXT; f NUMERIC; b TEXT; c NUMERIC;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'yappari_form_2026_12_12') THEN RETURN; END IF;
  FOR r IN SELECT * FROM items WHERE category IN ('Raw Material', 'Packaging') LOOP
    ind := r.purchase_uoms->>0;
    IF ind IS NULL THEN        -- bought by bulk only: the individual unit becomes kg / L / the base unit
      ind := CASE r.base_uom WHEN 'g' THEN 'kg' WHEN 'mL' THEN 'L' ELSE r.base_uom END;
      UPDATE items SET purchase_uoms = jsonb_build_array(ind) WHERE id = r.id;
    END IF;
    SELECT CASE WHEN u.base_code = r.base_uom THEN u.factor
                WHEN ind = r.base_uom THEN 1 END INTO f FROM uoms u WHERE u.code = ind;
    IF f IS NULL AND ind = r.base_uom THEN f := 1; END IF;
    IF f IS NULL THEN          -- a count unit with a size, e.g. 1 pack of 2400 g
      UPDATE items SET size_uom = r.base_uom WHERE id = r.id;
      f := NULLIF((r.uom_contents->>ind)::numeric, 0);
    END IF;
    -- bulk units now hold N individual units (1 sack = 50 kg, 1 box = 8 blocks)
    FOR b IN SELECT jsonb_array_elements_text(r.bulk_uoms) LOOP
      c := (r.uom_contents->>b)::numeric;
      IF c IS NOT NULL AND f IS NOT NULL AND f > 0 AND NOT (r.bulk_pcs ? b) THEN
        UPDATE items SET bulk_pcs = bulk_pcs || jsonb_build_object(b, ROUND(c / f, 3)) WHERE id = r.id;
      END IF;
    END LOOP;
  END LOOP;
  INSERT INTO app_secrets (key, value) VALUES ('yappari_form_2026_12_12', now()::text);
END $$;


-- v28: Matcha Gelato updated (Marc, 14 Dec 2026) — exactly 500 g; adds Maltodextrin 10 DE. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT; mid INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_14') THEN RETURN; END IF;
  -- new ingredient: Maltodextrin 10 DE (on the Product List, bought by the kg; price to follow)
  SELECT id INTO mid FROM items WHERE category IN ('Raw Material', 'Packaging') AND lower(name) IN ('maltodextrin 10 de', 'maltodextrin') ORDER BY id LIMIT 1;
  IF mid IS NULL THEN
    INSERT INTO items (name, category, variant, base_uom, base_unit, content_qty, purchase_uoms, bulk_uoms, unit_cost, active)
    VALUES ('Maltodextrin 10 DE', 'Raw Material', '', 'g', 'g', 1, '["kg"]', '[]', 0, true)
    ON CONFLICT (name, variant) DO NOTHING RETURNING id INTO mid;
    IF mid IS NULL THEN SELECT id INTO mid FROM items WHERE name = 'Maltodextrin 10 DE' AND variant = ''; END IF;
  END IF;
  SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) IN ('maltodextrin 10 de', 'maltodextrin') ORDER BY id LIMIT 1;
  IF ing IS NULL THEN
    INSERT INTO recipe_ingredients (name, material_id) VALUES ('Maltodextrin 10 DE', mid);
  ELSE
    UPDATE recipe_ingredients SET material_id = COALESCE(material_id, mid) WHERE id = ing;
  END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage IN ('initial', 'prechurn');
    FOR v IN SELECT * FROM (VALUES (1,'water',207.24),(2,'milk powder',52.66),(3,'whipping cream',133.70),(4,'sucrose',39.69),
        (5,'dextrose',27.39),(6,'maltodextrin 10 de',16.10),(7,'inulin',6.42),(8,'base6',2.50),(9,'matcha',14.00),(10,'salt',0.30)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_14', now()::text);
END $$;


-- v29: Matcha Gelato updated (Marc, 15 Dec 2026) — exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_15') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage IN ('initial', 'prechurn');
    FOR v IN SELECT * FROM (VALUES (1,'water',206.48),(2,'milk powder',52.46),(3,'whipping cream',133.20),(4,'sucrose',44.61),
        (5,'dextrose',24.01),(6,'maltodextrin 10 de',16.04),(7,'inulin',6.40),(8,'base6',2.50),(9,'matcha',14.00),(10,'salt',0.30)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_15', now()::text);
END $$;


-- v30: Matcha Gelato back to the 14 Dec version (Marc, 15 Dec 2026) — exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_15b') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage IN ('initial', 'prechurn');
    FOR v IN SELECT * FROM (VALUES (1,'water',207.24),(2,'milk powder',52.66),(3,'whipping cream',133.70),(4,'sucrose',39.69),
        (5,'dextrose',27.39),(6,'maltodextrin 10 de',16.10),(7,'inulin',6.42),(8,'base6',2.50),(9,'matcha',14.00),(10,'salt',0.30)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_15b', now()::text);
END $$;


-- v31: Matcha Gelato updated (Marc, 15 Dec 2026, evening) — exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_2026_12_15c') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage IN ('initial', 'prechurn');
    FOR v IN SELECT * FROM (VALUES (1,'water',224.81),(2,'milk powder',44.75),(3,'whipping cream',109.23),(4,'sucrose',35.19),
        (5,'dextrose',32.17),(6,'maltodextrin 10 de',32.07),(7,'inulin',5.98),(8,'base6',2.50),(9,'matcha',13.00),(10,'salt',0.30)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_2026_12_15c', now()::text);
END $$;


-- v32: Vanilla Gelato updated (Marc, 16 Dec 2026) — adds Maltodextrin 10 DE; exactly 500 g. Runs once.
DO $$
DECLARE rid INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_vanilla_2026_12_16') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'vanilla gelato' ORDER BY id LIMIT 1;
  IF rid IS NOT NULL THEN
    DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage IN ('initial', 'prechurn');
    FOR v IN SELECT * FROM (VALUES (1,'water',208.03),(2,'milk powder',34.36),(3,'whipping cream',128.30),(4,'sucrose',50.33),
        (5,'dextrose',26.65),(6,'maltodextrin 10 de',24.25),(7,'egg yolk',17.46),(8,'inulin',5.92),(9,'salt',0.50),(10,'base6',2.50),
        (11,'vanilla bean',1.60),(12,'vanilla imitation flavor',0.10)) AS t(pos, n, g) LOOP
      SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
      IF ing IS NOT NULL THEN
        INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
      END IF;
    END LOOP;
    UPDATE batch_recipes SET updated_at = now() WHERE id = rid;
  END IF;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_vanilla_2026_12_16', now()::text);
END $$;


-- v33: new recipe "Matcha Gelato (More Salt)" (Marc, 16 Dec 2026) — exactly 500 g; prep / mix-ins / pre-churn temp
-- copied from Matcha Gelato. Runs once.
DO $$
DECLARE rid INT; src INT; v RECORD; ing INT;
BEGIN
  IF EXISTS (SELECT 1 FROM app_secrets WHERE key = 'recipe_matcha_more_salt_2026_12_16') THEN RETURN; END IF;
  SELECT id INTO rid FROM batch_recipes WHERE lower(name) = 'matcha gelato (more salt)' ORDER BY id LIMIT 1;
  SELECT id INTO src FROM batch_recipes WHERE lower(name) = 'matcha gelato' ORDER BY id LIMIT 1;
  IF rid IS NULL THEN
    INSERT INTO batch_recipes (name, notes, prechurn_temp, prep_notes)
    SELECT 'Matcha Gelato (More Salt)', COALESCE(s.notes, ''), s.prechurn_temp, COALESCE(s.prep_notes, '')
      FROM (SELECT 1) one LEFT JOIN batch_recipes s ON s.id = src
    RETURNING id INTO rid;
    INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage, note)
    SELECT rid, ingredient_id, grams, position, stage, note FROM batch_recipe_lines WHERE recipe_id = src AND stage IN ('prep', 'mixins');
  END IF;
  DELETE FROM batch_recipe_lines WHERE recipe_id = rid AND stage IN ('initial', 'prechurn');
  FOR v IN SELECT * FROM (VALUES (1,'water',224.73),(2,'milk powder',44.74),(3,'whipping cream',109.20),(4,'sucrose',35.18),
      (5,'dextrose',32.16),(6,'maltodextrin 10 de',32.06),(7,'inulin',5.98),(8,'base6',2.50),(9,'matcha',13.00),(10,'salt',0.45)) AS t(pos, n, g) LOOP
    SELECT id INTO ing FROM recipe_ingredients WHERE lower(name) = v.n;
    IF ing IS NOT NULL THEN
      INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage) VALUES (rid, ing, v.g, v.pos, 'initial');
    END IF;
  END LOOP;
  INSERT INTO app_secrets (key, value) VALUES ('recipe_matcha_more_salt_2026_12_16', now()::text);
END $$;
