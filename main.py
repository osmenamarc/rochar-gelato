"""
Rochar Gelato — backend v2 (FastAPI + Postgres on Render)

Lean, single-operator design:
  • Master Products (gelato, raw materials, packaging)
  • Messenger-style open orders → completed sales (or voided, kept for audit)
  • Purchases and Expenses, with proof photos
  • Production log (record only)
  • Monthly inventory count → periodic COGS:
        COGS = Beginning Inventory + Purchases − Ending Inventory
  • Customers / resellers (custom price lists), receivables for credit
    sales, daily reconciliation with day locking, liabilities (Gino / card)

Everything except the health checks and login needs a logged-in session.
"""

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import List, Optional

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from fastapi import APIRouter, Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from urllib.parse import parse_qs, quote
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field


# ----------------------------------------------------------------------------
# Setup
# ----------------------------------------------------------------------------

DATABASE_URL = os.environ["DATABASE_URL"]   # injected by Render
MANILA_TZ = timezone(timedelta(hours=8))
SESSION_DAYS = 365          # and every use pushes it out again, so an active device never gets logged out
SCHEMA_FILE = Path(__file__).with_name("schema.sql")

SELL_CATEGORIES = ("Mini", "Pint", "Cake")               # finished goods — on the POS
MATERIAL_CATEGORIES = ("Raw Material", "Packaging")      # bought materials — count only
CATEGORIES = SELL_CATEGORIES + MATERIAL_CATEGORIES
PAYMENT_METHODS = ("Cash", "GCash", "Gino", "Credit Card", "Check")   # purchases / expenses
LIABILITY_METHODS = ("Gino", "Credit Card")                            # paid with money the business owes back
SALE_METHODS = ("Cash", "GCash", "Bank")                               # where customer money lands
TIERS = ("Retail", "Reseller")
MAX_ATTACHMENT_BYTES = 6 * 1024 * 1024
LOCAL_DAY = "(({col}) AT TIME ZONE 'Asia/Manila')::date"   # timestamp → Manila calendar day


def today_manila() -> date:
    return datetime.now(MANILA_TZ).date()


POOL = ConnectionPool(DATABASE_URL, min_size=1, max_size=10, open=False,
                      kwargs={"row_factory": dict_row}, check=ConnectionPool.check_connection)


def db():
    """`with db() as conn:` — commits if everything succeeds, rolls back on error.
    Connections come from a pool, so requests don't pay to open a new one each time."""
    return POOL.connection()


def clean(v):
    return float(v) if isinstance(v, Decimal) else v


def rows(cur):
    return [{k: clean(v) for k, v in r.items()} for r in cur.fetchall()]


def one(cur):
    r = cur.fetchone()
    return None if r is None else {k: clean(v) for k, v in r.items()}


def day_range(date_from: Optional[date], date_to: Optional[date]):
    """Inclusive Manila dates. Default: the last 31 days."""
    end = date_to or today_manila()
    start = date_from or (end - timedelta(days=30))
    return start, end


SEED_PHOTOS = Path(__file__).with_name("seed_photos")


def load_seed_photos(conn):
    """One-time: product photos Marc sent (seed_photos/<keyword>.jpg) go on every Mini/Pint/Cake
    product whose name contains that keyword. Runs once per photo set; later edits in the app win."""
    key = "seed_photos_2026_11_20"
    if not SEED_PHOTOS.is_dir() or conn.execute("SELECT 1 FROM app_secrets WHERE key = %s;", (key,)).fetchone():
        return
    for f in sorted(SEED_PHOTOS.glob("*.jpg")):
        rows = conn.execute("SELECT id FROM items WHERE category = ANY(%s) AND lower(name) LIKE %s;",
                            (list(SELL_CATEGORIES), f"%{f.stem.lower()}%")).fetchall()
        for (item_id,) in rows:
            conn.execute("""INSERT INTO item_images (item_id, mime, data) VALUES (%s, 'image/jpeg', %s)
                            ON CONFLICT (item_id) DO UPDATE SET mime = EXCLUDED.mime, data = EXCLUDED.data, updated_at = now();""",
                         (item_id, f.read_bytes()))
    conn.execute("INSERT INTO app_secrets (key, value) VALUES (%s, now()::text);", (key,))


@asynccontextmanager
async def lifespan(app: FastAPI):
    with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
        conn.execute(SCHEMA_FILE.read_text())
        conn.execute("DELETE FROM sessions WHERE expires_at < now();")
        load_seed_photos(conn)
    POOL.open(wait=True, timeout=30)
    worker = threading.Thread(target=background_loop, daemon=True, name="rochar-jobs")
    worker.start()
    yield
    STOP_JOBS.set()
    POOL.close()


app = FastAPI(title="Rochar Gelato API", lifespan=lifespan)
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["*"],
)


@app.get("/")
def health_check():
    return {"ok": True, "message": "Rochar Gelato backend is running.", "version": 2}


@app.get("/db-check")
def db_check():
    try:
        with db() as conn:
            v = conn.execute("SELECT version() AS v;").fetchone()["v"]
        return {"connected": True, "postgres_version": v}
    except Exception as error:
        return {"connected": False, "error": str(error)}


# ----------------------------------------------------------------------------
# Login — one shared PIN. Send the token back as  Authorization: Bearer <token>
# ----------------------------------------------------------------------------

class PinPayload(BaseModel):
    pin: str


class ChangePinPayload(BaseModel):
    current_pin: str
    new_pin: str


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_pin_format(pin: str):
    if not pin.isdigit() or not 4 <= len(pin) <= 12:
        raise HTTPException(400, "PIN must be 4–12 digits.")


_failed_logins: List[float] = []


def _locked_out() -> bool:
    cutoff = time.time() - 15 * 60
    while _failed_logins and _failed_logins[0] < cutoff:
        _failed_logins.pop(0)
    return len(_failed_logins) >= 10


def new_session(cur, user_id: Optional[int] = None) -> str:
    token = secrets.token_urlsafe(32)
    cur.execute("INSERT INTO sessions (token_hash, expires_at, user_id) VALUES (%s, now() + %s * interval '1 day', %s);",
                (token_hash(token), SESSION_DAYS, user_id))
    return token


def setting(cur, key: str, default: str = "") -> str:
    cur.execute("SELECT value FROM settings WHERE key = %s;", (key,))
    r = cur.fetchone()
    return r["value"] if r and r["value"] is not None else default


# The owner's Gmail and the Google Client ID live in Render's Environment settings for the
# backend (OWNER_EMAIL, GOOGLE_CLIENT_ID). Once both are set, sign-in is Google only:
# the owner gets in automatically and sees the System tab; others need to be added by the owner.
OWNER_EMAIL = os.environ.get("OWNER_EMAIL", "").strip().lower()


def google_client_id(cur) -> str:
    return os.environ.get("GOOGLE_CLIENT_ID", "").strip() or setting(cur, "google_client_id")


def google_only(cur) -> bool:
    return bool(OWNER_EMAIL and google_client_id(cur))


def session_valid(token: str) -> bool:
    if not token:
        return False
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT user_id FROM sessions WHERE token_hash = %s AND expires_at > now();", (token_hash(token),))
        r = cur.fetchone()
        if not r:
            return False
        if r["user_id"] is None and google_only(cur):      # old shared-PIN logins end once Google sign-in is on
            return False
        # sliding expiry: refresh at most once a day
        cur.execute("""UPDATE sessions SET expires_at = now() + %s * interval '1 day'
                       WHERE token_hash = %s AND expires_at < now() + (%s - 1) * interval '1 day';""",
                    (SESSION_DAYS, token_hash(token), SESSION_DAYS))
        return True


@app.get("/auth/status")
def auth_status():
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM admin_auth WHERE id = 1;")
        pin_set = bool(cur.fetchone())
        cur.execute("SELECT COUNT(*) AS n FROM app_users WHERE active;")
        users = cur.fetchone()["n"]
        g_only = google_only(cur)
        return {"pin_set": pin_set, "google_client_id": google_client_id(cur), "google_only": g_only,
                "shared_pin": not g_only and (setting(cur, "allow_shared_pin", "1") != "0" or not users), "users": users}


@app.post("/auth/setup")
def auth_setup(p: PinPayload):
    check_pin_format(p.pin)
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM admin_auth WHERE id = 1 FOR UPDATE;")
        if cur.fetchone():
            raise HTTPException(409, "A PIN has already been set. Log in instead.")
        cur.execute("INSERT INTO admin_auth (id, pin_hash) VALUES (1, crypt(%s, gen_salt('bf')));", (p.pin,))
        return {"token": new_session(cur)}


@app.post("/auth/login")
def auth_login(p: PinPayload):
    if _locked_out():
        raise HTTPException(429, "Too many wrong PINs. Try again in 15 minutes.")
    with db() as conn, conn.cursor() as cur:
        if google_only(cur):
            raise HTTPException(403, "Sign in with Google.")
        cur.execute("SELECT COUNT(*) AS n FROM app_users WHERE active;")
        users = cur.fetchone()["n"]
        if setting(cur, "allow_shared_pin", "1") == "0" and users:
            raise HTTPException(403, "The shared PIN is switched off. Sign in with Google.")
        cur.execute("SELECT 1 FROM admin_auth WHERE id = 1 AND pin_hash = crypt(%s, pin_hash);", (p.pin,))
        if not cur.fetchone():
            _failed_logins.append(time.time())
            raise HTTPException(401, "Wrong PIN.")
        return {"token": new_session(cur)}


# ---- Google sign-in (redirect flow: works inside the Home Screen app too) ----------------
FRONT_URLS = {"admin": os.environ.get("ADMIN_URL", "https://admin.rochargelato.com/"),
              "app": os.environ.get("APP_URL", "https://app.rochargelato.com/")}


def verify_google(credential: str, client_id: str) -> dict:
    from google.oauth2 import id_token
    from google.auth.transport import requests as grequests
    info = id_token.verify_oauth2_token(credential, grequests.Request(), client_id)
    if not info.get("email") or not info.get("email_verified"):
        raise ValueError("Google didn't confirm this email address.")
    return info


def is_owner(u) -> bool:
    return bool(u and OWNER_EMAIL and u["email"] == OWNER_EMAIL)


def user_out(u) -> dict:
    return {"id": u["id"], "email": u["email"], "name": u["name"], "picture": u["picture"], "has_pin": bool(u["pin_hash"]),
            "is_owner": is_owner(u)}


@app.post("/auth/google/redirect/{site}")
async def google_redirect(site: str, request: Request):
    """Google posts the signed-in person here; we check them and send them back to the app with a one-time code."""
    if site not in FRONT_URLS:
        raise HTTPException(404, "Unknown site.")
    back = FRONT_URLS[site]
    form = parse_qs((await request.body()).decode())
    credential = (form.get("credential") or [""])[0]
    try:
        with db() as conn, conn.cursor() as cur:
            client_id = google_client_id(cur)
            if not client_id:
                raise ValueError("Google sign-in isn't set up yet.")
            info = verify_google(credential, client_id)
            email = info["email"].strip().lower()
            if email == OWNER_EMAIL:          # the owner can always get in
                cur.execute("""INSERT INTO app_users (email) VALUES (%s)
                               ON CONFLICT (email) DO UPDATE SET active = true;""", (email,))
            cur.execute("SELECT * FROM app_users WHERE email = %s AND active;", (email,))
            u = cur.fetchone()
            if not u:
                return RedirectResponse(f"{back}#glogin_error={quote(email + ' is not allowed to sign in. Ask the owner to add you.')}", 303)
            cur.execute("""UPDATE app_users SET name = CASE WHEN name = '' THEN %s ELSE name END, picture = %s, last_login_at = now()
                           WHERE id = %s;""", (info.get("name", ""), info.get("picture", ""), u["id"]))
            code = secrets.token_urlsafe(24)
            cur.execute("INSERT INTO login_codes (code_hash, user_id, expires_at) VALUES (%s, %s, now() + interval '3 minutes');",
                        (token_hash(code), u["id"]))
        return RedirectResponse(f"{back}#glogin={code}", 303)
    except ValueError as e:
        return RedirectResponse(f"{back}#glogin_error={quote(str(e) or 'Google sign-in failed. Try again.')}", 303)
    except Exception as e:
        print(f"google sign-in error: {e}", flush=True)
        return RedirectResponse(f"{back}#glogin_error={quote('Google sign-in failed. Try again.')}", 303)


class CodeIn(BaseModel):
    code: str


@app.post("/auth/google/exchange")
def google_exchange(p: CodeIn):
    """Turns the one-time code into a session + a device key so this device can use the quick PIN next time."""
    with db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM login_codes WHERE code_hash = %s AND expires_at > now() RETURNING user_id;", (token_hash(p.code),))
        r = cur.fetchone()
        if not r:
            raise HTTPException(401, "That sign-in link expired. Sign in with Google again.")
        cur.execute("SELECT * FROM app_users WHERE id = %s AND active;", (r["user_id"],))
        u = cur.fetchone()
        if not u:
            raise HTTPException(403, "This account was removed.")
        device = secrets.token_urlsafe(32)
        cur.execute("INSERT INTO device_logins (user_id, token_hash) VALUES (%s, %s);", (u["id"], token_hash(device)))
        return {"token": new_session(cur, u["id"]), "device_token": device, "user": user_out(u)}


class QuickIn(BaseModel):
    device_token: str


@app.post("/auth/quick")
def quick_login(p: QuickIn):
    """One-tap sign-in for an account this device remembers from an earlier Google sign-in."""
    with db() as conn, conn.cursor() as cur:
        cur.execute("""SELECT d.id AS did, u.* FROM device_logins d JOIN app_users u ON u.id = d.user_id
                       WHERE d.token_hash = %s;""", (token_hash(p.device_token),))
        r = cur.fetchone()
        if not r or not r["active"]:
            raise HTTPException(410, "This account isn't remembered on this device anymore. Sign in with Google.")
        cur.execute("UPDATE device_logins SET last_used_at = now() WHERE id = %s;", (r["did"],))
        cur.execute("UPDATE app_users SET last_login_at = now() WHERE id = %s;", (r["id"],))
        return {"token": new_session(cur, r["id"]), "user": user_out(r)}


def require_login(authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(401, "Not logged in.")
    if not session_valid(token):
        raise HTTPException(401, "Session expired. Please log in again.")
    return token


api = APIRouter(dependencies=[Depends(require_login)])


@api.post("/auth/logout")
def auth_logout(token: str = Depends(require_login)):
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = %s;", (token_hash(token),))
    return {"ok": True}


def session_user(cur, token: str):
    cur.execute("""SELECT u.* FROM sessions s JOIN app_users u ON u.id = s.user_id WHERE s.token_hash = %s;""", (token_hash(token),))
    return cur.fetchone()


@api.get("/me")
def me(token: str = Depends(require_login)):
    with db() as conn, conn.cursor() as cur:
        u = session_user(cur, token)
        g_only = google_only(cur)
        out = user_out(u) if u else {"id": None, "email": "", "name": "Shared PIN", "picture": "", "has_pin": False, "is_owner": False}
        out["google_only"] = g_only
        out["can_system"] = out["is_owner"] or not g_only     # before Google is on, the PIN login sets things up
        out["owner_set"] = bool(OWNER_EMAIL)
        out["client_id_from_env"] = bool(os.environ.get("GOOGLE_CLIENT_ID", "").strip())
        return out


class SetPinIn(BaseModel):
    pin: str


@api.post("/auth/set-pin")
def set_quick_pin(p: SetPinIn, token: str = Depends(require_login)):
    if not (p.pin.isdigit() and len(p.pin) == 4):
        raise HTTPException(400, "The quick PIN must be exactly 4 digits.")
    with db() as conn, conn.cursor() as cur:
        u = session_user(cur, token)
        if not u:
            raise HTTPException(400, "Sign in with Google first — the quick PIN belongs to your Google account.")
        cur.execute("UPDATE app_users SET pin_hash = crypt(%s, gen_salt('bf')) WHERE id = %s;", (p.pin, u["id"]))
        cur.execute("UPDATE device_logins SET failed = 0 WHERE user_id = %s;", (u["id"],))
    return {"ok": True}


class UserIn(BaseModel):
    email: str
    name: str = ""


def require_owner(token: str = Depends(require_login)):
    """System tab actions: only the owner once Google sign-in is on (the shared PIN can still set things up before that)."""
    with db() as conn, conn.cursor() as cur:
        if not google_only(cur):
            return token
        u = session_user(cur, token)
        if not is_owner(u):
            raise HTTPException(403, "Only the owner can do this.")
    return token


@api.get("/users", dependencies=[Depends(require_owner)])
def list_users():
    with db() as conn, conn.cursor() as cur:
        cur.execute("""SELECT u.id, u.email, u.name, u.picture, u.active, u.created_at, u.last_login_at, (u.pin_hash IS NOT NULL) AS has_pin,
                              (SELECT COUNT(*) FROM device_logins d WHERE d.user_id = u.id) AS devices
                       FROM app_users u ORDER BY (u.email = %s) DESC, u.created_at;""", (OWNER_EMAIL,))
        out = rows(cur)
        for u in out:
            u["is_owner"] = bool(OWNER_EMAIL and u["email"] == OWNER_EMAIL)
        return out


# ---- invite emails (sent from the owner's Gmail through Gmail's SMTP with an app password)
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "").replace(" ", "").strip()
APP_LINK = FRONT_URLS["app"]
ADMIN_LINK = FRONT_URLS["admin"]


def invite_text(email: str, inviter: str) -> str:
    return (f"Hi! {inviter or 'Rochar Gelato'} added you to the Rochar Gelato system.\n\n"
            f"Phone app: {APP_LINK}\nAdmin (computer): {ADMIN_LINK}\n\n"
            f"Open either link and tap “Continue with Google”, then choose {email}. "
            "After the first time, just tap your name to get in.\n\n"
            "Tip for iPhone: in Safari tap Share → Add to Home Screen to use it like an app.")


def send_invite(email: str, inviter: str) -> str:
    """Returns 'sent', 'not_configured' or 'failed'."""
    if not (SMTP_USER and SMTP_PASSWORD):
        return "not_configured"
    import smtplib
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["Subject"] = "You're invited to Rochar Gelato"
    msg["From"] = f"Rochar Gelato <{SMTP_USER}>"
    msg["To"] = email
    msg.set_content(invite_text(email, inviter))
    try:
        with smtplib.SMTP(os.environ.get("SMTP_HOST", "smtp.gmail.com"), int(os.environ.get("SMTP_PORT", "587")), timeout=15) as smtp:
            smtp.starttls()
            smtp.login(SMTP_USER, SMTP_PASSWORD)
            smtp.send_message(msg)
        return "sent"
    except Exception as e:
        print(f"invite email failed: {e}", flush=True)
        return "failed"


@api.get("/users/invite-text", dependencies=[Depends(require_owner)])
def get_invite_text(email: str, token: str = Depends(require_login)):
    with db() as conn, conn.cursor() as cur:
        u = session_user(cur, token)
    return {"text": invite_text(email.strip().lower(), u["name"] if u else ""), "email_ready": bool(SMTP_USER and SMTP_PASSWORD)}


@api.post("/users/{user_id}/invite", dependencies=[Depends(require_owner)])
def resend_invite(user_id: int, token: str = Depends(require_login)):
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT email FROM app_users WHERE id = %s;", (user_id,))
        t = cur.fetchone()
        if not t:
            raise HTTPException(404, "Not found.")
        u = session_user(cur, token)
    return {"invite": send_invite(t["email"], u["name"] if u else "")}


@api.post("/users", dependencies=[Depends(require_owner)])
def add_user(p: UserIn, token: str = Depends(require_login)):
    email = p.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(400, "Enter a valid email address.")
    with db() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO app_users (email, name) VALUES (%s, %s)
                       ON CONFLICT (email) DO UPDATE SET active = true, name = CASE WHEN EXCLUDED.name <> '' THEN EXCLUDED.name ELSE app_users.name END
                       RETURNING id;""", (email, p.name.strip()))
        uid = cur.fetchone()["id"]
        me_u = session_user(cur, token)
    return {"id": uid, "invite": send_invite(email, me_u["name"] if me_u else ""), "email_ready": bool(SMTP_USER and SMTP_PASSWORD)}


@api.delete("/users/{user_id}", dependencies=[Depends(require_owner)])
def remove_user(user_id: int, token: str = Depends(require_login)):
    """Removing someone also signs them out everywhere and forgets their devices."""
    with db() as conn, conn.cursor() as cur:
        me_u = session_user(cur, token)
        if me_u and me_u["id"] == user_id:
            raise HTTPException(400, "You can't remove yourself while signed in.")
        cur.execute("SELECT email FROM app_users WHERE id = %s;", (user_id,))
        t = cur.fetchone()
        if t and t["email"] == OWNER_EMAIL:
            raise HTTPException(400, "The owner can't be removed.")
        cur.execute("DELETE FROM app_users WHERE id = %s;", (user_id,))
    return {"ok": True}


@api.post("/users/{user_id}/forget-devices", dependencies=[Depends(require_owner)])
def forget_devices(user_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM device_logins WHERE user_id = %s;", (user_id,))
    return {"ok": True}


class ForgetIn(BaseModel):
    device_token: str


@app.post("/auth/forget-device")
def forget_this_device(p: ForgetIn):
    with db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM device_logins WHERE token_hash = %s;", (token_hash(p.device_token),))
    return {"ok": True}


@api.post("/auth/change-pin")
def auth_change_pin(p: ChangePinPayload):
    check_pin_format(p.new_pin)
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM admin_auth WHERE id = 1 AND pin_hash = crypt(%s, pin_hash);", (p.current_pin,))
        if not cur.fetchone():
            raise HTTPException(401, "Current PIN is wrong.")
        cur.execute("UPDATE admin_auth SET pin_hash = crypt(%s, gen_salt('bf')), updated_at = now() WHERE id = 1;",
                    (p.new_pin,))
        cur.execute("DELETE FROM sessions;")
        return {"token": new_session(cur)}


# ----------------------------------------------------------------------------
# Field cleaners + partial updates (inline editing sends one field at a time)
# ----------------------------------------------------------------------------

def as_text(v):
    return ("" if v is None else str(v)).strip()


def as_money(v):
    try:
        x = round(float(v or 0), 2)
    except (TypeError, ValueError):
        raise HTTPException(400, f"“{v}” isn't a number.")
    if x < 0:
        raise HTTPException(400, "Amounts can't be negative.")
    return x


def as_qty(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        raise HTTPException(400, f"“{v}” isn't a number.")
    if x < 0:
        raise HTTPException(400, "Quantities can't be negative.")
    return x


def as_bool(v):
    return v in (True, "true", "1", 1, "on")


def as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise HTTPException(400, f"“{v}” isn't a whole number.")


def as_category(v):
    if v not in CATEGORIES:
        raise HTTPException(400, "Category must be one of: " + ", ".join(CATEGORIES))
    return v


def as_payment(v):
    v = as_text(v)
    if v not in PAYMENT_METHODS:
        raise HTTPException(400, "Payment method must be one of: " + ", ".join(PAYMENT_METHODS))
    return v


def as_sale_method(v):
    v = as_text(v)
    if v not in SALE_METHODS:
        raise HTTPException(400, "Must be Cash, GCash, or Bank.")
    return v


def as_pay_status(v):
    if v not in ("paid", "credit"):
        raise HTTPException(400, "Payment status must be paid or credit.")
    return v


def as_tier(v):
    if v not in TIERS:
        raise HTTPException(400, "Type must be Retail or Reseller.")
    return v


def manila_day(ts) -> Optional[date]:
    return ts.astimezone(MANILA_TZ).date() if ts else None


def day_locked(cur, d: Optional[date]) -> bool:
    if d is None:
        return False
    cur.execute("SELECT 1 FROM reconciliations WHERE recon_date = %s AND locked;", (d,))
    return bool(cur.fetchone())


def assert_unlocked(cur, d: Optional[date], what: str = "this"):
    if day_locked(cur, d):
        raise HTTPException(423, f"{d:%b %d, %Y} is already reconciled and locked — unlock it in Reconciliation to change {what}.")


def as_timestamp(v):
    if isinstance(v, datetime):
        return v
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"“{v}” isn't a valid date/time.")
    return dt if dt.tzinfo else dt.replace(tzinfo=MANILA_TZ)


def as_date(v):
    try:
        return date.fromisoformat(str(v)[:10])
    except ValueError:
        raise HTTPException(400, f"“{v}” isn't a valid date.")


def apply_patch(cur, table: str, row_id: int, changes: dict, allowed: dict, extra_sql: str = ""):
    """UPDATE only the fields that were sent. `allowed` maps field → cleaner."""
    sets, params = [], []
    for key, value in changes.items():
        if key in allowed:
            sets.append(f"{key} = %s")
            params.append(allowed[key](value))
    if not sets:
        raise HTTPException(400, "Nothing to update.")
    cur.execute(f"UPDATE {table} SET {', '.join(sets)}{extra_sql} WHERE id = %s RETURNING id;",
                params + [row_id])
    if not cur.fetchone():
        raise HTTPException(404, "Not found.")


# ----------------------------------------------------------------------------
# Master Products
# ----------------------------------------------------------------------------

class ItemPayload(BaseModel):
    name: str
    category: str = "Pint"
    variant: str = ""
    unit_cost: float = 0
    selling_price: float = 0
    active: bool = True
    base_unit: str = ""
    content_qty: float = 1


def as_content(v):
    x = as_qty(v)
    if x <= 0:
        raise HTTPException(400, "The recipe-unit conversion must be more than 0.")
    return x


ITEM_FIELDS = {"name": as_text, "category": as_category, "variant": as_text, "unit_cost": as_money,
               "selling_price": as_money, "active": as_bool, "sort_order": as_int,
               "base_unit": as_text, "content_qty": as_content}
CATEGORY_ORDER = "CASE category WHEN 'Mini' THEN 0 WHEN 'Pint' THEN 1 WHEN 'Cake' THEN 2 WHEN 'Raw Material' THEN 3 ELSE 4 END"
ITEM_ORDER = CATEGORY_ORDER + ", sort_order, name, variant"


ITEM_LIST_SQL = f"""
    SELECT i.*,
           img.updated_at AS image_updated_at,
           lp.unit_price AS latest_price, lp.purchased_at AS latest_price_at, lp.latest_purchase_no,
           (r.product_id IS NOT NULL) AS has_recipe
    FROM items i
    LEFT JOIN item_images img ON img.item_id = i.id
    LEFT JOIN recipes r ON r.product_id = i.id
    LEFT JOIN LATERAL (
        SELECT ROUND(l.amount / l.base_qty, 6) AS unit_price, p.purchased_at, p.purchase_no AS latest_purchase_no
        FROM purchase_lines l JOIN purchases p ON p.id = l.purchase_id
        WHERE l.item_id = i.id AND l.base_qty > 0 AND p.status <> 'void'
        ORDER BY p.purchased_at DESC, l.id DESC LIMIT 1) lp ON true
"""


@api.get("/items")
def list_items(include_inactive: bool = False):
    with db() as conn, conn.cursor() as cur:
        cur.execute(ITEM_LIST_SQL + f" WHERE i.active OR %s ORDER BY {ITEM_ORDER.replace('category', 'i.category').replace('sort_order', 'i.sort_order').replace(', name, variant', ', i.name, i.variant')};",
                    (include_inactive,))
        return rows(cur)


# ---- automatic costing ------------------------------------------------------

def refresh_costs(cur):
    """Materials take their unit cost from their latest purchase; products
    with a recipe take theirs from the recipe. Runs after anything that can
    change a price (purchases, recipes, material units)."""
    cur.execute("""
        UPDATE items i SET unit_cost = lp.unit_price
        FROM (SELECT DISTINCT ON (l.item_id) l.item_id, ROUND(l.amount / l.base_qty, 6) AS unit_price
                FROM purchase_lines l JOIN purchases p ON p.id = l.purchase_id
               WHERE l.item_id IS NOT NULL AND l.base_qty > 0 AND p.status <> 'void'
               ORDER BY l.item_id, p.purchased_at DESC, l.id DESC) lp
        WHERE i.id = lp.item_id AND i.category IN ('Raw Material', 'Packaging') AND i.unit_cost <> lp.unit_price;
    """)
    cur.execute("""
        UPDATE items i SET unit_cost = i.opening_cost
         WHERE i.category IN ('Raw Material', 'Packaging') AND i.opening_cost IS NOT NULL AND i.unit_cost <> i.opening_cost
           AND NOT EXISTS (SELECT 1 FROM purchase_lines l JOIN purchases p ON p.id = l.purchase_id
                            WHERE l.item_id = i.id AND p.status <> 'void' AND l.base_qty > 0);
    """)


def require_material(cur, name: str, item_id: Optional[int] = None) -> int:
    """Stock In lines must be an item from the Materials list (Raw Material / Packaging)."""
    if item_id:
        cur.execute("SELECT id FROM items WHERE id = %s AND category IN ('Raw Material', 'Packaging');", (item_id,))
        r = cur.fetchone()
        if r:
            return r["id"]
    mid = match_item(cur, name)
    if mid:
        cur.execute("SELECT 1 FROM items WHERE id = %s AND category IN ('Raw Material', 'Packaging');", (mid,))
        if cur.fetchone():
            return mid
    raise HTTPException(400, f"“{(name or '').strip() or 'That item'}” isn't in your Materials list. Add it under Materials first, then pick it here.")


def match_item(cur, name: str) -> Optional[int]:
    """Links a typed purchase line (e.g. "Powdered milk (1 kg)") to its material."""
    n = (name or "").strip().lower()
    if not n:
        return None
    cur.execute("""
        SELECT id FROM items
        WHERE lower(CASE WHEN variant <> '' THEN name || ' (' || variant || ')' ELSE name END) = %s
           OR (lower(name) = %s AND variant = '')
        ORDER BY (category IN ('Raw Material', 'Packaging')) DESC, id LIMIT 1;
    """, (n, n))
    r = cur.fetchone()
    return r["id"] if r else None


@api.post("/items")
def create_item(p: ItemPayload):
    if not p.name.strip():
        raise HTTPException(400, "Product name is required.")
    with db() as conn, conn.cursor() as cur:
        try:
            cur.execute("""
                INSERT INTO items (name, category, variant, unit_cost, selling_price, active, base_unit, content_qty)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING *;
            """, (p.name.strip(), as_category(p.category),
                  # products have no separate variant: the category (Mini / Pint / Cake) is the size
                  as_category(p.category) if as_category(p.category) in SELL_CATEGORIES else p.variant.strip(), as_money(p.unit_cost),
                  as_money(p.selling_price), p.active, p.base_unit.strip(), as_content(p.content_qty or 1)))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, f"{p.name.strip()} already exists in {as_category(p.category)}.")
        return one(cur)


@api.patch("/items/{item_id}")
def patch_item(item_id: int, changes: dict = Body(...)):
    if "name" in changes and not as_text(changes["name"]):
        raise HTTPException(400, "Product name can't be blank.")
    with db() as conn, conn.cursor() as cur:
        try:
            apply_patch(cur, "items", item_id, changes, ITEM_FIELDS)
            cur.execute("UPDATE items SET variant = category WHERE id = %s AND category = ANY(%s) AND variant <> category;",
                        (item_id, list(SELL_CATEGORIES)))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "That product + size already exists.")
        refresh_costs(cur)
        cur.execute("SELECT * FROM items WHERE id = %s;", (item_id,))
        return one(cur)


@api.delete("/items/{item_id}")
def delete_item(item_id: int):
    """Past orders, purchases and counts keep their own copy of the name,
    so deleting a product never changes history."""
    with db() as conn:
        r = conn.execute("DELETE FROM items WHERE id = %s RETURNING id;", (item_id,)).fetchone()
    if not r:
        raise HTTPException(404, "Product not found.")
    return {"ok": True}


# ----------------------------------------------------------------------------
# Orders (open → completed / voided)
# ----------------------------------------------------------------------------

ORDER_SELECT = """
    SELECT o.*,
           COALESCE((SELECT json_agg(json_build_object(
                        'id', oi.id, 'item_id', oi.item_id, 'name', oi.name, 'variant', oi.variant,
                        'qty', oi.qty, 'unit_price', oi.unit_price, 'amount', oi.qty * oi.unit_price)
                        ORDER BY oi.id)
                     FROM order_items oi WHERE oi.order_id = o.id), '[]') AS items,
           COALESCE((SELECT SUM(oi.qty * oi.unit_price) FROM order_items oi WHERE oi.order_id = o.id), 0) AS subtotal,
           COALESCE((SELECT SUM(p.amount) FROM receivable_payments p WHERE p.order_id = o.id), 0) AS amount_paid,
           (SELECT c.tier FROM customers c WHERE c.id = o.customer_id) AS customer_tier
    FROM orders o
"""
ORDER_FIELDS = {"customer_name": as_text, "phone": as_text, "phone2": as_text, "address": as_text, "delivery_fee": as_money,
                "rider_name": as_text, "notes": as_text, "completed_at": as_timestamp, "delivery_at": as_timestamp,
                "payment_status": as_pay_status, "payment_method": as_sale_method}


def order_out(r):
    r = {k: clean(v) for k, v in r.items()}
    r["total"] = round(r["subtotal"] + r["delivery_fee"], 2)
    if r["payment_status"] == "credit":
        r["balance"] = round(r["total"] - r["amount_paid"], 2)
        r["receivable_status"] = ("cancelled" if r["status"] == "voided" else
                                  "settled" if r["balance"] <= 0 else "partial" if r["amount_paid"] > 0 else "unpaid")
    else:
        r["balance"] = 0
        r["receivable_status"] = None
    return r


def price_for(cur, customer_id: Optional[int], item_id: int):
    """A reseller's custom price if one is set, otherwise the normal price."""
    cur.execute("""
        SELECT i.name, i.variant, COALESCE(cp.price, i.selling_price) AS price
        FROM items i LEFT JOIN customer_prices cp ON cp.item_id = i.id AND cp.customer_id = %s
        WHERE i.id = %s;
    """, (customer_id, item_id))
    return cur.fetchone()


def fetch_order(cur, order_id: int):
    cur.execute(ORDER_SELECT + " WHERE o.id = %s;", (order_id,))
    r = cur.fetchone()
    if not r:
        raise HTTPException(404, "Order not found.")
    return order_out(r)


class OrderLineQty(BaseModel):
    qty: int = Field(ge=0, le=999)


class VoidPayload(BaseModel):
    reason: str = ""


@api.get("/orders/open")
def open_orders():
    with db() as conn, conn.cursor() as cur:
        cur.execute(ORDER_SELECT + " WHERE o.status = 'open' ORDER BY o.created_at;")
        return [order_out(r) for r in cur.fetchall()]


@api.get("/orders/history")
def order_history(date_from: Optional[date] = None, date_to: Optional[date] = None):
    """Completed and voided orders, newest first, dated by when they were
    finished (or voided, for orders cancelled before finishing)."""
    start, end = day_range(date_from, date_to)
    when = LOCAL_DAY.format(col="COALESCE(o.completed_at, o.voided_at)")
    with db() as conn, conn.cursor() as cur:
        cur.execute(ORDER_SELECT + f"""
            WHERE o.status IN ('completed', 'voided') AND {when} BETWEEN %s AND %s
            ORDER BY COALESCE(o.completed_at, o.voided_at) DESC, o.id DESC;
        """, (start, end))
        out = [order_out(r) for r in cur.fetchall()]
    done = [o for o in out if o["status"] == "completed"]
    return {
        "date_from": start, "date_to": end, "orders": out,
        "totals": {
            "orders": len(done),
            "items_subtotal": round(sum(o["subtotal"] for o in done), 2),
            "delivery_fees": round(sum(o["delivery_fee"] for o in done), 2),
            "grand_total": round(sum(o["total"] for o in done), 2),
            "on_credit": round(sum(o["total"] for o in done if o["payment_status"] == "credit"), 2),
            "voided": len(out) - len(done),
        },
    }


@api.get("/orders/schedule")
def order_schedule(date_from: Optional[date] = None, date_to: Optional[date] = None, include_open: bool = False):
    """Live and finished orders (not voided) by delivery day, earliest first.
    include_open=true also returns every open order (one trip instead of two)."""
    start = date_from or today_manila()
    end = date_to or start
    when = LOCAL_DAY.format(col="o.delivery_at")
    with db() as conn, conn.cursor() as cur:
        cur.execute(ORDER_SELECT + f"""
            WHERE o.status IN ('open', 'completed') AND {when} BETWEEN %s AND %s
            ORDER BY o.delivery_at, o.id;
        """, (start, end))
        out = {"date_from": start, "date_to": end, "orders": [order_out(r) for r in cur.fetchall()]}
        if include_open:
            cur.execute(ORDER_SELECT + " WHERE o.status = 'open' ORDER BY o.created_at;")
            out["open"] = [order_out(r) for r in cur.fetchall()]
        return out


@api.get("/orders/days")
def order_days(date_from: date, date_to: date):
    """How many orders each day has (for the dots on the calendar)."""
    when = LOCAL_DAY.format(col="delivery_at")
    with db() as conn, conn.cursor() as cur:
        cur.execute(f"""SELECT {when} AS d, COUNT(*) FILTER (WHERE status = 'open') AS open,
                               COUNT(*) FILTER (WHERE status = 'completed') AS done
                        FROM orders WHERE status IN ('open', 'completed') AND {when} BETWEEN %s AND %s
                        GROUP BY 1 ORDER BY 1;""", (date_from, date_to))
        return {str(r["d"]): {"open": r["open"], "done": r["done"]} for r in cur.fetchall()}


class NewOrderLine(BaseModel):
    item_id: int
    qty: int = Field(gt=0, le=999)


class NewOrderIn(BaseModel):
    items: List[NewOrderLine] = []
    customer_id: Optional[int] = None
    customer_name: str = ""
    phone: str = ""
    phone2: str = ""
    address: str = ""
    notes: str = ""
    rider_name: str = ""
    delivery_fee: float = 0
    delivery_at: Optional[datetime] = None
    payment_status: Optional[str] = None
    payment_method: Optional[str] = None


@api.post("/orders")
def create_order(p: Optional[NewOrderIn] = Body(default=None)):
    """Creates an open order. The POS sends the tapped items plus the details
    from the confirm screen; the order then closes itself at the end of its delivery day."""
    p = p or NewOrderIn()
    with db() as conn, conn.cursor() as cur:
        cust = None
        if p.customer_id:
            cur.execute("SELECT * FROM customers WHERE id = %s;", (p.customer_id,))
            cust = cur.fetchone()
            if not cust:
                raise HTTPException(404, "That client no longer exists — pick again.")
        name = p.customer_name.strip() or (cust["name"] if cust else "")
        pay = as_pay_status(p.payment_status) if p.payment_status else ("credit" if cust and cust["tier"] == "Reseller" else "paid")
        if pay == "credit" and not name:
            raise HTTPException(400, "A credit order needs a customer name so it can be collected later.")
        cur.execute("""INSERT INTO orders (customer_id, customer_name, phone, phone2, address, notes, rider_name,
                                           delivery_fee, delivery_at, payment_status, payment_method)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,COALESCE(%s, now()),%s,COALESCE(%s, 'GCash'))
                       RETURNING id;""",
                    (cust["id"] if cust else None, name,
                     p.phone.strip() or (cust["phone"] if cust else ""), p.phone2.strip() or (cust["phone2"] if cust else ""),
                     p.address.strip() or (cust["address"] if cust else ""), p.notes.strip(),
                     p.rider_name.strip(), as_money(p.delivery_fee or 0), p.delivery_at, pay,
                     as_sale_method(p.payment_method) if p.payment_method else None))
        order_id = cur.fetchone()["id"]
        for line in p.items:
            item = price_for(cur, cust["id"] if cust else None, line.item_id)
            if not item:
                raise HTTPException(404, "A product on the ticket no longer exists — reload and try again.")
            cur.execute("""
                INSERT INTO order_items (order_id, item_id, name, variant, qty, unit_price)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (order_id, item_id) DO UPDATE SET qty = order_items.qty + EXCLUDED.qty;
            """, (order_id, line.item_id, item["name"], item["variant"], line.qty, item["price"]))
        o = fetch_order(cur, order_id)
        if p.items and name:
            remember_customer(cur, o)          # new names become saved clients right away
            o = fetch_order(cur, order_id)
        return o


@api.get("/orders/{order_id}")
def get_order(order_id: int):
    with db() as conn, conn.cursor() as cur:
        return fetch_order(cur, order_id)


@api.patch("/orders/{order_id}")
def patch_order(order_id: int, changes: dict = Body(...)):
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["status"] == "voided":
            raise HTTPException(400, "This order is voided and can't be edited.")
        if "completed_at" in changes and o["status"] != "completed":
            raise HTTPException(400, "Only a finished order has a completed date.")
        if o["status"] == "completed":
            assert_unlocked(cur, manila_day(o["completed_at"]), "this order")
            if "completed_at" in changes:
                assert_unlocked(cur, manila_day(as_timestamp(changes["completed_at"])), "orders on that day")
            if changes.get("payment_status") == "paid" and o["amount_paid"] > 0:
                raise HTTPException(400, "Payments were already logged against this credit sale — remove them in Receivables first.")
        apply_patch(cur, "orders", order_id, changes, ORDER_FIELDS, ", updated_at = now()")
        return fetch_order(cur, order_id)


@api.put("/orders/{order_id}/items/{item_id}")
def set_order_item(order_id: int, item_id: int, p: OrderLineQty):
    """Sets how many of a product are in an open order (0 removes it)."""
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["status"] != "open":
            raise HTTPException(400, "Items can only be changed while the order is open.")
        if p.qty == 0:
            cur.execute("DELETE FROM order_items WHERE order_id = %s AND item_id = %s;", (order_id, item_id))
        else:
            item = price_for(cur, o["customer_id"], item_id)
            if not item:
                raise HTTPException(404, "Product not found.")
            cur.execute("""
                INSERT INTO order_items (order_id, item_id, name, variant, qty, unit_price)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (order_id, item_id) DO UPDATE SET qty = EXCLUDED.qty;
            """, (order_id, item_id, item["name"], item["variant"], p.qty, item["price"]))
        cur.execute("UPDATE orders SET updated_at = now() WHERE id = %s;", (order_id,))
        return fetch_order(cur, order_id)


class OrderCustomerIn(BaseModel):
    customer_id: Optional[int] = None


@api.put("/orders/{order_id}/customer")
def set_order_customer(order_id: int, p: OrderCustomerIn):
    """Links (or unlinks) a saved customer: copies their details onto the
    order and re-prices the items with their price list."""
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["status"] != "open":
            raise HTTPException(400, "The customer can only be changed while the order is open.")
        if p.customer_id is None:
            cur.execute("UPDATE orders SET customer_id = NULL, updated_at = now() WHERE id = %s;", (order_id,))
        else:
            cur.execute("SELECT * FROM customers WHERE id = %s;", (p.customer_id,))
            c = cur.fetchone()
            if not c:
                raise HTTPException(404, "Customer not found.")
            cur.execute("""UPDATE orders SET customer_id=%s, customer_name=%s, phone=%s, phone2=%s, address=%s, notes=%s,
                                  payment_status = CASE WHEN %s = 'Reseller' THEN 'credit' ELSE payment_status END,
                                  updated_at=now() WHERE id=%s;""",
                        (c["id"], c["name"], c["phone"], c["phone2"], c["address"], c["notes"], c["tier"], order_id))
        cur.execute("SELECT item_id FROM order_items WHERE order_id = %s AND item_id IS NOT NULL;", (order_id,))
        for r in cur.fetchall():
            item = price_for(cur, p.customer_id, r["item_id"])
            cur.execute("UPDATE order_items SET unit_price = %s WHERE order_id = %s AND item_id = %s;",
                        (item["price"], order_id, r["item_id"]))
        return fetch_order(cur, order_id)


def remember_customer(cur, o):
    """New names typed on an order become saved customers when the order is
    finished. Saved customers get blank details filled in from the order."""
    if o["customer_id"]:
        cur.execute("""UPDATE customers SET
                         phone   = CASE WHEN phone = ''   THEN %s ELSE phone END,
                         phone2  = CASE WHEN phone2 = ''  THEN %s ELSE phone2 END,
                         address = CASE WHEN address = '' THEN %s ELSE address END
                       WHERE id = %s;""", (o["phone"], o.get("phone2", ""), o["address"], o["customer_id"]))
        return
    name = o["customer_name"].strip()
    if not name:
        return
    cur.execute("""SELECT id FROM customers WHERE lower(name) = lower(%s)
                   AND (phone = %s OR phone = '' OR %s = '') ORDER BY id LIMIT 1;""", (name, o["phone"], o["phone"]))
    found = cur.fetchone()
    if found:
        cid = found["id"]
    else:
        cur.execute("INSERT INTO customers (name, phone, phone2, address) VALUES (%s, %s, %s, %s) RETURNING id;",
                    (name, o["phone"], o.get("phone2", ""), o["address"]))
        cid = cur.fetchone()["id"]
    cur.execute("UPDATE orders SET customer_id = %s WHERE id = %s;", (cid, o["id"]))


@api.post("/orders/{order_id}/finish")
def finish_order(order_id: int):
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["status"] != "open":
            raise HTTPException(400, f"This order is already {o['status']}.")
        if not o["items"]:
            raise HTTPException(400, "Add at least one item before finishing the order.")
        if o["payment_status"] == "credit" and not o["customer_name"].strip():
            raise HTTPException(400, "A credit sale needs a customer name so it can be collected later.")
        assert_unlocked(cur, today_manila(), "sales for today")
        cur.execute("UPDATE orders SET status='completed', completed_at=now(), updated_at=now() WHERE id=%s;",
                    (order_id,))
        remember_customer(cur, o)
        return fetch_order(cur, order_id)


@api.post("/orders/{order_id}/void")
def void_order(order_id: int, p: VoidPayload):
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["status"] == "voided":
            raise HTTPException(400, "This order is already voided.")
        if o["status"] == "completed":
            assert_unlocked(cur, manila_day(o["completed_at"]), "this order")
        cur.execute("""UPDATE orders SET status='voided', voided_at=now(), void_reason=%s, updated_at=now()
                       WHERE id=%s;""", (p.reason.strip() or None, order_id))
        return fetch_order(cur, order_id)


@api.delete("/orders/{order_id}")
def delete_order(order_id: int):
    """Permanently removes an order (open, finished or voided), its items and any
    payments logged against it. Blocked only when it touches a reconciled (locked) day."""
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["status"] == "completed":
            assert_unlocked(cur, manila_day(o["completed_at"]), "this order")
        cur.execute("SELECT paid_at FROM receivable_payments WHERE order_id = %s;", (order_id,))
        for r in cur.fetchall():
            assert_unlocked(cur, manila_day(r["paid_at"]), "payments for this order")
        cur.execute("DELETE FROM orders WHERE id = %s;", (order_id,))
    return {"ok": True}


# ----------------------------------------------------------------------------
# Purchases and Expenses — same shape: a header, several lines, attachments
# ----------------------------------------------------------------------------

class AttachmentIn(BaseModel):
    filename: str = ""
    mime: str
    data_b64: str


BROWSER_IMAGE_TYPES = ("image/jpeg", "image/png", "image/webp", "image/gif")


def normalize_image(data: bytes, mime: str, max_side: int, quality: int, square: bool = False):
    """Photos the browser couldn't shrink (iPhone HEIC etc.) are converted here to a normal JPEG
    of the standard size. If even that fails, the original is kept — saving never fails over a photo."""
    if mime in BROWSER_IMAGE_TYPES and not square and len(data) <= 1_500_000:
        return data, mime
    try:
        import io
        from PIL import Image, ImageOps
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except Exception:
            pass
        im = ImageOps.exif_transpose(Image.open(io.BytesIO(data)))
        if im.mode in ("RGBA", "LA", "P"):
            im = im.convert("RGBA"); bg = Image.new("RGB", im.size, (255, 255, 255)); bg.paste(im, mask=im.split()[-1]); im = bg
        else:
            im = im.convert("RGB")
        if square:
            side = min(im.size); l, t = (im.width - side) // 2, (im.height - side) // 2
            im = im.crop((l, t, l + side, t + side))
        im.thumbnail((max_side, max_side), Image.LANCZOS)
        out = io.BytesIO(); im.save(out, "JPEG", quality=quality, optimize=True)
        return out.getvalue(), "image/jpeg"
    except Exception:
        return data, mime


def save_attachments(cur, owner_type: str, owner_id: int, files: List[AttachmentIn]):
    for f in files:
        if not (f.mime.startswith("image/") or f.mime == "application/pdf"):
            raise HTTPException(400, "Only photos and PDFs can be attached.")
        try:
            data = base64.b64decode(f.data_b64.split(",")[-1])
        except Exception:
            raise HTTPException(400, "Couldn't read the attached file.")
        mime = f.mime
        if mime.startswith("image/"):
            data, mime = normalize_image(data, mime, 1280, 72)
        if len(data) > MAX_ATTACHMENT_BYTES:
            raise HTTPException(400, f"“{f.filename or 'Attachment'}” is too large (max 6 MB).")
        cur.execute("INSERT INTO attachments (owner_type, owner_id, filename, mime, data) VALUES (%s,%s,%s,%s,%s);",
                    (owner_type, owner_id, (f.filename if mime == f.mime else (f.filename.rsplit(".", 1)[0] or "photo") + ".jpg")[:200], mime, data))


# ============================================================================
# PURCHASING (same system as Yappari): units of measure, Product List,
# Suppliers, Purchases, Expenses, Vouchering and Replenishment.
#   Payment on a purchase / expense:
#     unpaid → waits in Vouchering, paid to the supplier by Company Check / Company Online
#     gino   → Gino paid it; waits in Replenishment until the company pays him back
#     company / credit_card → only on records from before this system
# Nothing is deleted: a purchase, expense or voucher is voided with a reason.
# ============================================================================

RECEIPT_TYPES = ["BIR Invoice – VAT", "BIR Invoice – Non-VAT", "Supplementary Document Only",
                 "Ordinary / Unregistered Receipt", "No Document Provided"]
RECORD_PAYMENTS = {"unpaid": "Unpaid", "gino": "Gino"}
OLD_PAYMENTS = {"company": "Paid (old record)", "credit_card": "Credit Card (old record)"}
VOUCHER_PAYMENTS = {"company_check": "Company Check", "company_online": "Company Online"}
REP_SOURCES = {"gino": "Gino", "credit_card": "Credit Card"}
DEFAULT_EXPENSE_CATEGORIES = ["Rent", "Electricity", "Water", "LPG / Fuel", "Salaries / Wages", "Repairs & Maintenance",
                              "Delivery / Freight", "Marketing / Advertising", "Software / Subscriptions", "Permits & Licenses",
                              "Bank Charges", "Transportation", "Office Supplies", "Miscellaneous"]


def who_name(cur, token: str) -> str:
    u = session_user(cur, token) if token else None
    return (u["name"] or u["email"]) if u else "Shared PIN"


def next_no(cur, prefix: str) -> str:
    cur.execute("INSERT INTO counters (name, n) VALUES (%s, 1) ON CONFLICT (name) DO UPDATE SET n = counters.n + 1 RETURNING n;", (prefix,))
    return f"{prefix}-{cur.fetchone()['n']:06d}"


def vat_for(receipt_type: str) -> str:
    return "inclusive" if receipt_type == "BIR Invoice – VAT" else "non_vat"


def vat_totals(vat_treatment: str, subtotal: float, discount: float):
    vat = subtotal / 1.12 * 0.12 if vat_treatment == "inclusive" else 0.0
    return round(vat, 2), round(subtotal - (discount or 0), 2)


def as_record_date(v) -> datetime:
    """Purchases/expenses are dated by day; store noon Manila time so the day never shifts."""
    try:
        d = date.fromisoformat(str(v)[:10]) if v else today_manila()
    except ValueError:
        raise HTTPException(400, "That date isn't valid.")
    return datetime(d.year, d.month, d.day, 12, 0, tzinfo=MANILA_TZ)


def load_uoms(cur) -> dict:
    cur.execute("SELECT code, name, kind, base_code, factor FROM uoms WHERE active ORDER BY sort, code;")
    return {r["code"]: {"code": r["code"], "name": r["name"], "kind": r["kind"], "base_code": r["base_code"],
                        "factor": float(r["factor"]) if r["factor"] is not None else None} for r in cur.fetchall()}


def convert_factor(uoms: dict, frm: str, to: str) -> Optional[float]:
    """How many `to` units are in one `frm` unit, when that's fixed (g↔kg, mL↔L). None otherwise."""
    if frm == to:
        return 1.0
    a, b = uoms.get(frm), uoms.get(to)
    if a and b and a["kind"] == "measure" and b["kind"] == "measure" and a["base_code"] == b["base_code"]:
        return a["factor"] / b["factor"]
    return None


@api.get("/uoms")
def list_uoms():
    with db() as conn, conn.cursor() as cur:
        return list(load_uoms(cur).values())


@api.get("/purchasing/options")
def purchasing_options():
    with db() as conn, conn.cursor() as cur:
        return {"receipt_types": RECEIPT_TYPES, "record_payments": RECORD_PAYMENTS, "old_payments": OLD_PAYMENTS,
                "voucher_payments": VOUCHER_PAYMENTS, "rep_sources": REP_SOURCES,
                "expense_categories": expense_categories(cur), "uoms": list(load_uoms(cur).values())}


# ---- Product List (materials) ----------------------------------------------

class MaterialIn(BaseModel):
    name: str
    category: str = "Raw Material"
    base_uom: str
    purchase_uoms: List[str] = []
    bulk_uoms: List[str] = []
    active: bool = True
    opening_cost: Optional[float] = None     # starting cost per base unit, used until (and before) the first purchase
    size_uom: str = ""                       # "Specify unit size": 1 pack of ___ g  ('' = off)
    price_basis: str = ""                    # Basis of Price: '' = per unit bought (Individual / Bulk UOM); or a weight/volume (per kg)
    location: str = ""


def validate_material(cur, p: MaterialIn):
    uoms = load_uoms(cur)
    if not p.name.strip():
        raise HTTPException(400, "Product name is required.")
    if p.category not in MATERIAL_CATEGORIES:
        raise HTTPException(400, "Category must be Raw Material or Packaging.")
    if p.base_uom not in uoms:
        raise HTTPException(400, "Choose a Base UOM.")
    if uoms[p.base_uom]["kind"] == "bulk":
        raise HTTPException(400, "The Base UOM must be a measurement (g, mL…) or a count unit (pc…), not a packaging unit.")
    allu = list(dict.fromkeys(p.purchase_uoms + p.bulk_uoms))
    for c in allu:
        if c not in uoms:
            raise HTTPException(400, f"Unknown unit: {c}")
    p.purchase_uoms = [c for c in allu if uoms[c]["kind"] != "bulk"]
    p.bulk_uoms = [c for c in allu if uoms[c]["kind"] == "bulk"]
    if not allu:
        raise HTTPException(400, "Choose at least one way this product can be bought.")
    if not p.purchase_uoms:
        raise HTTPException(400, "Choose the Individual UOM.")
    ind = p.purchase_uoms[0]
    p.size_uom = (p.size_uom or "").strip()
    if convert_factor(uoms, ind, p.base_uom) is not None or uoms[ind]["kind"] == "measure":
        p.size_uom = ""                      # kg, L… are already a weight/volume
    if p.size_uom and (p.size_uom not in uoms or uoms[p.size_uom]["kind"] != "measure"):
        raise HTTPException(400, "The Size UOM must be a weight or volume (g, kg, mL, L).")
    ok_base = p.base_uom == ind or convert_factor(uoms, ind, p.base_uom) is not None or (p.size_uom and convert_factor(uoms, p.size_uom, p.base_uom) is not None)
    if not ok_base:
        raise HTTPException(400, f"Basis of Usage must be {ind}" + (f" or a {p.size_uom} unit" if p.size_uom else " — or turn on “Specify unit size” to count it by weight/volume") + ".")
    p.price_basis = (p.price_basis or "").strip()
    if p.price_basis and convert_factor(uoms, p.price_basis, p.base_uom) is None:
        raise HTTPException(400, f"Basis of Price must be the unit bought or a unit that converts to {p.base_uom}.")
    p.location = (p.location or "").strip()


@api.post("/materials")
def create_material(p: MaterialIn):
    with db() as conn, conn.cursor() as cur:
        validate_material(cur, p)
        cur.execute("SELECT 1 FROM items WHERE lower(name) = lower(%s) AND category = ANY(%s);", (p.name.strip(), list(MATERIAL_CATEGORIES)))
        if cur.fetchone():
            raise HTTPException(409, "A product with that name already exists — a product should exist only once.")
        cur.execute("""INSERT INTO items (name, category, variant, base_uom, base_unit, content_qty, purchase_uoms, bulk_uoms, active, opening_cost, unit_cost,
                                          size_uom, price_basis, location)
                       VALUES (%s, %s, '', %s, %s, 1, %s, %s, %s, %s, COALESCE(%s, 0), %s, %s, %s) RETURNING id;""",
                    (p.name.strip(), p.category, p.base_uom, p.base_uom, json.dumps(p.purchase_uoms), json.dumps(p.bulk_uoms), p.active,
                     p.opening_cost, p.opening_cost, p.size_uom, p.price_basis, p.location))
        mid = cur.fetchone()["id"]
        refresh_costs(cur)
        return {"id": mid}


@api.put("/materials/{item_id}")
def update_material(item_id: int, p: MaterialIn):
    with db() as conn, conn.cursor() as cur:
        validate_material(cur, p)
        cur.execute("SELECT * FROM items WHERE id = %s AND category = ANY(%s);", (item_id, list(MATERIAL_CATEGORIES)))
        old = cur.fetchone()
        if not old:
            raise HTTPException(404, "Product not found.")
        cur.execute("SELECT 1 FROM items WHERE lower(name) = lower(%s) AND category = ANY(%s) AND id <> %s;",
                    (p.name.strip(), list(MATERIAL_CATEGORIES), item_id))
        if cur.fetchone():
            raise HTTPException(409, "Another product already has that name.")
        if old["base_uom"] and p.base_uom != old["base_uom"]:
            cur.execute("SELECT 1 FROM purchase_lines l JOIN purchases h ON h.id = l.purchase_id WHERE l.item_id = %s AND h.status <> 'void' LIMIT 1;", (item_id,))
            if cur.fetchone():
                raise HTTPException(400, f"The Base UOM can't change from {old['base_uom']} once this product has purchases — its cost and stock are counted in {old['base_uom']}.")
        cur.execute("""UPDATE items SET name = %s, category = %s, base_uom = %s, base_unit = %s, content_qty = 1,
                       purchase_uoms = %s, bulk_uoms = %s, active = %s, opening_cost = %s,
                       size_uom = %s, price_basis = %s, location = %s WHERE id = %s;""",
                    (p.name.strip(), p.category, p.base_uom, p.base_uom, json.dumps(p.purchase_uoms), json.dumps(p.bulk_uoms), p.active,
                     p.opening_cost, p.size_uom, p.price_basis, p.location, item_id))
        refresh_costs(cur)
        return {"ok": True}


@api.get("/materials/{item_id}/cost-history")
def material_cost_history(item_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute("""SELECT h.id AS purchase_id, h.purchase_no, h.purchased_at, s.name AS supplier, h.receipt_number, l.qty, l.purchase_uom,
                              l.unit_cost, l.amount, l.base_qty, l.base_uom, h.status,
                              CASE WHEN l.base_qty > 0 THEN ROUND(l.amount / l.base_qty, 4) END AS cost_per_base
                         FROM purchase_lines l JOIN purchases h ON h.id = l.purchase_id LEFT JOIN suppliers s ON s.id = h.supplier_id
                        WHERE l.item_id = %s AND h.status <> 'void' ORDER BY h.purchased_at DESC, h.id DESC LIMIT 100;""", (item_id,))
        return rows(cur)


# ---- Suppliers --------------------------------------------------------------

class SupplierIn(BaseModel):
    name: str
    tin: str = ""
    contact_person: str = ""
    contact_number: str = ""
    address: str = ""
    email: str = ""
    terms: str = ""
    receipt_type: str = ""
    active: bool = True


SUPPLIER_SQL = """
    SELECT s.*, 'SUP-' || lpad(s.id::text, 6, '0') AS supplier_no,
           COALESCE((SELECT SUM(total - amount_paid) FROM purchases WHERE supplier_id = s.id AND status = 'unpaid' AND payment = 'unpaid'), 0)
         + COALESCE((SELECT SUM(total - amount_paid) FROM expenses  WHERE supplier_id = s.id AND status = 'unpaid' AND payment = 'unpaid'), 0) AS unpaid_balance,
           COALESCE((SELECT SUM(total) FROM purchases WHERE supplier_id = s.id AND status <> 'void'
                      AND (%(lo)s::date IS NULL OR (purchased_at AT TIME ZONE 'Asia/Manila')::date >= %(lo)s)
                      AND (%(hi)s::date IS NULL OR (purchased_at AT TIME ZONE 'Asia/Manila')::date <= %(hi)s)), 0) AS total_purchases
    FROM suppliers s
"""


@api.get("/suppliers")
def list_suppliers(date_from: Optional[date] = None, date_to: Optional[date] = None):
    with db() as conn, conn.cursor() as cur:
        cur.execute(SUPPLIER_SQL + " ORDER BY lower(s.name);", {"lo": date_from, "hi": date_to})
        return rows(cur)


def check_supplier(p: SupplierIn):
    if not p.name.strip():
        raise HTTPException(400, "Supplier name is required.")
    if p.receipt_type and p.receipt_type not in RECEIPT_TYPES:
        raise HTTPException(400, "Choose a receipt type from the list.")


@api.post("/suppliers")
def create_supplier(p: SupplierIn):
    check_supplier(p)
    with db() as conn, conn.cursor() as cur:
        try:
            cur.execute("""INSERT INTO suppliers (name, tin, contact_person, contact_number, address, email, terms, receipt_type, active)
                           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                        (p.name.strip(), p.tin.strip(), p.contact_person.strip(), p.contact_number.strip(), p.address.strip(),
                         p.email.strip(), p.terms.strip(), p.receipt_type, p.active))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "A supplier with that name already exists.")
        return {"id": cur.fetchone()["id"]}


@api.put("/suppliers/{supplier_id}")
def update_supplier(supplier_id: int, p: SupplierIn):
    check_supplier(p)
    with db() as conn, conn.cursor() as cur:
        try:
            cur.execute("""UPDATE suppliers SET name=%s, tin=%s, contact_person=%s, contact_number=%s, address=%s, email=%s, terms=%s,
                           receipt_type=%s, active=%s WHERE id = %s RETURNING id;""",
                        (p.name.strip(), p.tin.strip(), p.contact_person.strip(), p.contact_number.strip(), p.address.strip(),
                         p.email.strip(), p.terms.strip(), p.receipt_type, p.active, supplier_id))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "Another supplier already has that name.")
        if not cur.fetchone():
            raise HTTPException(404, "Supplier not found.")
        return {"ok": True}


# ---- Expense categories -----------------------------------------------------

def expense_categories(cur) -> List[str]:
    try:
        cats = json.loads(setting(cur, "expense_categories") or "null")
    except ValueError:
        cats = None
    cats = [c for c in (cats or DEFAULT_EXPENSE_CATEGORIES) if isinstance(c, str) and c.strip()]
    return cats if "Miscellaneous" in cats else cats + ["Miscellaneous"]


class CategoryIn(BaseModel):
    name: str


@api.post("/expense-categories")
def add_expense_category(p: CategoryIn):
    name = p.name.strip()
    if not name:
        raise HTTPException(400, "Type a category name.")
    with db() as conn, conn.cursor() as cur:
        cats = expense_categories(cur)
        if name.lower() not in [c.lower() for c in cats]:
            cats.insert(len(cats) - 1, name)   # keep Miscellaneous last
            cur.execute("INSERT INTO settings (key, value) VALUES ('expense_categories', %s) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;",
                        (json.dumps(cats),))
        return cats


# ---- Purchases ----------------------------------------------------------------

class PurchaseItemIn(BaseModel):
    item_id: int
    uom: str
    qty: float
    unit_cost: float
    contents: Optional[float] = None     # base units in one purchase unit, when it can't be converted (1 pack = 1000 g)
    pcs: Optional[float] = None          # pieces in one bulk unit (box of 10), when the line was entered that way
    amount: Optional[float] = None       # the line total, when it was typed instead of the unit cost


class PurchaseIn(BaseModel):
    date: Optional[str] = None
    supplier_id: Optional[int] = None
    receipt_type: str = ""
    receipt_number: str = ""
    payment: str = ""
    remarks: str = ""
    discount: float = 0
    items: List[PurchaseItemIn] = []
    attachments: List[AttachmentIn] = []


def check_header(cur, p, kind: str):
    if p.payment not in RECORD_PAYMENTS:
        raise HTTPException(400, "Choose a payment: Unpaid (goes to Vouchering) or Gino (goes to Replenishment).")
    if not p.supplier_id:
        raise HTTPException(400, "Choose a supplier.")
    cur.execute("SELECT 1 FROM suppliers WHERE id = %s;", (p.supplier_id,))
    if not cur.fetchone():
        raise HTTPException(400, "That supplier doesn't exist.")
    if p.receipt_type not in RECEIPT_TYPES:
        raise HTTPException(400, "Choose a receipt type.")
    if (p.discount or 0) < 0:
        raise HTTPException(400, "Discount can't be negative.")


def compute_purchase_lines(cur, items: List[PurchaseItemIn]):
    uoms = load_uoms(cur)
    out, subtotal = [], 0.0
    for n, it in enumerate(items, start=1):
        cur.execute("SELECT * FROM items WHERE id = %s AND category = ANY(%s);", (it.item_id, list(MATERIAL_CATEGORIES)))
        m = cur.fetchone()
        if not m:
            raise HTTPException(400, f"Line {n}: choose a product from the Product List.")
        base = m["base_uom"] or "pc"
        allowed = list(m["purchase_uoms"] or []) + list(m["bulk_uoms"] or [])
        if it.uom not in allowed and it.uom != base:
            raise HTTPException(400, f"Line {n}: {m['name']} can't be bought by {it.uom} — allowed: {', '.join(allowed) or base}.")
        if it.qty <= 0:
            raise HTTPException(400, f"Line {n}: quantity must be more than 0.")
        if it.unit_cost < 0:
            raise HTTPException(400, f"Line {n}: unit cost can't be negative.")
        f = convert_factor(uoms, it.uom, base)
        contents = None
        if f is None:
            if not it.contents or it.contents <= 0:
                raise HTTPException(400, f"Line {n}: how many {base} are in one {it.uom} of {m['name']}?")
            contents = float(it.contents)
            f = contents
        pb = (m.get("price_basis") or "").strip()
        fb = convert_factor(uoms, pb, base) if pb else None
        # Basis of Price: unit cost per kg (etc.) → total = weight bought × cost per kg; else per unit bought
        units = it.qty * f / fb if fb else it.qty           # price units: qty bought, or kg bought when priced per kg
        if it.amount is not None:                            # total typed → unit cost follows
            if it.amount < 0:
                raise HTTPException(400, f"Line {n}: total can't be negative.")
            total = round(it.amount, 2)
            it.unit_cost = round(total / units, 4) if units else 0
        else:
            total = round(units * it.unit_cost, 2)
        subtotal += total
        pcs = float(it.pcs) if contents and it.pcs and it.pcs > 0 else None
        out.append({"line_no": n, "item_id": m["id"], "item_name": m["name"], "uom": it.uom, "qty": it.qty, "unit_cost": it.unit_cost,
                    "contents": contents, "pcs": pcs, "amount": total, "base_qty": round(it.qty * f, 3), "base_uom": base})
    if not out:
        raise HTTPException(400, "Add at least one item.")
    return out, round(subtotal, 2)


def save_purchase_lines(cur, pid: int, lines: list):
    cur.execute("DELETE FROM purchase_lines WHERE purchase_id = %s;", (pid,))
    for l in lines:
        cur.execute("""INSERT INTO purchase_lines (purchase_id, line_no, item_id, item_name, qty, amount, purchase_uom, contents, pcs, unit_cost, base_qty, base_uom)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s);""",
                    (pid, l["line_no"], l["item_id"], l["item_name"], l["qty"], l["amount"], l["uom"], l["contents"], l.get("pcs"), l["unit_cost"], l["base_qty"], l["base_uom"]))
        if l["contents"]:   # remember "1 pack = 1000 g" for next time
            cur.execute("UPDATE items SET uom_contents = uom_contents || jsonb_build_object(%s::text, %s::numeric) WHERE id = %s;",
                        (l["uom"], l["contents"], l["item_id"]))
        if l.get("pcs"):     # remember "1 box = 10 pcs"
            cur.execute("UPDATE items SET bulk_pcs = bulk_pcs || jsonb_build_object(%s::text, %s::numeric) WHERE id = %s;",
                        (l["uom"], l["pcs"], l["item_id"]))


PURCHASE_SQL = """
    SELECT h.*, s.name AS supplier_name, v.voucher_no,
           COALESCE((SELECT json_agg(json_build_object('id', l.id, 'line_no', l.line_no, 'item_id', l.item_id, 'item_name', l.item_name,
                       'qty', l.qty, 'uom', l.purchase_uom, 'contents', l.contents, 'pcs', l.pcs, 'unit_cost', l.unit_cost, 'amount', l.amount,
                       'base_qty', l.base_qty, 'base_uom', l.base_uom) ORDER BY l.line_no, l.id)
                     FROM purchase_lines l WHERE l.purchase_id = h.id), '[]') AS lines,
           (SELECT COUNT(*) FROM purchase_lines l WHERE l.purchase_id = h.id) AS item_count,
           COALESCE((SELECT json_agg(json_build_object('id', a.id, 'filename', a.filename, 'mime', a.mime) ORDER BY a.id)
                     FROM attachments a WHERE a.owner_type = 'purchase' AND a.owner_id = h.id), '[]') AS attachments
    FROM purchases h LEFT JOIN suppliers s ON s.id = h.supplier_id LEFT JOIN vouchers v ON v.id = h.voucher_id
"""


def get_purchase_row(cur, pid: int):
    cur.execute(PURCHASE_SQL + " WHERE h.id = %s;", (pid,))
    r = one(cur)
    if not r:
        raise HTTPException(404, "Purchase not found.")
    r["date"] = manila_day(r["purchased_at"])
    return r


@api.get("/purchases")
def list_purchases(date_from: Optional[date] = None, date_to: Optional[date] = None, status: str = "", supplier_id: int = 0, q: str = ""):
    start, end = day_range(date_from, date_to)
    sql, params = PURCHASE_SQL + f" WHERE {LOCAL_DAY.format(col='h.purchased_at')} BETWEEN %s AND %s", [start, end]
    if status:
        sql += " AND h.status = %s"; params.append(status)
    if supplier_id:
        sql += " AND h.supplier_id = %s"; params.append(supplier_id)
    if q.strip():
        sql += """ AND (h.purchase_no ILIKE %s OR h.receipt_number ILIKE %s OR s.name ILIKE %s OR h.notes ILIKE %s
                   OR EXISTS (SELECT 1 FROM purchase_lines l WHERE l.purchase_id = h.id AND l.item_name ILIKE %s))"""
        params += [f"%{q.strip()}%"] * 5
    with db() as conn, conn.cursor() as cur:
        cur.execute(sql + " ORDER BY h.purchased_at DESC, h.id DESC;", params)
        out = rows(cur)
    for r in out:
        r["date"] = manila_day(r["purchased_at"])
    live = [r for r in out if r["status"] != "void"]
    return {"date_from": start, "date_to": end, "entries": out, "total": round(sum(r["total"] for r in live), 2)}


@api.get("/purchases/{pid}")
def get_purchase(pid: int):
    with db() as conn, conn.cursor() as cur:
        return get_purchase_row(cur, pid)


@api.post("/purchases")
def create_purchase(p: PurchaseIn, token: str = Depends(require_login)):
    with db() as conn, conn.cursor() as cur:
        check_header(cur, p, "purchase")
        lines, subtotal = compute_purchase_lines(cur, p.items)
        vt = vat_for(p.receipt_type)
        vat, total = vat_totals(vt, subtotal, p.discount)
        no = next_no(cur, "PUR")
        cur.execute("""INSERT INTO purchases (purchase_no, purchased_at, supplier_id, receipt_type, receipt_number, payment, payment_method,
                          notes, vat_treatment, subtotal, vat, discount, total, amount_paid, status, created_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,0,'unpaid',%s) RETURNING id;""",
                    (no, as_record_date(p.date), p.supplier_id, p.receipt_type, p.receipt_number.strip(), p.payment,
                     RECORD_PAYMENTS[p.payment], p.remarks.strip(), vt, subtotal, vat, round(p.discount or 0, 2), total, who_name(cur, token)))
        pid = cur.fetchone()["id"]
        save_purchase_lines(cur, pid, lines)
        save_attachments(cur, "purchase", pid, p.attachments)
        refresh_costs(cur)
        return get_purchase_row(cur, pid)


def editable(cur, table: str, rid: int, label: str):
    cur.execute(f"SELECT status, voucher_id FROM {table} WHERE id = %s FOR UPDATE;", (rid,))
    r = cur.fetchone()
    if not r:
        raise HTTPException(404, f"{label} not found.")
    if r["status"] == "void":
        raise HTTPException(400, f"This {label.lower()} is void.")
    if r["voucher_id"]:
        raise HTTPException(400, f"This {label.lower()} is already on a voucher — void the voucher first to change it.")
    return r


@api.put("/purchases/{pid}")
def update_purchase(pid: int, p: PurchaseIn):
    with db() as conn, conn.cursor() as cur:
        old = editable(cur, "purchases", pid, "Purchase")
        if old["status"] == "paid":       # an old already-paid record stays paid (its payment isn't changed)
            p.payment = "unpaid"
        check_header(cur, p, "purchase")
        lines, subtotal = compute_purchase_lines(cur, p.items)
        vt = vat_for(p.receipt_type)
        vat, total = vat_totals(vt, subtotal, p.discount)
        cur.execute("""UPDATE purchases SET purchased_at=%s, supplier_id=%s, receipt_type=%s, receipt_number=%s, notes=%s, vat_treatment=%s,
                          subtotal=%s, vat=%s, discount=%s, total=%s,
                          payment = CASE WHEN status = 'paid' THEN payment ELSE %s END,
                          payment_method = CASE WHEN status = 'paid' THEN payment_method ELSE %s END,
                          amount_paid = CASE WHEN status = 'paid' THEN %s ELSE 0 END
                       WHERE id = %s;""",
                    (as_record_date(p.date), p.supplier_id, p.receipt_type, p.receipt_number.strip(), p.remarks.strip(), vt,
                     subtotal, vat, round(p.discount or 0, 2), total, p.payment, RECORD_PAYMENTS[p.payment], total, pid))
        save_purchase_lines(cur, pid, lines)
        save_attachments(cur, "purchase", pid, p.attachments)
        refresh_costs(cur)
        return get_purchase_row(cur, pid)


class VoidIn(BaseModel):
    reason: str


class RecordPaymentIn(BaseModel):
    payment: str


def register_record_actions(kind: str, table: str, label: str, getter):
    base = "/purchases" if kind == "purchase" else "/expenses"

    def void(rid: int, p: VoidIn):
        if not p.reason.strip():
            raise HTTPException(400, "Give a reason for voiding.")
        with db() as conn, conn.cursor() as cur:
            editable(cur, table, rid, label)
            cur.execute(f"UPDATE {table} SET status = 'void', void_reason = %s, voided_at = now() WHERE id = %s;", (p.reason.strip(), rid))
            refresh_costs(cur)
            return getter(cur, rid)

    def change_payment(rid: int, p: RecordPaymentIn):
        if p.payment not in RECORD_PAYMENTS:
            raise HTTPException(400, "Payment must be Unpaid or Gino.")
        with db() as conn, conn.cursor() as cur:
            r = editable(cur, table, rid, label)
            if r["status"] != "unpaid":
                raise HTTPException(400, "Only unpaid records can change payment.")
            cur.execute(f"UPDATE {table} SET payment = %s, payment_method = %s WHERE id = %s;", (p.payment, RECORD_PAYMENTS[p.payment], rid))
            return getter(cur, rid)

    def add_files(rid: int, files: List[AttachmentIn]):
        with db() as conn, conn.cursor() as cur:
            getter(cur, rid)
            save_attachments(cur, kind, rid, files)
            return getter(cur, rid)

    api.add_api_route(base + "/{rid}/void", void, methods=["POST"])
    api.add_api_route(base + "/{rid}/payment", change_payment, methods=["POST"])
    api.add_api_route(base + "/{rid}/attachments", add_files, methods=["POST"])


# ---- Expenses -----------------------------------------------------------------

class ExpenseItemIn(BaseModel):
    item: str
    qty: float = 1
    uom: str = ""
    qty_per_bulk: float = 1
    unit_cost: float = 0


class ExpenseLineIn(BaseModel):
    category: str
    remarks: str = ""
    amount: float = 0


class ExpenseIn(BaseModel):
    date: Optional[str] = None
    supplier_id: Optional[int] = None
    receipt_type: str = ""
    receipt_number: str = ""
    payment: str = ""
    remarks: str = ""
    discount: float = 0
    items: List[ExpenseItemIn] = []
    lines: List[ExpenseLineIn] = []
    attachments: List[AttachmentIn] = []


def compute_expense(cur, p: ExpenseIn):
    items, lines, subtotal = [], [], 0.0
    for n, it in enumerate([i for i in p.items if i.item.strip()], start=1):
        if it.qty < 0 or it.unit_cost < 0 or (it.qty_per_bulk or 0) < 0:
            raise HTTPException(400, f"Item line {n}: quantities and cost can't be negative.")
        sub = round(it.qty * it.unit_cost, 2)
        subtotal += sub
        items.append({"line_no": n, "item": it.item.strip(), "qty": it.qty, "uom": it.uom.strip(), "qty_per_bulk": it.qty_per_bulk or 1,
                      "unit_cost": it.unit_cost, "subtotal": sub})
    cats = expense_categories(cur)
    for n, ln in enumerate([l for l in p.lines if l.category or l.amount], start=1):
        if ln.category not in cats:
            cur.execute("SELECT 1 FROM expense_lines WHERE category = %s LIMIT 1;", (ln.category,))
            if not ln.category or not cur.fetchone():
                raise HTTPException(400, f"Expense line {n}: choose a category.")
        if ln.amount < 0:
            raise HTTPException(400, f"Expense line {n}: amount can't be negative.")
        if ln.category == "Miscellaneous" and not ln.remarks.strip():
            raise HTTPException(400, f"Expense line {n}: Miscellaneous needs remarks explaining what it is.")
        subtotal += ln.amount
        lines.append({"line_no": n, "category": ln.category, "remarks": ln.remarks.strip(), "amount": round(ln.amount, 2)})
    if not items and not lines:
        raise HTTPException(400, "Add at least one item or expense line.")
    return items, lines, round(subtotal, 2)


def save_expense_lines(cur, eid: int, items: list, lines: list):
    cur.execute("DELETE FROM expense_items WHERE expense_id = %s;", (eid,))
    cur.execute("DELETE FROM expense_lines WHERE expense_id = %s;", (eid,))
    for i in items:
        cur.execute("""INSERT INTO expense_items (expense_id, line_no, item, qty, uom, qty_per_bulk, unit_cost, subtotal)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s);""",
                    (eid, i["line_no"], i["item"], i["qty"], i["uom"], i["qty_per_bulk"], i["unit_cost"], i["subtotal"]))
    for l in lines:
        cur.execute("INSERT INTO expense_lines (expense_id, line_no, category, particulars, amount) VALUES (%s,%s,%s,%s,%s);",
                    (eid, l["line_no"], l["category"], l["remarks"], l["amount"]))


EXPENSE_SQL = """
    SELECT h.*, s.name AS supplier_name, v.voucher_no,
           COALESCE((SELECT json_agg(json_build_object('id', i.id, 'line_no', i.line_no, 'item', i.item, 'qty', i.qty, 'uom', i.uom,
                       'qty_per_bulk', i.qty_per_bulk, 'unit_cost', i.unit_cost, 'subtotal', i.subtotal) ORDER BY i.line_no, i.id)
                     FROM expense_items i WHERE i.expense_id = h.id), '[]') AS items,
           COALESCE((SELECT json_agg(json_build_object('id', l.id, 'line_no', l.line_no, 'category', l.category, 'remarks', l.particulars,
                       'amount', l.amount) ORDER BY l.line_no, l.id)
                     FROM expense_lines l WHERE l.expense_id = h.id), '[]') AS lines,
           (SELECT string_agg(DISTINCT l.category, ', ') FROM expense_lines l WHERE l.expense_id = h.id) AS categories,
           COALESCE((SELECT json_agg(json_build_object('id', a.id, 'filename', a.filename, 'mime', a.mime) ORDER BY a.id)
                     FROM attachments a WHERE a.owner_type = 'expense' AND a.owner_id = h.id), '[]') AS attachments
    FROM expenses h LEFT JOIN suppliers s ON s.id = h.supplier_id LEFT JOIN vouchers v ON v.id = h.voucher_id
"""


def get_expense_row(cur, eid: int):
    cur.execute(EXPENSE_SQL + " WHERE h.id = %s;", (eid,))
    r = one(cur)
    if not r:
        raise HTTPException(404, "Expense not found.")
    r["date"] = manila_day(r["spent_at"])
    return r


@api.get("/expenses")
def list_expenses(date_from: Optional[date] = None, date_to: Optional[date] = None, status: str = "", supplier_id: int = 0,
                  category: str = "", q: str = ""):
    start, end = day_range(date_from, date_to)
    sql, params = EXPENSE_SQL + f" WHERE {LOCAL_DAY.format(col='h.spent_at')} BETWEEN %s AND %s", [start, end]
    if status:
        sql += " AND h.status = %s"; params.append(status)
    if supplier_id:
        sql += " AND h.supplier_id = %s"; params.append(supplier_id)
    if category:
        sql += " AND EXISTS (SELECT 1 FROM expense_lines l WHERE l.expense_id = h.id AND l.category = %s)"; params.append(category)
    if q.strip():
        sql += """ AND (h.expense_no ILIKE %s OR h.receipt_number ILIKE %s OR s.name ILIKE %s OR h.notes ILIKE %s
                   OR EXISTS (SELECT 1 FROM expense_lines l WHERE l.expense_id = h.id AND (l.category ILIKE %s OR l.particulars ILIKE %s))
                   OR EXISTS (SELECT 1 FROM expense_items i WHERE i.expense_id = h.id AND i.item ILIKE %s))"""
        params += [f"%{q.strip()}%"] * 7
    with db() as conn, conn.cursor() as cur:
        cur.execute(sql + " ORDER BY h.spent_at DESC, h.id DESC;", params)
        out = rows(cur)
    for r in out:
        r["date"] = manila_day(r["spent_at"])
    live = [r for r in out if r["status"] != "void"]
    return {"date_from": start, "date_to": end, "entries": out, "total": round(sum(r["total"] for r in live), 2)}


@api.get("/expenses/{eid}")
def get_expense(eid: int):
    with db() as conn, conn.cursor() as cur:
        return get_expense_row(cur, eid)


@api.post("/expenses")
def create_expense(p: ExpenseIn, token: str = Depends(require_login)):
    with db() as conn, conn.cursor() as cur:
        check_header(cur, p, "expense")
        items, lines, subtotal = compute_expense(cur, p)
        vt = vat_for(p.receipt_type)
        vat, total = vat_totals(vt, subtotal, p.discount)
        no = next_no(cur, "EXP")
        cur.execute("""INSERT INTO expenses (expense_no, spent_at, supplier_id, receipt_type, receipt_number, payment, payment_method,
                          notes, vat_treatment, subtotal, vat, discount, total, amount_paid, status, created_by)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,0,'unpaid',%s) RETURNING id;""",
                    (no, as_record_date(p.date), p.supplier_id, p.receipt_type, p.receipt_number.strip(), p.payment,
                     RECORD_PAYMENTS[p.payment], p.remarks.strip(), vt, subtotal, vat, round(p.discount or 0, 2), total, who_name(cur, token)))
        eid = cur.fetchone()["id"]
        save_expense_lines(cur, eid, items, lines)
        save_attachments(cur, "expense", eid, p.attachments)
        return get_expense_row(cur, eid)


@api.put("/expenses/{eid}")
def update_expense(eid: int, p: ExpenseIn):
    with db() as conn, conn.cursor() as cur:
        old = editable(cur, "expenses", eid, "Expense")
        if old["status"] == "paid":
            p.payment = "unpaid"
        check_header(cur, p, "expense")
        items, lines, subtotal = compute_expense(cur, p)
        vt = vat_for(p.receipt_type)
        vat, total = vat_totals(vt, subtotal, p.discount)
        cur.execute("""UPDATE expenses SET spent_at=%s, supplier_id=%s, receipt_type=%s, receipt_number=%s, notes=%s, vat_treatment=%s,
                          subtotal=%s, vat=%s, discount=%s, total=%s,
                          payment = CASE WHEN status = 'paid' THEN payment ELSE %s END,
                          payment_method = CASE WHEN status = 'paid' THEN payment_method ELSE %s END,
                          amount_paid = CASE WHEN status = 'paid' THEN %s ELSE 0 END
                       WHERE id = %s;""",
                    (as_record_date(p.date), p.supplier_id, p.receipt_type, p.receipt_number.strip(), p.remarks.strip(), vt,
                     subtotal, vat, round(p.discount or 0, 2), total, p.payment, RECORD_PAYMENTS[p.payment], total, eid))
        save_expense_lines(cur, eid, items, lines)
        save_attachments(cur, "expense", eid, p.attachments)
        return get_expense_row(cur, eid)


register_record_actions("purchase", "purchases", "Purchase", get_purchase_row)
register_record_actions("expense", "expenses", "Expense", get_expense_row)


# ---- Vouchering & Replenishment -------------------------------------------------

@api.get("/vouchers/outstanding")
def outstanding(mode: str = "voucher", source: str = "gino"):
    """Not void and not yet on a voucher. mode=voucher: payment Unpaid (paid to the supplier).
    mode=replenishment: paid by Gino (or an old Credit Card record), paid back to him."""
    with db() as conn, conn.cursor() as cur:
        sql = """SELECT * FROM (
                   SELECT 'purchase' AS type, p.id, p.purchase_no AS no, (p.purchased_at AT TIME ZONE 'Asia/Manila')::date AS date,
                          p.supplier_id, s.name AS supplier, p.receipt_number, p.receipt_type, p.total, p.amount_paid, p.notes AS remarks,
                          p.payment, p.vat_treatment, p.subtotal, p.vat, p.discount,
                          (SELECT string_agg(l.item_name, ', ' ORDER BY l.line_no) FROM purchase_lines l WHERE l.purchase_id = p.id) AS description
                     FROM purchases p LEFT JOIN suppliers s ON s.id = p.supplier_id WHERE p.status = 'unpaid' AND p.voucher_id IS NULL
                   UNION ALL
                   SELECT 'expense', e.id, e.expense_no, (e.spent_at AT TIME ZONE 'Asia/Manila')::date, e.supplier_id, s.name, e.receipt_number,
                          e.receipt_type, e.total, e.amount_paid, e.notes, e.payment, e.vat_treatment, e.subtotal, e.vat, e.discount,
                          COALESCE((SELECT string_agg(DISTINCT l.category, ', ') FROM expense_lines l WHERE l.expense_id = e.id),
                                   (SELECT string_agg(i.item, ', ') FROM expense_items i WHERE i.expense_id = e.id))
                     FROM expenses e LEFT JOIN suppliers s ON s.id = e.supplier_id WHERE e.status = 'unpaid' AND e.voucher_id IS NULL) x
                 WHERE """
        if mode == "replenishment":
            cur.execute(sql + "payment = %s ORDER BY date, no;", (source,))
        else:
            cur.execute(sql + "payment = 'unpaid' ORDER BY date, no;")
        out = rows(cur)
    for r in out:
        r["balance"] = round(r["total"] - r["amount_paid"], 2)
    return out


class VoucherLineIn(BaseModel):
    type: str
    id: int


class VoucherIn(BaseModel):
    date: Optional[str] = None
    kind: str = "voucher"
    source: Optional[str] = None
    payment_type: str = "company_check"
    payee: str = ""
    check_no: str = ""
    payment_details: str = ""
    checked_by: str = ""
    received_by: str = ""
    remarks: str = ""
    lines: List[VoucherLineIn] = []


VOUCHER_SQL = """
    SELECT v.*, (SELECT COUNT(*) FROM voucher_lines l WHERE l.voucher_id = v.id) AS line_count
    FROM vouchers v
"""


def get_voucher_row(cur, vid: int):
    cur.execute(VOUCHER_SQL + " WHERE v.id = %s;", (vid,))
    v = one(cur)
    if not v:
        raise HTTPException(404, "Voucher not found.")
    cur.execute("""SELECT vl.id AS line_id, vl.record_type AS type, vl.record_id AS id, vl.amount,
                          COALESCE(p.purchase_no, e.expense_no) AS no,
                          COALESCE((p.purchased_at AT TIME ZONE 'Asia/Manila')::date, (e.spent_at AT TIME ZONE 'Asia/Manila')::date) AS date,
                          COALESCE(sp.name, se.name) AS supplier, COALESCE(p.receipt_number, e.receipt_number) AS receipt_number,
                          COALESCE(p.vat_treatment, e.vat_treatment) AS vat_treatment, COALESCE(p.subtotal, e.subtotal) AS subtotal,
                          COALESCE(p.vat, e.vat) AS vat, COALESCE(p.discount, e.discount) AS discount, COALESCE(p.total, e.total) AS record_total,
                          COALESCE((SELECT string_agg(l.item_name, ', ' ORDER BY l.line_no) FROM purchase_lines l WHERE l.purchase_id = p.id),
                                   (SELECT string_agg(DISTINCT l.category, ', ') FROM expense_lines l WHERE l.expense_id = e.id),
                                   (SELECT string_agg(i.item, ', ') FROM expense_items i WHERE i.expense_id = e.id)) AS description
                     FROM voucher_lines vl
                     LEFT JOIN purchases p ON vl.record_type = 'purchase' AND p.id = vl.record_id LEFT JOIN suppliers sp ON sp.id = p.supplier_id
                     LEFT JOIN expenses e ON vl.record_type = 'expense' AND e.id = vl.record_id LEFT JOIN suppliers se ON se.id = e.supplier_id
                    WHERE vl.voucher_id = %s ORDER BY vl.id;""", (vid,))
    v["lines"] = rows(cur)
    for l in v["lines"]:
        l["net_of_vat"] = round(l["subtotal"] - l["vat"], 2) if l["vat_treatment"] == "inclusive" else l["subtotal"]
    v["payment_type_label"] = VOUCHER_PAYMENTS.get(v["payment_type"], v["payment_type"])
    v["source_label"] = REP_SOURCES.get(v["source"]) if v["source"] else None
    return v


@api.get("/vouchers")
def list_vouchers(kind: str = "voucher", source: str = "", status: str = "", q: str = "",
                  date_from: Optional[date] = None, date_to: Optional[date] = None):
    sql, params = VOUCHER_SQL + " WHERE v.kind = %s", [kind]
    if source:
        sql += " AND v.source = %s"; params.append(source)
    if status:
        sql += " AND v.status = %s"; params.append(status)
    if date_from:
        sql += " AND v.vdate >= %s"; params.append(date_from)
    if date_to:
        sql += " AND v.vdate <= %s"; params.append(date_to)
    if q.strip():
        sql += " AND (v.voucher_no ILIKE %s OR v.payee ILIKE %s OR v.check_no ILIKE %s OR v.remarks ILIKE %s)"
        params += [f"%{q.strip()}%"] * 4
    with db() as conn, conn.cursor() as cur:
        cur.execute(sql + " ORDER BY v.vdate DESC, v.id DESC LIMIT 500;", params)
        out = rows(cur)
    for v in out:
        v["payment_type_label"] = VOUCHER_PAYMENTS.get(v["payment_type"], v["payment_type"])
    return out


@api.get("/vouchers/{vid}")
def get_voucher(vid: int):
    with db() as conn, conn.cursor() as cur:
        return get_voucher_row(cur, vid)


@api.post("/vouchers")
def create_voucher(p: VoucherIn, token: str = Depends(require_login)):
    rep = p.kind == "replenishment"
    if p.payment_type not in VOUCHER_PAYMENTS:
        raise HTTPException(400, "Payment type must be Company Check or Company Online.")
    if rep and p.source not in REP_SOURCES:
        raise HTTPException(400, "Choose whose payments this replenishment pays back.")
    if not p.lines:
        raise HTTPException(400, f"Add at least one purchase or expense to the {'replenishment' if rep else 'voucher'}.")
    try:
        vdate = date.fromisoformat(str(p.date)[:10]) if p.date else today_manila()
    except ValueError:
        raise HTTPException(400, "That date isn't valid.")
    with db() as conn, conn.cursor() as cur:
        no = next_no(cur, "REP" if rep else "VOU")
        cur.execute("""INSERT INTO vouchers (voucher_no, vdate, kind, source, payment_type, payee, check_no, payment_details, checked_by,
                          received_by, remarks, created_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id;""",
                    (no, vdate, "replenishment" if rep else "voucher", p.source if rep else None, p.payment_type, p.payee.strip(),
                     p.check_no.strip(), p.payment_details.strip(), p.checked_by.strip(), p.received_by.strip(), p.remarks.strip(),
                     who_name(cur, token)))
        vid = cur.fetchone()["id"]
        total, seen, sup = 0.0, set(), "unset"
        for ln in p.lines:
            if ln.type not in ("purchase", "expense") or (ln.type, ln.id) in seen:
                continue
            seen.add((ln.type, ln.id))
            tbl, nocol = ("purchases", "purchase_no") if ln.type == "purchase" else ("expenses", "expense_no")
            cur.execute(f"SELECT {nocol} AS no, status, voucher_id, total, amount_paid, supplier_id, payment FROM {tbl} WHERE id = %s FOR UPDATE;", (ln.id,))
            r = cur.fetchone()
            if not r:
                raise HTTPException(400, f"{ln.type} #{ln.id} not found.")
            if r["status"] != "unpaid" or r["voucher_id"]:
                raise HTTPException(400, f"{r['no']} is {'already on a voucher' if r['voucher_id'] else r['status']} — refresh the list.")
            if rep and r["payment"] != p.source:
                raise HTTPException(400, f"{r['no']} wasn't paid by {REP_SOURCES[p.source]}.")
            if not rep:
                if r["payment"] != "unpaid":
                    raise HTTPException(400, f"{r['no']} was paid by {RECORD_PAYMENTS.get(r['payment'], r['payment'])} — it goes through Replenishment.")
                if sup == "unset":
                    sup = r["supplier_id"]
                elif r["supplier_id"] != sup:
                    raise HTTPException(400, f"A voucher is for one supplier only — {r['no']} is from a different supplier.")
            amount = round(float(r["total"]) - float(r["amount_paid"]), 2)
            cur.execute("INSERT INTO voucher_lines (voucher_id, record_type, record_id, amount) VALUES (%s,%s,%s,%s);", (vid, ln.type, ln.id, amount))
            cur.execute(f"UPDATE {tbl} SET voucher_id = %s, amount_paid = total, status = 'paid' WHERE id = %s;", (vid, ln.id))
            total += amount
        cur.execute("UPDATE vouchers SET total = %s WHERE id = %s;", (round(total, 2), vid))
        return get_voucher_row(cur, vid)


class VoucherEditIn(BaseModel):
    date: Optional[str] = None
    payment_type: str = "company_check"
    payee: str = ""
    check_no: str = ""
    payment_details: str = ""
    checked_by: str = ""
    received_by: str = ""
    remarks: str = ""


@api.put("/vouchers/{vid}")
def edit_voucher(vid: int, p: VoucherEditIn):
    if p.payment_type not in VOUCHER_PAYMENTS:
        raise HTTPException(400, "Payment type must be Company Check or Company Online.")
    with db() as conn, conn.cursor() as cur:
        v = get_voucher_row(cur, vid)
        if v["status"] == "void":
            raise HTTPException(400, "This voucher is void.")
        vdate = date.fromisoformat(str(p.date)[:10]) if p.date else v["vdate"]
        cur.execute("""UPDATE vouchers SET vdate=%s, payment_type=%s, payee=%s, check_no=%s, payment_details=%s, checked_by=%s,
                          received_by=%s, remarks=%s WHERE id = %s;""",
                    (vdate, p.payment_type, p.payee.strip(), p.check_no.strip(), p.payment_details.strip(), p.checked_by.strip(),
                     p.received_by.strip(), p.remarks.strip(), vid))
        return get_voucher_row(cur, vid)


@api.post("/vouchers/{vid}/void")
def void_voucher(vid: int, p: VoidIn):
    if not p.reason.strip():
        raise HTTPException(400, "Give a reason for voiding.")
    with db() as conn, conn.cursor() as cur:
        v = get_voucher_row(cur, vid)
        if v["status"] == "void":
            raise HTTPException(400, "Already void.")
        for l in v["lines"]:
            tbl = "purchases" if l["type"] == "purchase" else "expenses"
            cur.execute(f"UPDATE {tbl} SET voucher_id = NULL, amount_paid = 0, status = 'unpaid' WHERE id = %s AND voucher_id = %s;", (l["id"], vid))
        cur.execute("UPDATE vouchers SET status = 'void', void_reason = %s, voided_at = now() WHERE id = %s;", (p.reason.strip(), vid))
        return get_voucher_row(cur, vid)



@api.delete("/attachments/{attachment_id}")
def delete_attachment(attachment_id: int):
    with db() as conn:
        r = conn.execute("DELETE FROM attachments WHERE id = %s RETURNING id;", (attachment_id,)).fetchone()
    if not r:
        raise HTTPException(404, "Attachment not found.")
    return {"ok": True}


@app.get("/files/{attachment_id}")
def get_attachment(attachment_id: int, token: str = Query(default="")):
    """Serves a proof photo/PDF. The login token rides in the link because
    an <img> tag can't send a login header."""
    if not session_valid(token):
        raise HTTPException(401, "Not logged in.")
    with db() as conn:
        r = conn.execute("SELECT mime, data, filename FROM attachments WHERE id = %s;", (attachment_id,)).fetchone()
    if not r:
        raise HTTPException(404, "Attachment not found.")
    safe_name = "".join(ch for ch in (r["filename"] or "proof") if ch.isalnum() or ch in "._- ")[:80] or "proof"
    return Response(content=bytes(r["data"]), media_type=r["mime"],
                    headers={"Cache-Control": "private, max-age=86400",
                             "Content-Disposition": f'inline; filename="{safe_name}"'})


# ----------------------------------------------------------------------------
# Production log (record only)
# ----------------------------------------------------------------------------

class ProductionRow(BaseModel):
    item_id: int
    qty: float = Field(gt=0)


class ProductionIn(BaseModel):
    produced_at: Optional[datetime] = None
    notes: str = ""
    rows: List[ProductionRow]


PRODUCTION_FIELDS = {"produced_at": as_timestamp, "qty": as_qty, "notes": as_text}


@api.get("/production")
def list_production(date_from: Optional[date] = None, date_to: Optional[date] = None):
    start, end = day_range(date_from, date_to)
    with db() as conn, conn.cursor() as cur:
        cur.execute(f"""
            SELECT * FROM production WHERE {LOCAL_DAY.format(col='produced_at')} BETWEEN %s AND %s
            ORDER BY produced_at DESC, id DESC;
        """, (start, end))
        entries = rows(cur)
    totals = {}
    for e in entries:
        key = e["item_name"] + (f" ({e['variant']})" if e["variant"] else "")
        totals[key] = totals.get(key, 0) + e["qty"]
    return {"date_from": start, "date_to": end, "entries": entries,
            "totals": [{"product": k, "qty": v} for k, v in sorted(totals.items())]}


@api.post("/production")
def create_production(p: ProductionIn):
    if not p.rows:
        raise HTTPException(400, "Add at least one product.")
    out = []
    with db() as conn, conn.cursor() as cur:
        for r in p.rows:
            cur.execute("SELECT name, variant FROM items WHERE id = %s;", (r.item_id,))
            item = cur.fetchone()
            if not item:
                raise HTTPException(404, "Product not found.")
            cur.execute("""
                INSERT INTO production (produced_at, item_id, item_name, variant, qty, notes)
                VALUES (COALESCE(%s, now()), %s, %s, %s, %s, %s) RETURNING *;
            """, (p.produced_at, r.item_id, item["name"], item["variant"], r.qty, p.notes.strip()))
            out.append(one(cur))
    return out


@api.patch("/production/{row_id}")
def patch_production(row_id: int, changes: dict = Body(...)):
    if "qty" in changes and as_qty(changes["qty"]) <= 0:
        raise HTTPException(400, "Quantity must be more than 0.")
    with db() as conn, conn.cursor() as cur:
        apply_patch(cur, "production", row_id, changes, PRODUCTION_FIELDS)
        cur.execute("SELECT * FROM production WHERE id = %s;", (row_id,))
        return one(cur)


@api.delete("/production/{row_id}")
def delete_production(row_id: int):
    with db() as conn:
        r = conn.execute("DELETE FROM production WHERE id = %s RETURNING id;", (row_id,)).fetchone()
    if not r:
        raise HTTPException(404, "Not found.")
    return {"ok": True}


# ----------------------------------------------------------------------------
# Monthly inventory counts
# ----------------------------------------------------------------------------

class CountLineIn(BaseModel):
    item_id: int
    qty: float = Field(ge=0)


class CountIn(BaseModel):
    count_date: Optional[date] = None
    notes: str = ""
    lines: List[CountLineIn]


COUNT_SELECT = """
    SELECT c.*,
           COALESCE((SELECT SUM(l.qty * l.unit_cost) FROM count_lines l WHERE l.count_id = c.id), 0) AS total_value,
           (SELECT COUNT(*) FROM count_lines l WHERE l.count_id = c.id) AS line_count
    FROM inventory_counts c
"""


def fetch_count(cur, count_id: int):
    cur.execute(COUNT_SELECT + " WHERE c.id = %s;", (count_id,))
    head = one(cur)
    if not head:
        raise HTTPException(404, "Count not found.")
    cur.execute("""
        SELECT id, item_id, name, variant, category, qty, unit_cost, ROUND(qty * unit_cost, 2) AS value
        FROM count_lines WHERE count_id = %s
        ORDER BY """ + CATEGORY_ORDER + """, name, variant;
    """, (count_id,))
    head["lines"] = rows(cur)
    return head


@api.get("/counts")
def list_counts():
    with db() as conn, conn.cursor() as cur:
        cur.execute(COUNT_SELECT + " ORDER BY c.count_date DESC, c.id DESC;")
        return rows(cur)


@api.get("/counts/matrix")
def counts_matrix():
    """Every count as a column, every item as a row — for the Physical Count
    and Physical Count (Value) grids. Oldest count first."""
    with db() as conn, conn.cursor() as cur:
        cur.execute(COUNT_SELECT + " ORDER BY c.count_date, c.id;")
        counts = rows(cur)
        cur.execute(f"""
            SELECT l.count_id, l.item_id, COALESCE(i.name, l.name) AS name, COALESCE(i.variant, l.variant) AS variant,
                   COALESCE(i.category, l.category) AS category, l.qty, l.unit_cost
            FROM count_lines l LEFT JOIN items i ON i.id = l.item_id
            ORDER BY {CATEGORY_ORDER.replace('category', 'COALESCE(i.category, l.category)')}, 3, 4;
        """)
        lines = rows(cur)
    return {"counts": counts, "lines": lines}


@api.get("/counts/checklist")
def count_checklist():
    """Every active product, with what was counted last time (as a hint)."""
    with db() as conn, conn.cursor() as cur:
        cur.execute(f"""
            SELECT i.id AS item_id, i.name, i.variant, i.category, i.unit_cost,
                   (SELECT l.qty FROM count_lines l JOIN inventory_counts c ON c.id = l.count_id
                     WHERE l.item_id = i.id ORDER BY c.count_date DESC, c.id DESC LIMIT 1) AS last_qty
            FROM items i WHERE i.active ORDER BY {ITEM_ORDER.replace('category', 'i.category')};
        """)
        return rows(cur)


def fifo_unit_cost(cur, item_id: int, qty: float, as_of: date) -> Optional[float]:
    """FIFO: the stock still on hand is the most recently bought. Value the counted
    quantity from the newest purchases backwards; anything older than all
    purchases is valued at the product's starting (opening) cost."""
    if qty <= 0:
        return None
    cur.execute(f"""SELECT l.base_qty, l.amount FROM purchase_lines l JOIN purchases p ON p.id = l.purchase_id
                     WHERE l.item_id = %s AND p.status <> 'void' AND l.base_qty > 0
                       AND {LOCAL_DAY.format(col='p.purchased_at')} <= %s
                     ORDER BY p.purchased_at DESC, l.id DESC;""", (item_id, as_of))
    left, value = float(qty), 0.0
    for r in cur.fetchall():
        take = min(left, float(r["base_qty"]))
        value += take * float(r["amount"]) / float(r["base_qty"])
        left -= take
        if left <= 1e-9:
            break
    if left > 1e-9:
        cur.execute("SELECT COALESCE(opening_cost, unit_cost) AS c FROM items WHERE id = %s;", (item_id,))
        r = cur.fetchone()
        value += left * float(r["c"] or 0)
    return round(value / float(qty), 6)


@api.post("/counts")
def create_count(p: CountIn):
    if not p.lines:
        raise HTTPException(400, "The count is empty.")
    with db() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO inventory_counts (count_date, notes) VALUES (%s, %s) RETURNING id;",
                    (p.count_date or today_manila(), p.notes.strip()))
        cid = cur.fetchone()["id"]
        for l in p.lines:
            cur.execute("SELECT name, variant, category, unit_cost FROM items WHERE id = %s;", (l.item_id,))
            item = cur.fetchone()
            if not item:
                raise HTTPException(404, "A product on the checklist no longer exists — reload and try again.")
            if item["category"] in MATERIAL_CATEGORIES:
                fc = fifo_unit_cost(cur, l.item_id, float(l.qty or 0), p.count_date or today_manila())
                if fc is not None:
                    item["unit_cost"] = fc
            cur.execute("""
                INSERT INTO count_lines (count_id, item_id, name, variant, category, qty, unit_cost)
                VALUES (%s, %s, %s, %s, %s, %s, %s);
            """, (cid, l.item_id, item["name"], item["variant"], item["category"], l.qty, item["unit_cost"]))
        return fetch_count(cur, cid)


@api.get("/counts/{count_id}")
def get_count(count_id: int):
    with db() as conn, conn.cursor() as cur:
        return fetch_count(cur, count_id)


@api.patch("/counts/{count_id}")
def patch_count(count_id: int, changes: dict = Body(...)):
    with db() as conn, conn.cursor() as cur:
        apply_patch(cur, "inventory_counts", count_id, changes, {"count_date": as_date, "notes": as_text})
        return fetch_count(cur, count_id)


@api.patch("/counts/{count_id}/lines/{line_id}")
def patch_count_line(count_id: int, line_id: int, changes: dict = Body(...)):
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM count_lines WHERE id = %s AND count_id = %s;", (line_id, count_id))
        if not cur.fetchone():
            raise HTTPException(404, "Line not found.")
        apply_patch(cur, "count_lines", line_id, changes, {"qty": as_qty, "unit_cost": as_money})
        if "qty" in changes and "unit_cost" not in changes:     # re-value a material's corrected count by FIFO
            cur.execute("""SELECT l.item_id, l.qty, l.category, c.count_date FROM count_lines l JOIN inventory_counts c ON c.id = l.count_id
                           WHERE l.id = %s;""", (line_id,))
            r = cur.fetchone()
            if r and r["item_id"] and r["category"] in MATERIAL_CATEGORIES:
                fc = fifo_unit_cost(cur, r["item_id"], float(r["qty"]), r["count_date"])
                if fc is not None:
                    cur.execute("UPDATE count_lines SET unit_cost = %s WHERE id = %s;", (fc, line_id))
        return fetch_count(cur, count_id)


@api.delete("/counts/{count_id}")
def delete_count(count_id: int):
    with db() as conn:
        r = conn.execute("DELETE FROM inventory_counts WHERE id = %s RETURNING id;", (count_id,)).fetchone()
    if not r:
        raise HTTPException(404, "Count not found.")
    return {"ok": True}


# ----------------------------------------------------------------------------
# Reports — profit per count period
# ----------------------------------------------------------------------------

def period_numbers(cur, start_excl: Optional[date], end_incl: date):
    """Sales, purchases, expenses and production for Manila days after
    start_excl, up to and including end_incl."""
    q = {"lo": start_excl or date(2000, 1, 1), "hi": end_incl}
    day = lambda col: LOCAL_DAY.format(col=col)
    cur.execute(f"""
        SELECT COUNT(*) AS orders,
               COALESCE(SUM((SELECT SUM(oi.qty * oi.unit_price) FROM order_items oi WHERE oi.order_id = o.id)), 0) AS sales,
               COALESCE(SUM(o.delivery_fee), 0) AS delivery_fees
        FROM orders o
        WHERE o.status = 'completed' AND {day('o.completed_at')} > %(lo)s AND {day('o.completed_at')} <= %(hi)s;
    """, q)
    s = one(cur)
    cur.execute(f"""
        SELECT COALESCE(SUM(p.total), 0) AS total FROM purchases p
        WHERE p.status <> 'void' AND {day('p.purchased_at')} > %(lo)s AND {day('p.purchased_at')} <= %(hi)s;
    """, q)
    purchases = one(cur)["total"]
    cur.execute(f"""
        SELECT COALESCE(SUM(e.total), 0) AS total FROM expenses e
        WHERE e.status <> 'void' AND {day('e.spent_at')} > %(lo)s AND {day('e.spent_at')} <= %(hi)s;
    """, q)
    expenses = one(cur)["total"]
    cur.execute(f"""
        SELECT COALESCE(SUM(qty), 0) AS units FROM production
        WHERE {day('produced_at')} > %(lo)s AND {day('produced_at')} <= %(hi)s;
    """, q)
    produced = one(cur)["units"]
    return {"orders": s["orders"], "sales": s["sales"], "delivery_fees": s["delivery_fees"],
            "purchases": purchases, "expenses": expenses, "units_produced": produced}


def build_periods(cur):
    cur.execute(COUNT_SELECT + " ORDER BY c.count_date, c.id;")
    counts = rows(cur)
    periods, prev = [], None
    for c in counts:
        n = period_numbers(cur, prev["count_date"] if prev else None, c["count_date"])
        p = {"count_id": c["id"], "period_start": prev["count_date"] if prev else None,
             "period_end": c["count_date"], "ending_inventory": round(c["total_value"], 2),
             "beginning_inventory": round(prev["total_value"], 2) if prev else None, **n}
        if prev:
            if prev["count_date"] == c["count_date"]:
                p["warning"] = "Two counts on the same day — delete one of them."
            p["cogs"] = round(p["beginning_inventory"] + n["purchases"] - p["ending_inventory"], 2)
            p["gross_profit"] = round(n["sales"] - p["cogs"], 2)
            p["net_profit"] = round(p["gross_profit"] - n["expenses"], 2)
            p["gross_margin_pct"] = round(p["gross_profit"] / n["sales"] * 100, 1) if n["sales"] else None
        else:
            p["opening"] = True
        periods.append(p)
        prev = c
    current = period_numbers(cur, prev["count_date"] if prev else None, today_manila())
    current.update({"period_start": prev["count_date"] if prev else None, "period_end": today_manila(),
                    "beginning_inventory": round(prev["total_value"], 2) if prev else None})
    return {"periods": list(reversed(periods)), "current": current}


@api.get("/reports/periods")
def report_periods():
    """One row per count (the first is the opening balance, so no COGS),
    newest first, plus the running period since the latest count."""
    with db() as conn, conn.cursor() as cur:
        return build_periods(cur)


@api.get("/dashboard")
def dashboard(date_from: Optional[date] = None, date_to: Optional[date] = None):
    """Gross sales and OpEx for any range. COGS and net profit only exist per
    count period (periodic inventory), so they're filled in when the range
    matches a count period exactly."""
    t = today_manila()
    start, end = (date_from or t), (date_to or t)
    with db() as conn, conn.cursor() as cur:
        n = period_numbers(cur, start - timedelta(days=1), end)
        rep = build_periods(cur)
        match = next((p for p in rep["periods"]
                      if not p.get("opening") and p["period_start"] + timedelta(days=1) == start and p["period_end"] == end), None)
        cur.execute("SELECT COUNT(*) AS n FROM orders WHERE status = 'open';")
        open_n = cur.fetchone()["n"]
        receivables = outstanding_receivables(cur)
        cur.execute(f"""
            SELECT COALESCE(SUM(amount), 0) AS total FROM (
              SELECT total - amount_paid AS amount FROM purchases WHERE status = 'unpaid' AND payment IN ('gino', 'credit_card')
              UNION ALL
              SELECT total - amount_paid FROM expenses WHERE status = 'unpaid' AND payment IN ('gino', 'credit_card')) l;
        """)
        liabilities = one(cur)["total"]
        cur.execute(f"""
            SELECT COUNT(DISTINCT d) AS n FROM (
              SELECT {LOCAL_DAY.format(col='completed_at')} AS d FROM orders
               WHERE status = 'completed' AND payment_status = 'paid'
              UNION SELECT {LOCAL_DAY.format(col='paid_at')} FROM receivable_payments) x
            WHERE d < %s AND d NOT IN (SELECT recon_date FROM reconciliations WHERE locked);
        """, (t,))
        unreconciled = cur.fetchone()["n"]
    return {
        "date_from": start, "date_to": end, "today": t,
        "gross_sales": n["sales"], "delivery_fees": n["delivery_fees"], "opex": n["expenses"],
        "purchases": n["purchases"], "orders": n["orders"], "units_produced": n["units_produced"],
        "cogs": match["cogs"] if match else None,
        "net_profit": match["net_profit"] if match else None,
        "gross_profit": match["gross_profit"] if match else None,
        "matched_period": match,
        "open_orders": open_n, "receivables_outstanding": receivables, "liabilities_unpaid": liabilities,
        "unreconciled_days": unreconciled,
        "periods": rep["periods"], "current_period": rep["current"],
    }


# ----------------------------------------------------------------------------
# Customers & resellers
# ----------------------------------------------------------------------------

class CustomerIn(BaseModel):
    name: str
    phone: str = ""
    phone2: str = ""
    address: str = ""
    notes: str = ""
    tier: str = "Retail"


CUSTOMER_FIELDS = {"name": as_text, "phone": as_text, "phone2": as_text, "address": as_text, "notes": as_text,
                   "tier": as_tier, "active": as_bool}
CUSTOMER_STATS = """
    SELECT c.*,
           (SELECT COUNT(*) FROM orders o WHERE o.customer_id = c.id AND o.status = 'completed') AS order_count,
           (SELECT COALESCE(SUM(oi.qty * oi.unit_price), 0)
              FROM orders o JOIN order_items oi ON oi.order_id = o.id
             WHERE o.customer_id = c.id AND o.status = 'completed') AS items_total,
           (SELECT MAX(o.completed_at) FROM orders o WHERE o.customer_id = c.id AND o.status = 'completed') AS last_order_at,
           (SELECT COUNT(*) FROM customer_prices cp WHERE cp.customer_id = c.id) AS custom_prices
    FROM customers c
"""


def customer_balance(cur, customer_id: int) -> float:
    cur.execute("""
        SELECT COALESCE(SUM(
          (SELECT COALESCE(SUM(oi.qty * oi.unit_price), 0) FROM order_items oi WHERE oi.order_id = o.id) + o.delivery_fee
          - (SELECT COALESCE(SUM(p.amount), 0) FROM receivable_payments p WHERE p.order_id = o.id)), 0) AS bal
        FROM orders o WHERE o.customer_id = %s AND o.status = 'completed' AND o.payment_status = 'credit';
    """, (customer_id,))
    return round(float(cur.fetchone()["bal"]), 2)


@api.get("/customers")
def list_customers(tier: Optional[str] = None, include_inactive: bool = False):
    with db() as conn, conn.cursor() as cur:
        cur.execute(CUSTOMER_STATS + " WHERE (%s::text IS NULL OR c.tier = %s) AND (c.active OR %s) ORDER BY lower(c.name);",
                    (tier, tier, include_inactive))
        out = rows(cur)
        cur.execute("""
            SELECT o.customer_id AS cid, COALESCE(SUM(
              (SELECT COALESCE(SUM(oi.qty * oi.unit_price), 0) FROM order_items oi WHERE oi.order_id = o.id) + o.delivery_fee
              - (SELECT COALESCE(SUM(p.amount), 0) FROM receivable_payments p WHERE p.order_id = o.id)), 0) AS bal
            FROM orders o WHERE o.customer_id IS NOT NULL AND o.status = 'completed' AND o.payment_status = 'credit'
            GROUP BY o.customer_id;""")
        bal = {r["cid"]: round(float(r["bal"]), 2) for r in cur.fetchall()}
        for c in out:
            c["balance"] = bal.get(c["id"], 0.0)
        return out


@api.post("/customers")
def create_customer(p: CustomerIn):
    if not p.name.strip():
        raise HTTPException(400, "Name is required.")
    with db() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO customers (name, phone, phone2, address, notes, tier) VALUES (%s,%s,%s,%s,%s,%s) RETURNING *;""",
                    (p.name.strip(), p.phone.strip(), p.phone2.strip(), p.address.strip(), p.notes.strip(), as_tier(p.tier)))
        return one(cur)


@api.get("/customers/{customer_id}")
def get_customer(customer_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute(CUSTOMER_STATS + " WHERE c.id = %s;", (customer_id,))
        c = one(cur)
        if not c:
            raise HTTPException(404, "Customer not found.")
        c["balance"] = customer_balance(cur, customer_id)
        cur.execute(ORDER_SELECT + " WHERE o.customer_id = %s AND o.status <> 'open' ORDER BY COALESCE(o.completed_at, o.voided_at) DESC LIMIT 200;",
                    (customer_id,))
        c["orders"] = [order_out(r) for r in cur.fetchall()]
        cur.execute("""
            SELECT i.id AS item_id, i.name, i.variant, i.selling_price, cp.price AS custom_price
            FROM items i LEFT JOIN customer_prices cp ON cp.item_id = i.id AND cp.customer_id = %s
            WHERE i.category IN ('Mini', 'Pint', 'Cake') AND (i.active OR cp.price IS NOT NULL)
            ORDER BY i.sort_order, i.name, i.variant;
        """, (customer_id,))
        c["prices"] = rows(cur)
        return c


@api.patch("/customers/{customer_id}")
def patch_customer(customer_id: int, changes: dict = Body(...)):
    if "name" in changes and not as_text(changes["name"]):
        raise HTTPException(400, "Name can't be blank.")
    with db() as conn, conn.cursor() as cur:
        apply_patch(cur, "customers", customer_id, changes, CUSTOMER_FIELDS)
        cur.execute(CUSTOMER_STATS + " WHERE c.id = %s;", (customer_id,))
        return one(cur)


@api.delete("/customers/{customer_id}")
def delete_customer(customer_id: int):
    """Past orders keep the name/phone/address typed on them."""
    with db() as conn, conn.cursor() as cur:
        if customer_balance(cur, customer_id) > 0:
            raise HTTPException(400, "This client still owes money — settle it in Receivables first.")
        cur.execute("DELETE FROM customers WHERE id = %s RETURNING id;", (customer_id,))
        if not cur.fetchone():
            raise HTTPException(404, "Customer not found.")
    return {"ok": True}


class PriceIn(BaseModel):
    price: Optional[float] = None   # null = remove custom price


@api.put("/customers/{customer_id}/prices/{item_id}")
def set_customer_price(customer_id: int, item_id: int, p: PriceIn):
    with db() as conn, conn.cursor() as cur:
        if p.price is None:
            cur.execute("DELETE FROM customer_prices WHERE customer_id = %s AND item_id = %s;", (customer_id, item_id))
        else:
            cur.execute("""INSERT INTO customer_prices (customer_id, item_id, price) VALUES (%s, %s, %s)
                           ON CONFLICT (customer_id, item_id) DO UPDATE SET price = EXCLUDED.price;""",
                        (customer_id, item_id, as_money(p.price)))
    return {"ok": True}


@api.get("/customers-prices")
def all_custom_prices():
    """Every reseller price, so the phone can show the right price on the POS grid."""
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT customer_id, item_id, price FROM customer_prices;")
        return rows(cur)


# ----------------------------------------------------------------------------
# Receivables (credit sales)
# ----------------------------------------------------------------------------

def outstanding_receivables(cur) -> float:
    cur.execute("""
        SELECT COALESCE(SUM(
          (SELECT COALESCE(SUM(oi.qty * oi.unit_price), 0) FROM order_items oi WHERE oi.order_id = o.id) + o.delivery_fee
          - (SELECT COALESCE(SUM(p.amount), 0) FROM receivable_payments p WHERE p.order_id = o.id)), 0) AS bal
        FROM orders o WHERE o.status = 'completed' AND o.payment_status = 'credit';
    """)
    return round(float(cur.fetchone()["bal"]), 2)


class PaymentIn(BaseModel):
    amount: float = Field(gt=0)
    method: str = "GCash"
    paid_at: Optional[datetime] = None
    notes: str = ""


@api.get("/receivables")
def list_receivables(show: str = "open"):
    """Credit sales with what's been paid. show=open (still owed) or all."""
    with db() as conn, conn.cursor() as cur:
        cur.execute(ORDER_SELECT + """ WHERE o.payment_status = 'credit' AND o.completed_at IS NOT NULL
                                       AND o.status IN ('completed', 'voided')
                                       ORDER BY o.completed_at DESC NULLS LAST, o.id DESC;""")
        out = [order_out(r) for r in cur.fetchall()]
        cur.execute("SELECT * FROM receivable_payments ORDER BY paid_at, id;")
        pays = {}
        for pmt in rows(cur):
            pays.setdefault(pmt["order_id"], []).append(pmt)
    for o in out:
        o["payments"] = pays.get(o["id"], [])
    if show == "open":
        out = [o for o in out if o["receivable_status"] in ("unpaid", "partial")]
    by_client = {}
    for o in out:
        if o["receivable_status"] in ("unpaid", "partial"):
            key = o["customer_name"] or "(no name)"
            by_client[key] = round(by_client.get(key, 0) + o["balance"], 2)
    return {"entries": out, "outstanding": round(sum(by_client.values()), 2),
            "by_client": [{"customer": k, "balance": v} for k, v in sorted(by_client.items(), key=lambda x: -x[1])]}


@api.post("/orders/{order_id}/payments")
def log_payment(order_id: int, p: PaymentIn):
    with db() as conn, conn.cursor() as cur:
        o = fetch_order(cur, order_id)
        if o["payment_status"] != "credit" or o["status"] != "completed":
            raise HTTPException(400, "Payments can only be logged against a finished credit sale.")
        amount = as_money(p.amount)
        if amount > o["balance"] + 0.001:
            raise HTTPException(400, f"That's more than the {o['balance']:,.2f} still owed.")
        paid_at = p.paid_at or datetime.now(MANILA_TZ)
        assert_unlocked(cur, manila_day(paid_at), "payments on that day")
        cur.execute("INSERT INTO receivable_payments (order_id, amount, method, paid_at, notes) VALUES (%s,%s,%s,%s,%s);",
                    (order_id, amount, as_sale_method(p.method), paid_at, p.notes.strip()))
        return fetch_order(cur, order_id)


@api.delete("/payments/{payment_id}")
def delete_payment(payment_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM receivable_payments WHERE id = %s;", (payment_id,))
        pmt = cur.fetchone()
        if not pmt:
            raise HTTPException(404, "Payment not found.")
        assert_unlocked(cur, manila_day(pmt["paid_at"]), "payments on that day")
        cur.execute("DELETE FROM receivable_payments WHERE id = %s;", (payment_id,))
    return {"ok": True}


# ----------------------------------------------------------------------------
# Liabilities (paid by Gino or credit card → owed back until settled)
# ----------------------------------------------------------------------------



# ----------------------------------------------------------------------------
# Daily reconciliation
# ----------------------------------------------------------------------------

class ReconIn(BaseModel):
    actual: dict = {}
    notes: str = ""


def expected_for(cur, d: date):
    """What should have landed in each account on day d: paid sales finished
    that day + credit payments received that day (voided orders excluded)."""
    day = lambda col: LOCAL_DAY.format(col=col)
    cur.execute(ORDER_SELECT + f""" WHERE o.status = 'completed' AND o.payment_status = 'paid'
                                   AND {day('o.completed_at')} = %s ORDER BY o.completed_at;""", (d,))
    sales = [order_out(r) for r in cur.fetchall()]
    cur.execute(f"""
        SELECT p.*, o.customer_name, o.status AS order_status FROM receivable_payments p JOIN orders o ON o.id = p.order_id
        WHERE {day('p.paid_at')} = %s ORDER BY p.paid_at;
    """, (d,))
    pays = rows(cur)
    expected = {m: 0.0 for m in SALE_METHODS}
    lines = []
    for o in sales:
        expected[o["payment_method"]] += o["total"]
        lines.append({"type": "sale", "ref": o["id"], "time": o["completed_at"], "who": o["customer_name"],
                      "method": o["payment_method"], "amount": o["total"]})
    for p in pays:
        expected[p["method"]] += p["amount"]
        lines.append({"type": "payment", "ref": p["order_id"], "time": p["paid_at"], "who": p["customer_name"],
                      "method": p["method"], "amount": p["amount"]})
    return {m: round(v, 2) for m, v in expected.items()}, lines


@api.get("/reconciliation/{d}")
def get_reconciliation(d: date):
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM reconciliations WHERE recon_date = %s;", (d,))
        rec = one(cur)
        live, lines = expected_for(cur, d)
    expected = rec["expected"] if rec and rec["locked"] else live
    actual = (rec or {}).get("actual") or {}
    variance = {m: round(float(actual.get(m) or 0) - expected.get(m, 0), 2) for m in SALE_METHODS if m in actual}
    return {"date": d, "methods": list(SALE_METHODS), "expected": expected, "actual": actual, "variance": variance,
            "total_expected": round(sum(expected.values()), 2),
            "total_actual": round(sum(float(v or 0) for v in actual.values()), 2) if actual else None,
            "notes": (rec or {}).get("notes", ""), "locked": bool(rec and rec["locked"]),
            "locked_at": (rec or {}).get("locked_at"), "lines": lines,
            "changed_since_lock": bool(rec and rec["locked"] and live != rec["expected"])}


@api.put("/reconciliation/{d}")
def save_reconciliation(d: date, p: ReconIn):
    actual = {m: as_money(p.actual[m]) for m in SALE_METHODS if p.actual.get(m) not in (None, "")}
    with db() as conn, conn.cursor() as cur:
        if day_locked(cur, d):
            raise HTTPException(423, "This day is locked. Unlock it first.")
        cur.execute("""INSERT INTO reconciliations (recon_date, actual, notes) VALUES (%s, %s::jsonb, %s)
                       ON CONFLICT (recon_date) DO UPDATE SET actual = EXCLUDED.actual, notes = EXCLUDED.notes, updated_at = now();""",
                    (d, json_dumps(actual), p.notes.strip()))
    return get_reconciliation(d)


@api.post("/reconciliation/{d}/lock")
def lock_reconciliation(d: date, p: ReconIn):
    if d > today_manila():
        raise HTTPException(400, "You can't lock a day that hasn't happened yet.")
    actual = {m: as_money(p.actual.get(m) or 0) for m in SALE_METHODS}
    with db() as conn, conn.cursor() as cur:
        if day_locked(cur, d):
            raise HTTPException(400, "Already locked.")
        expected, _ = expected_for(cur, d)
        cur.execute("""INSERT INTO reconciliations (recon_date, expected, actual, notes, locked, locked_at)
                       VALUES (%s, %s::jsonb, %s::jsonb, %s, true, now())
                       ON CONFLICT (recon_date) DO UPDATE SET expected = EXCLUDED.expected, actual = EXCLUDED.actual,
                         notes = EXCLUDED.notes, locked = true, locked_at = now(), updated_at = now();""",
                    (d, json_dumps(expected), json_dumps(actual), p.notes.strip()))
    return get_reconciliation(d)


@api.post("/reconciliation/{d}/unlock")
def unlock_reconciliation(d: date):
    with db() as conn, conn.cursor() as cur:
        cur.execute("UPDATE reconciliations SET locked = false, locked_at = NULL, updated_at = now() WHERE recon_date = %s RETURNING recon_date;", (d,))
        if not cur.fetchone():
            raise HTTPException(404, "Nothing to unlock.")
    return get_reconciliation(d)


@api.get("/reconciliation-days")
def reconciliation_days(days: int = 21):
    """The recent days that had money coming in, with their status."""
    t = today_manila()
    out = []
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM reconciliations WHERE recon_date >= %s;", (t - timedelta(days=days),))
        recs = {r["recon_date"]: r for r in rows(cur)}
        for i in range(days):
            d = t - timedelta(days=i)
            rec = recs.get(d)
            expected = rec["expected"] if rec and rec["locked"] else expected_for(cur, d)[0]
            total = round(sum(expected.values()), 2)
            if total == 0 and not rec:
                continue
            actual = (rec or {}).get("actual") or {}
            out.append({"date": d, "expected": total,
                        "actual": round(sum(float(v or 0) for v in actual.values()), 2) if actual else None,
                        "variance": round(sum(float(v or 0) for v in actual.values()) - total, 2) if actual else None,
                        "locked": bool(rec and rec["locked"])})
    return out


def json_dumps(v):
    import json
    return json.dumps(v)


# ----------------------------------------------------------------------------
# Recipes — ingredient amounts per batch; cost follows the latest purchases
# ----------------------------------------------------------------------------

# Ingredients you build first (Water, milk powder, sugar…). One can be linked to a
# Material so its cost per gram follows the latest purchase; the rest just have no cost.
GRAM_FACTOR = {"g": 1, "gram": 1, "grams": 1, "gr": 1, "ml": 1, "kg": 0.001, "kilo": 0.001, "l": 0.001, "liter": 0.001, "litre": 0.001}

INGREDIENT_SQL = """
    SELECT ri.id, ri.brand, ri.name, ri.material_id, ri.notes,
           m.name AS material_name, m.variant AS material_variant, m.base_unit, m.content_qty, m.unit_cost AS material_cost,
           (SELECT MAX(pu.purchased_at) FROM purchase_lines pl JOIN purchases pu ON pu.id = pl.purchase_id
             WHERE pl.item_id = ri.material_id AND pl.qty > 0 AND pu.status <> 'void') AS last_purchased_at,
           (SELECT COUNT(DISTINCT bl.recipe_id) FROM batch_recipe_lines bl WHERE bl.ingredient_id = ri.id) AS used_in
    FROM recipe_ingredients ri LEFT JOIN items m ON m.id = ri.material_id
"""


def ingredient_out(r) -> dict:
    r = {k: clean(v) for k, v in r.items()}
    cpg = None
    if r["material_id"] and r["material_cost"] and r["content_qty"]:
        f = GRAM_FACTOR.get((r["base_unit"] or "").strip().lower())
        if f:
            cpg = r["material_cost"] / r["content_qty"] * f
    r["cost_per_g"] = round(cpg, 5) if cpg is not None else None
    return r


class IngredientIn(BaseModel):
    name: str
    brand: str = ""
    material_id: Optional[int] = None
    notes: str = ""


def check_material(cur, material_id):
    if material_id is None:
        return None
    cur.execute("SELECT category FROM items WHERE id = %s;", (material_id,))
    m = cur.fetchone()
    if not m or m["category"] not in MATERIAL_CATEGORIES:
        raise HTTPException(400, "Link to an item from Materials.")
    return material_id


@api.get("/recipe-ingredients")
def list_ingredients():
    with db() as conn, conn.cursor() as cur:
        # every active raw material on the Ingredients list can be picked in a recipe
        cur.execute("""INSERT INTO recipe_ingredients (name, material_id)
                       SELECT i.name, i.id FROM items i
                        WHERE i.category = 'Raw Material' AND i.active
                          AND NOT EXISTS (SELECT 1 FROM recipe_ingredients ri WHERE ri.material_id = i.id)
                       ON CONFLICT DO NOTHING;""")
        refresh_costs(cur)
        cur.execute(INGREDIENT_SQL + " ORDER BY lower(ri.brand), lower(ri.name);")
        return [ingredient_out(r) for r in cur.fetchall()]


@api.post("/recipe-ingredients")
def add_ingredient(p: IngredientIn):
    name = p.name.strip()
    if not name:
        raise HTTPException(400, "Give the ingredient a name.")
    with db() as conn, conn.cursor() as cur:
        try:
            cur.execute("INSERT INTO recipe_ingredients (name, brand, material_id, notes) VALUES (%s, %s, %s, %s) RETURNING id;",
                        (name, p.brand.strip(), check_material(cur, p.material_id), p.notes.strip()))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, f"“{name}” is already in your ingredients.")
        return {"id": cur.fetchone()["id"]}


@api.patch("/recipe-ingredients/{ing_id}")
def edit_ingredient(ing_id: int, changes: dict = Body(...)):
    with db() as conn, conn.cursor() as cur:
        if "name" in changes and not as_text(changes["name"]):
            raise HTTPException(400, "The name can't be blank.")
        if "material_id" in changes:
            changes["material_id"] = check_material(cur, int(changes["material_id"]) if changes["material_id"] else None)
        try:
            apply_patch(cur, "recipe_ingredients", ing_id, changes,
                        {"name": as_text, "brand": as_text, "notes": as_text, "material_id": lambda v: v})
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "Another ingredient already has that name.")
    return {"ok": True}


@api.delete("/recipe-ingredients/{ing_id}")
def delete_ingredient(ing_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute("""SELECT string_agg(DISTINCT br.name, ', ') AS names FROM batch_recipe_lines bl
                       JOIN batch_recipes br ON br.id = bl.recipe_id WHERE bl.ingredient_id = %s;""", (ing_id,))
        used = cur.fetchone()["names"]
        if used:
            raise HTTPException(400, f"Still used in: {used}. Take it out of those recipes first.")
        cur.execute("DELETE FROM recipe_ingredients WHERE id = %s;", (ing_id,))
    return {"ok": True}


# Batch recipes — grams per ingredient for one batch, in your own order.
PINT_GRAMS = 500   # costing is per pint: 1 pint = 500 g of mix, whatever the recipe
RECIPE_STAGES = ("prep", "initial", "prechurn", "mixins")   # Ingredient Prep → Initial Mixture → Pre-Churn → Mix-ins


class BatchLineIn(BaseModel):
    stage: str = "initial"
    ingredient_id: Optional[int] = None
    ingredient_name: str = ""          # a new name creates the ingredient on save
    grams: float = Field(default=0, ge=0)
    note: str = ""                     # Ingredient Prep: what to do, instead of grams


class BatchRecipeIn(BaseModel):
    name: str
    notes: str = ""
    prechurn_temp: Optional[float] = None
    prep_notes: str = ""
    lines: List[BatchLineIn] = []


def recipe_detail(cur, recipe_id: int) -> dict:
    cur.execute("SELECT * FROM batch_recipes WHERE id = %s;", (recipe_id,))
    r = one(cur)
    if not r:
        raise HTTPException(404, "Recipe not found.")
    cur.execute(INGREDIENT_SQL.replace("FROM recipe_ingredients ri",
        "FROM batch_recipe_lines bl JOIN recipe_ingredients ri ON ri.id = bl.ingredient_id").replace(
        "SELECT ri.id,", "SELECT bl.id AS line_id, bl.grams, bl.position, bl.stage, bl.note, ri.id AS ingredient_id, ri.id,")
        + """ WHERE bl.recipe_id = %s ORDER BY CASE bl.stage WHEN 'prep' THEN 0 WHEN 'initial' THEN 1 WHEN 'prechurn' THEN 2 ELSE 3 END,
               bl.position, bl.id;""", (recipe_id,))
    rows = cur.fetchall()
    lines = []
    for x in rows:
        l = ingredient_out(x); l["stage"] = x["stage"]; l["note"] = x["note"]; lines.append(l)
    # Ingredient Prep makes an ingredient used later (e.g. brown butter), so it isn't counted in the batch
    # weight or cost — that would count it twice. Its % is of the prep itself.
    stage_g = {st: sum(l["grams"] for l in lines if l["stage"] == st) for st in RECIPE_STAGES}
    total = stage_g["initial"] + stage_g["prechurn"]      # batch weight = the mix; mix-ins are extra (their % is of the mix)
    cost, missing = 0.0, 0
    for l in lines:
        base = stage_g["prep"] if l["stage"] == "prep" else total
        l["pct"] = round(l["grams"] / base * 100, 3) if base else 0
        l["cost"] = round(l["grams"] * l["cost_per_g"], 2) if l["cost_per_g"] is not None else None
        if l["stage"] not in ("initial", "prechurn"):    # batch cost = the mix, like the batch weight
            continue
        if l["cost"] is None:
            missing += 1
        else:
            cost += l["cost"]
    r["prechurn_temp"] = float(r["prechurn_temp"]) if r.get("prechurn_temp") is not None else None
    r.update({"lines": lines, "total_grams": round(total, 3), "batch_cost": round(cost, 2), "missing_costs": missing,
              "stage_grams": {k: round(v, 3) for k, v in stage_g.items()},
              "cost_per_kg": round(cost / total * 1000, 2) if total else None,
              "cost_per_pint": round(cost / total * PINT_GRAMS, 2) if total else None})   # 1 pint = 500 g of any recipe
    return r


def save_lines(cur, recipe_id: int, lines: List[BatchLineIn]):
    cur.execute("DELETE FROM batch_recipe_lines WHERE recipe_id = %s;", (recipe_id,))
    for pos, l in enumerate(lines, start=1):
        ing = l.ingredient_id
        if not ing:
            name = l.ingredient_name.strip()
            if not name:
                continue
            cur.execute("SELECT id FROM recipe_ingredients WHERE lower(name) = lower(%s);", (name,))
            found = cur.fetchone()
            if found:
                ing = found["id"]
            else:
                cur.execute("INSERT INTO recipe_ingredients (name) VALUES (%s) RETURNING id;", (name,))
                ing = cur.fetchone()["id"]
        st = l.stage if l.stage in RECIPE_STAGES else "initial"
        cur.execute("INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage, note) VALUES (%s, %s, %s, %s, %s, %s);",
                    (recipe_id, ing, l.grams, pos, st, l.note.strip()))


@api.get("/batch-recipes")
def list_batch_recipes():
    with db() as conn, conn.cursor() as cur:
        refresh_costs(cur)
        cur.execute("SELECT id FROM batch_recipes ORDER BY lower(name);")
        out = []
        for r in cur.fetchall():
            d = recipe_detail(cur, r["id"])
            d["line_count"] = len(d.pop("lines"))
            out.append(d)
        return out


@api.get("/batch-recipes/{recipe_id}")
def get_batch_recipe(recipe_id: int):
    with db() as conn, conn.cursor() as cur:
        refresh_costs(cur)
        return recipe_detail(cur, recipe_id)


@api.post("/batch-recipes")
def create_batch_recipe(p: BatchRecipeIn):
    if not p.name.strip():
        raise HTTPException(400, "Give the recipe a name.")
    with db() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO batch_recipes (name, notes, prechurn_temp, prep_notes) VALUES (%s, %s, %s, %s) RETURNING id;",
                    (p.name.strip(), p.notes.strip(), p.prechurn_temp, p.prep_notes.strip()))
        rid = cur.fetchone()["id"]
        save_lines(cur, rid, p.lines)
        return recipe_detail(cur, rid)


@api.put("/batch-recipes/{recipe_id}")
def update_batch_recipe(recipe_id: int, p: BatchRecipeIn):
    if not p.name.strip():
        raise HTTPException(400, "Give the recipe a name.")
    with db() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE batch_recipes SET name = %s, notes = %s, prechurn_temp = %s, prep_notes = %s, updated_at = now()
                       WHERE id = %s RETURNING id;""",
                    (p.name.strip(), p.notes.strip(), p.prechurn_temp, p.prep_notes.strip(), recipe_id))
        if not cur.fetchone():
            raise HTTPException(404, "Recipe not found.")
        save_lines(cur, recipe_id, p.lines)
        return recipe_detail(cur, recipe_id)


@api.post("/batch-recipes/{recipe_id}/duplicate")
def duplicate_batch_recipe(recipe_id: int):
    with db() as conn, conn.cursor() as cur:
        src = recipe_detail(cur, recipe_id)
        cur.execute("INSERT INTO batch_recipes (name, notes, prechurn_temp, prep_notes) VALUES (%s, %s, %s, %s) RETURNING id;",
                    (src["name"] + " (copy)", src["notes"], src["prechurn_temp"], src.get("prep_notes", "")))
        rid = cur.fetchone()["id"]
        cur.execute("""INSERT INTO batch_recipe_lines (recipe_id, ingredient_id, grams, position, stage, note)
                       SELECT %s, ingredient_id, grams, position, stage, note FROM batch_recipe_lines WHERE recipe_id = %s;""", (rid, recipe_id))
        return recipe_detail(cur, rid)


@api.delete("/batch-recipes/{recipe_id}")
def delete_batch_recipe(recipe_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM batch_recipes WHERE id = %s RETURNING id;", (recipe_id,))
        if not cur.fetchone():
            raise HTTPException(404, "Recipe not found.")
    return {"ok": True}


# ----------------------------------------------------------------------------
# Product photos
# ----------------------------------------------------------------------------

class ImageIn(BaseModel):
    mime: str
    data_b64: str


@api.put("/items/{item_id}/image")
def set_item_image(item_id: int, p: ImageIn):
    if not p.mime.startswith("image/"):
        raise HTTPException(400, "Only photos can be used.")
    try:
        data = base64.b64decode(p.data_b64.split(",")[-1])
    except Exception:
        raise HTTPException(400, "Couldn't read that photo.")
    mime = p.mime
    if mime not in BROWSER_IMAGE_TYPES or len(data) > 2 * 1024 * 1024:
        data, mime = normalize_image(data, mime, 800, 80, square=True)
    if len(data) > 2 * 1024 * 1024:
        raise HTTPException(400, "Photo is too large (max 2 MB).")
    p.mime = mime
    with db() as conn:
        if not conn.execute("SELECT 1 FROM items WHERE id = %s;", (item_id,)).fetchone():
            raise HTTPException(404, "Product not found.")
        conn.execute("""INSERT INTO item_images (item_id, mime, data) VALUES (%s, %s, %s)
                        ON CONFLICT (item_id) DO UPDATE SET mime = EXCLUDED.mime, data = EXCLUDED.data, updated_at = now();""",
                     (item_id, p.mime, data))
    return {"ok": True}


@api.delete("/items/{item_id}/image")
def delete_item_image(item_id: int):
    with db() as conn:
        conn.execute("DELETE FROM item_images WHERE item_id = %s;", (item_id,))
    return {"ok": True}


@app.get("/item-images/{item_id}")
def get_item_image(item_id: int):
    """Product photos are public (they're just menu pictures) so they can be cached."""
    with db() as conn:
        r = conn.execute("SELECT mime, data FROM item_images WHERE item_id = %s;", (item_id,)).fetchone()
    if not r:
        raise HTTPException(404, "No photo.")
    return Response(content=bytes(r["data"]), media_type=r["mime"],
                    headers={"Cache-Control": "public, max-age=31536000, immutable"})


# ----------------------------------------------------------------------------
# Settings (copy-paste message texts)
# ----------------------------------------------------------------------------

SETTING_KEYS = ("msg_customer_header", "msg_customer_footer", "msg_rider_location", "msg_rider_df",
                "copy_label_customer", "copy_label_location", "copy_label_df", "google_client_id", "allow_shared_pin")


@api.get("/settings")
def get_settings():
    with db() as conn:
        s = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings;").fetchall()}
    s["payment_methods"] = list(PAYMENT_METHODS)
    s["categories"] = list(CATEGORIES)
    s["sell_categories"] = list(SELL_CATEGORIES)
    s["material_categories"] = list(MATERIAL_CATEGORIES)
    return s


@api.patch("/settings")
def patch_settings(changes: dict = Body(...), token: str = Depends(require_login)):
    with db() as conn, conn.cursor() as cur:
        if ({"google_client_id", "allow_shared_pin"} & set(changes)) and google_only(cur) and not is_owner(session_user(cur, token)):
            raise HTTPException(403, "Only the owner can change sign-in settings.")
        for k, v in changes.items():
            if k in SETTING_KEYS:
                cur.execute("""INSERT INTO settings (key, value) VALUES (%s, %s)
                               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;""", (k, as_text(v)))
    return get_settings()


@api.get("/boot")
def boot(day: Optional[date] = None, token: str = Depends(require_login)):
    """Everything the app needs to open, in one trip."""
    d = day or today_manila()
    return {"settings": get_settings(), "items": list_items(include_inactive=True), "customers": list_customers(), "me": me(token),
            "prices": all_custom_prices(), "schedule": order_schedule(d, d, include_open=True)}


# ----------------------------------------------------------------------------
# End of day: open orders close themselves once their delivery day is over
# ----------------------------------------------------------------------------

def auto_close_orders(cur) -> int:
    when = LOCAL_DAY.format(col="o.delivery_at")
    cur.execute(ORDER_SELECT + f" WHERE o.status = 'open' AND {when} < %s ORDER BY o.id;", (today_manila(),))
    closed = 0
    for o in [order_out(r) for r in cur.fetchall()]:
        if not o["items"]:                       # an empty order that was never filled in
            cur.execute("DELETE FROM orders WHERE id = %s AND status = 'open';", (o["id"],))
            continue
        name = o["customer_name"].strip() or ("No name" if o["payment_status"] == "credit" else "")
        d = manila_day(o["delivery_at"])
        done_at = o["delivery_at"] if not day_locked(cur, d) else datetime.now(timezone.utc)
        cur.execute("""UPDATE orders SET status = 'completed', completed_at = %s, customer_name = %s,
                              auto_closed = true, updated_at = now() WHERE id = %s AND status = 'open';""",
                    (done_at, name, o["id"]))
        o["customer_name"] = name
        remember_customer(cur, o)
        closed += 1
    return closed


# ----------------------------------------------------------------------------
# Phone notifications (web push to the phone app added to the Home Screen)
# ----------------------------------------------------------------------------

DEFAULT_NOTIF_RULES = [
    {"id": "sum1", "type": "summary", "days_before": 1, "time": "20:00", "on": True},
    {"id": "b60", "type": "before", "minutes": 60, "on": True},
    {"id": "b10", "type": "before", "minutes": 10, "on": True},
    {"id": "b0", "type": "before", "minutes": 0, "on": True},
]
GRACE = timedelta(minutes=30)       # a reminder missed by more than this (e.g. during a restart) is skipped


def notif_rules(cur) -> list:
    cur.execute("SELECT value FROM settings WHERE key = 'notif_rules';")
    r = cur.fetchone()
    try:
        return json.loads(r["value"]) if r else [dict(x) for x in DEFAULT_NOTIF_RULES]
    except ValueError:
        return [dict(x) for x in DEFAULT_NOTIF_RULES]


def rule_label(r) -> str:
    if r["type"] == "summary":
        d = int(r.get("days_before", 1))
        when = "Day before" if d == 1 else "Same day" if d == 0 else f"{d} days before"
        hh, mm = map(int, r.get("time", "20:00").split(":"))
        return f"{when} summary at {(hh + 11) % 12 + 1}:{mm:02d} {'AM' if hh < 12 else 'PM'}"
    m = int(r.get("minutes", 0))
    if m == 0:
        return "At delivery time"
    return f"{m // 60} hr before" if m % 60 == 0 else f"{m} min before"


def clean_rules(raw) -> list:
    out, seen = [], set()
    for r in raw if isinstance(raw, list) else []:
        t = r.get("type")
        rid = str(r.get("id") or secrets.token_hex(3))[:20]
        if rid in seen or t not in ("summary", "before"):
            continue
        seen.add(rid)
        if t == "summary":
            tm = str(r.get("time", "20:00"))
            try:
                hh, mm = map(int, tm.split(":"))
                assert 0 <= hh < 24 and 0 <= mm < 60
            except Exception:
                raise HTTPException(400, f"“{tm}” isn't a valid time.")
            days = int(r.get("days_before", 1))
            if not 0 <= days <= 7:
                raise HTTPException(400, "Summary can be 0–7 days before.")
            out.append({"id": rid, "type": t, "days_before": days, "time": f"{hh:02d}:{mm:02d}", "on": bool(r.get("on", True))})
        else:
            mins = int(r.get("minutes", 0))
            if not 0 <= mins <= 7 * 24 * 60:
                raise HTTPException(400, "Reminders can be up to 7 days before.")
            out.append({"id": rid, "type": t, "minutes": mins, "on": bool(r.get("on", True))})
    return out


def vapid_keys(cur):
    """Creates the server's push keys the first time; the private one never leaves the database."""
    cur.execute("SELECT key, value FROM app_secrets WHERE key IN ('vapid_private', 'vapid_public');")
    k = {r["key"]: r["value"] for r in cur.fetchall()}
    if len(k) == 2:
        return k["vapid_private"], k["vapid_public"]
    from py_vapid import Vapid
    from cryptography.hazmat.primitives import serialization
    v = Vapid()
    v.generate_keys()
    priv = v.private_pem().decode()
    raw = v.public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    pub = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    cur.execute("""INSERT INTO app_secrets (key, value) VALUES ('vapid_private', %s), ('vapid_public', %s)
                   ON CONFLICT (key) DO NOTHING;""", (priv, pub))
    cur.execute("SELECT key, value FROM app_secrets WHERE key IN ('vapid_private', 'vapid_public');")
    k = {r["key"]: r["value"] for r in cur.fetchall()}
    return k["vapid_private"], k["vapid_public"]


def send_push(subs: list, payload: dict, priv_pem: str):
    """Sends one notification to each phone. Phones that uninstalled are forgotten."""
    from pywebpush import webpush, WebPushException
    from py_vapid import Vapid
    key = Vapid.from_pem(priv_pem.encode())
    dead, ok = [], []
    for sub in subs:
        try:
            webpush({"endpoint": sub["endpoint"], "keys": {"p256dh": sub["p256dh"], "auth": sub["auth"]}},
                    data=json.dumps(payload), vapid_private_key=key,
                    vapid_claims={"sub": "https://rochargelato.com"}, ttl=3600, timeout=10)
            ok.append(sub["id"])
        except WebPushException as e:
            code = getattr(e.response, "status_code", None)
            if code in (404, 410):
                dead.append(sub["id"])
            print(f"push failed ({code}): {e}", flush=True)
        except Exception as e:
            print(f"push failed: {e}", flush=True)
    if dead or ok:
        with db() as conn, conn.cursor() as cur:
            if dead:
                cur.execute("DELETE FROM push_subscriptions WHERE id = ANY(%s);", (dead,))
            if ok:
                cur.execute("UPDATE push_subscriptions SET last_sent_at = now() WHERE id = ANY(%s);", (ok,))
    return len(ok)


def fmt_time12(dt: datetime) -> str:
    t = dt.astimezone(MANILA_TZ)
    return f"{(t.hour + 11) % 12 + 1}:{t.minute:02d} {'AM' if t.hour < 12 else 'PM'}"


def peso(x) -> str:
    x = round(float(x or 0), 2)
    return f"₱{x:,.0f}" if x == int(x) else f"₱{x:,.2f}"


def due_notifications(cur) -> list:
    """Works out which reminders are due right now and marks them sent. Returns [(rule_id, payload)]."""
    now = datetime.now(MANILA_TZ)
    rules = [r for r in notif_rules(cur) if r.get("on")]
    out = []

    def claim(key):
        cur.execute("INSERT INTO notif_log (fire_key) VALUES (%s) ON CONFLICT DO NOTHING RETURNING fire_key;", (key,))
        return cur.fetchone() is not None

    befores = [r for r in rules if r["type"] == "before"]
    if befores:
        horizon = max(r["minutes"] for r in befores)
        cur.execute(ORDER_SELECT + """ WHERE o.status = 'open' AND o.delivery_at BETWEEN %s AND %s ORDER BY o.delivery_at;""",
                    (now - GRACE, now + timedelta(minutes=horizon + 1)))
        for o in [order_out(r) for r in cur.fetchall()]:
            if not o["items"]:
                continue
            for r in befores:
                fire = o["delivery_at"] - timedelta(minutes=r["minutes"])
                # only if it's time, not too late, and the order already existed when the reminder was due
                if not (fire <= now < fire + GRACE) or o["created_at"] > fire:
                    continue
                if not claim(f"{r['id']}:{o['id']}:{o['delivery_at'].isoformat()}"):
                    continue
                left = round((o["delivery_at"] - now).total_seconds() / 60)
                lead = "Now" if left <= 0 else (f"In {left} min" if left < 90 else f"In {round(left / 60)} hr")
                who = o["customer_name"] or "No name"
                body = " · ".join(x for x in [peso(o["total"]), o["address"]] if x)
                out.append((r["id"], {"title": f"⏰ {lead} · {fmt_time12(o['delivery_at'])} · {who}", "body": body,
                                      "url": f"/#schedule", "tag": f"order-{o['id']}"}))

    when = LOCAL_DAY.format(col="o.delivery_at")
    for r in [r for r in rules if r["type"] == "summary"]:
        hh, mm = map(int, r["time"].split(":"))
        fire = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if not (fire <= now < fire + GRACE):
            continue
        target = now.date() + timedelta(days=r["days_before"])
        if not claim(f"{r['id']}:{target}"):
            continue
        cur.execute(ORDER_SELECT + f" WHERE o.status IN ('open', 'completed') AND {when} = %s ORDER BY o.delivery_at;", (target,))
        orders = [order_out(x) for x in cur.fetchall()]
        if not orders:
            continue
        day = "Today" if r["days_before"] == 0 else "Tomorrow" if r["days_before"] == 1 else f"{target:%a %b} {target.day}"
        total = sum(o["total"] for o in orders)
        lines = [f"{fmt_time12(o['delivery_at'])} {o['customer_name'] or 'No name'}" for o in orders[:6]]
        if len(orders) > 6:
            lines.append(f"+{len(orders) - 6} more")
        out.append((r["id"], {"title": f"📅 {day}: {len(orders)} order{'s' if len(orders) != 1 else ''} · {peso(total)}",
                              "body": " · ".join(lines), "url": "/#schedule", "tag": f"summary-{target}"}))
    return out


STOP_JOBS = threading.Event()


def run_jobs_once():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_xact_lock(724501) AS ok;")   # only one server copy runs the jobs
            if not cur.fetchone()["ok"]:
                return
            auto_close_orders(cur)
            due = due_notifications(cur)
            priv, _ = vapid_keys(cur)
            cur.execute("SELECT id, endpoint, p256dh, auth, muted FROM push_subscriptions WHERE enabled;")
            subs = cur.fetchall()
        conn.commit()
    for rule_id, payload in due:
        targets = [s for s in subs if rule_id not in (s["muted"] or [])]
        if targets:
            send_push(targets, payload, priv)


def background_loop():
    time.sleep(5)
    while not STOP_JOBS.is_set():
        try:
            run_jobs_once()
        except Exception as e:
            print(f"background job error: {e}", flush=True)
        STOP_JOBS.wait(60)


class PushSubIn(BaseModel):
    endpoint: str
    keys: dict
    label: str = ""


class PushPrefsIn(BaseModel):
    endpoint: str
    enabled: Optional[bool] = None
    muted: Optional[List[str]] = None


class EndpointIn(BaseModel):
    endpoint: str


def sub_out(r):
    return {"id": r["id"], "label": r["label"], "enabled": r["enabled"], "muted": list(r["muted"] or []),
            "created_at": r["created_at"], "last_sent_at": r["last_sent_at"]}


@api.get("/push/key")
def push_key():
    with db() as conn, conn.cursor() as cur:
        return {"public_key": vapid_keys(cur)[1]}


@api.get("/notif-rules")
def get_notif_rules():
    with db() as conn, conn.cursor() as cur:
        return [{**r, "label": rule_label(r)} for r in notif_rules(cur)]


@api.put("/notif-rules")
def put_notif_rules(rules: list = Body(...)):
    clean = clean_rules(rules)
    with db() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO settings (key, value) VALUES ('notif_rules', %s)
                       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;""", (json.dumps(clean),))
    return [{**r, "label": rule_label(r)} for r in clean]


@api.post("/push/subscribe")
def push_subscribe(p: PushSubIn):
    k = p.keys or {}
    if not p.endpoint.startswith("https://") or not k.get("p256dh") or not k.get("auth"):
        raise HTTPException(400, "That doesn't look like a valid notification subscription.")
    with db() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO push_subscriptions (endpoint, p256dh, auth, label) VALUES (%s, %s, %s, %s)
                       ON CONFLICT (endpoint) DO UPDATE SET p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth,
                         label = CASE WHEN EXCLUDED.label <> '' THEN EXCLUDED.label ELSE push_subscriptions.label END,
                         enabled = true
                       RETURNING *;""", (p.endpoint, k["p256dh"], k["auth"], p.label.strip()[:60]))
        return sub_out(cur.fetchone())


@api.post("/push/me")
def push_me(p: EndpointIn):
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM push_subscriptions WHERE endpoint = %s;", (p.endpoint,))
        r = cur.fetchone()
        return sub_out(r) if r else None


@api.patch("/push/me")
def push_prefs(p: PushPrefsIn):
    with db() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE push_subscriptions SET enabled = COALESCE(%s, enabled), muted = COALESCE(%s, muted)
                       WHERE endpoint = %s RETURNING *;""", (p.enabled, p.muted, p.endpoint))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "This phone isn't signed up for notifications — turn them on again.")
        return sub_out(r)


@api.post("/push/unsubscribe")
def push_unsubscribe(p: EndpointIn):
    with db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM push_subscriptions WHERE endpoint = %s;", (p.endpoint,))
    return {"ok": True}


@api.post("/push/test")
def push_test(p: EndpointIn):
    with db() as conn, conn.cursor() as cur:
        priv, _ = vapid_keys(cur)
        cur.execute("SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE endpoint = %s;", (p.endpoint,))
        subs = cur.fetchall()
    if not subs:
        raise HTTPException(404, "This phone isn't signed up for notifications.")
    sent = send_push(subs, {"title": "🍨 Rochar notifications are on", "body": "This is what an order reminder will look like.",
                            "url": "/#schedule", "tag": "test"}, priv)
    if not sent:
        raise HTTPException(502, "The test couldn't be delivered — try turning notifications off and on again.")
    return {"ok": True}


@api.get("/push/devices")
def push_devices():
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM push_subscriptions ORDER BY created_at;")
        return [sub_out(r) for r in cur.fetchall()]


@api.delete("/push/devices/{sub_id}")
def push_device_delete(sub_id: int):
    with db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM push_subscriptions WHERE id = %s;", (sub_id,))
    return {"ok": True}


app.include_router(api)
