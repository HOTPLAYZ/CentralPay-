from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from zoneinfo import ZoneInfo
from typing import Optional

import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, Depends, HTTPException, Request, Response, UploadFile, File, Header
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import (create_engine, String, Integer, Boolean, DateTime, ForeignKey,
                        Numeric, Text, select, func, desc, or_, extract, inspect as sa_inspect, text, UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, Session, sessionmaker
from sqlalchemy.exc import IntegrityError

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
STATIC_DIR = BASE_DIR / "static"
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", str(BASE_DIR / "uploads")))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
DB_URL = os.getenv("DATABASE_URL", f"sqlite:///{ROOT_DIR / 'payment_platform.db'}")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
APP_SECRET = os.getenv("APP_SECRET", "CHANGE-THIS-SECRET-32-CHARS-MINIMUM")
FERNET_KEY = os.getenv("APP_ENCRYPTION_KEY", "")
if not FERNET_KEY:
    # A stable key is required to preserve encrypted secrets across restarts and upgrades.
    key_file = ROOT_DIR / ".fernet_key"
    if key_file.exists():
        FERNET_KEY = key_file.read_text().strip()
    else:
        FERNET_KEY = Fernet.generate_key().decode()
        key_file.write_text(FERNET_KEY)
        try:
            key_file.chmod(0o600)
        except Exception:
            pass
fernet = Fernet(FERNET_KEY.encode())
password_hasher = PasswordHasher()
PAKISTAN_TZ = ZoneInfo("Asia/Karachi")

engine_kwargs = {"connect_args": {"check_same_thread": False}} if DB_URL.startswith("sqlite") else {}
engine = create_engine(DB_URL, future=True, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def apply_pakistan_date_time_filter(query, column, created_date: Optional[str] = None,
                                    created_time: Optional[str] = None):
    """Apply date/time inputs in Pakistan local time to UTC-naive DB timestamps."""
    try:
        selected_time = datetime.strptime(created_time, "%H:%M").time() if created_time else None
        if created_date:
            selected_day = datetime.fromisoformat(created_date).date()
            local_start = datetime.combine(selected_day, selected_time or datetime.min.time(), tzinfo=PAKISTAN_TZ)
            utc_start = local_start.astimezone(timezone.utc).replace(tzinfo=None)
            if selected_time:
                utc_end = utc_start + timedelta(minutes=1)
            else:
                local_end = datetime.combine(selected_day + timedelta(days=1), datetime.min.time(), tzinfo=PAKISTAN_TZ)
                utc_end = local_end.astimezone(timezone.utc).replace(tzinfo=None)
            return query.where(column >= utc_start, column < utc_end)
        if selected_time:
            # Without a date, match that local wall-clock minute on any day.
            anchor = datetime.combine(datetime(2020, 1, 1).date(), selected_time, tzinfo=PAKISTAN_TZ)
            utc_anchor = anchor.astimezone(timezone.utc)
            query = query.where(extract("hour", column) == utc_anchor.hour,
                                extract("minute", column) == utc_anchor.minute)
        return query
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid date or time filter.")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(20), default="AGENT")
    password_hash: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_secret_enc: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuthChallenge(Base):
    __tablename__ = "auth_challenges"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    mode: Mapped[str] = mapped_column(String(20))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Website(Base):
    __tablename__ = "websites"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    domain: Mapped[str] = mapped_column(String(255))
    agent_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    admin_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    currency: Mapped[str] = mapped_column(String(3), default="PKR")
    pkr_rate: Mapped[Decimal] = mapped_column(Numeric(16, 6), default=Decimal("1.000000"))
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    api_key_enc: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PaymentSettings(Base):
    __tablename__ = "payment_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    method_name: Mapped[str] = mapped_column(String(80), default="Bank Transfer")
    provider_name: Mapped[str] = mapped_column(String(100), default="Manual merchant details")
    account_holder: Mapped[str] = mapped_column(String(120), default="")
    account_number: Mapped[str] = mapped_column(String(120), default="")
    iban: Mapped[str] = mapped_column(String(120), default="")
    mobile_number: Mapped[str] = mapped_column(String(40), default="")
    instructions: Mapped[str] = mapped_column(Text, default="Transfer the exact amount and submit the transaction reference.")
    qr_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PaymentAccount(Base):
    __tablename__ = "payment_accounts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_type: Mapped[str] = mapped_column(String(40), index=True)
    account_title: Mapped[str] = mapped_column(String(120))
    provider_name: Mapped[str] = mapped_column(String(120), default="")
    account_holder: Mapped[str] = mapped_column(String(120), default="")
    account_number: Mapped[str] = mapped_column(String(120), default="")
    iban: Mapped[str] = mapped_column(String(120), default="")
    branch_code: Mapped[str] = mapped_column(String(40), default="")
    mobile_number: Mapped[str] = mapped_column(String(40), default="")
    currency: Mapped[str] = mapped_column(String(3), default="PKR")
    instructions: Mapped[str] = mapped_column(Text, default="Transfer the exact amount and submit the transaction reference.")
    qr_data_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PaymentOrder(Base):
    __tablename__ = "payment_orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    order_id: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    payment_id: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    token: Mapped[str] = mapped_column(String(96), unique=True, index=True)
    website_id: Mapped[Optional[int]] = mapped_column(ForeignKey("websites.id"), nullable=True)
    agent_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    customer_name: Mapped[str] = mapped_column(String(120), default="Customer")
    customer_mobile: Mapped[str] = mapped_column(String(40), default="")
    amount: Mapped[Decimal] = mapped_column(Numeric(12, 2))
    currency: Mapped[str] = mapped_column(String(3), default="PKR")
    pkr_rate_snapshot: Mapped[Decimal] = mapped_column(Numeric(16, 6), default=Decimal("1.000000"))
    method: Mapped[str] = mapped_column(String(20), default="ONLINE")
    payment_channel: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    receiving_account_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="AWAITING_PAYMENT", index=True)
    transaction_reference: Mapped[Optional[str]] = mapped_column(String(120), nullable=True, index=True)
    payment_date: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    payment_time: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    review_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rejection_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    receiving_snapshot: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    payment_started_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    deleted_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)


class LedgerEntry(Base):
    __tablename__ = "agent_ledger"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("payment_orders.id"), unique=True)
    amount: Mapped[Decimal] = mapped_column(Numeric(12, 2))
    entry_type: Mapped[str] = mapped_column(String(20), default="CREDIT")
    reason: Mapped[str] = mapped_column(String(255), default="Verified payment")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True)


class ActivityLog(Base):
    __tablename__ = "activity_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    actor_login: Mapped[str] = mapped_column(String(80), default="SYSTEM")
    action: Mapped[str] = mapped_column(String(120))
    entity_type: Mapped[str] = mapped_column(String(60), default="")
    entity_id: Mapped[str] = mapped_column(String(80), default="")
    ip_address: Mapped[str] = mapped_column(String(80), default="")
    details: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True)


class TransactionReferenceClaim(Base):
    """Globally reserves a normalized transaction reference to a single order."""
    __tablename__ = "transaction_reference_claims"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    normalized_reference: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    original_reference: Mapped[str] = mapped_column(String(120))
    order_id: Mapped[int] = mapped_column(ForeignKey("payment_orders.id"), unique=True, index=True)
    source: Mapped[str] = mapped_column(String(30), default="CUSTOMER")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class DevicePairingCode(Base):
    __tablename__ = "device_pairing_codes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AndroidDevice(Base):
    __tablename__ = "android_devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_code: Mapped[str] = mapped_column(String(48), unique=True, index=True)
    device_name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_ip: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AllowedSmsSender(Base):
    __tablename__ = "allowed_sms_senders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sender_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    provider_type: Mapped[str] = mapped_column(String(40), default="OTHER")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class SmsDetectedEvent(Base):
    __tablename__ = "sms_detected_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("android_devices.id"), index=True)
    sender_id: Mapped[str] = mapped_column(String(80), index=True)
    provider_type: Mapped[str] = mapped_column(String(40), default="OTHER")
    transaction_reference: Mapped[str] = mapped_column(String(120), index=True)
    normalized_reference: Mapped[str] = mapped_column(String(120), index=True)
    amount: Mapped[Decimal] = mapped_column(Numeric(12, 2))
    currency: Mapped[str] = mapped_column(String(3), default="PKR")
    message_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    message_fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    source_package: Mapped[str] = mapped_column(String(180), default="")
    counterparty_mobile: Mapped[Optional[str]] = mapped_column(String(24), nullable=True, index=True)
    match_status: Mapped[str] = mapped_column(String(40), default="NO_MATCH", index=True)
    match_reason: Mapped[str] = mapped_column(String(255), default="")
    matched_order_id: Mapped[Optional[int]] = mapped_column(ForeignKey("payment_orders.id"), nullable=True, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class SmsScanRecord(Base):
    """Minimal audit record for allowlisted SMS messages scanned on the owner device.

    The SMS body is deliberately never received or stored by the server.
    """
    __tablename__ = "sms_scan_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("android_devices.id"), index=True)
    sender_id: Mapped[str] = mapped_column(String(80), index=True)
    provider_type: Mapped[str] = mapped_column(String(40), default="OTHER", index=True)
    message_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True, index=True)
    message_fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    parse_status: Mapped[str] = mapped_column(String(32), index=True)
    transaction_reference: Mapped[Optional[str]] = mapped_column(String(120), nullable=True, index=True)
    counterparty_mobile: Mapped[Optional[str]] = mapped_column(String(24), nullable=True, index=True)
    amount: Mapped[Optional[Decimal]] = mapped_column(Numeric(12, 2), nullable=True)
    currency: Mapped[str] = mapped_column(String(3), default="PKR")
    source_type: Mapped[str] = mapped_column(String(24), default="INBOX")
    source_package: Mapped[str] = mapped_column(String(180), default="")
    detected_event_id: Mapped[Optional[int]] = mapped_column(ForeignKey("sms_detected_events.id"), nullable=True, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class EmergencyTransaction(Base):
    __tablename__ = "emergency_transactions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("payment_orders.id"), unique=True, index=True)
    normalized_reference: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    original_reference: Mapped[str] = mapped_column(String(120))
    amount: Mapped[Decimal] = mapped_column(Numeric(12, 2))
    currency: Mapped[str] = mapped_column(String(3), default="PKR")
    provider_type: Mapped[str] = mapped_column(String(40), default="OTHER")
    receiving_account_note: Mapped[str] = mapped_column(String(180), default="")
    confirmation_note: Mapped[str] = mapped_column(Text)
    confirmed_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    confirmed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


Base.metadata.create_all(engine)

# Additive migration for earlier CentralPay database schemas.
# Existing orders and account snapshots remain untouched.
with engine.begin() as _conn:
    _columns = {c["name"] for c in sa_inspect(engine).get_columns("payment_orders")}
    if "payment_channel" not in _columns:
        _conn.execute(text("ALTER TABLE payment_orders ADD COLUMN payment_channel VARCHAR(40)"))
    if "receiving_account_id" not in _columns:
        _conn.execute(text("ALTER TABLE payment_orders ADD COLUMN receiving_account_id INTEGER"))
    if "payment_started_at" not in _columns:
        _conn.execute(text("ALTER TABLE payment_orders ADD COLUMN payment_started_at DATETIME"))
        # Legacy orders that already captured a mobile number had already started their timer.
        _conn.execute(text("UPDATE payment_orders SET payment_started_at = created_at WHERE customer_mobile IS NOT NULL AND customer_mobile != ''"))
    if "deleted_at" not in _columns:
        _conn.execute(text("ALTER TABLE payment_orders ADD COLUMN deleted_at DATETIME"))
    if "deleted_by" not in _columns:
        _conn.execute(text("ALTER TABLE payment_orders ADD COLUMN deleted_by INTEGER"))
    _activity_columns = {c["name"] for c in sa_inspect(engine).get_columns("activity_logs")}
    if "archived" not in _activity_columns:
        _conn.execute(text("ALTER TABLE activity_logs ADD COLUMN archived BOOLEAN NOT NULL DEFAULT 0"))
    _ledger_columns = {c["name"] for c in sa_inspect(engine).get_columns("agent_ledger")}
    if "archived" not in _ledger_columns:
        _conn.execute(text("ALTER TABLE agent_ledger ADD COLUMN archived BOOLEAN NOT NULL DEFAULT 0"))
    _user_columns = {c["name"] for c in sa_inspect(engine).get_columns("users")}
    if "deleted" not in _user_columns:
        _conn.execute(text("ALTER TABLE users ADD COLUMN deleted BOOLEAN NOT NULL DEFAULT 0"))
    _website_columns = {c["name"] for c in sa_inspect(engine).get_columns("websites")}
    if "admin_id" not in _website_columns:
        _conn.execute(text("ALTER TABLE websites ADD COLUMN admin_id INTEGER"))
    if "currency" not in _website_columns:
        _conn.execute(text("ALTER TABLE websites ADD COLUMN currency VARCHAR(3) NOT NULL DEFAULT 'PKR'"))
    if "pkr_rate" not in _website_columns:
        _conn.execute(text("ALTER TABLE websites ADD COLUMN pkr_rate NUMERIC(16, 6) NOT NULL DEFAULT 1.000000"))
    if "api_key_enc" not in _website_columns:
        _conn.execute(text("ALTER TABLE websites ADD COLUMN api_key_enc TEXT"))
    if "pkr_rate_snapshot" not in _columns:
        _conn.execute(text("ALTER TABLE payment_orders ADD COLUMN pkr_rate_snapshot NUMERIC(16, 6) NOT NULL DEFAULT 1.000000"))
    _sms_event_columns = {c["name"] for c in sa_inspect(engine).get_columns("sms_detected_events")}
    if "counterparty_mobile" not in _sms_event_columns:
        _conn.execute(text("ALTER TABLE sms_detected_events ADD COLUMN counterparty_mobile VARCHAR(24)"))
    if "match_reason" not in _sms_event_columns:
        _conn.execute(text("ALTER TABLE sms_detected_events ADD COLUMN match_reason VARCHAR(255) NOT NULL DEFAULT ''"))
    _sms_scan_columns = {c["name"] for c in sa_inspect(engine).get_columns("sms_scan_records")}
    if "counterparty_mobile" not in _sms_scan_columns:
        _conn.execute(text("ALTER TABLE sms_scan_records ADD COLUMN counterparty_mobile VARCHAR(24)"))
    _account_columns = {c["name"] for c in sa_inspect(engine).get_columns("payment_accounts")}
    if "currency" not in _account_columns:
        _conn.execute(text("ALTER TABLE payment_accounts ADD COLUMN currency VARCHAR(3) NOT NULL DEFAULT 'PKR'"))


def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def normalize_transaction_reference(value: str) -> str:
    """Normalize spacing/punctuation/case to prevent trivial duplicate reuse."""
    import re
    return re.sub(r"[^A-Za-z0-9]", "", (value or "").strip()).upper()


def add_agent_credit_once(db: Session, order: PaymentOrder, reason: str):
    if order.agent_id:
        existing = db.scalar(select(LedgerEntry).where(LedgerEntry.order_id == order.id))
        if not existing:
            db.add(LedgerEntry(agent_id=order.agent_id, order_id=order.id, amount=order.amount,
                               entry_type="CREDIT", reason=reason))


def normalize_pk_mobile(value: Optional[str]) -> str:
    digits = "".join(ch for ch in (value or "") if ch.isdigit())
    if len(digits) == 12 and digits.startswith("92"):
        digits = "0" + digits[2:]
    if len(digits) == 11 and digits.startswith("03"):
        return digits
    return ""


def match_sms_event_candidate(db: Session, event: SmsDetectedEvent):
    """Link an incoming-side SMS to a likely order, but never verify/credit it.

    Some cross-wallet transfers expose different IDs to sender and receiver. In that
    case we only create a candidate using receiving provider, amount, currency, time,
    and (when the SMS provides it) the payer mobile. Ambiguous candidates stay for review.
    """
    event.matched_order_id = None
    event.match_reason = "No pending order matched the receiving transaction details."
    event.match_status = "NO_MATCH"
    event_mobile = normalize_pk_mobile(event.counterparty_mobile)

    # First preference: exact customer-submitted reference, but provider, amount,
    # currency and customer identity must still be consistent.
    claim = db.scalar(select(TransactionReferenceClaim).where(
        TransactionReferenceClaim.normalized_reference == event.normalized_reference))
    if claim:
        order = db.get(PaymentOrder, claim.order_id)
        # In cross-wallet transfers the customer's sender-side reference can be
        # different from the receiving wallet's SMS reference. A provider mismatch
        # therefore falls through to the multi-factor candidate matcher below.
        if order and order.payment_channel and event.provider_type.upper() == order.payment_channel.upper():
            if (Decimal(str(event.amount)) != Decimal(str(order.amount))
                    or event.currency.upper() != order.currency.upper()):
                event.matched_order_id = order.id
                event.match_status = "DETAILS_DIFFERENT"
                event.match_reason = "Reference and receiving provider found, but amount or currency differs."
                return
            event.matched_order_id = order.id
            order_mobile = normalize_pk_mobile(order.customer_mobile)
            if event_mobile and order_mobile and event_mobile != order_mobile:
                event.match_status = "CUSTOMER_DIFFERENT"
                event.match_reason = "Transaction ID, amount and provider matched, but payer mobile differs."
            elif event_mobile and order_mobile and event_mobile == order_mobile:
                event.match_status = "MATCHED_CANDIDATE"
                event.match_reason = "Reference, receiving provider, amount, currency and customer mobile match. Confirm actual account credit before approval."
            else:
                event.match_status = "REFERENCE_MATCH_REVIEW"
                event.match_reason = "Reference, receiving provider and amount match; customer mobile was not confirmed by the SMS."
            return

    # Cross-wallet fallback: sender-side and receiver-side transaction IDs may differ.
    # Only compare active payment windows on the receiving provider and amount.
    event_time = event.message_timestamp or event.received_at or utcnow()
    q = select(PaymentOrder).where(
        PaymentOrder.deleted_at.is_(None),
        PaymentOrder.status.in_(["AWAITING_PAYMENT", "PENDING_VERIFICATION", "UNDER_REVIEW"]),
        PaymentOrder.payment_channel == event.provider_type.upper(),
        PaymentOrder.amount == event.amount,
        PaymentOrder.currency == event.currency.upper(),
        PaymentOrder.payment_started_at.is_not(None),
        PaymentOrder.payment_started_at <= event_time + timedelta(minutes=3),
        PaymentOrder.expires_at >= event_time - timedelta(minutes=5),
    )
    base_candidates = list(db.scalars(q.limit(30)).all())
    candidates = base_candidates
    if event_mobile:
        candidates = [o for o in base_candidates if normalize_pk_mobile(o.customer_mobile) == event_mobile]
        if not candidates and len(base_candidates) == 1:
            event.matched_order_id = base_candidates[0].id
            event.match_status = "CUSTOMER_DIFFERENT"
            event.match_reason = "Receiving provider, amount, currency and time fit one order, but the SMS payer mobile differs from the order customer mobile. Do not approve without resolving identity."
            return
        if not candidates and len(base_candidates) > 1:
            event.match_status = "MULTIPLE_MATCHES"
            event.match_reason = "Several orders fit provider, amount and time, but none has the payer mobile shown in the SMS. Review manually."
            return
    if len(candidates) == 1:
        order = candidates[0]
        event.matched_order_id = order.id
        if event_mobile:
            event.match_status = "MATCHED_CANDIDATE"
            event.match_reason = "Cross-wallet candidate: receiving provider, amount, currency, time and customer mobile match; IDs may differ. Confirm actual account credit before approval."
        else:
            event.match_status = "POSSIBLE_MATCH"
            event.match_reason = "Receiving provider, amount, currency and time identify one possible order, but SMS did not confirm customer mobile. Review manually."
    elif len(candidates) > 1:
        event.match_status = "MULTIPLE_MATCHES"
        event.match_reason = "More than one order fits the receiving details. Customer identity or order reference needs manual review."
    else:
        event.match_status = "NO_MATCH"
        event.match_reason = "No unique order matched. Check provider, amount, customer mobile and payment time."


def encrypt_text(value: str) -> str:
    return fernet.encrypt(value.encode()).decode()


def decrypt_text(value: str) -> str:
    return fernet.decrypt(value.encode()).decode()


def new_totp_secret() -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    return "".join(secrets.choice(alphabet) for _ in range(32))


def base32_decode(secret: str) -> bytes:
    padding = "=" * ((8 - len(secret) % 8) % 8)
    return base64.b32decode(secret + padding, casefold=True)


def totp_code(secret: str, counter: Optional[int] = None) -> str:
    if counter is None:
        counter = int(time.time() // 30)
    msg = counter.to_bytes(8, "big")
    digest = hmac.new(base32_decode(secret), msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = ((digest[offset] & 0x7F) << 24) | ((digest[offset + 1] & 0xFF) << 16) | ((digest[offset + 2] & 0xFF) << 8) | (digest[offset + 3] & 0xFF)
    return str(binary % 1_000_000).zfill(6)


def verify_totp(secret: str, code: str) -> bool:
    if not code.isdigit() or len(code) != 6:
        return False
    current = int(time.time() // 30)
    return any(hmac.compare_digest(totp_code(secret, current + shift), code) for shift in (-1, 0, 1))


def totp_uri(secret: str, login_id: str) -> str:
    label = f"CentralPay:{login_id}"
    return f"otpauth://totp/{label}?secret={secret}&issuer=CentralPay&algorithm=SHA1&digits=6&period=30"


def make_qr_data(uri: str) -> str:
    qr = qrcode.QRCode(box_size=8, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buff = io.BytesIO()
    image.save(buff, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buff.getvalue()).decode()


def add_log(db: Session, actor: Optional[User], action: str, entity_type: str = "", entity_id: str = "", request: Optional[Request] = None, details: dict | None = None):
    db.add(ActivityLog(user_id=actor.id if actor else None,
                       actor_login=actor.login_id if actor else "SYSTEM",
                       action=action, entity_type=entity_type, entity_id=str(entity_id),
                       ip_address=(request.client.host if request and request.client else ""),
                       details=json.dumps(details or {})))


def ensure_defaults(db: Session):
    if not db.scalar(select(User).where(User.login_id == "superadmin")):
        db.add(User(login_id="superadmin", display_name="Super Administrator", role="SUPER_ADMIN",
                    password_hash=password_hasher.hash("ChangeMe!2026"), active=True, must_change_password=True))
    if not db.get(PaymentSettings, 1):
        db.add(PaymentSettings(id=1))
    db.commit()
    # One-time migration of a previously configured legacy receiving account.
    if not db.scalar(select(PaymentAccount.id).limit(1)):
        legacy = db.get(PaymentSettings, 1)
        if legacy and any([legacy.account_holder, legacy.account_number, legacy.iban, legacy.mobile_number, legacy.qr_data_url]):
            combined = f"{legacy.method_name} {legacy.provider_name}".lower()
            if "jazz" in combined:
                provider_type = "JAZZCASH"
            elif "easypaisa" in combined or "easy paisa" in combined:
                provider_type = "EASYPAISA"
            elif "raast" in combined:
                provider_type = "RAAST"
            elif legacy.mobile_number:
                provider_type = "JAZZCASH"
            else:
                provider_type = "BANK_TRANSFER"
            db.add(PaymentAccount(provider_type=provider_type, account_title=legacy.method_name or "Migrated account",
                provider_name=legacy.provider_name, account_holder=legacy.account_holder,
                account_number=legacy.account_number, iban=legacy.iban, mobile_number=legacy.mobile_number, currency="PKR",
                instructions=legacy.instructions, qr_data_url=legacy.qr_data_url,
                enabled=True, is_default=True))
            db.commit()


with SessionLocal() as seed_db:
    ensure_defaults(seed_db)
    # Backfill a unique normalized claim for every legacy customer-submitted reference.
    legacy_orders = seed_db.scalars(select(PaymentOrder).where(PaymentOrder.transaction_reference.is_not(None))).all()
    for legacy_order in legacy_orders:
        normalized = normalize_transaction_reference(legacy_order.transaction_reference or "")
        if len(normalized) < 4:
            continue
        existing_claim = seed_db.scalar(select(TransactionReferenceClaim).where(
            TransactionReferenceClaim.normalized_reference == normalized))
        if not existing_claim:
            try:
                seed_db.add(TransactionReferenceClaim(normalized_reference=normalized,
                    original_reference=legacy_order.transaction_reference or "", order_id=legacy_order.id,
                    source="LEGACY_BACKFILL"))
                seed_db.flush()
            except IntegrityError:
                seed_db.rollback()
    # Re-label old SMS event candidates with the 0.8.1 matching rules.
    # This does not modify order status or ledger balances.
    legacy_sms_events = seed_db.scalars(select(SmsDetectedEvent).where(
        SmsDetectedEvent.match_status.in_(["UNMATCHED", "MISMATCH", "MATCH_CANDIDATE"])
    ).limit(5000)).all()
    for legacy_event in legacy_sms_events:
        match_sms_event_candidate(seed_db, legacy_event)
    seed_db.commit()


app = FastAPI(title="CentralPay Management Platform", version="0.8.1")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")


class LoginIn(BaseModel):
    login_id: str
    password: str


class VerifyCodeIn(BaseModel):
    challenge: str
    code: str


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=128)


class CreateUserIn(BaseModel):
    login_id: str = Field(min_length=3, max_length=80)
    display_name: str = Field(min_length=1, max_length=120)
    role: str = "AGENT"
    password: str = Field(min_length=10, max_length=128)


class ResetPasswordIn(BaseModel):
    new_password: str = Field(min_length=10, max_length=128)


class CreateOrderIn(BaseModel):
    amount: Decimal
    customer_name: str = "Customer"
    website_id: Optional[int] = None
    agent_id: Optional[int] = None
    method: str = "ONLINE"


class MobileIn(BaseModel):
    mobile_number: str = Field(min_length=10, max_length=20)


class SubmitPaymentIn(BaseModel):
    mobile_number: str = Field(min_length=10, max_length=20)
    transaction_reference: str = Field(min_length=4, max_length=120)


class ReviewIn(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class RejectIn(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)


class SettingsIn(BaseModel):
    method_name: str = "Bank Transfer"
    provider_name: str = "Manual merchant details"
    account_holder: str = ""
    account_number: str = ""
    iban: str = ""
    mobile_number: str = ""
    instructions: str = "Transfer the exact amount and submit the transaction reference."
    qr_data_url: Optional[str] = None


class WebsiteIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    domain: str = Field(min_length=3, max_length=255)
    agent_id: Optional[int] = None
    admin_id: Optional[int] = None
    currency: str = Field(default="PKR", min_length=3, max_length=3)
    pkr_rate: Decimal = Decimal("1.000000")


class PaymentAccountIn(BaseModel):
    provider_type: str = Field(default="CUSTOM", max_length=40)
    account_title: str = Field(default="Receiving account", min_length=2, max_length=120)
    provider_name: str = Field(min_length=2, max_length=120)
    account_holder: str = Field(default="", max_length=120)
    account_number: str = Field(default="", max_length=120)
    iban: str = Field(default="", max_length=120)
    branch_code: str = Field(default="", max_length=40)
    mobile_number: str = Field(default="", max_length=40)
    currency: str = Field(default="PKR", min_length=3, max_length=3)
    instructions: str = Field(default="Transfer the exact amount and submit the transaction reference.", max_length=2000)
    qr_data_url: Optional[str] = None
    enabled: bool = True
    is_default: bool = False


class SelectPaymentChannelIn(BaseModel):
    provider_type: str


class PairingCodeIn(BaseModel):
    device_name: str = Field(min_length=2, max_length=120)


class DevicePairIn(BaseModel):
    pairing_code: str = Field(min_length=8, max_length=40)
    device_name: str = Field(min_length=2, max_length=120)


class DeviceEventIn(BaseModel):
    sender_id: str = Field(min_length=2, max_length=80)
    transaction_reference: str = Field(min_length=4, max_length=120)
    amount: Decimal
    currency: str = Field(default="PKR", min_length=3, max_length=3)
    provider_type: str = Field(default="OTHER", max_length=40)
    message_timestamp: Optional[str] = None
    message_fingerprint: str = Field(min_length=32, max_length=64)
    source_package: str = Field(default="", max_length=180)
    counterparty_mobile: Optional[str] = Field(default=None, max_length=24)


class SmsScanRecordIn(BaseModel):
    sender_id: str = Field(min_length=2, max_length=80)
    parse_status: str = Field(min_length=3, max_length=32)
    message_fingerprint: str = Field(min_length=32, max_length=64)
    message_timestamp: Optional[str] = None
    transaction_reference: Optional[str] = Field(default=None, max_length=120)
    counterparty_mobile: Optional[str] = Field(default=None, max_length=24)
    amount: Optional[Decimal] = None
    currency: str = Field(default="PKR", min_length=3, max_length=3)
    source_type: str = Field(default="INBOX", max_length=24)
    source_package: str = Field(default="", max_length=180)


class SmsScanBatchIn(BaseModel):
    records: list[SmsScanRecordIn] = Field(min_length=1, max_length=100)


class AllowedSenderIn(BaseModel):
    sender_id: str = Field(min_length=2, max_length=80)
    provider_type: str = Field(default="OTHER", max_length=40)


class EmergencyMatchIn(BaseModel):
    order_id: str = Field(min_length=4, max_length=40)
    transaction_reference: str = Field(min_length=4, max_length=120)
    amount: Decimal
    currency: str = Field(default="PKR", min_length=3, max_length=3)
    provider_type: str = Field(default="OTHER", max_length=40)
    receiving_account_note: str = Field(default="", max_length=180)
    confirmation_note: str = Field(min_length=10, max_length=1000)
    confirmed_received: bool = False


def normalize_provider_type(raw_type: str, display_name: str) -> str:
    raw = (raw_type or "CUSTOM").strip().upper()
    if raw in PAYMENT_PROVIDERS and raw != "OTHER":
        return raw
    label = (display_name or "").strip()
    if len(label) < 2:
        raise HTTPException(400, "Enter a bank or wallet name.")
    slug = "".join(ch for ch in label.upper() if ch.isalnum())[:30]
    return "CUSTOM_" + (slug or "METHOD")


PAYMENT_PROVIDERS = {
    "JAZZCASH": "JazzCash",
    "EASYPAISA": "Easypaisa",
    "BANK_TRANSFER": "Bank Transfer",
    "RAAST": "Raast",
    "UPAISA": "UPaisa",
    "NAYAPAY": "NayaPay",
    "SADAPAY": "SadaPay",
    "OTHER": "Other payment method",
}


def get_current_user(request: Request, db: Session = Depends(db_session)) -> User:
    token = request.cookies.get("cp_session")
    if not token:
        raise HTTPException(401, "Please log in.")
    session = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if not session:
        raise HTTPException(401, "Session expired. Please log in again.")
    user = db.get(User, session.user_id)
    if not user or not user.active or user.deleted:
        raise HTTPException(403, "User account is disabled.")
    if session.revoked or session.expires_at < utcnow():
        if not session.revoked:
            session.revoked = True
            db.commit()
        raise HTTPException(401, "Session expired or replaced. Please log in again.")
    request.state.db_session = session
    return user


def require_csrf(request: Request, user: User = Depends(get_current_user)) -> User:
    session = request.state.db_session
    provided = request.headers.get("x-csrf-token", "")
    if not provided or not hmac.compare_digest(provided, session.csrf_token):
        raise HTTPException(403, "Request could not be validated.")
    return user


def require_roles(*roles: str):
    def checker(user: User = Depends(require_csrf)):
        if user.role not in roles:
            raise HTTPException(403, "You do not have permission to perform this action.")
        if user.must_change_password:
            raise HTTPException(403, "Password change required.")
        return user
    return checker


def user_payload(user: User) -> dict:
    return {"id": user.id, "login_id": user.login_id, "display_name": user.display_name, "role": user.role,
            "active": user.active, "deleted": user.deleted, "must_change_password": user.must_change_password, "totp_enabled": user.totp_enabled}


def create_session(db: Session, user: User, response: Response):
    # One active browser/device session per account. A fresh completed login invalidates older sessions.
    for previous in db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked.is_(False))).all():
        previous.revoked = True
    raw = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    expires_at = utcnow() + timedelta(hours=1)
    db.add(UserSession(token_hash=hash_token(raw), csrf_token=csrf, user_id=user.id, expires_at=expires_at))
    response.set_cookie("cp_session", raw, httponly=True, secure=COOKIE_SECURE, samesite="strict", max_age=60 * 60, path="/")
    return csrf, expires_at


def expire_order_if_needed(order: PaymentOrder, db: Session):
    if order.method == "ONLINE" and order.payment_started_at is not None and order.status in ("AWAITING_PAYMENT", "PENDING_VERIFICATION") and order.expires_at < utcnow():
        # A submitted reference remains reviewable; only untouched checkout sessions expire.
        if order.status == "AWAITING_PAYMENT" and not order.transaction_reference:
            order.status = "EXPIRED"
            order.updated_at = utcnow()
            db.commit()


def order_payload(order: PaymentOrder, include_token: bool = False) -> dict:
    try:
        _snapshot = json.loads(order.receiving_snapshot or "{}")
    except Exception:
        _snapshot = {}
    result = {
        "id": order.id, "order_id": order.order_id, "payment_id": order.payment_id,
        "receiving_account_title": _snapshot.get("account_title", ""),
        "website_id": order.website_id, "agent_id": order.agent_id,
        "customer_name": order.customer_name, "customer_mobile": order.customer_mobile,
        "amount": str(order.amount), "currency": order.currency,
        "pkr_rate": str(order.pkr_rate_snapshot),
        "amount_pkr": str((order.amount * Decimal(str(order.pkr_rate_snapshot))).quantize(Decimal("0.01"))),
        "method": order.method,
        "payment_channel": order.payment_channel, "receiving_account_id": order.receiving_account_id,
        "status": order.status, "transaction_reference": order.transaction_reference,
        "payment_date": order.payment_date, "payment_time": order.payment_time,
        "review_reason": order.review_reason, "rejection_reason": order.rejection_reason,
        "created_at": order.created_at.isoformat() + "Z",
        "payment_started_at": order.payment_started_at.isoformat() + "Z" if order.payment_started_at else None,
        "expires_at": order.expires_at.isoformat() + "Z" if order.payment_started_at else None,
        "updated_at": order.updated_at.isoformat() + "Z",
        "deleted_at": order.deleted_at.isoformat() + "Z" if order.deleted_at else None
    }
    if include_token:
        result["payment_url"] = f"/pay/{order.token}"
    return result


def can_view_order(user: User, order: PaymentOrder, db: Optional[Session] = None) -> bool:
    if user.role == "SUPER_ADMIN":
        return True
    if user.role == "AGENT":
        return order.agent_id == user.id
    if user.role == "ADMIN" and db is not None:
        website = db.get(Website, order.website_id) if order.website_id else None
        return bool(website and website.admin_id == user.id)
    return False


def money(value) -> Decimal:
    try:
        d = Decimal(str(value)).quantize(Decimal("0.01"))
        if d <= 0 or d > Decimal("1000000000"):
            raise ValueError()
        return d
    except (InvalidOperation, ValueError):
        raise HTTPException(400, "Enter a valid amount greater than zero.")


def get_settings(db: Session) -> PaymentSettings:
    settings = db.get(PaymentSettings, 1)
    if not settings:
        settings = PaymentSettings(id=1)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


def setting_payload(s: PaymentSettings) -> dict:
    return {"method_name": s.method_name, "provider_name": s.provider_name,
            "account_holder": s.account_holder, "account_number": s.account_number,
            "iban": s.iban, "mobile_number": s.mobile_number,
            "instructions": s.instructions, "qr_data_url": s.qr_data_url,
            "provider_connected": False,
            "note": "Legacy compatibility settings. Use Payment Accounts for multiple receiving accounts."}


def account_payload(account: PaymentAccount, include_qr: bool = True) -> dict:
    return {"id": account.id, "provider_type": account.provider_type,
            "provider_label": account.provider_name or PAYMENT_PROVIDERS.get(account.provider_type, account.provider_type),
            "account_title": account.account_title, "provider_name": account.provider_name,
            "account_holder": account.account_holder, "account_number": account.account_number,
            "iban": account.iban, "branch_code": account.branch_code,
            "mobile_number": account.mobile_number, "currency": account.currency, "instructions": account.instructions,
            "qr_data_url": account.qr_data_url if include_qr else None,
            "enabled": account.enabled, "is_default": account.is_default,
            "created_at": account.created_at.isoformat() + "Z",
            "updated_at": account.updated_at.isoformat() + "Z"}


def account_snapshot(account: PaymentAccount) -> dict:
    return {"account_id": account.id, "provider_type": account.provider_type,
            "method_name": account.provider_name or PAYMENT_PROVIDERS.get(account.provider_type, account.provider_type),
            "account_title": account.account_title, "provider_name": account.provider_name,
            "account_holder": account.account_holder, "account_number": account.account_number,
            "iban": account.iban, "branch_code": account.branch_code,
            "mobile_number": account.mobile_number, "currency": account.currency, "instructions": account.instructions,
            "qr_data_url": account.qr_data_url}


def validate_qr_data(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    if len(value) > 1_500_000 or not value.startswith(("data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,")):
        raise HTTPException(400, "QR image must be a PNG, JPG or WebP data image under 1 MB.")
    try:
        header, payload = value.split(",", 1)
        raw = base64.b64decode(payload, validate=True)
        if len(raw) > 1_000_000:
            raise ValueError()
    except Exception:
        raise HTTPException(400, "Invalid QR image data.")
    return value


def set_default_account(db: Session, account: PaymentAccount):
    for other in db.scalars(select(PaymentAccount).where(PaymentAccount.provider_type == account.provider_type,
            PaymentAccount.currency == account.currency)).all():
        other.is_default = (other.id == account.id)
    account.enabled = True
    account.is_default = True


def active_default_accounts(db: Session, currency: Optional[str] = None) -> list[PaymentAccount]:
    q = select(PaymentAccount).where(PaymentAccount.enabled.is_(True), PaymentAccount.is_default.is_(True))
    if currency:
        q = q.where(PaymentAccount.currency == currency.upper())
    return list(db.scalars(q.order_by(PaymentAccount.provider_type)).all())


@app.get("/api/health")
def health():
    return {"status": "ok", "mode": "local", "provider_connected": False}


@app.post("/api/auth/login")
def auth_login(data: LoginIn, request: Request, db: Session = Depends(db_session)):
    user = db.scalar(select(User).where(User.login_id == data.login_id.strip()))
    if not user:
        add_log(db, None, "LOGIN_FAILED", "USER", data.login_id, request, {"reason": "invalid_credentials"})
        db.commit()
        raise HTTPException(401, "Invalid username or password.")
    try:
        password_hasher.verify(user.password_hash, data.password)
    except (VerifyMismatchError, InvalidHashError):
        add_log(db, user, "LOGIN_FAILED", "USER", user.id, request, {"reason": "invalid_credentials"})
        db.commit()
        raise HTTPException(401, "Invalid username or password.")
    if not user.active or user.deleted:
        add_log(db, user, "LOGIN_BLOCKED", "USER", user.id, request, {"reason": "disabled"})
        db.commit()
        raise HTTPException(403, "User account is disabled.")

    challenge_raw = secrets.token_urlsafe(40)
    if not user.totp_secret_enc or not user.totp_enabled:
        secret = new_totp_secret()
        user.totp_secret_enc = encrypt_text(secret)
        user.totp_enabled = False
        mode = "setup"
        uri = totp_uri(secret, user.login_id)
    else:
        mode = "login"
        secret = decrypt_text(user.totp_secret_enc)
        uri = ""
    challenge = AuthChallenge(token_hash=hash_token(challenge_raw), user_id=user.id, mode=mode,
                              expires_at=utcnow() + timedelta(minutes=5))
    db.add(challenge)
    add_log(db, user, "AUTH_CHALLENGE_CREATED", "USER", user.id, request, {"mode": mode})
    db.commit()
    if mode == "setup":
        return {"step": "AUTHENTICATOR_SETUP", "challenge": challenge_raw,
                "qr_data_url": make_qr_data(uri), "manual_secret": secret,
                "message": "Scan this QR code, then enter the 6-digit code from your authenticator app."}
    return {"step": "AUTHENTICATOR_CODE", "challenge": challenge_raw,
            "message": "Enter the current 6-digit authenticator code."}


@app.post("/api/auth/verify")
def auth_verify(data: VerifyCodeIn, request: Request, response: Response, db: Session = Depends(db_session)):
    challenge = db.scalar(select(AuthChallenge).where(AuthChallenge.token_hash == hash_token(data.challenge)))
    if not challenge or challenge.expires_at < utcnow():
        raise HTTPException(400, "Authentication request expired. Please log in again.")
    user = db.get(User, challenge.user_id)
    if not user or not user.active or not user.totp_secret_enc:
        raise HTTPException(403, "User account is disabled or unavailable.")
    secret = decrypt_text(user.totp_secret_enc)
    if not verify_totp(secret, data.code):
        raise HTTPException(400, "Invalid authenticator code. Please try again.")
    mode = challenge.mode
    db.delete(challenge)
    if mode == "setup":
        user.totp_enabled = True
        add_log(db, user, "AUTHENTICATOR_BOUND", "USER", user.id, request)
    else:
        add_log(db, user, "LOGIN_SUCCESS", "USER", user.id, request)
    csrf, expires_at = create_session(db, user, response)
    db.commit()
    return {"user": user_payload(user), "csrf_token": csrf, "session_expires_at": expires_at.isoformat() + "Z"}


@app.get("/api/auth/me")
def auth_me(user: User = Depends(get_current_user), request: Request = None, db: Session = Depends(db_session)):
    session = request.state.db_session
    return {"user": user_payload(user), "csrf_token": session.csrf_token,
            "session_expires_at": session.expires_at.isoformat() + "Z"}


@app.post("/api/auth/logout")
def auth_logout(request: Request, user: User = Depends(require_csrf), db: Session = Depends(db_session)):
    session = request.state.db_session
    session.revoked = True
    add_log(db, user, "LOGOUT", "USER", user.id, request)
    db.commit()
    response = JSONResponse({"ok": True})
    response.delete_cookie("cp_session", path="/")
    return response


@app.post("/api/auth/change-password")
def change_password(data: ChangePasswordIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(db_session)):
    session = request.state.db_session
    if not hmac.compare_digest(request.headers.get("x-csrf-token", ""), session.csrf_token):
        raise HTTPException(403, "Request could not be validated.")
    try:
        password_hasher.verify(user.password_hash, data.current_password)
    except (VerifyMismatchError, InvalidHashError):
        raise HTTPException(400, "Current password is incorrect.")
    if data.current_password == data.new_password:
        raise HTTPException(400, "Choose a different password.")
    user.password_hash = password_hasher.hash(data.new_password)
    user.must_change_password = False
    add_log(db, user, "PASSWORD_CHANGED", "USER", user.id, request)
    db.commit()
    return {"ok": True, "message": "Password changed. Please continue."}


@app.get("/api/dashboard")
def dashboard(admin_id: Optional[int] = None, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    q = select(PaymentOrder)
    if user.role == "AGENT":
        q = q.where(PaymentOrder.agent_id == user.id)
    elif user.role == "ADMIN":
        assigned = select(Website.id).where(Website.admin_id == user.id)
        q = q.where(PaymentOrder.website_id.in_(assigned))
    elif user.role == "SUPER_ADMIN" and admin_id:
        assigned = select(Website.id).where(Website.admin_id == admin_id)
        q = q.where(PaymentOrder.website_id.in_(assigned))
    orders = list(db.scalars(q).all())
    for order in orders:
        expire_order_if_needed(order, db)
    statuses = {st: [o for o in orders if o.status == st] for st in ["AWAITING_PAYMENT", "PENDING_VERIFICATION", "UNDER_REVIEW", "VERIFIED", "REJECTED", "EXPIRED", "COD_PLACED"]}
    as_pkr = lambda rows: sum(((o.amount * Decimal(str(o.pkr_rate_snapshot or 1))).quantize(Decimal("0.01")) for o in rows), Decimal("0.00"))
    recent = sorted([o for o in orders if o.deleted_at is None], key=lambda x: x.created_at, reverse=True)[:10]
    admin_users = []
    if user.role == "SUPER_ADMIN":
        admin_users = [{"id": u.id, "display_name": u.display_name, "login_id": u.login_id}
                       for u in db.scalars(select(User).where(User.role == "ADMIN", User.active.is_(True), User.deleted.is_(False)).order_by(User.display_name)).all()]
    return {"user": user_payload(user), "total_orders": len(orders), "total_amount": str(as_pkr(orders)),
            "total_local_amount": str(sum((o.amount for o in orders), Decimal("0.00"))),
            "pending_count": len(statuses["AWAITING_PAYMENT"]) + len(statuses["PENDING_VERIFICATION"]),
            "pending_amount": str(as_pkr(statuses["AWAITING_PAYMENT"] + statuses["PENDING_VERIFICATION"])),
            "review_count": len(statuses["UNDER_REVIEW"]), "review_amount": str(as_pkr(statuses["UNDER_REVIEW"])),
            "verified_count": len(statuses["VERIFIED"]), "verified_amount": str(as_pkr(statuses["VERIFIED"])),
            "rejected_count": len(statuses["REJECTED"]), "expired_count": len(statuses["EXPIRED"]),
            "cod_count": len(statuses["COD_PLACED"]), "admin_users": admin_users,
            "recent_orders": [order_payload(o, include_token=True) for o in recent]}


@app.get("/api/orders")
def list_orders(from_date: Optional[str] = None, to_date: Optional[str] = None,
               created_date: Optional[str] = None, created_time: Optional[str] = None, deleted: bool = False,
               website_id: Optional[int] = None, admin_id: Optional[int] = None,
               search: Optional[str] = None, status: Optional[str] = None, method: Optional[str] = None,
               transaction_only: bool = False, review_queue: bool = False, page: int = 1, page_size: int = 10,
               user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    q = select(PaymentOrder).order_by(desc(PaymentOrder.created_at))
    if deleted and user.role != "SUPER_ADMIN":
        raise HTTPException(403, "Only the Super Admin can view deleted orders.")
    q = q.where(PaymentOrder.deleted_at.is_not(None) if deleted else PaymentOrder.deleted_at.is_(None))
    if user.role == "AGENT":
        q = q.where(PaymentOrder.agent_id == user.id)
    elif user.role == "ADMIN":
        assigned = select(Website.id).where(Website.admin_id == user.id)
        q = q.where(PaymentOrder.website_id.in_(assigned))
    elif user.role == "SUPER_ADMIN" and admin_id:
        assigned = select(Website.id).where(Website.admin_id == admin_id)
        q = q.where(PaymentOrder.website_id.in_(assigned))
    if website_id:
        q = q.where(PaymentOrder.website_id == website_id)
    if review_queue:
        q = q.where(PaymentOrder.status.in_(["PENDING_VERIFICATION", "UNDER_REVIEW"]))
    if status:
        q = q.where(PaymentOrder.status == status.upper())
    if method:
        q = q.where(PaymentOrder.method == method.upper())
    if transaction_only:
        q = q.where(or_(PaymentOrder.transaction_reference.is_not(None),
                         PaymentOrder.status.in_(["VERIFIED", "REJECTED", "UNDER_REVIEW"])))
    if search:
        term = f"%{search.strip()}%"
        q = q.where(or_(PaymentOrder.order_id.ilike(term), PaymentOrder.payment_id.ilike(term),
                        PaymentOrder.customer_name.ilike(term), PaymentOrder.customer_mobile.ilike(term),
                        PaymentOrder.transaction_reference.ilike(term)))
    try:
        if from_date:
            q = q.where(PaymentOrder.created_at >= datetime.fromisoformat(from_date).replace(hour=0, minute=0, second=0))
        if to_date:
            q = q.where(PaymentOrder.created_at < datetime.fromisoformat(to_date).replace(hour=0, minute=0, second=0) + timedelta(days=1))
        q = apply_pakistan_date_time_filter(q, PaymentOrder.created_at, created_date, created_time)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid date filter.")
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    page_size = max(1, min(page_size, 100))
    page = max(1, page)
    rows = list(db.scalars(q.offset((page - 1) * page_size).limit(page_size)).all())
    for order in rows:
        expire_order_if_needed(order, db)
    return {"items": [order_payload(o, include_token=True) for o in rows], "total": total,
            "page": page, "page_size": page_size, "pages": max(1, (total + page_size - 1) // page_size)}


@app.post("/api/orders")
def create_order(data: CreateOrderIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    amount = money(data.amount)
    method = data.method.upper()
    if method != "ONLINE":
        raise HTTPException(400, "Only online payment requests are supported. Cash on delivery is not used by CentralPay.")
    agent_id = user.id if user.role == "AGENT" else data.agent_id
    if agent_id:
        agent = db.get(User, agent_id)
        if not agent or agent.role != "AGENT" or not agent.active or agent.deleted:
            raise HTTPException(400, "Selected agent is unavailable.")
    website = db.get(Website, data.website_id) if data.website_id else None
    if data.website_id and (not website or not website.active):
        raise HTTPException(400, "Website not found or disabled.")
    if user.role == "AGENT" and (not website or website.agent_id != user.id):
        raise HTTPException(403, "Choose a website assigned to your agent account.")
    if user.role == "ADMIN" and (not website or website.admin_id != user.id):
        raise HTTPException(403, "Choose a website assigned to your admin account.")
    if website and website.agent_id:
        if agent_id and agent_id != website.agent_id:
            raise HTTPException(400, "The selected agent does not match this website's assigned agent.")
        agent_id = website.agent_id
    currency = (website.currency if website else "PKR").upper()
    pkr_rate = Decimal(str(website.pkr_rate if website else "1.000000"))
    # New orders choose a receiving account after the customer selects a payment channel.
    # Existing orders keep their historical receiving_snapshot unchanged.
    snapshot = {}
    now = utcnow()
    order = PaymentOrder(order_id=f"ORD-{now:%Y%m%d}-{secrets.token_hex(3).upper()}",
                         payment_id=f"PAY-{secrets.token_hex(5).upper()}", token=secrets.token_urlsafe(32),
                         website_id=data.website_id, agent_id=agent_id, customer_name=data.customer_name,
                         amount=amount, currency=currency, pkr_rate_snapshot=pkr_rate,
                         method=method, status="AWAITING_PAYMENT",
                         receiving_snapshot=json.dumps(snapshot), created_at=now,
                         # Timer begins only when the customer confirms their mobile.
                         # Until then the order is an unstarted checkout session.
                         expires_at=now, payment_started_at=None, updated_at=now)
    db.add(order)
    db.flush()
    add_log(db, user, "ORDER_CREATED", "ORDER", order.order_id, request, {"amount": str(amount), "method": method})
    db.commit()
    db.refresh(order)
    return order_payload(order, include_token=True)


@app.get("/api/orders/{order_pk}")
def get_order(order_pk: int, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or not can_view_order(user, order, db):
        raise HTTPException(404, "Order not found.")
    expire_order_if_needed(order, db)
    return order_payload(order, include_token=True)


@app.post("/api/orders/{order_pk}/review")
def review_order(order_pk: int, data: ReviewIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or not can_view_order(user, order, db):
        raise HTTPException(404, "Order not found.")
    if order.status in ("VERIFIED", "REJECTED", "EXPIRED", "COD_PLACED"):
        raise HTTPException(400, "This order cannot be moved to review.")
    order.status = "UNDER_REVIEW"
    order.review_reason = data.reason
    order.updated_at = utcnow()
    add_log(db, user, "PAYMENT_MOVED_TO_REVIEW", "ORDER", order.order_id, request, {"reason": data.reason})
    db.commit()
    return order_payload(order)


@app.post("/api/orders/{order_pk}/verify")
def verify_order(order_pk: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or not can_view_order(user, order, db):
        raise HTTPException(404, "Order not found.")
    if order.status == "VERIFIED":
        raise HTTPException(409, "This payment has already been verified.")
    if order.status == "EXPIRED":
        raise HTTPException(400, "Expired payments must use the late-payment verification action.")
    if order.method == "COD":
        raise HTTPException(400, "COD orders are not online payments.")
    order.status = "VERIFIED"
    order.updated_at = utcnow()
    if order.agent_id:
        existing = db.scalar(select(LedgerEntry).where(LedgerEntry.order_id == order.id))
        if not existing:
            db.add(LedgerEntry(agent_id=order.agent_id, order_id=order.id, amount=order.amount,
                               entry_type="CREDIT", reason=f"Verified payment {order.order_id}"))
    add_log(db, user, "PAYMENT_VERIFIED", "ORDER", order.order_id, request, {"amount": str(order.amount)})
    db.commit()
    return order_payload(order)


@app.post("/api/orders/{order_pk}/reject")
def reject_order(order_pk: int, data: RejectIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or not can_view_order(user, order, db):
        raise HTTPException(404, "Order not found.")
    if order.status == "VERIFIED":
        raise HTTPException(400, "A verified payment cannot be rejected here.")
    order.status = "REJECTED"
    order.rejection_reason = data.reason
    order.updated_at = utcnow()
    add_log(db, user, "PAYMENT_REJECTED", "ORDER", order.order_id, request, {"reason": data.reason})
    db.commit()
    return order_payload(order)


@app.post("/api/orders/{order_pk}/verify-late")
def verify_late_order(order_pk: int, data: ReviewIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or not can_view_order(user, order, db):
        raise HTTPException(404, "Order not found.")
    if order.status != "EXPIRED":
        raise HTTPException(400, "This action is only for expired orders.")
    if order.method == "COD":
        raise HTTPException(400, "COD orders cannot be verified as online payments.")
    order.status = "VERIFIED"
    order.review_reason = "Late payment manually verified: " + data.reason
    order.updated_at = utcnow()
    if order.agent_id:
        existing = db.scalar(select(LedgerEntry).where(LedgerEntry.order_id == order.id))
        if not existing:
            db.add(LedgerEntry(agent_id=order.agent_id, order_id=order.id, amount=order.amount,
                               entry_type="CREDIT", reason=f"Late payment verified {order.order_id}"))
    add_log(db, user, "LATE_PAYMENT_VERIFIED", "ORDER", order.order_id, request, {"reason": data.reason, "amount": str(order.amount)})
    db.commit()
    return order_payload(order)


@app.delete("/api/orders/{order_pk}")
def soft_delete_order(order_pk: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or order.deleted_at is not None:
        raise HTTPException(404, "Active order not found.")
    order.deleted_at = utcnow()
    order.deleted_by = user.id
    order.updated_at = utcnow()
    ledger_entry = db.scalar(select(LedgerEntry).where(LedgerEntry.order_id == order.id))
    if ledger_entry:
        ledger_entry.archived = True
    add_log(db, user, "ORDER_MOVED_TO_RECYCLE_BIN", "ORDER", order.order_id, request,
            {"note": "Order archived; linked ledger and audit records retained."})
    db.commit()
    return {"ok": True, "message": "Order moved to Recycle Bin. Financial ledger records were retained."}


@app.post("/api/orders/{order_pk}/restore")
def restore_order(order_pk: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    order = db.get(PaymentOrder, order_pk)
    if not order or order.deleted_at is None:
        raise HTTPException(404, "Deleted order not found.")
    order.deleted_at = None
    order.deleted_by = None
    order.updated_at = utcnow()
    ledger_entry = db.scalar(select(LedgerEntry).where(LedgerEntry.order_id == order.id))
    if ledger_entry:
        ledger_entry.archived = False
    add_log(db, user, "ORDER_RESTORED_FROM_RECYCLE_BIN", "ORDER", order.order_id, request)
    db.commit()
    return {"ok": True, "message": "Order restored."}


@app.get("/api/public/payment/{token}")
def public_payment(token: str, db: Session = Depends(db_session)):
    order = db.scalar(select(PaymentOrder).where(PaymentOrder.token == token))
    if not order:
        raise HTTPException(404, "Payment link not found.")
    expire_order_if_needed(order, db)
    snapshot = json.loads(order.receiving_snapshot or "{}")
    # Preserve compatibility with earlier payment links that contain a legacy snapshot.
    available_methods = [{"provider_type": a.provider_type,
                          "label": a.provider_name or PAYMENT_PROVIDERS.get(a.provider_type, a.provider_type),
                          "account_title": a.account_title}
                         for a in active_default_accounts(db, order.currency)]
    return {"order_id": order.order_id, "payment_id": order.payment_id, "amount": str(order.amount),
            "currency": order.currency, "status": order.status, "method": order.method,
            "payment_channel": order.payment_channel, "customer_mobile": order.customer_mobile,
            "created_at": order.created_at.isoformat() + "Z",
            "payment_started_at": order.payment_started_at.isoformat() + "Z" if order.payment_started_at else None,
            "expires_at": order.expires_at.isoformat() + "Z" if order.payment_started_at else None,
            "receiving": snapshot or None,
            "available_methods": available_methods,
            "provider_connected": False,
            "notice": "Manual receiving details only. This account selection does not initiate or automatically verify a live provider payment."}


@app.post("/api/public/payment/{token}/mobile")
def public_mobile(token: str, data: MobileIn, db: Session = Depends(db_session)):
    order = db.scalar(select(PaymentOrder).where(PaymentOrder.token == token))
    if not order:
        raise HTTPException(404, "Payment link not found.")
    expire_order_if_needed(order, db)
    if order.status == "EXPIRED" or (order.payment_started_at is not None and order.expires_at < utcnow()):
        raise HTTPException(410, "This payment session has expired. Please create a new order.")
    if order.status not in ("AWAITING_PAYMENT", "PENDING_VERIFICATION", "UNDER_REVIEW"):
        raise HTTPException(400, "This payment session is no longer active.")
    mobile = data.mobile_number.strip().replace(" ", "")
    if not (mobile.startswith("03") and len(mobile) == 11 and mobile.isdigit()):
        raise HTTPException(400, "Enter a valid Pakistani mobile number (03XXXXXXXXX).")
    if order.customer_mobile and order.customer_mobile != mobile:
        raise HTTPException(400, "The mobile number for this payment session has already been confirmed.")
    if not order.customer_mobile:
        order.customer_mobile = mobile
        order.payment_started_at = utcnow()
        order.expires_at = order.payment_started_at + timedelta(minutes=10)
    order.updated_at = utcnow()
    db.commit()
    return {"ok": True, "customer_mobile": mobile, "expires_at": order.expires_at.isoformat() + "Z"}


@app.post("/api/public/payment/{token}/select-method")
def public_select_method(token: str, data: SelectPaymentChannelIn, db: Session = Depends(db_session)):
    order = db.scalar(select(PaymentOrder).where(PaymentOrder.token == token))
    if not order:
        raise HTTPException(404, "Payment link not found.")
    expire_order_if_needed(order, db)
    if order.status == "EXPIRED" or (order.payment_started_at is not None and order.expires_at < utcnow()):
        raise HTTPException(410, "This payment session has expired. Please return to checkout and create a new order.")
    if order.status != "AWAITING_PAYMENT" or order.transaction_reference:
        raise HTTPException(400, "This payment session can no longer change its payment method.")
    if not order.customer_mobile:
        raise HTTPException(400, "Enter your mobile number before selecting a payment method.")
    provider_type = data.provider_type.strip().upper()
    if not provider_type or len(provider_type) > 40:
        raise HTTPException(400, "Unsupported payment method.")
    # Custom bank / wallet names are stored as CUSTOM_<SLUG> provider types.
    # Accept them only when an enabled default receiving account actually exists.
    account = db.scalar(select(PaymentAccount).where(
        PaymentAccount.provider_type == provider_type,
        PaymentAccount.enabled.is_(True), PaymentAccount.is_default.is_(True),
        PaymentAccount.currency == order.currency))
    if not account:
        raise HTTPException(404, "No active receiving account is configured for this payment method.")
    order.payment_channel = provider_type
    order.receiving_account_id = account.id
    order.receiving_snapshot = json.dumps(account_snapshot(account))
    order.updated_at = utcnow()
    db.commit()
    return {"ok": True, "payment_channel": provider_type, "receiving": account_snapshot(account)}


@app.post("/api/public/payment/{token}/submit")
def public_submit(token: str, data: SubmitPaymentIn, db: Session = Depends(db_session)):
    order = db.scalar(select(PaymentOrder).where(PaymentOrder.token == token))
    if not order:
        raise HTTPException(404, "Payment link not found.")
    expire_order_if_needed(order, db)
    if order.status == "EXPIRED" or (order.payment_started_at is not None and order.expires_at < utcnow()):
        raise HTTPException(410, "This payment session has expired.")
    if order.status == "VERIFIED":
        raise HTTPException(400, "Payment is already verified.")
    if order.transaction_reference:
        raise HTTPException(409, "A transaction reference has already been submitted for this order.")
    reference = data.transaction_reference.strip()
    normalized_reference = normalize_transaction_reference(reference)
    if len(normalized_reference) < 4:
        raise HTTPException(400, "Enter a valid transaction reference.")
    duplicate_claim = db.scalar(select(TransactionReferenceClaim).where(
        TransactionReferenceClaim.normalized_reference == normalized_reference))
    legacy_refs = db.scalars(select(PaymentOrder).where(
        PaymentOrder.id != order.id, PaymentOrder.transaction_reference.is_not(None))).all()
    duplicate_legacy = any(normalize_transaction_reference(x.transaction_reference or "") == normalized_reference
                           for x in legacy_refs)
    if duplicate_claim or duplicate_legacy:
        raise HTTPException(409, "Transaction ID already used. Please check the reference and submit your own transaction ID.")
    mobile = data.mobile_number.strip().replace(" ", "")
    if not (mobile.startswith("03") and len(mobile) == 11 and mobile.isdigit()):
        raise HTTPException(400, "Enter a valid Pakistani mobile number.")
    order.customer_mobile = mobile
    order.transaction_reference = reference
    order.payment_date = utcnow().date().isoformat()
    order.payment_time = utcnow().time().replace(microsecond=0).isoformat()
    order.status = "PENDING_VERIFICATION"
    order.updated_at = utcnow()
    db.add(TransactionReferenceClaim(normalized_reference=normalized_reference,
                                     original_reference=reference, order_id=order.id, source="CUSTOMER"))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Transaction ID already used. Please check the reference and submit your own transaction ID.")
    # If the phone companion already saw a matching notification, surface it as a candidate.
    # Re-evaluate recent receiving-side SMS events too: cross-wallet sender and
    # receiver receipts can carry different transaction IDs.
    candidate_events = db.scalars(select(SmsDetectedEvent).where(
        SmsDetectedEvent.provider_type == (order.payment_channel or ""),
        SmsDetectedEvent.amount == order.amount,
        SmsDetectedEvent.currency == order.currency,
        SmsDetectedEvent.received_at >= (order.payment_started_at or utcnow()) - timedelta(minutes=20)
    ).order_by(desc(SmsDetectedEvent.received_at)).limit(100)).all()
    for event in candidate_events:
        if event.match_status in ("NO_MATCH", "MULTIPLE_MATCHES", "POSSIBLE_MATCH", "REFERENCE_MATCH_REVIEW"):
            match_sms_event_candidate(db, event)
    db.commit()
    return {"ok": True, "status": order.status, "message": "Payment details submitted. Awaiting verification."}


@app.get("/api/public/payment/{token}/status")
def public_status(token: str, db: Session = Depends(db_session)):
    order = db.scalar(select(PaymentOrder).where(PaymentOrder.token == token))
    if not order:
        raise HTTPException(404, "Payment link not found.")
    expire_order_if_needed(order, db)
    return {"order_id": order.order_id, "status": order.status, "review_reason": order.review_reason,
            "rejection_reason": order.rejection_reason, "updated_at": order.updated_at.isoformat() + "Z"}


@app.get("/api/payment-accounts")
def list_payment_accounts(user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    accounts = list(db.scalars(select(PaymentAccount).order_by(PaymentAccount.provider_type, desc(PaymentAccount.is_default), PaymentAccount.account_title)).all())
    return [account_payload(a) for a in accounts]


@app.post("/api/payment-accounts")
def create_payment_account(data: PaymentAccountIn, request: Request,
                           user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    provider_type = normalize_provider_type(data.provider_type, data.provider_name)
    if len(data.currency.strip()) != 3 or not data.currency.strip().isalpha():
        raise HTTPException(400, "Enter a valid three-letter account currency.")
    qr = validate_qr_data(data.qr_data_url)
    account = PaymentAccount(provider_type=provider_type, account_title=data.provider_name.strip(),
        provider_name=data.provider_name.strip(), account_holder=data.account_holder.strip(),
        account_number=data.account_number.strip(), iban=data.iban.strip().upper(),
        branch_code=data.branch_code.strip(), mobile_number=data.mobile_number.strip(), currency=data.currency.upper().strip(),
        instructions=data.instructions.strip(), qr_data_url=qr, enabled=data.enabled,
        is_default=False, created_at=utcnow(), updated_at=utcnow())
    db.add(account)
    db.flush()
    existing_default = db.scalar(select(PaymentAccount.id).where(
        PaymentAccount.provider_type == provider_type, PaymentAccount.currency == account.currency,
        PaymentAccount.is_default.is_(True), PaymentAccount.id != account.id))
    if account.enabled and (data.is_default or not existing_default):
        set_default_account(db, account)
    add_log(db, user, "PAYMENT_ACCOUNT_CREATED", "PAYMENT_ACCOUNT", account.id, request,
            {"provider_type": provider_type, "account_title": account.account_title})
    db.commit()
    db.refresh(account)
    return account_payload(account)


@app.put("/api/payment-accounts/{account_id}")
def update_payment_account(account_id: int, data: PaymentAccountIn, request: Request,
                           user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    account = db.get(PaymentAccount, account_id)
    if not account:
        raise HTTPException(404, "Receiving account not found.")
    provider_type = normalize_provider_type(data.provider_type, data.provider_name)
    if len(data.currency.strip()) != 3 or not data.currency.strip().isalpha():
        raise HTTPException(400, "Enter a valid three-letter account currency.")
    old_provider = account.provider_type
    old_currency = account.currency
    was_default = account.is_default
    account.provider_type = provider_type
    account.account_title = data.provider_name.strip()
    account.provider_name = data.provider_name.strip()
    account.account_holder = data.account_holder.strip()
    account.account_number = data.account_number.strip()
    account.iban = data.iban.strip().upper()
    account.branch_code = data.branch_code.strip()
    account.mobile_number = data.mobile_number.strip()
    account.currency = data.currency.upper().strip()
    account.instructions = data.instructions.strip()
    account.qr_data_url = validate_qr_data(data.qr_data_url)
    account.enabled = data.enabled
    account.updated_at = utcnow()
    if (old_provider != provider_type or old_currency != account.currency) and was_default:
        account.is_default = False
        replacement = db.scalar(select(PaymentAccount).where(PaymentAccount.provider_type == old_provider,
            PaymentAccount.currency == old_currency, PaymentAccount.enabled.is_(True),
            PaymentAccount.id != account.id).order_by(PaymentAccount.id))
        if replacement:
            set_default_account(db, replacement)
    if not account.enabled:
        account.is_default = False
        replacement = db.scalar(select(PaymentAccount).where(PaymentAccount.provider_type == provider_type,
            PaymentAccount.currency == account.currency, PaymentAccount.enabled.is_(True),
            PaymentAccount.id != account.id, PaymentAccount.is_default.is_(True)).order_by(PaymentAccount.id))
        if not replacement:
            replacement = db.scalar(select(PaymentAccount).where(PaymentAccount.provider_type == provider_type,
                PaymentAccount.currency == account.currency, PaymentAccount.enabled.is_(True),
                PaymentAccount.id != account.id).order_by(PaymentAccount.id))
            if replacement:
                set_default_account(db, replacement)
    else:
        current_default = db.scalar(select(PaymentAccount.id).where(PaymentAccount.provider_type == provider_type,
            PaymentAccount.currency == account.currency, PaymentAccount.enabled.is_(True),
            PaymentAccount.is_default.is_(True), PaymentAccount.id != account.id))
        if data.is_default or not current_default:
            set_default_account(db, account)
    add_log(db, user, "PAYMENT_ACCOUNT_UPDATED", "PAYMENT_ACCOUNT", account.id, request,
            {"provider_type": provider_type, "account_title": account.account_title})
    db.commit()
    db.refresh(account)
    return account_payload(account)


@app.post("/api/payment-accounts/{account_id}/make-default")
def make_default_payment_account(account_id: int, request: Request,
                                user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    account = db.get(PaymentAccount, account_id)
    if not account:
        raise HTTPException(404, "Receiving account not found.")
    if not account.enabled:
        raise HTTPException(400, "Enable this account before making it the default.")
    set_default_account(db, account)
    add_log(db, user, "PAYMENT_ACCOUNT_DEFAULT_CHANGED", "PAYMENT_ACCOUNT", account.id, request,
            {"provider_type": account.provider_type})
    db.commit()
    return account_payload(account)


@app.patch("/api/payment-accounts/{account_id}/status")
def set_payment_account_status(account_id: int, request: Request, enabled: bool,
                               user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    account = db.get(PaymentAccount, account_id)
    if not account:
        raise HTTPException(404, "Receiving account not found.")
    account.enabled = enabled
    account.updated_at = utcnow()
    if not enabled and account.is_default:
        account.is_default = False
        replacement = db.scalar(select(PaymentAccount).where(PaymentAccount.provider_type == account.provider_type,
            PaymentAccount.currency == account.currency, PaymentAccount.enabled.is_(True),
            PaymentAccount.id != account.id).order_by(PaymentAccount.id))
        if replacement:
            set_default_account(db, replacement)
    elif enabled and not db.scalar(select(PaymentAccount.id).where(PaymentAccount.provider_type == account.provider_type,
            PaymentAccount.currency == account.currency, PaymentAccount.enabled.is_(True), PaymentAccount.is_default.is_(True))):
        set_default_account(db, account)
    add_log(db, user, "PAYMENT_ACCOUNT_ENABLED" if enabled else "PAYMENT_ACCOUNT_DISABLED",
            "PAYMENT_ACCOUNT", account.id, request)
    db.commit()
    return account_payload(account)


@app.get("/api/settings")
def api_get_settings(user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    return setting_payload(get_settings(db))


@app.put("/api/settings")
def api_update_settings(data: SettingsIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    s = get_settings(db)
    s.method_name = data.method_name[:80]
    s.provider_name = data.provider_name[:100]
    s.account_holder = data.account_holder[:120]
    s.account_number = data.account_number[:120]
    s.iban = data.iban[:120]
    s.mobile_number = data.mobile_number[:40]
    s.instructions = data.instructions[:2000]
    s.qr_data_url = data.qr_data_url
    s.updated_at = utcnow()
    add_log(db, user, "PAYMENT_SETTINGS_UPDATED", "SETTINGS", "1", request)
    db.commit()
    return setting_payload(s)


@app.get("/api/users")
def list_users(user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    q = select(User).where(User.deleted.is_(False)).order_by(User.role, User.login_id)
    rows = list(db.scalars(q).all())
    if user.role == "ADMIN":
        assigned_agent_ids = set(db.scalars(select(Website.agent_id).where(Website.admin_id == user.id, Website.agent_id.is_not(None))).all())
        rows = [u for u in rows if u.role == "AGENT" and u.id in assigned_agent_ids]
    return [{"id": u.id, "login_id": u.login_id, "display_name": u.display_name, "role": u.role,
             "active": u.active, "deleted": u.deleted, "totp_enabled": u.totp_enabled, "created_at": u.created_at.isoformat() + "Z"} for u in rows]


@app.post("/api/users")
def create_user(data: CreateUserIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    login_id = data.login_id.strip()
    if not login_id.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(400, "Login ID may contain letters, numbers, underscores and hyphens only.")
    if db.scalar(select(User).where(User.login_id == login_id)):
        raise HTTPException(409, "Login ID already exists.")
    role = data.role.upper()
    if role not in ("ADMIN", "AGENT"):
        raise HTTPException(400, "Only Admin and Agent accounts can be created here.")
    new_user = User(login_id=login_id, display_name=data.display_name.strip(), role=role,
                    password_hash=password_hasher.hash(data.password), active=True, must_change_password=True)
    db.add(new_user)
    db.flush()
    add_log(db, user, "USER_CREATED", "USER", new_user.id, request, {"role": role, "login_id": login_id})
    db.commit()
    return user_payload(new_user)


@app.patch("/api/users/{user_id}/status")
def update_user_status(user_id: int, request: Request, enabled: bool, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    target = db.get(User, user_id)
    if not target or target.id == user.id or target.role == "SUPER_ADMIN" or target.deleted:
        raise HTTPException(404, "User not found or cannot be modified.")
    target.active = enabled
    if not enabled:
        for sess in db.scalars(select(UserSession).where(UserSession.user_id == target.id, UserSession.revoked == False)):
            sess.revoked = True
    add_log(db, user, "USER_ENABLED" if enabled else "USER_DISABLED", "USER", target.id, request)
    db.commit()
    return user_payload(target)


@app.delete("/api/users/{user_id}")
def delete_user(user_id: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    target = db.get(User, user_id)
    if not target or target.id == user.id or target.role == "SUPER_ADMIN" or target.deleted:
        raise HTTPException(404, "User not found or cannot be deleted.")
    target.active = False
    target.deleted = True
    for sess in db.scalars(select(UserSession).where(UserSession.user_id == target.id, UserSession.revoked.is_(False))):
        sess.revoked = True
    add_log(db, user, "USER_SOFT_DELETED", "USER", target.id, request, {"login_id": target.login_id})
    db.commit()
    return {"ok": True, "message": "Account removed from active user lists. Historical payment and audit records were retained."}


@app.post("/api/users/{user_id}/reset-password")
def reset_user_password(user_id: int, data: ResetPasswordIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    target = db.get(User, user_id)
    if not target or target.id == user.id or target.role == "SUPER_ADMIN" or target.deleted:
        raise HTTPException(404, "User not found or cannot be modified.")
    target.password_hash = password_hasher.hash(data.new_password)
    target.must_change_password = True
    for sess in db.scalars(select(UserSession).where(UserSession.user_id == target.id, UserSession.revoked == False)):
        sess.revoked = True
    add_log(db, user, "USER_PASSWORD_RESET", "USER", target.id, request)
    db.commit()
    return {"ok": True, "message": "Temporary password set. Share it securely with the user."}


@app.post("/api/users/{user_id}/reset-authenticator")
def reset_user_auth(user_id: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    target = db.get(User, user_id)
    if not target or target.id == user.id or target.role == "SUPER_ADMIN" or target.deleted:
        raise HTTPException(404, "User not found or cannot be modified.")
    target.totp_secret_enc = None
    target.totp_enabled = False
    for sess in db.scalars(select(UserSession).where(UserSession.user_id == target.id, UserSession.revoked == False)):
        sess.revoked = True
    add_log(db, user, "USER_AUTHENTICATOR_RESET", "USER", target.id, request)
    db.commit()
    return {"ok": True, "message": "Authenticator reset. User must bind a new authenticator on next login."}


@app.get("/api/websites")
def list_websites(user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    q = select(Website).order_by(desc(Website.created_at))
    if user.role == "ADMIN":
        q = q.where(Website.admin_id == user.id, Website.active.is_(True))
    elif user.role == "AGENT":
        q = q.where(Website.active.is_(True), Website.agent_id == user.id)
    rows = list(db.scalars(q).all())
    result = []
    for w in rows:
        preview = ""
        if w.api_key_enc:
            try:
                preview = "••••••" + decrypt_text(w.api_key_enc)[-4:]
            except (InvalidToken, ValueError):
                preview = "Stored key"
        result.append({"id": w.id, "name": w.name, "domain": w.domain, "agent_id": w.agent_id,
                       "admin_id": w.admin_id, "currency": w.currency, "pkr_rate": str(w.pkr_rate),
                       "api_assigned": bool(w.active and w.api_key_hash),
                       "api_key_preview": preview if user.role == "SUPER_ADMIN" else ("Assigned" if w.active else "Disabled"),
                       "active": w.active, "created_at": w.created_at.isoformat() + "Z"})
    return result


@app.post("/api/websites")
def create_website(data: WebsiteIn, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    if data.agent_id:
        a = db.get(User, data.agent_id)
        if not a or a.role != "AGENT" or a.deleted:
            raise HTTPException(400, "Invalid agent.")
    if data.admin_id:
        a = db.get(User, data.admin_id)
        if not a or a.role != "ADMIN" or not a.active or a.deleted:
            raise HTTPException(400, "Select an active admin account.")
    currency = data.currency.upper().strip()
    if not currency.isalpha() or len(currency) != 3:
        raise HTTPException(400, "Enter a valid three-letter currency code.")
    rate = Decimal(str(data.pkr_rate))
    if rate <= 0 or rate > Decimal("1000000000"):
        raise HTTPException(400, "Enter a valid PKR conversion rate for one unit of this currency.")
    raw_key = "cp_live_" + secrets.token_urlsafe(32)
    website = Website(name=data.name.strip(), domain=data.domain.strip(), agent_id=data.agent_id,
                      admin_id=data.admin_id, currency=currency, pkr_rate=rate,
                      api_key_hash=hash_token(raw_key), api_key_enc=encrypt_text(raw_key), active=True)
    db.add(website)
    db.flush()
    add_log(db, user, "WEBSITE_CREATED", "WEBSITE", website.id, request,
            {"admin_id": website.admin_id, "currency": currency, "pkr_rate": str(rate)})
    db.commit()
    return {"id": website.id, "name": website.name, "domain": website.domain, "admin_id": website.admin_id,
            "currency": website.currency, "api_key": raw_key,
            "warning": "Copy this API key now. It will not be shown again. Website credential management is ready; external order API integration still needs to be connected."}


@app.put("/api/websites/{website_id}")
def update_website(website_id: int, data: WebsiteIn, request: Request,
                  user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    website = db.get(Website, website_id)
    if not website:
        raise HTTPException(404, "Website not found.")
    if data.admin_id:
        admin = db.get(User, data.admin_id)
        if not admin or admin.role != "ADMIN" or not admin.active or admin.deleted:
            raise HTTPException(400, "Select an active admin account.")
    if data.agent_id:
        agent = db.get(User, data.agent_id)
        if not agent or agent.role != "AGENT" or not agent.active or agent.deleted:
            raise HTTPException(400, "Select an active agent account.")
    currency = data.currency.upper().strip()
    rate = Decimal(str(data.pkr_rate))
    if len(currency) != 3 or not currency.isalpha() or rate <= 0 or rate > Decimal("1000000000"):
        raise HTTPException(400, "Check website currency and PKR conversion rate.")
    website.name = data.name.strip(); website.domain = data.domain.strip()
    website.admin_id = data.admin_id; website.agent_id = data.agent_id
    website.currency = currency; website.pkr_rate = rate
    add_log(db, user, "WEBSITE_ASSIGNMENT_UPDATED", "WEBSITE", website.id, request,
            {"admin_id": website.admin_id, "agent_id": website.agent_id, "currency": currency, "pkr_rate": str(rate)})
    db.commit()
    return {"ok": True, "message": "Website assignment and currency settings updated."}


@app.patch("/api/websites/{website_id}/status")
def update_website_status(website_id: int, enabled: bool, request: Request,
                          user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    website = db.get(Website, website_id)
    if not website:
        raise HTTPException(404, "Website not found.")
    website.active = enabled
    add_log(db, user, "WEBSITE_ENABLED" if enabled else "WEBSITE_API_REVOKED", "WEBSITE", website.id, request)
    db.commit()
    return {"ok": True, "active": website.active}


@app.delete("/api/websites/{website_id}")
def delete_website(website_id: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    website = db.get(Website, website_id)
    if not website:
        raise HTTPException(404, "Website not found.")
    website.active = False
    website.api_key_hash = hash_token(secrets.token_urlsafe(64))
    website.api_key_enc = None
    add_log(db, user, "WEBSITE_DELETED_AND_API_REVOKED", "WEBSITE", website.id, request)
    db.commit()
    return {"ok": True, "message": "Website disabled and its API credential revoked. Historical orders are retained."}


@app.post("/api/websites/{website_id}/rotate-key")
def rotate_website_key(website_id: int, request: Request, user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    website = db.get(Website, website_id)
    if not website or not website.active:
        raise HTTPException(404, "Active website not found.")
    raw_key = "cp_live_" + secrets.token_urlsafe(32)
    website.api_key_hash = hash_token(raw_key)
    website.api_key_enc = encrypt_text(raw_key)
    add_log(db, user, "WEBSITE_API_KEY_ROTATED", "WEBSITE", website.id, request)
    db.commit()
    return {"ok": True, "api_key": raw_key, "message": "New API key generated. The previous key is revoked immediately. Copy this key now."}


@app.get("/api/ledger")
def get_ledger(admin_id: Optional[int] = None, archived: bool = False, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    if archived and user.role != "SUPER_ADMIN":
        raise HTTPException(403, "Only the Super Admin can view archived ledger entries.")
    q = select(LedgerEntry).where(LedgerEntry.archived.is_(archived)).order_by(desc(LedgerEntry.created_at))
    if user.role == "AGENT":
        q = q.where(LedgerEntry.agent_id == user.id)
    elif user.role == "ADMIN":
        assigned_sites = select(Website.id).where(Website.admin_id == user.id)
        assigned_orders = select(PaymentOrder.id).where(PaymentOrder.website_id.in_(assigned_sites))
        q = q.where(LedgerEntry.order_id.in_(assigned_orders))
    elif user.role == "SUPER_ADMIN" and admin_id:
        assigned_sites = select(Website.id).where(Website.admin_id == admin_id)
        assigned_orders = select(PaymentOrder.id).where(PaymentOrder.website_id.in_(assigned_sites))
        q = q.where(LedgerEntry.order_id.in_(assigned_orders))
    rows = list(db.scalars(q).all())
    result = []
    for entry in rows:
        order = db.get(PaymentOrder, entry.order_id)
        agent = db.get(User, entry.agent_id)
        result.append({"id": entry.id, "order_pk": order.id if order else None, "archived": entry.archived,
                       "agent_id": entry.agent_id, "agent_name": agent.display_name if agent else "",
                       "order_id": order.order_id if order else "", "amount": str(entry.amount),
                       "currency": order.currency if order else "PKR",
                       "amount_pkr": str((entry.amount * Decimal(str(order.pkr_rate_snapshot or 1))).quantize(Decimal("0.01"))) if order else str(entry.amount),
                       "type": entry.entry_type, "reason": entry.reason, "created_at": entry.created_at.isoformat() + "Z"})
    return result


@app.get("/api/activity")
def get_activity(scope: str = "24h", page: int = 1, page_size: int = 10,
                 from_date: Optional[str] = None, to_date: Optional[str] = None,
                 created_date: Optional[str] = None, created_time: Optional[str] = None, archived: bool = False,
                 user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    q = select(ActivityLog).where(ActivityLog.archived.is_(archived)).order_by(desc(ActivityLog.created_at))
    if user.role == "ADMIN":
        agent_ids = select(Website.agent_id).where(Website.admin_id == user.id, Website.agent_id.is_not(None))
        q = q.where(or_(ActivityLog.user_id == user.id, ActivityLog.user_id.in_(agent_ids)))
    if scope != "all" and not from_date and not to_date and not created_date:
        q = q.where(ActivityLog.created_at >= utcnow() - timedelta(hours=24))
    try:
        if from_date:
            q = q.where(ActivityLog.created_at >= datetime.fromisoformat(from_date).replace(hour=0, minute=0, second=0))
        if to_date:
            q = q.where(ActivityLog.created_at < datetime.fromisoformat(to_date).replace(hour=0, minute=0, second=0) + timedelta(days=1))
        q = apply_pakistan_date_time_filter(q, ActivityLog.created_at, created_date, created_time)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid date filter.")
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    page_size = max(1, min(page_size, 100)); page = max(1, page)
    rows = list(db.scalars(q.offset((page-1)*page_size).limit(page_size)).all())
    return {"items": [{"id": a.id, "actor": a.actor_login, "action": a.action, "entity_type": a.entity_type,
             "entity_id": a.entity_id, "ip_address": a.ip_address, "details": a.details,
             "created_at": a.created_at.isoformat() + "Z"} for a in rows],
            "total": total, "page": page, "page_size": page_size, "pages": max(1, (total+page_size-1)//page_size), "scope": scope}


class ArchiveActivityIn(BaseModel):
    created_date: Optional[str] = None
    created_time: Optional[str] = None
    older: bool = True


@app.post("/api/activity/archive")
def archive_activity(data: ArchiveActivityIn, request: Request,
                     user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    q = select(ActivityLog).where(ActivityLog.archived.is_(False))
    if user.role == "ADMIN":
        agent_ids = select(Website.agent_id).where(Website.admin_id == user.id, Website.agent_id.is_not(None))
        q = q.where(or_(ActivityLog.user_id == user.id, ActivityLog.user_id.in_(agent_ids)))
    if not data.older and not data.created_date:
        q = q.where(ActivityLog.created_at >= utcnow() - timedelta(hours=24))
    q = apply_pakistan_date_time_filter(q, ActivityLog.created_at, data.created_date, data.created_time)
    rows = list(db.scalars(q).all())
    for row in rows:
        row.archived = True
    # Keep an audit record of the archive action, but store it in the archive too
    # so the active log view can genuinely return to zero.
    db.add(ActivityLog(user_id=user.id, actor_login=user.login_id,
                       action="ACTIVITY_LOGS_ARCHIVED", entity_type="ACTIVITY_LOG", entity_id="bulk",
                       ip_address=(request.client.host if request and request.client else ""),
                       details=json.dumps({"archived_count": len(rows)}), archived=True))
    db.commit()
    return {"ok": True, "archived_count": len(rows), "message": "Activity logs moved to archive. They were not permanently deleted."}



def _csv_safe(value) -> str:
    raw = "" if value is None else str(value)
    if raw.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + raw
    return raw


def _csv_response(filename: str, headers: list[str], rows: list[list]):
    buff = io.StringIO(newline="")
    writer = csv.writer(buff)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([_csv_safe(v) for v in row])
    return Response(content="\ufeff" + buff.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/export/orders.csv")
def export_orders(created_date: Optional[str] = None, created_time: Optional[str] = None,
                  search: Optional[str] = None, status: Optional[str] = None,
                  method: Optional[str] = None, transaction_only: bool = False, review_queue: bool = False,
                  deleted: bool = False, admin_id: Optional[int] = None,
                  user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    if deleted and user.role != "SUPER_ADMIN":
        raise HTTPException(403, "Only the Super Admin can export deleted orders.")
    q = select(PaymentOrder).where(PaymentOrder.deleted_at.is_not(None) if deleted else PaymentOrder.deleted_at.is_(None)).order_by(desc(PaymentOrder.created_at))
    if user.role == "AGENT":
        q = q.where(PaymentOrder.agent_id == user.id)
    elif user.role == "ADMIN":
        assigned = select(Website.id).where(Website.admin_id == user.id)
        q = q.where(PaymentOrder.website_id.in_(assigned))
    elif user.role == "SUPER_ADMIN" and admin_id:
        assigned = select(Website.id).where(Website.admin_id == admin_id)
        q = q.where(PaymentOrder.website_id.in_(assigned))
    if review_queue:
        q = q.where(PaymentOrder.status.in_(["PENDING_VERIFICATION", "UNDER_REVIEW"]))
    if status:
        q = q.where(PaymentOrder.status == status.upper())
    if method:
        q = q.where(PaymentOrder.method == method.upper())
    if transaction_only:
        q = q.where(or_(PaymentOrder.transaction_reference.is_not(None), PaymentOrder.status.in_(["VERIFIED", "REJECTED", "UNDER_REVIEW"])))
    if search:
        term = f"%{search.strip()}%"
        q = q.where(or_(PaymentOrder.order_id.ilike(term), PaymentOrder.payment_id.ilike(term),
                        PaymentOrder.customer_name.ilike(term), PaymentOrder.customer_mobile.ilike(term),
                        PaymentOrder.transaction_reference.ilike(term)))
    try:
        q = apply_pakistan_date_time_filter(q, PaymentOrder.created_at, created_date, created_time)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid date or time filter.")
    orders = list(db.scalars(q).all())
    rows = [[o.order_id, o.payment_id, o.customer_name, o.customer_mobile, str(o.amount), o.currency,
             o.method, o.status, o.transaction_reference or "", o.created_at.isoformat(sep=" "), o.updated_at.isoformat(sep=" "), o.deleted_at.isoformat(sep=" ") if o.deleted_at else ""] for o in orders]
    return _csv_response("centralpay_orders.csv", ["Order ID", "Payment ID", "Customer", "Mobile", "Amount", "Currency", "Method", "Status", "Transaction Reference", "Created At", "Updated At", "Deleted At"], rows)


@app.get("/api/export/ledger.csv")
def export_ledger(admin_id: Optional[int] = None, created_date: Optional[str] = None,
                 created_time: Optional[str] = None, search: Optional[str] = None, archived: bool = False,
                 user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN", "AGENT")), db: Session = Depends(db_session)):
    if archived and user.role != "SUPER_ADMIN":
        raise HTTPException(403, "Only the Super Admin can export archived ledger entries.")
    q = select(LedgerEntry).where(LedgerEntry.archived.is_(archived)).order_by(desc(LedgerEntry.created_at))
    if user.role == "AGENT":
        q = q.where(LedgerEntry.agent_id == user.id)
    elif user.role == "ADMIN":
        assigned_sites = select(Website.id).where(Website.admin_id == user.id)
        assigned_orders = select(PaymentOrder.id).where(PaymentOrder.website_id.in_(assigned_sites))
        q = q.where(LedgerEntry.order_id.in_(assigned_orders))
    elif user.role == "SUPER_ADMIN" and admin_id:
        assigned_sites = select(Website.id).where(Website.admin_id == admin_id)
        assigned_orders = select(PaymentOrder.id).where(PaymentOrder.website_id.in_(assigned_sites))
        q = q.where(LedgerEntry.order_id.in_(assigned_orders))
    try:
        q = apply_pakistan_date_time_filter(q, LedgerEntry.created_at, created_date, created_time)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid date or time filter.")
    entries = list(db.scalars(q).all())
    rows = []
    term = f"%{search.strip()}%" if search and search.strip() else None
    for entry in entries:
        order = db.get(PaymentOrder, entry.order_id)
        agent = db.get(User, entry.agent_id)
        if term and not any(term.strip("% ").lower() in str(value or "").lower() for value in [agent.display_name if agent else "", order.order_id if order else "", entry.reason]):
            continue
        rows.append([entry.id, agent.display_name if agent else "", order.order_id if order else "", str(entry.amount), order.currency if order else "PKR", entry.entry_type, entry.reason, entry.created_at.isoformat(sep=" ")])
    return _csv_response("centralpay_agent_ledger.csv", ["Entry ID", "Agent", "Order ID", "Amount", "Currency", "Type", "Reason", "Created At", "Archived"], [row + ["Yes" if archived else "No"] for row in rows])


@app.get("/api/export/activity.csv")
def export_activity(archived: bool = False, created_date: Optional[str] = None, created_time: Optional[str] = None,
                    older: bool = True, user: User = Depends(require_roles("SUPER_ADMIN", "ADMIN")), db: Session = Depends(db_session)):
    q = select(ActivityLog).where(ActivityLog.archived.is_(archived)).order_by(desc(ActivityLog.created_at))
    if user.role == "ADMIN":
        agent_ids = select(Website.agent_id).where(Website.admin_id == user.id, Website.agent_id.is_not(None))
        q = q.where(or_(ActivityLog.user_id == user.id, ActivityLog.user_id.in_(agent_ids)))
    if not older and not created_date:
        q = q.where(ActivityLog.created_at >= utcnow() - timedelta(hours=24))
    try:
        q = apply_pakistan_date_time_filter(q, ActivityLog.created_at, created_date, created_time)
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid date or time filter.")
    rows = list(db.scalars(q).all())
    data = [[x.actor_login, x.action, x.entity_type, x.entity_id, x.ip_address, x.details, x.created_at.isoformat(sep=" ")] for x in rows]
    return _csv_response("centralpay_activity_logs.csv", ["Actor", "Action", "Entity Type", "Entity ID", "IP Address", "Details", "Created At"], data)


def device_from_token(db: Session, raw_token: str) -> AndroidDevice:
    if not raw_token:
        raise HTTPException(401, "Device authentication required.")
    device = db.scalar(select(AndroidDevice).where(AndroidDevice.token_hash == hash_token(raw_token)))
    if not device or not device.active:
        raise HTTPException(401, "Device is not registered or has been revoked.")
    return device


@app.get("/api/devices")
def list_devices(user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    rows = list(db.scalars(select(AndroidDevice).order_by(desc(AndroidDevice.created_at))).all())
    now = utcnow()
    return {"devices": [{"id": d.id, "device_code": d.device_code, "device_name": d.device_name,
                          "active": d.active, "last_seen_at": d.last_seen_at.isoformat() + "Z" if d.last_seen_at else None,
                          "last_ip": d.last_ip, "online": bool(d.active and d.last_seen_at and (now-d.last_seen_at).total_seconds() < 180)} for d in rows],
            "status": "CONNECTED" if rows else "NOT_CONNECTED",
            "message": "Device notifications are treated as untrusted transaction evidence, not proof of funds received."}


@app.delete("/api/devices/{device_id}")
def revoke_device(device_id: int, request: Request,
                  user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    device = db.get(AndroidDevice, device_id)
    if not device:
        raise HTTPException(404, "Device not found.")
    device.active = False
    add_log(db, user, "ANDROID_DEVICE_REVOKED", "DEVICE", device.device_code, request)
    db.commit()
    return {"ok": True}


@app.post("/api/devices/pairing-code")
def create_device_pairing_code(data: PairingCodeIn, request: Request,
                               user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    # Allow several separate one-time codes so multiple owner-controlled phones can be paired.
    # Each code is independently single-use and expires after 10 minutes.
    code = secrets.token_urlsafe(9).replace("-", "A").replace("_", "B")[:12].upper()
    db.add(DevicePairingCode(code_hash=hash_token(code), created_by=user.id,
                             expires_at=utcnow()+timedelta(minutes=10)))
    add_log(db, user, "DEVICE_PAIRING_CODE_CREATED", "DEVICE", data.device_name, request)
    db.commit()
    return {"pairing_code": code, "device_name": data.device_name, "expires_in_seconds": 600}


@app.post("/api/device/pair")
def pair_device(data: DevicePairIn, request: Request, db: Session = Depends(db_session)):
    code_hash = hash_token(data.pairing_code.strip().upper())
    code = db.scalar(select(DevicePairingCode).where(DevicePairingCode.code_hash == code_hash))
    if not code or code.used_at or code.expires_at < utcnow():
        raise HTTPException(400, "Pairing code is invalid, expired or already used.")
    raw_token = secrets.token_urlsafe(40)
    device_code = "CPD-" + secrets.token_hex(5).upper()
    device = AndroidDevice(device_code=device_code, device_name=data.device_name.strip(),
                           token_hash=hash_token(raw_token), active=True,
                           last_seen_at=utcnow(), last_ip=request.client.host if request.client else "")
    code.used_at = utcnow()
    db.add(device)
    try:
        db.flush()
        add_log(db, None, "ANDROID_DEVICE_PAIRED", "DEVICE", device_code, request,
                {"device_name": data.device_name.strip()})
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Could not register this device. Generate a new pairing code.")
    senders = list(db.scalars(select(AllowedSmsSender).where(AllowedSmsSender.enabled.is_(True))).all())
    return {"device_id": device_code, "device_token": raw_token,
            "allowed_senders": [{"sender_id": x.sender_id, "provider_type": x.provider_type} for x in senders]}


@app.get("/api/device/config")
def device_config(request: Request, x_centralpay_device_token: str = Header(default=""), db: Session = Depends(db_session)):
    device = device_from_token(db, x_centralpay_device_token)
    device.last_seen_at = utcnow(); device.last_ip = request.client.host if request.client else ""
    db.commit()
    senders = list(db.scalars(select(AllowedSmsSender).where(AllowedSmsSender.enabled.is_(True))).all())
    return {"device_id": device.device_code,
            "allowed_senders": [{"sender_id": x.sender_id, "provider_type": x.provider_type} for x in senders],
            "server_time": utcnow().isoformat() + "Z"}


@app.post("/api/device/heartbeat")
def device_heartbeat(request: Request, x_centralpay_device_token: str = Header(default=""), db: Session = Depends(db_session)):
    device = device_from_token(db, x_centralpay_device_token)
    device.last_seen_at = utcnow(); device.last_ip = request.client.host if request.client else ""
    db.commit()
    return {"ok": True, "server_time": utcnow().isoformat() + "Z"}


@app.post("/api/device/events")
def receive_device_event(data: DeviceEventIn, request: Request,
                         x_centralpay_device_token: str = Header(default=""), db: Session = Depends(db_session)):
    device = device_from_token(db, x_centralpay_device_token)
    sender = data.sender_id.strip()
    allowed = db.scalar(select(AllowedSmsSender).where(
        func.lower(AllowedSmsSender.sender_id) == sender.lower(), AllowedSmsSender.enabled.is_(True)))
    if not allowed:
        raise HTTPException(403, "This SMS sender is not on the Super Admin allowlist.")
    reference = data.transaction_reference.strip()
    normalized = normalize_transaction_reference(reference)
    if len(normalized) < 4:
        raise HTTPException(400, "Transaction reference could not be parsed safely.")
    amount = money(data.amount)
    currency = data.currency.upper()
    if currency != "PKR":
        # Multi-currency event parsing remains possible, but no automatic FX inference is attempted.
        if len(currency) != 3:
            raise HTTPException(400, "Invalid currency.")
    event_time = None
    if data.message_timestamp:
        try:
            event_time = datetime.fromisoformat(data.message_timestamp.replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None)
        except Exception:
            event_time = None
    existing = db.scalar(select(SmsDetectedEvent).where(SmsDetectedEvent.message_fingerprint == data.message_fingerprint))
    if existing:
        device.last_seen_at = utcnow(); device.last_ip = request.client.host if request.client else ""
        db.commit()
        return {"ok": True, "duplicate_event": True, "event_id": existing.id, "match_status": existing.match_status}
    event = SmsDetectedEvent(device_id=device.id, sender_id=sender, provider_type=allowed.provider_type,
            transaction_reference=reference, normalized_reference=normalized, amount=amount,
            currency=currency, message_timestamp=event_time, message_fingerprint=data.message_fingerprint,
            source_package=data.source_package, counterparty_mobile=normalize_pk_mobile(data.counterparty_mobile) or None,
            match_status="NO_MATCH")
    db.add(event)
    device.last_seen_at = utcnow(); device.last_ip = request.client.host if request.client else ""
    try:
        db.flush()
        match_sms_event_candidate(db, event)
        add_log(db, None, "SMS_TRANSACTION_EVENT_RECEIVED", "SMS_EVENT", event.id, request,
                {"device": device.device_code, "sender": sender, "reference": reference,
                 "amount": str(amount), "match_status": event.match_status})
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Duplicate event or transaction notification.")
    return {"ok": True, "event_id": event.id, "match_status": event.match_status,
            "message": "Notification received as unverified evidence. It cannot verify or credit an order by itself."}


@app.post("/api/device/scan-records/batch")
def receive_device_scan_batch(data: SmsScanBatchIn, request: Request,
                              x_centralpay_device_token: str = Header(default=""),
                              db: Session = Depends(db_session)):
    """Store scan outcomes from approved sender IDs; never accept raw SMS content."""
    device = device_from_token(db, x_centralpay_device_token)
    allowed_rows = list(db.scalars(select(AllowedSmsSender).where(AllowedSmsSender.enabled.is_(True))).all())
    allowed_map = {x.sender_id.lower(): x for x in allowed_rows}
    accepted = parsed = duplicates = ignored = 0
    for item in data.records:
        sender = item.sender_id.strip()
        allowed = allowed_map.get(sender.lower())
        if not allowed:
            ignored += 1
            continue
        status = item.parse_status.strip().upper()
        if status not in {"PARSED", "NO_REFERENCE", "NO_AMOUNT", "IGNORED_NOT_CREDIT", "NEEDS_DIRECTION_CHECK"}:
            status = "PARSE_ERROR"
        fingerprint = item.message_fingerprint.strip().lower()
        if not all(ch in "0123456789abcdef" for ch in fingerprint):
            ignored += 1
            continue
        existing = db.scalar(select(SmsScanRecord).where(SmsScanRecord.message_fingerprint == fingerprint))
        if existing:
            duplicates += 1
            continue
        event = None
        reference = (item.transaction_reference or "").strip()
        amount = None
        if status in {"PARSED", "NEEDS_DIRECTION_CHECK"}:
            if not reference or len(normalize_transaction_reference(reference)) < 4 or item.amount is None:
                status = "PARSE_ERROR"
            else:
                try:
                    amount = money(item.amount)
                except HTTPException:
                    status = "PARSE_ERROR"
                    amount = None
        event_time = None
        if item.message_timestamp:
            try:
                event_time = datetime.fromisoformat(item.message_timestamp.replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None)
            except Exception:
                event_time = None
        if status == "PARSED" and amount is not None:
            event_fingerprint = hashlib.sha256((fingerprint + "|CENTRALPAY_TRANSACTION_EVENT").encode()).hexdigest()
            normalized = normalize_transaction_reference(reference)
            event = db.scalar(select(SmsDetectedEvent).where(SmsDetectedEvent.message_fingerprint == event_fingerprint))
            if not event:
                # A previous live notification / inbox pass may already have recorded this event.
                event = db.scalar(select(SmsDetectedEvent).where(
                    SmsDetectedEvent.normalized_reference == normalized,
                    SmsDetectedEvent.amount == amount,
                    SmsDetectedEvent.provider_type == allowed.provider_type))
            if not event:
                event = SmsDetectedEvent(device_id=device.id, sender_id=sender, provider_type=allowed.provider_type,
                    transaction_reference=reference, normalized_reference=normalized, amount=amount,
                    currency=item.currency.upper(), message_timestamp=event_time,
                    message_fingerprint=event_fingerprint, source_package=item.source_package,
                    counterparty_mobile=normalize_pk_mobile(item.counterparty_mobile) or None,
                    match_status="NO_MATCH")
                db.add(event)
                db.flush()
            else:
                if not event.counterparty_mobile and item.counterparty_mobile:
                    event.counterparty_mobile = normalize_pk_mobile(item.counterparty_mobile) or None
            match_sms_event_candidate(db, event)
            parsed += 1
        scan = SmsScanRecord(device_id=device.id, sender_id=sender, provider_type=allowed.provider_type,
            message_timestamp=event_time, message_fingerprint=fingerprint, parse_status=status,
            transaction_reference=reference or None,
            counterparty_mobile=normalize_pk_mobile(item.counterparty_mobile) or None,
            amount=amount, currency=item.currency.upper(),
            source_type=item.source_type.upper(), source_package=item.source_package,
            detected_event_id=event.id if event else None)
        db.add(scan)
        accepted += 1
    device.last_seen_at = utcnow()
    device.last_ip = request.client.host if request.client else ""
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "One or more SMS records were already synchronized. Please sync again.")
    return {"ok": True, "accepted": accepted, "parsed": parsed, "duplicates": duplicates,
            "ignored": ignored, "message": "Only sender, timestamp, scan result and parsed transaction fields were synchronized. SMS text is not stored."}


@app.get("/api/sms-scan-records")
def list_sms_scan_records(page: int = 1, page_size: int = 50, provider_type: Optional[str] = None,
                          sender_id: Optional[str] = None, search: Optional[str] = None,
                          parse_status: Optional[str] = None, match_status: Optional[str] = None,
                          user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    page = max(1, page); page_size = max(1, min(page_size, 100))
    q = select(SmsScanRecord).order_by(desc(SmsScanRecord.message_timestamp), desc(SmsScanRecord.id))
    if provider_type:
        q = q.where(SmsScanRecord.provider_type == provider_type.upper())
    if sender_id:
        q = q.where(SmsScanRecord.sender_id == sender_id)
    if parse_status:
        q = q.where(SmsScanRecord.parse_status == parse_status.upper())
    if match_status:
        matching_ids = select(SmsDetectedEvent.id).where(SmsDetectedEvent.match_status == match_status.upper())
        q = q.where(SmsScanRecord.detected_event_id.in_(matching_ids))
    if search:
        term = f"%{search.strip()}%"
        q = q.where(or_(SmsScanRecord.sender_id.ilike(term), SmsScanRecord.transaction_reference.ilike(term),
                        SmsScanRecord.counterparty_mobile.ilike(term)))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = list(db.scalars(q.offset((page - 1) * page_size).limit(page_size)).all())
    items = []
    for row in rows:
        device = db.get(AndroidDevice, row.device_id)
        event = db.get(SmsDetectedEvent, row.detected_event_id) if row.detected_event_id else None
        order = db.get(PaymentOrder, event.matched_order_id) if event and event.matched_order_id else None
        items.append({"id": row.id, "device": device.device_name if device else "Unknown",
            "sender_id": row.sender_id, "provider_type": row.provider_type,
            "message_timestamp": row.message_timestamp.isoformat() + "Z" if row.message_timestamp else None,
            "received_at": row.received_at.isoformat() + "Z", "parse_status": row.parse_status,
            "transaction_reference": row.transaction_reference, "counterparty_mobile": row.counterparty_mobile,
            "amount": str(row.amount) if row.amount is not None else None,
            "currency": row.currency, "source_type": row.source_type,
            "match_status": event.match_status if event else None,
            "match_reason": event.match_reason if event else "",
            "matched_order_id": order.order_id if order else None})
    counts = {status: (db.scalar(select(func.count()).select_from(SmsScanRecord).where(
                    SmsScanRecord.parse_status == status)) or 0)
              for status in ("PARSED", "NEEDS_DIRECTION_CHECK", "NO_REFERENCE", "NO_AMOUNT", "IGNORED_NOT_CREDIT", "PARSE_ERROR")}
    match_counts = {status: (db.scalar(select(func.count()).select_from(SmsDetectedEvent).where(
                        SmsDetectedEvent.match_status == status)) or 0)
                    for status in ("MATCHED_CANDIDATE", "REFERENCE_MATCH_REVIEW", "POSSIBLE_MATCH", "MULTIPLE_MATCHES",
                                   "DETAILS_DIFFERENT", "CUSTOMER_DIFFERENT", "NO_MATCH")}
    return {"items": items, "total": total, "page": page, "page_size": page_size,
            "pages": max(1, (total + page_size - 1) // page_size), "counts": counts, "match_counts": match_counts}


@app.get("/api/export/sms-scan-records.csv")
def export_sms_scan_records(provider_type: Optional[str] = None, sender_id: Optional[str] = None,
                            match_status: Optional[str] = None,
                            user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    q = select(SmsScanRecord).order_by(desc(SmsScanRecord.message_timestamp))
    if provider_type:
        q = q.where(SmsScanRecord.provider_type == provider_type.upper())
    if sender_id:
        q = q.where(SmsScanRecord.sender_id == sender_id)
    if match_status:
        matching_ids = select(SmsDetectedEvent.id).where(SmsDetectedEvent.match_status == match_status.upper())
        q = q.where(SmsScanRecord.detected_event_id.in_(matching_ids))
    rows = list(db.scalars(q).all())
    data = []
    for x in rows:
        event = db.get(SmsDetectedEvent, x.detected_event_id) if x.detected_event_id else None
        order = db.get(PaymentOrder, event.matched_order_id) if event and event.matched_order_id else None
        data.append([x.message_timestamp.isoformat(sep=" ") if x.message_timestamp else "", x.provider_type,
            x.sender_id, x.transaction_reference or "", x.counterparty_mobile or "",
            str(x.amount) if x.amount is not None else "", x.currency, x.parse_status,
            event.match_status if event else "NO_MATCH", order.order_id if order else "", x.source_type,
            event.match_reason if event else ""])
    return _csv_response("centralpay_sms_transaction_ids.csv",
        ["Message Time", "Receiving Provider", "SMS Sender ID", "Receiving-side Transaction ID", "Payer Mobile (when labelled in SMS)",
         "Amount", "Currency", "SMS Scan", "Order Match", "Matched Order", "Source", "Match Reason"], data)


@app.get("/api/sms-senders")
def list_sms_senders(user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    rows = list(db.scalars(select(AllowedSmsSender).order_by(AllowedSmsSender.sender_id)).all())
    return [{"id": x.id, "sender_id": x.sender_id, "provider_type": x.provider_type, "enabled": x.enabled} for x in rows]


@app.post("/api/sms-senders")
def add_sms_sender(data: AllowedSenderIn, request: Request,
                   user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    sender = data.sender_id.strip()
    if not sender or len(sender) < 2:
        raise HTTPException(400, "Enter a valid sender ID.")
    row = db.scalar(select(AllowedSmsSender).where(func.lower(AllowedSmsSender.sender_id) == sender.lower()))
    if row:
        row.provider_type = data.provider_type.upper(); row.enabled = True
    else:
        row = AllowedSmsSender(sender_id=sender, provider_type=data.provider_type.upper(), enabled=True)
        db.add(row)
    add_log(db, user, "SMS_SENDER_ALLOWLIST_UPDATED", "SMS_SENDER", sender, request)
    db.commit()
    return {"ok": True, "sender_id": row.sender_id}


@app.delete("/api/sms-senders/{sender_id}")
def delete_sms_sender(sender_id: int, request: Request,
                      user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    row = db.get(AllowedSmsSender, sender_id)
    if not row:
        raise HTTPException(404, "Sender ID not found.")
    row.enabled = False
    add_log(db, user, "SMS_SENDER_DISABLED", "SMS_SENDER", row.sender_id, request)
    db.commit()
    return {"ok": True}


@app.get("/api/transaction-matching")
def transaction_matching_data(page: int = 1, page_size: int = 20,
                              user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    page_size = max(1, min(page_size, 100)); page = max(1, page)
    q = select(SmsDetectedEvent).order_by(desc(SmsDetectedEvent.received_at))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = list(db.scalars(q.offset((page-1)*page_size).limit(page_size)).all())
    emergency_rows = list(db.scalars(select(EmergencyTransaction).order_by(desc(EmergencyTransaction.confirmed_at)).limit(50)).all())
    status_values = ("MATCHED_CANDIDATE", "REFERENCE_MATCH_REVIEW", "POSSIBLE_MATCH", "MULTIPLE_MATCHES", "DETAILS_DIFFERENT", "CUSTOMER_DIFFERENT", "NO_MATCH")
    counts = {status: db.scalar(select(func.count()).select_from(SmsDetectedEvent).where(SmsDetectedEvent.match_status == status)) or 0
              for status in status_values}
    return {"items": [{"id": e.id, "device": (db.get(AndroidDevice, e.device_id).device_name if db.get(AndroidDevice, e.device_id) else "Unknown"),
             "sender_id": e.sender_id, "provider_type": e.provider_type, "transaction_reference": e.transaction_reference,
             "counterparty_mobile": e.counterparty_mobile, "match_reason": e.match_reason,
             "amount": str(e.amount), "currency": e.currency, "message_timestamp": e.message_timestamp.isoformat()+"Z" if e.message_timestamp else None,
             "source_package": e.source_package, "match_status": e.match_status,
             "matched_order_id": (db.get(PaymentOrder, e.matched_order_id).order_id if e.matched_order_id and db.get(PaymentOrder, e.matched_order_id) else None),
             "received_at": e.received_at.isoformat()+"Z"} for e in rows],
            "total": total, "page": page, "page_size": page_size,
            "pages": max(1, (total+page_size-1)//page_size), "counts": counts,
            "emergency_items": [{"id": e.id, "order_id": (db.get(PaymentOrder, e.order_id).order_id if db.get(PaymentOrder, e.order_id) else "Unknown"),
                "transaction_reference": e.original_reference, "amount": str(e.amount), "currency": e.currency,
                "provider_type": e.provider_type, "receiving_account_note": e.receiving_account_note,
                "confirmation_note": e.confirmation_note, "confirmed_by": (db.get(User, e.confirmed_by).login_id if db.get(User, e.confirmed_by) else "Unknown"),
                "confirmed_at": e.confirmed_at.isoformat()+"Z"} for e in emergency_rows]}


@app.post("/api/superadmin/emergency-match")
def emergency_match(data: EmergencyMatchIn, request: Request,
                    user: User = Depends(require_roles("SUPER_ADMIN")), db: Session = Depends(db_session)):
    if not data.confirmed_received:
        raise HTTPException(400, "Confirm that the credit is visible in the actual receiving account transaction history.")
    order = db.scalar(select(PaymentOrder).where(PaymentOrder.order_id == data.order_id.strip()))
    if not order:
        raise HTTPException(404, "Order not found.")
    if order.method != "ONLINE":
        raise HTTPException(400, "Emergency matching is only for online-payment orders.")
    if order.status == "VERIFIED":
        raise HTTPException(409, "This order is already verified.")
    amount = money(data.amount)
    if amount != Decimal(str(order.amount)):
        raise HTTPException(400, "The confirmed transaction amount does not match the order amount.")
    currency = data.currency.upper()
    if currency != order.currency.upper():
        raise HTTPException(400, "The transaction currency does not match the order currency.")
    provider_type = data.provider_type.strip().upper()
    if order.payment_channel and provider_type != order.payment_channel.upper():
        raise HTTPException(400, "The selected payment channel does not match the order payment method.")
    reference = data.transaction_reference.strip()
    normalized = normalize_transaction_reference(reference)
    if len(normalized) < 4:
        raise HTTPException(400, "Enter a valid transaction reference from the actual account record.")
    claim = db.scalar(select(TransactionReferenceClaim).where(TransactionReferenceClaim.normalized_reference == normalized))
    if claim and claim.order_id != order.id:
        raise HTTPException(409, "Transaction ID already used by another order.")
    other = db.scalars(select(PaymentOrder).where(PaymentOrder.id != order.id, PaymentOrder.transaction_reference.is_not(None))).all()
    if any(normalize_transaction_reference(x.transaction_reference or "") == normalized for x in other):
        raise HTTPException(409, "Transaction ID already used by another order.")
    prior_emergency = db.scalar(select(EmergencyTransaction).where(EmergencyTransaction.normalized_reference == normalized))
    if prior_emergency:
        raise HTTPException(409, "This transaction ID already exists in emergency matching.")
    if order.transaction_reference and normalize_transaction_reference(order.transaction_reference) != normalized:
        raise HTTPException(409, "This order already has a different transaction reference. Review it before replacing the reference.")
    if not claim:
        db.add(TransactionReferenceClaim(normalized_reference=normalized, original_reference=reference,
                                         order_id=order.id, source="SUPER_ADMIN_EMERGENCY"))
    order.transaction_reference = reference
    order.status = "VERIFIED"
    order.updated_at = utcnow()
    db.add(EmergencyTransaction(order_id=order.id, normalized_reference=normalized,
            original_reference=reference, amount=amount, currency=currency, provider_type=provider_type,
            receiving_account_note=data.receiving_account_note.strip(), confirmation_note=data.confirmation_note.strip(),
            confirmed_by=user.id, confirmed_at=utcnow()))
    add_agent_credit_once(db, order, f"Emergency verified payment {order.order_id}")
    # Link any notification events as candidates; the actual approval is based on Super Admin attestation.
    events = db.scalars(select(SmsDetectedEvent).where(SmsDetectedEvent.normalized_reference == normalized)).all()
    for event in events:
        event.matched_order_id = order.id
        event.match_status = "MATCHED_CANDIDATE"
    add_log(db, user, "EMERGENCY_TRANSACTION_MATCHED", "ORDER", order.order_id, request,
            {"reference": reference, "amount": str(amount), "provider": provider_type,
             "note": data.confirmation_note.strip()})
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Transaction ID or order was already used. No duplicate credit was created.")
    return {"ok": True, "order_id": order.order_id, "status": order.status,
            "message": "Manually verified after Super Admin confirmation of the actual account credit."}


@app.get("/manifest.webmanifest")
def pwa_manifest():
    return FileResponse(STATIC_DIR / "manifest.webmanifest", media_type="application/manifest+json",
                        headers={"Cache-Control": "no-cache"})


@app.get("/sw.js")
def pwa_service_worker():
    return FileResponse(STATIC_DIR / "sw.js", media_type="application/javascript",
                        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})


@app.get("/icons/{icon_name}")
def pwa_icon(icon_name: str):
    allowed_icons = {"centralpay-192.png", "centralpay-512.png"}
    if icon_name not in allowed_icons:
        raise HTTPException(404, "Not found")
    return FileResponse(STATIC_DIR / "icons" / icon_name, media_type="image/png",
                        headers={"Cache-Control": "public, max-age=2592000"})


@app.get("/{full_path:path}")
def spa(full_path: str):
    # Let the same front-end handle admin routes and unique customer payment links.
    if full_path.startswith("api/") or full_path.startswith("static/") or full_path.startswith("uploads/"):
        raise HTTPException(404, "Not found")
    return FileResponse(STATIC_DIR / "index.html")
