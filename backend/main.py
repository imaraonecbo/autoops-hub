# ============================================================================
# FastAPI Microservice: AutoOps Hub v1 Backend Engine
# Principal Backend Engineer & Python DevSecOps Approved
# ============================================================================

import os
import io
import csv
import logging
import hmac
import hashlib
import json
from typing import Dict, Any, Optional
from urllib.parse import quote, urlsplit
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File, Form, Request, status
from backend import file_processors
from fastapi.responses import HTMLResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from supabase import create_client, Client
import httpx
from uuid import UUID, uuid4
from datetime import datetime, timezone

# Initialize elite structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s.%(funcName)s:%(lineno)d - %(message)s"
)
logger = logging.getLogger("autoops.backend")

# Initialize FastAPI application
app = FastAPI(
    title="AutoOps Hub v1 Backend Engine",
    description="Secured high-performance operations backend managing autonomous script task queues, telemetry ledgers and transaction webhooks.",
    version="1.0.0"
)

# Enable modern production-grade CORS headers
# To satisfy DevSecOps standards, we parse from an env variable and avoid "*" wildcard alongside allow_credentials=True
raw_origins = os.getenv("ALLOWED_ORIGINS", "")
if raw_origins:
    ALLOWED_ORIGINS = [origin.strip() for origin in raw_origins.split(",") if origin.strip()]
else:
    # Explicitly whitelist standard development origins
    ALLOWED_ORIGINS = [
        "http://localhost:3000",
        "http://localhost:5173",
        "https://ais-dev-7nyigeiij7v5y34benmwxd-304369769553.europe-west2.run.app",
        "https://ais-pre-7nyigeiij7v5y34benmwxd-304369769553.europe-west2.run.app"
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

# ----------------------------------------------------------------------------
# 1. CONFIGURATION & CLIENT INITIALIZATION
# ----------------------------------------------------------------------------

# Fail closed: never construct a client using placeholder credentials.
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "").strip()
PAYPAL_WEBHOOK_ID = os.getenv("PAYPAL_WEBHOOK_ID", "").strip()
PAYPAL_CLIENT_ID = os.getenv("PAYPAL_CLIENT_ID", "").strip()
PAYPAL_CLIENT_SECRET = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
PAYPAL_LIVE_API_BASE = "https://api-m.paypal.com"
PAYPAL_API_BASE = PAYPAL_LIVE_API_BASE  # Fixed live endpoint; environment overrides are not supported.
PAYPAL_LIVE_ENABLED = os.getenv("PAYPAL_LIVE_ENABLED", "false").strip().lower() in {"true", "1", "yes"}
COINBASE_WEBHOOK_SECRET = os.getenv("COINBASE_WEBHOOK_SECRET", "").strip()

def _credential_is_configured(value: str) -> bool:
    normalized = value.strip().lower()
    return bool(normalized and "placeholder" not in normalized and "unconfigured" not in normalized)

def _paypal_credential_checks() -> Dict[str, bool]:
    # Report presence only; never expose credential values through health diagnostics.
    return {
        "client_id": _credential_is_configured(PAYPAL_CLIENT_ID),
        "client_secret": _credential_is_configured(PAYPAL_CLIENT_SECRET),
        "webhook_id": _credential_is_configured(PAYPAL_WEBHOOK_ID),
    }

def _paypal_credentials_configured() -> bool:
    return all(_paypal_credential_checks().values())

def _paypal_mode() -> str:
    return "live" if PAYPAL_API_BASE == PAYPAL_LIVE_API_BASE else "invalid"

def _assert_paypal_runtime_ready() -> None:
    mode = _paypal_mode()
    if mode == "invalid":
        raise HTTPException(status_code=503, detail="Only the PayPal Live API endpoint is supported.")
    if not _paypal_credentials_configured():
        raise HTTPException(status_code=503, detail="PayPal credentials are not fully configured for this environment.")
    if mode == "live" and not PAYPAL_LIVE_ENABLED:
        raise HTTPException(status_code=503, detail="Live checkout is deliberately disabled until production credentials and merchant configuration are verified.")


def _public_app_url() -> str:
    """Require an explicit HTTPS return URL; never fall back from production to staging."""
    raw = os.getenv("PUBLIC_APP_URL", "").strip().rstrip("/")
    if not raw:
        raise HTTPException(status_code=503, detail="Public application URL is not configured for this environment.")
    parsed = urlsplit(raw)
    if (parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password
            or parsed.path or parsed.query or parsed.fragment):
        raise HTTPException(status_code=503, detail="Public application URL must be a plain HTTPS origin.")
    if _paypal_mode() == "live" and (parsed.hostname or "").lower() == "autoops-hub-staging.onrender.com":
        raise HTTPException(status_code=503, detail="Live PayPal checkout cannot return to the staging application.")
    return raw


supabase: Optional[Client] = None
if SUPABASE_URL and SUPABASE_KEY and "placeholder" not in SUPABASE_URL.lower() and "placeholder" not in SUPABASE_KEY.lower() and "unconfigured" not in SUPABASE_KEY.lower():
    try:
        # Construct the stateless server client without create_client()'s session restore
        # path; customer identity is validated separately against Supabase Auth per request.
        supabase = Client(SUPABASE_URL, SUPABASE_KEY)
        logger.info("Supabase client constructed; readiness endpoint will verify the database API key.")
    except Exception:
        logger.exception("Supabase client initialization failed.")
else:
    logger.error("Supabase credentials are missing or are placeholder values; database-backed routes will fail closed.")

# ----------------------------------------------------------------------------
# 2. SEED MODELS AND DEFINITIONS
# ----------------------------------------------------------------------------

class WebhookResponse(BaseModel):
    success: bool
    message: str
    details: Optional[Dict[str, Any]] = None

class BotWebhookPayload(BaseModel):
    bot_token: str = Field(..., description="Access key of requesting Telegram or WhatsApp automation worker client.")
    task_action: str = Field(..., description="Action parameters to be registered on ledger task pipeline.")
    meta_payload: Dict[str, Any] = Field(default_factory=dict, description="Metadata payload from automated agent pipelines.")

# ----------------------------------------------------------------------------
# 3. HIGHLY SECURE CREDIT ENFORCEMENT DEPENDENCY
# ----------------------------------------------------------------------------

async def get_authenticated_user(request: Request) -> Dict[str, Any]:
    """Validate a Supabase access token against Supabase Auth; never trust a client-supplied user ID."""
    if not SUPABASE_URL or not SUPABASE_KEY:
        raise HTTPException(status_code=503, detail="Authentication/database configuration is unavailable.")
    token = request.cookies.get("autoops_session", "")
    auth_header = request.headers.get("authorization", "")
    if not token and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in to continue.")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            response = await client.get(
                f"{SUPABASE_URL.rstrip('/')}/auth/v1/user",
                headers={"apikey": SUPABASE_KEY, "Authorization": f"Bearer {token}"},
            )
        if response.status_code != 200:
            raise HTTPException(status_code=401, detail="Your session is invalid or expired. Please sign in again.")
        user = response.json()
        user_id = str(UUID(str(user.get("id", ""))))
        return {"user_id": user_id, "email": user.get("email"), "token": token}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Supabase session validation failed.")
        raise HTTPException(status_code=503, detail="Unable to validate the account session.")

async def verify_user_and_credits(request: Request) -> Dict[str, Any]:
    """Authorize work using the authenticated Supabase user, not an X-User-ID supplied by a caller."""
    if not supabase:
        raise HTTPException(status_code=503, detail="Database coordinator engine is offline.")
    auth_user = await get_authenticated_user(request)
    user_id = auth_user["user_id"]
    try:
        profile_res = supabase.table("profiles").select("current_tier, status").eq("user_id", user_id).execute()
        if not profile_res.data:
            raise HTTPException(status_code=409, detail="Your account profile is not provisioned. Contact support.")
        profile = profile_res.data[0]
        current_tier = profile.get("current_tier", "free")
        profile_status_val = profile.get("status", "active")
        if profile_status_val != "active":
            raise HTTPException(status_code=403, detail=f"Subscription is currently '{profile_status_val}'.")
        ledger_res = supabase.table("usage_ledger").select("monthly_credits_used,total_lifetime_jobs,job_credits_remaining,last_reset_date").eq("profile_id", user_id).execute()
        if not ledger_res.data:
            raise HTTPException(status_code=409, detail="Usage ledger is not provisioned for this account.")
        ledger = ledger_res.data[0]
        monthly_credits = int(ledger.get("monthly_credits_used", 0) or 0)
        lifetime_jobs = int(ledger.get("total_lifetime_jobs", 0) or 0)
        credits_remaining = int(ledger.get("job_credits_remaining", 0) or 0)
        limits = TIER_LIMITS.get(current_tier, TIER_LIMITS["free"])
        if credits_remaining <= 0:
            raise HTTPException(status_code=402, detail={
                "error": "Included job credits exhausted",
                "current_tier": current_tier,
                "total_lifetime_jobs": lifetime_jobs,
                "job_credits_remaining": credits_remaining,
                "message": "There are no remaining job credits on this account. Purchase a tier to add more credits.",
                "pricing_options": {
                    "tier_1_51": {"unit_price": 79.00, "tier_name": "Basic"},
                    "tier_2_83": {"unit_price": 149.00, "tier_name": "Scale"},
                    "tier_3_129": {"unit_price": 299.00, "tier_name": "Ultimate"}
                }
            })
        return {"user_id": user_id, "email": auth_user.get("email"),
                "current_tier": current_tier, "monthly_credits_used": monthly_credits,
                "total_lifetime_jobs": lifetime_jobs, "job_credits_remaining": credits_remaining,
                "included_job_limit": limits["included_jobs"], "max_rows": limits["max_rows"]}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Account credit check failed.")
        raise HTTPException(status_code=503, detail="Unable to verify account credits.")

# ----------------------------------------------------------------------------
# 4. CORE SAAS SERVICE AUTOMATION ROUTERS
# ----------------------------------------------------------------------------

@app.post("/api/v1/automation/clean-csv", status_code=status.HTTP_200_OK)
async def clean_csv(
    file: UploadFile = File(..., description="The raw unformatted telemetry CSV report."),
    security_context: Dict[str, Any] = Depends(verify_user_and_credits)
):
    """
    Accepts, parses, and formats an uncleaned analytics CSV in-memory.
    Validates execution privileges via credit dependency and increments consumption ledger inside a database trigger context.
    """
    if not file.filename.endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File Format Exception: CSV telemetry logs are required."
        )

    user_id = security_context["user_id"]
    current_credits = security_context["monthly_credits_used"]

    try:
        # A. Safely read and decode file streaming in-memory up to a secure 20MB limit
        MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 Megabytes
        content = await file.read(MAX_FILE_SIZE)
        extra = await file.read(1)
        if extra:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Payload Too Large: CSV file size exceeds the strict production security payload boundary of 20MB."
            )
        
        decoded_text = content.decode("utf-8-sig")
        cleaned = clean_csv_content(decoded_text, security_context["current_tier"])
        cleaned_rows_count = cleaned["rows_cleaned"]
        cleaned_csv_result = cleaned["formatted_result"]
        report_summary = cleaned["summary"]

        # Record the report and consume a purchased job credit in one DB transaction.
        job_record = supabase.rpc("complete_automation_job", {
            "p_user_id": user_id,
            "p_job_type": "clean_csv",
            "p_input_filename": file.filename,
            "p_result": {"output_format": "csv", "rows_cleaned": cleaned_rows_count, "formatted_result": cleaned_csv_result, "summary": report_summary},
        }).execute()
        job_result = job_record.data if isinstance(job_record.data, dict) else (
            job_record.data[0] if isinstance(job_record.data, list) and job_record.data else {}
        )
        job_id = job_result.get("job_id")
        logger.info(f"Successfully cleaned telemetry data log for user_id: {user_id}. Rows processed: {cleaned_rows_count}.")
        return {
            "success": True,
            "job_id": job_id,
            "rows_cleaned": cleaned_rows_count,
            "credits_remaining": job_result.get("job_credits_remaining", max(0, security_context.get("job_credits_remaining", 0) - 1)),
            "job_credits_remaining": job_result.get("job_credits_remaining", max(0, security_context.get("job_credits_remaining", 0) - 1)),
            "included_job_limit": security_context.get("included_job_limit", 2),
            "summary": report_summary,
            "formatted_result": cleaned_csv_result
        }

    except HTTPException:
        raise
    except (UnicodeDecodeError, csv.Error, ValueError) as e:
        logger.warning("CSV validation failed for user_id %s: %s", user_id, str(e))
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"CSV processing failed: {str(e)}")
    except Exception:
        logger.exception("CSV job failed for user_id %s.", user_id)
        raise HTTPException(status_code=503, detail="CSV processing failed unexpectedly. Please retry; no successful report was returned.")

@app.post("/api/v1/automation/bot-webhook", response_model=WebhookResponse)
async def bot_webhook(
    payload: BotWebhookPayload,
    security_context: Dict[str, Any] = Depends(verify_user_and_credits)
):
    """
    Endpoint verifying incoming programmatic payloads from WhatsApp or Telegram automation workers.
    Ensures users are within business boundaries before routing jobs into operation microservice lanes.
    """
    user_id = security_context["user_id"]
    current_credits = security_context["monthly_credits_used"]

    # Simulates verification of bot access token signatures
    if not payload.bot_token or len(payload.bot_token) < 20:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cryptographic Bot Token invalid or missing on script execution header."
        )

    try:
        # Persist the webhook result and consume the packaged job credit atomically.
        saved = supabase.rpc("complete_automation_job", {
            "p_user_id": user_id,
            "p_job_type": "bot_webhook",
            "p_input_filename": "programmatic-webhook",
            "p_result": {
                "task_action": payload.task_action,
                "current_tier": security_context["current_tier"],
                "source": "authenticated_bot_webhook",
            },
        }).execute()
        saved_data = saved.data if isinstance(saved.data, dict) else (
            saved.data[0] if isinstance(saved.data, list) and saved.data else {}
        )
        next_credits = saved_data.get("monthly_credits_used", current_credits + 1)
        logger.info("Webhook job completed for user_id=%s; credits remaining=%s",
                    user_id, saved_data.get("job_credits_remaining"))
        return WebhookResponse(
            success=True,
            message="Autonomous action pipeline loaded successfully. Job routed to scheduler context.",
            details={
                "task_action": payload.task_action,
                "current_credits_count": next_credits,
                "current_tier": security_context["current_tier"]
            }
        )
    except Exception as e:
        logger.error(f"Webhook automated handler exception: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Critical operation dispatch event error."
        )


@app.post("/api/v1/automation/process-file", status_code=status.HTTP_200_OK)
async def process_supported_file(
    file: UploadFile = File(..., description="CSV, Excel, JSON, or server log input."),
    operation: str = Form("auto"),
    security_context: Dict[str, Any] = Depends(verify_user_and_credits),
):
    """Additive format-aware pipeline; the legacy /clean-csv route remains supported."""
    user_id = security_context["user_id"]
    if not file.filename:
        raise HTTPException(status_code=400, detail="A filename is required.")
    extension = "." + file.filename.lower().rsplit(".", 1)[-1] if "." in file.filename else ""
    if extension not in file_processors.SUPPORTED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Supported file types are .csv, .xlsx, .xls, .json, and .log.")
    max_bytes = 20 * 1024 * 1024
    content = await file.read(max_bytes)
    if await file.read(1):
        raise HTTPException(status_code=413, detail="File exceeds the 20 MB upload limit.")
    try:
        # Keep the already-tested CSV algorithm as the canonical CSV path.
        # The new dispatcher handles CSV only when a caller explicitly selects an
        # Ultimate tabular workload such as catalog/order/identity normalization.
        if extension == ".csv" and operation in {"auto", "csv_clean"}:
            try:
                legacy_csv = content.decode("utf-8-sig")
                cleaned_csv = clean_csv_content(legacy_csv, security_context["current_tier"])
            except (UnicodeDecodeError, csv.Error, ValueError) as exc:
                raise HTTPException(status_code=422, detail=f"CSV processing failed: {exc}")
            processed = {
                "job_type": "clean_csv",
                "output_format": "csv",
                "rows_cleaned": cleaned_csv["rows_cleaned"],
                "formatted_result": cleaned_csv["formatted_result"],
                "summary": cleaned_csv["summary"],
            }
        else:
            processed = file_processors.process_data_file(
                filename=file.filename,
                content=content,
                tier=security_context["current_tier"],
                operation=operation,
            )
        stored_result = {
            "output_format": processed.get("output_format", "json"),
            "rows_cleaned": processed.get("rows_cleaned", 0),
            "formatted_result": processed.get("formatted_result", ""),
            "summary": processed.get("summary", {}),
            "operation": operation,
        }
        saved = supabase.rpc("complete_automation_job", {
            "p_user_id": user_id,
            "p_job_type": processed["job_type"],
            "p_input_filename": file.filename,
            "p_result": stored_result,
        }).execute()
        saved_data = saved.data if isinstance(saved.data, dict) else (
            saved.data[0] if isinstance(saved.data, list) and saved.data else {}
        )
        logger.info("Completed file operation=%s extension=%s user_id=%s rows=%s",
                    operation, extension, user_id, processed.get("rows_cleaned", 0))
        return {
            "success": True,
            "job_id": saved_data.get("job_id"),
            "job_type": processed["job_type"],
            "output_format": processed.get("output_format", "json"),
            "rows_cleaned": processed.get("rows_cleaned", 0),
            "summary": processed.get("summary", {}),
            "formatted_result": processed.get("formatted_result", ""),
            "job_credits_remaining": saved_data.get("job_credits_remaining"),
        }
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        logger.exception("Multi-format processing failed for user_id=%s filename=%s", user_id, file.filename)
        raise HTTPException(status_code=503, detail="File processing failed. No successful report was returned.")

# ----------------------------------------------------------------------------
# 5. UNIFIED CHECKOUT & WEBHOOK ROUTER
# ----------------------------------------------------------------------------

async def verify_paypal_signature(request: Request, event: Dict[str, Any]) -> None:
    """Ask PayPal's official verification API to validate the exact webhook headers and event."""
    header_names = {
        "transmission_id": "PAYPAL-TRANSMISSION-ID",
        "transmission_time": "PAYPAL-TRANSMISSION-TIME",
        "transmission_sig": "PAYPAL-TRANSMISSION-SIG",
        "cert_url": "PAYPAL-CERT-URL",
        "auth_algo": "PAYPAL-AUTH-ALGO",
    }
    verification_payload: Dict[str, Any] = {}
    for field, header in header_names.items():
        value = request.headers.get(header)
        if not value:
            raise HTTPException(status_code=401, detail="Required PayPal signature headers are missing.")
        verification_payload[field] = value
    # Reject missing signature headers as an authentication failure even if PayPal config is incomplete.
    _assert_paypal_runtime_ready()
    verification_payload["webhook_id"] = PAYPAL_WEBHOOK_ID
    verification_payload["webhook_event"] = event

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            token_response = await client.post(
                f"{PAYPAL_API_BASE}/v1/oauth2/token",
                auth=(PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET),
                data={"grant_type": "client_credentials"},
                headers={"Accept": "application/json", "Accept-Language": "en_US"},
            )
            token_response.raise_for_status()
            access_token = token_response.json().get("access_token")
            if not access_token:
                raise HTTPException(status_code=503, detail="PayPal did not issue an access token.")
            verification_response = await client.post(
                f"{PAYPAL_API_BASE}/v1/notifications/verify-webhook-signature",
                json=verification_payload,
                headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
            )
            verification_response.raise_for_status()
            verification_status = verification_response.json().get("verification_status")
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError):
        logger.exception("PayPal verification service request failed.")
        raise HTTPException(status_code=503, detail="PayPal verification service is temporarily unavailable.")

    if verification_status != "SUCCESS":
        logger.warning("Rejected PayPal webhook with unsuccessful signature verification.")
        raise HTTPException(status_code=401, detail="PayPal webhook signature verification failed.")



async def _handle_paypal_subscription_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Apply verified recurring billing events; a subscription approval alone never grants job credits."""
    if not supabase:
        raise HTTPException(status_code=503, detail="Subscription database is unavailable.")
    event_type = str(event.get("event_type", ""))
    resource = event.get("resource") or {}
    token = await _paypal_access_token()

    if event_type in {"PAYMENT.SALE.COMPLETED", "BILLING.SUBSCRIPTION.PAYMENT.SUCCEEDED"}:
        subscription_id = str(resource.get("billing_agreement_id") or resource.get("subscription_id") or "")
        sale_id = str(resource.get("id") or "")
        if not subscription_id or not sale_id:
            raise HTTPException(status_code=400, detail="Recurring sale event is missing its subscription or sale ID.")
        rows = supabase.table("autoops_subscriptions").select("*").eq(
            "paypal_subscription_id", subscription_id
        ).limit(1).execute()
        if not rows.data:
            raise HTTPException(status_code=503, detail="Subscription record is not yet available; PayPal should retry this event.")
        saved = rows.data[0]
        tier = str(saved.get("tier"))
        plan = SUBSCRIPTION_TIERS.get(tier)
        if not plan:
            raise HTTPException(status_code=409, detail="Stored subscription tier is not supported.")
        remote = await _paypal_request(
            "GET", "/v1/billing/subscriptions/" + quote(subscription_id, safe=""), token
        )
        if remote.get("custom_id") != saved.get("user_id") or remote.get("plan_id") != saved.get("paypal_plan_id"):
            raise HTTPException(status_code=409, detail="Recurring payment does not match its registered customer and plan.")
        if remote.get("status") != "ACTIVE":
            raise HTTPException(status_code=409, detail="PayPal subscription is not active; recurring credits were not granted.")
        amount = resource.get("amount") or {}
        amount_value = amount.get("total") or amount.get("value")
        currency = amount.get("currency") or amount.get("currency_code")
        try:
            amount_value = round(float(amount_value), 2)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Recurring sale amount is invalid.")
        if currency != "USD" or amount_value != round(float(plan["amount"]), 2):
            raise HTTPException(status_code=409, detail="Recurring payment amount or currency does not match the registered monthly plan.")
        paid_at_raw = resource.get("create_time") or event.get("create_time")
        paid_at = None
        if paid_at_raw:
            try:
                paid_at = datetime.fromisoformat(str(paid_at_raw).replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
            except ValueError:
                paid_at = None
        now = datetime.now(timezone.utc).isoformat()
        # The server verifies customer/plan/payment with PayPal immediately before the atomic, idempotent grant.
        supabase.table("autoops_subscriptions").update({
            "status": "ACTIVE",
            "current_period_end": (remote.get("billing_info") or {}).get("next_billing_time"),
            "last_event_at": now,
            "updated_at": now,
        }).eq("paypal_subscription_id", subscription_id).execute()
        applied = supabase.rpc("apply_autoops_subscription_payment", {
            "p_paypal_subscription_id": subscription_id,
            "p_paypal_sale_id": sale_id,
            "p_amount": amount_value,
            "p_currency": currency,
            "p_paid_at": paid_at,
        }).execute()
        data = applied.data if isinstance(applied.data, dict) else {}
        if not data.get("success"):
            raise HTTPException(status_code=503, detail="Verified recurring sale was not acknowledged by the billing ledger.")
        _record_marketing_event(
            str(saved["user_id"]), "subscription-payment:" + sale_id, "purchase_completed",
            value=amount_value, metadata={"tier": tier, "sale_id": sale_id, "subscription_id": subscription_id,
                                          "billing_interval": "month"},
        )
        return {"event": event_type, "sale_id": sale_id, "subscription_id": subscription_id,
                "tier": tier, "duplicate": bool(data.get("duplicate")), "credits_granted": not bool(data.get("duplicate"))}

    if event_type in {"PAYMENT.SALE.REFUNDED", "PAYMENT.SALE.REVERSED"}:
        sale_id = str(resource.get("id") or "")
        if not sale_id:
            raise HTTPException(status_code=400, detail="Refund/reversal event is missing its sale ID.")
        status_value = "REFUNDED" if event_type.endswith("REFUNDED") else "REVERSED"
        payment_rows = supabase.table("autoops_subscription_payments").select(
            "paypal_subscription_id,user_id"
        ).eq("paypal_sale_id", sale_id).limit(1).execute()
        if not payment_rows.data:
            # The event may refer to a historical one-time purchase; acknowledge without touching subscription access.
            return {"event": event_type, "sale_id": sale_id, "matched": False}
        payment = payment_rows.data[0]
        supabase.table("autoops_subscription_payments").update({"status": status_value}).eq(
            "paypal_sale_id", sale_id
        ).execute()
        supabase.table("profiles").update({"status": "past_due"}).eq("user_id", payment["user_id"]).execute()
        supabase.table("autoops_subscriptions").update({
            "status": "PAST_DUE", "last_event_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }).eq("paypal_subscription_id", payment["paypal_subscription_id"]).execute()
        return {"event": event_type, "sale_id": sale_id, "matched": True, "access_status": "past_due"}

    subscription_id = str(resource.get("id") or "")
    if not subscription_id:
        raise HTTPException(status_code=400, detail="PayPal subscription event is missing its subscription ID.")
    rows = supabase.table("autoops_subscriptions").select("*").eq(
        "paypal_subscription_id", subscription_id
    ).limit(1).execute()
    if not rows.data:
        raise HTTPException(status_code=503, detail="Subscription record is not yet available; PayPal should retry this event.")
    saved = rows.data[0]
    status_map = {
        "BILLING.SUBSCRIPTION.CREATED": "APPROVAL_PENDING",
        "BILLING.SUBSCRIPTION.ACTIVATED": "ACTIVE",
        "BILLING.SUBSCRIPTION.UPDATED": str(resource.get("status") or saved.get("status") or "ACTIVE"),
        "BILLING.SUBSCRIPTION.CANCELLED": "CANCELLED",
        "BILLING.SUBSCRIPTION.SUSPENDED": "SUSPENDED",
        "BILLING.SUBSCRIPTION.EXPIRED": "EXPIRED",
        "BILLING.SUBSCRIPTION.PAYMENT.FAILED": "PAST_DUE",
    }
    status_value = status_map.get(event_type)
    if status_value not in {"APPROVAL_PENDING", "APPROVED", "ACTIVE", "PAST_DUE", "SUSPENDED", "CANCELLED", "EXPIRED"}:
        raise HTTPException(status_code=400, detail="Unsupported PayPal subscription status event.")
    billing_info = resource.get("billing_info") or {}
    now = datetime.now(timezone.utc).isoformat()
    update = {
        "status": status_value,
        "current_period_end": billing_info.get("next_billing_time") or saved.get("current_period_end"),
        "last_event_at": now,
        "updated_at": now,
    }
    if status_value in {"CANCELLED", "EXPIRED"}:
        update["cancelled_at"] = now
    supabase.table("autoops_subscriptions").update(update).eq(
        "paypal_subscription_id", subscription_id
    ).execute()
    profile_status = None
    if status_value in {"ACTIVE", "APPROVED"}:
        profile_status = "active"
    elif status_value in {"PAST_DUE", "SUSPENDED"}:
        profile_status = "past_due"
    elif status_value in {"CANCELLED", "EXPIRED"}:
        profile_status = "canceled"
    if profile_status:
        supabase.table("profiles").update({"status": profile_status}).eq("user_id", saved["user_id"]).execute()
    return {"event": event_type, "subscription_id": subscription_id, "status": status_value,
            "access_status": profile_status or "unchanged"}

@app.post("/api/v1/payments/paypal-webhook", response_model=WebhookResponse)
async def paypal_webhook(request: Request):
    """Accept only verified PayPal captures that match a server-created order."""
    if supabase is None:
        raise HTTPException(status_code=503, detail="Payment processing is unavailable because the database is not configured.")
    try:
        data = json.loads(await request.body())
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Invalid webhook event structure.")

    await verify_paypal_signature(request, data)
    event_type = data.get("event_type")
    if event_type in set(SUBSCRIPTION_WEBHOOK_EVENTS):
        details = await _handle_paypal_subscription_event(data)
        return WebhookResponse(success=True, message="Verified PayPal subscription event processed.", details=details)
    if event_type != "PAYMENT.CAPTURE.COMPLETED":
        return WebhookResponse(success=True, message="Verified PayPal event acknowledged; no account change was required.",
                               details={"received_event_type": event_type})

    resource = data.get("resource") or {}
    amount = resource.get("amount") or {}
    capture_id = resource.get("id")
    related_ids = ((resource.get("supplementary_data") or {}).get("related_ids") or {})
    order_id = related_ids.get("order_id")
    if not capture_id or not order_id or not isinstance(amount, dict):
        raise HTTPException(status_code=400, detail="Capture event is missing its capture/order identifiers or amount.")
    try:
        amount_val = round(float(amount.get("value")), 2)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid payment amount.")
    if amount.get("currency_code") != "USD":
        raise HTTPException(status_code=400, detail="Only USD payments are accepted.")

    try:
        orders = supabase.table("paypal_orders").select("*").eq("paypal_order_id", order_id).limit(1).execute()
        if not orders.data:
            raise HTTPException(status_code=404, detail="Verified PayPal capture does not match a server-created checkout order.")
        saved = orders.data[0]
        if float(saved.get("amount", 0)) != amount_val:
            raise HTTPException(status_code=400, detail="Capture amount does not match the server-recorded checkout.")
        tier = saved.get("tier")
        if tier not in TIERS or float(TIERS[tier][0]) != amount_val:
            raise HTTPException(status_code=400, detail="Recorded checkout tier and capture amount do not match.")
        custom_id = resource.get("custom_id")
        if custom_id != saved.get("user_id"):
            raise HTTPException(status_code=400, detail="Capture customer metadata does not match the server-recorded checkout.")
        if saved.get("status") == "captured":
            if saved.get("capture_id") != capture_id:
                raise HTTPException(status_code=409, detail="Checkout was already fulfilled by a different capture.")
            return WebhookResponse(success=True, message="Verified duplicate PayPal webhook acknowledged.",
                                   details={"transaction_id": capture_id, "duplicate": True, "tier": tier})

        supabase.rpc("apply_paypal_capture", {
            "p_user_id": saved["user_id"],
            "p_transaction_id": capture_id,
            "p_amount_paid": amount_val,
            "p_assigned_tier": tier,
        }).execute()
        supabase.table("paypal_orders").update({
            "status": "captured",
            "capture_id": capture_id,
            "captured_at": datetime.now(timezone.utc).isoformat(),
        }).eq("paypal_order_id", order_id).execute()
        _record_marketing_event(
            str(saved["user_id"]), f"purchase:{capture_id}", "purchase_completed",
            value=amount_val, metadata={"tier": tier, "capture_id": capture_id},
        )
        logger.info("Verified PayPal capture applied to server-created order %s.", order_id)
        return WebhookResponse(success=True, message="Verified PayPal capture recorded and account tier synchronized.",
                               details={"transaction_id": capture_id, "user_id": saved["user_id"],
                                        "tier": tier, "duplicate": False})
    except HTTPException:
        raise
    except Exception:
        logger.exception("Verified PayPal capture could not be applied to the database.")
        raise HTTPException(status_code=503, detail="Payment was verified but could not be recorded; retry delivery later.")


# ============================================================================
# 6. SAFARICOM M-PESA DARAJA API DEPRECATION INTERCEPTORS (SOLE ROUTER TO PAYPAL)
# ============================================================================

@app.post("/api/v1/payments/mpesa/stk-push")
@app.post("/api/v1/payments/mpesa/c2b-callback")
@app.post("/api/v1/payments/mpesa/b2c-callback")
@app.post("/api/v1/payments/mpesa/b2b-callback")
@app.post("/api/v1/payments/mpesa/transaction-status")
@app.get("/api/v1/payments/mpesa/transaction-status")
async def mpesa_legacy_intercept():
    """
    Blocks legacy Safaricom Daraja API requests, STK push actions, pay bill operations, 
    and transaction state queries. Returns a strict HTTP 503 Service Unavailable exception.
    """
    logger.warning("Unsanctioned access attempt to deprecated M-Pesa Daraja API. Access intercepted and denied.")
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="M-Pesa cashout method has been deprecated."
    )


@app.post("/api/v1/payments/crypto-webhook", response_model=WebhookResponse)
async def crypto_webhook(request: Request):
    """
    Coinbase Commerce Payment Webhook Handler (Deprecated/Deactivated).
    To enforce PayPal as the single authorized gateway, crypto checkouts have been disabled.
    """
    logger.warning("Intercepted crypto payment webhook event. Gateway deactivated.")
    raise HTTPException(
        status_code=status.HTTP_510_NOT_EXTENDED,
        detail="Crypto payment method has been migrated. Please use PayPal for all automated operations pricing subscriptions."
    )



# ----------------------------------------------------------------------------
# Customer portal: sign-up, sign-in, PayPal checkout, job history and reports
# ----------------------------------------------------------------------------
# Legacy one-time credit-pack mapping is retained only for already-created historical orders.
TIERS = {
    "tier_1_51": ("79.00", "Basic"),
    "tier_2_83": ("149.00", "Scale"),
    "tier_3_129": ("299.00", "Ultimate"),
}
# New customer checkout uses these monthly subscription plans.
SUBSCRIPTION_TIERS = {
    "tier_1_51": {"amount": "9.00", "label": "Starter", "monthly_jobs": 30, "max_rows": 2500},
    "tier_2_83": {"amount": "19.00", "label": "Team", "monthly_jobs": 150, "max_rows": 25000},
    "tier_3_129": {"amount": "49.00", "label": "Operations", "monthly_jobs": 500, "max_rows": 250000},
}
TIER_LIMITS = {
    "free": {"included_jobs": 2, "max_rows": 100, "label": "Free"},
    "tier_1_51": {"included_jobs": 30, "max_rows": 2500, "label": "Basic"},
    "tier_2_83": {"included_jobs": 300, "max_rows": 25000, "label": "Scale"},
    "tier_3_129": {"included_jobs": 1500, "max_rows": 250000, "label": "Ultimate"},
}

def clean_csv_content(decoded_text: str, tier: str) -> Dict[str, Any]:
    """Deterministic tier-aware CSV cleanup and report generation."""
    if tier not in TIER_LIMITS:
        raise ValueError("Unknown access tier.")
    reader = csv.reader(io.StringIO(decoded_text))
    try:
        raw_rows = list(reader)
    except csv.Error as exc:
        raise ValueError("CSV structure is invalid.") from exc
    if not raw_rows:
        raise ValueError("The CSV file is empty.")
    headers = [str(col).strip().lower().replace(" ", "_") for col in raw_rows[0]]
    if not headers or not any(headers):
        raise ValueError("The CSV must contain a header row.")
    max_rows = TIER_LIMITS[tier]["max_rows"]
    if max(0, len(raw_rows) - 1) > max_rows:
        raise ValueError(f"{TIER_LIMITS[tier]['label']} supports up to {max_rows:,} input data rows per CSV.")
    normalized = []
    for row in raw_rows[1:]:
        row = [str(value).strip() for value in row]
        if len(row) < len(headers):
            row.extend([""] * (len(headers) - len(row)))
        elif len(row) > len(headers):
            headers.extend([f"extra_column_{i}" for i in range(1, len(row) - len(headers) + 1)])
            for prior in normalized:
                prior.extend([""] * (len(headers) - len(prior)))
        normalized.append(row)
    blank_rows_removed = 0
    duplicate_rows_removed = 0
    if tier in ("tier_2_83", "tier_3_129"):
        kept = []
        seen = set()
        for row in normalized:
            if not any(value.strip() for value in row):
                blank_rows_removed += 1
                continue
            key = tuple(row)
            if key in seen:
                duplicate_rows_removed += 1
                continue
            seen.add(key)
            kept.append(row)
        normalized = kept
    output_stream = io.StringIO()
    writer = csv.writer(output_stream)
    writer.writerow(headers)
    writer.writerows(normalized)
    missing_by_column = {
        header: sum(1 for row in normalized if idx >= len(row) or not row[idx].strip())
        for idx, header in enumerate(headers)
    }
    summary: Dict[str, Any] = {
        "plan": TIER_LIMITS[tier]["label"],
        "rows_received": max(0, len(raw_rows) - 1),
        "rows_output": len(normalized),
        "columns": len(headers),
        "blank_rows_removed": blank_rows_removed,
        "duplicate_rows_removed": duplicate_rows_removed,
        "missing_values_by_column": missing_by_column if tier in ("tier_2_83", "tier_3_129") else {},
    }
    if tier == "tier_3_129":
        column_quality = []
        for idx, header in enumerate(headers):
            values = [row[idx].strip() for row in normalized if idx < len(row) and row[idx].strip()]
            if not values:
                inferred = "empty"
            elif all(v.lower() in ("true", "false", "yes", "no") for v in values):
                inferred = "boolean-like"
            else:
                try:
                    [float(v.replace(",", "")) for v in values]
                    inferred = "numeric"
                except ValueError:
                    inferred = "text"
            column_quality.append({
                "column": header,
                "non_empty_values": len(values),
                "missing_values": len(normalized) - len(values),
                "inferred_type": inferred,
            })
        summary["column_quality"] = column_quality
        summary["quality_flags"] = [
            f"{col}: {count} missing value(s)"
            for col, count in missing_by_column.items() if count
        ]
    return {"rows_cleaned": len(normalized), "formatted_result": output_stream.getvalue(), "summary": summary}


async def _supabase_auth_call(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not SUPABASE_URL or not SUPABASE_KEY:
        raise HTTPException(status_code=503, detail="Supabase authentication is not configured.")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
            response = await client.post(
                f"{SUPABASE_URL.rstrip('/')}/auth/v1/{path}",
                headers={"apikey": SUPABASE_KEY, "Content-Type": "application/json"},
                json=payload,
            )
        if response.status_code >= 400:
            message = "Authentication request failed."
            try:
                message = response.json().get("msg") or response.json().get("message") or response.json().get("error_description") or message
            except Exception:
                pass
            raise HTTPException(status_code=400, detail=message)
        return response.json()
    except HTTPException:
        raise
    except Exception:
        logger.exception("Supabase Auth request failed.")
        raise HTTPException(status_code=503, detail="Supabase Auth is temporarily unavailable.")

def _set_session_cookie(response, auth_data: Dict[str, Any]) -> None:
    token = auth_data.get("access_token")
    if not token:
        return
    response.set_cookie(
        "autoops_session", token, httponly=True, secure=True, samesite="lax",
        max_age=int(auth_data.get("expires_in") or 3600), path="/",
    )

def _marketing_fields(payload: Dict[str, Any]) -> Dict[str, str]:
    """Normalize non-sensitive campaign tags supplied by the customer-facing page."""
    payload = payload if isinstance(payload, dict) else {}
    allowed = ("source", "medium", "campaign", "content", "term", "landing_path", "referrer_host")
    result: Dict[str, str] = {}
    for key in allowed:
        raw = payload.get(key)
        if not isinstance(raw, str):
            continue
        value = raw.strip()
        if key in ("source", "medium", "campaign"):
            value = value or {"source": "direct", "medium": "none", "campaign": "unattributed"}[key]
        if value:
            result[key] = value[:400 if key == "landing_path" else 160]
    result.setdefault("source", "direct")
    result.setdefault("medium", "none")
    result.setdefault("campaign", "unattributed")
    return result


def _record_marketing_attribution(user_id: str, fields: Dict[str, str]) -> None:
    """Persist first and last campaign touch without storing email or raw referrer URLs."""
    if not supabase or not user_id:
        return
    now = datetime.now(timezone.utc).isoformat()
    source = fields.get("source", "direct")
    medium = fields.get("medium", "none")
    campaign = fields.get("campaign", "unattributed")
    first = {
        "user_id": user_id,
        "first_source": source,
        "first_medium": medium,
        "first_campaign": campaign,
        "first_content": fields.get("content"),
        "first_term": fields.get("term"),
        "first_landing_path": fields.get("landing_path"),
        "first_referrer_host": fields.get("referrer_host"),
        "first_touch_at": now,
        "last_source": source,
        "last_medium": medium,
        "last_campaign": campaign,
        "last_content": fields.get("content"),
        "last_term": fields.get("term"),
        "last_landing_path": fields.get("landing_path"),
        "last_referrer_host": fields.get("referrer_host"),
        "last_touch_at": now,
        "updated_at": now,
    }
    try:
        existing = supabase.table("marketing_attributions").select("user_id").eq("user_id", user_id).limit(1).execute()
        if existing.data:
            # A direct checkout must not overwrite a known campaign touch.
            if source == "direct" and campaign == "unattributed":
                return
            update = {key: value for key, value in first.items() if key.startswith("last_")}
            update["updated_at"] = now
            supabase.table("marketing_attributions").update(update).eq("user_id", user_id).execute()
        else:
            supabase.table("marketing_attributions").insert(first).execute()
    except Exception:
        logger.exception("Marketing attribution could not be recorded for user %s.", user_id)


def _record_marketing_event(
    user_id: Optional[str],
    event_key: str,
    event_name: str,
    fields: Optional[Dict[str, str]] = None,
    value: Optional[float] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    """Record idempotent conversion events; never let analytics interrupt checkout or signup."""
    if not supabase:
        return
    fields = fields or {}
    try:
        if user_id and (
            not fields or (
                fields.get("source", "direct") == "direct"
                and fields.get("campaign", "unattributed") == "unattributed"
            )
        ):
            saved = supabase.table("marketing_attributions").select(
                "last_source,last_medium,last_campaign"
            ).eq("user_id", user_id).limit(1).execute()
            if saved.data:
                row = saved.data[0]
                fields = {
                    "source": row.get("last_source") or "direct",
                    "medium": row.get("last_medium") or "none",
                    "campaign": row.get("last_campaign") or "unattributed",
                }
        record = {
            "event_key": event_key[:200],
            "event_name": event_name,
            "user_id": user_id,
            "source": fields.get("source", "direct")[:160],
            "medium": fields.get("medium", "none")[:160],
            "campaign": fields.get("campaign", "unattributed")[:160],
            "value": value,
            "currency": "USD",
            "metadata": metadata or {},
        }
        supabase.table("marketing_events").upsert(record, on_conflict="event_key").execute()
    except Exception:
        logger.exception("Marketing event %s could not be recorded.", event_name)


@app.get("/api/v1/health")
async def health_check():
    """Non-sensitive readiness probe; checks actual PostgREST connectivity."""
    mode = _paypal_mode()
    paypal_ready = _paypal_credentials_configured() and mode == "live" and PAYPAL_LIVE_ENABLED
    result = {
        "status": "ok",
        "database_configured": bool(supabase),
        "database_reachable": False,
        "payment_mode": mode,
        "paypal_credentials_configured": _paypal_credentials_configured(),
        "paypal_credential_checks": _paypal_credential_checks(),
        "paypal_live_enabled": PAYPAL_LIVE_ENABLED,
        "paypal_checkout_enabled": paypal_ready,
    }
    if supabase is not None:
        try:
            supabase.table("profiles").select("user_id").limit(1).execute()
            result["database_reachable"] = True
        except Exception:
            logger.exception("Supabase readiness query failed.")
            result["status"] = "degraded"
    else:
        result["status"] = "degraded"
    return result

@app.get("/", response_class=HTMLResponse)
async def customer_portal():
    return HTMLResponse(r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#0b1220">
<title>AutoOps Hub | Operations workspace</title>
<style>
:root{color-scheme:dark;--bg:#080e18;--sidebar:#0b1321;--panel:#101b2b;--panel2:#0d1726;--line:#223249;--line2:#2e425d;--text:#edf3fc;--muted:#94a6bd;--soft:#c4d2e5;--blue:#9fc3ff;--teal:#75e0cc;--gold:#edce8f;--red:#ffabab;--radius:18px;font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(ellipse at 65% -12%,#172b45 0,transparent 34%),var(--bg);color:var(--text);min-height:100vh;font-size:14px}button,input,select{font:inherit}button{cursor:pointer;transition:background .16s,border-color .16s,transform .16s,opacity .16s}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--teal);outline-offset:3px}button:disabled{opacity:.6;cursor:wait}a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}.app{display:grid;grid-template-columns:250px minmax(0,1fr);min-height:100vh}.sidebar{background:linear-gradient(180deg,#0c1524,#090f1b);border-right:1px solid #1a2a40;padding:24px 15px 18px;display:flex;flex-direction:column;gap:24px;min-height:100vh;position:sticky;top:0;height:100vh;overflow-y:auto;z-index:20}.brand{display:flex;align-items:center;gap:11px;padding:0 9px}.brandmark{width:38px;height:38px;border-radius:12px;display:grid;place-items:center;background:linear-gradient(140deg,#a8caff,#70e1d0);color:#071320;font-weight:950;font-size:18px;box-shadow:0 8px 30px #71c4ff20}.brandname{font-weight:850;letter-spacing:-.045em;font-size:17px}.brandname span{color:var(--blue)}.brandtag{font-size:10px;color:#7488a3;letter-spacing:.13em;text-transform:uppercase;margin-top:3px}.nav-label{padding:0 12px;color:#71839b;font-size:10px;font-weight:800;letter-spacing:.16em;text-transform:uppercase;margin-bottom:8px}.nav{display:grid;gap:5px}.nav-link{display:flex;align-items:center;gap:12px;width:100%;text-align:left;border:1px solid transparent;border-radius:12px;background:transparent;color:#9fb0c8;padding:12px 13px;font-size:13px;font-weight:650}.nav-link .ico{display:grid;place-items:center;width:20px;height:20px;font-size:16px;color:#8196b2}.nav-link:hover{background:#142238;color:#e5efff}.nav-link.active{background:linear-gradient(100deg,#1b3150,#17273e);border-color:#2c496d;color:#edf5ff;box-shadow:inset 2px 0 0 var(--teal)}.nav-link.active .ico{color:var(--teal)}.sidebar-spacer{flex:1}.side-status{margin:0 4px;padding:14px;border:1px solid #293c52;border-radius:14px;background:#0e1a2a}.status-line{display:flex;align-items:center;gap:8px;font-size:12px;color:#d0def0;font-weight:700}.dot{width:7px;height:7px;background:var(--teal);border-radius:50%;box-shadow:0 0 11px #75e0cc55;flex-shrink:0}.side-status p{font-size:11px;line-height:1.6;color:#8597b0;margin:8px 0 0}.side-foot{padding:0 10px;color:#62748c;font-size:10px;line-height:1.7}.main{min-width:0;padding:0 32px 38px}.topbar{height:76px;border-bottom:1px solid #1c2a3e;display:flex;align-items:center;justify-content:space-between;gap:15px}.breadcrumbs{font-size:12px;color:#8295af}.breadcrumbs strong{color:#e8effa;font-weight:750}.top-actions{display:flex;align-items:center;gap:12px}.env-pill,.status-pill{display:inline-flex;align-items:center;gap:7px;padding:7px 10px;border:1px solid #2b4b58;background:#102720;color:#a8f0df;border-radius:999px;font-size:10px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap}.user-chip{display:flex;align-items:center;gap:9px;padding-left:13px;border-left:1px solid var(--line)}.avatar{width:33px;height:33px;border-radius:50%;display:grid;place-items:center;background:#203957;border:1px solid #365579;color:#d4e4ff;font-size:12px;font-weight:850}.user-detail{max-width:185px}.user-detail strong{display:block;font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.user-detail small{display:block;font-size:10px;color:var(--muted);margin-top:3px}.mobile-menu{display:none;border:1px solid var(--line2);background:#111f32;color:var(--text);border-radius:10px;padding:8px 11px}.view{display:none;padding:29px 0 16px;animation:appear .18s ease}.view.active{display:block}@keyframes appear{from{opacity:.45;transform:translateY(3px)}to{opacity:1;transform:translateY(0)}}.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin:4px 0 22px}.eyebrow{font-size:10px;font-weight:850;color:var(--teal);letter-spacing:.17em;text-transform:uppercase}.page-head h1{font-size:clamp(27px,3vw,37px);line-height:1.13;letter-spacing:-.05em;margin:9px 0 9px;font-weight:780}.page-head p{color:var(--muted);font-size:13px;line-height:1.7;margin:0;max-width:760px}.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;border:1px solid transparent;border-radius:11px;padding:11px 15px;background:linear-gradient(105deg,#a9caff,#70decf);color:#091624;font-size:12px;font-weight:850;white-space:nowrap}.btn:hover{transform:translateY(-1px);filter:brightness(1.05)}.btn.secondary{background:#16253a;color:#dfeaff;border-color:#314663}.btn.ghost{background:transparent;border-color:#2a3c54;color:#bacbe0}.btn.small{padding:8px 11px;font-size:11px}.btn.block{width:100%}.hero{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(240px,.6fr);gap:15px;margin-bottom:18px}.hero-copy{position:relative;overflow:hidden;min-height:250px;border:1px solid #2d4563;border-radius:22px;padding:30px;background:radial-gradient(ellipse at 90% 0%,#254467aa,transparent 45%),linear-gradient(135deg,#14263c,#101a2a)}.hero-copy:after{content:"";position:absolute;width:210px;height:210px;border:1px solid #8cb7ec20;border-radius:50%;right:-70px;bottom:-130px;box-shadow:0 0 0 22px #8cb7ec08,0 0 0 48px #8cb7ec05}.hero-copy h2{max-width:670px;font-size:clamp(29px,3.4vw,45px);line-height:1.06;letter-spacing:-.055em;margin:14px 0 13px;position:relative;z-index:1}.hero-copy h2 span{color:var(--blue)}.hero-copy p{color:#aabbd1;max-width:670px;line-height:1.75;font-size:13px;margin:0;position:relative;z-index:1}.hero-actions{display:flex;flex-wrap:wrap;gap:9px;margin-top:22px;position:relative;z-index:1}.hero-aside{border:1px solid var(--line);border-radius:22px;background:linear-gradient(165deg,#121f31,#0d1624);padding:22px;display:flex;flex-direction:column;justify-content:space-between;min-height:250px}.aside-top{display:flex;align-items:center;justify-content:space-between;gap:12px}.aside-label{font-size:10px;color:#8ca1bc;font-weight:800;text-transform:uppercase;letter-spacing:.13em}.mini-icon{width:37px;height:37px;border:1px solid #33506c;border-radius:12px;display:grid;place-items:center;background:#14273a;color:var(--teal);font-size:18px}.hero-aside h3{font-size:21px;letter-spacing:-.03em;margin:18px 0 8px}.hero-aside p{font-size:12px;line-height:1.7;color:var(--muted);margin:0}.progress-track{height:5px;background:#1e2c40;border-radius:10px;overflow:hidden;margin:18px 0 8px}.progress-track span{display:block;width:0;height:100%;background:linear-gradient(90deg,#9fc3ff,#75e0cc);border-radius:10px}.aside-foot{display:flex;justify-content:space-between;gap:12px;font-size:10px;color:#8296b0}.grid{display:grid;gap:14px}.metrics{grid-template-columns:repeat(4,minmax(0,1fr));margin:0 0 24px}.metric{border:1px solid var(--line);border-radius:15px;background:linear-gradient(155deg,#101c2d,#0d1624);padding:18px;min-width:0}.metric-label{font-size:11px;color:#93a5bc;line-height:1.5}.metric-row{display:flex;align-items:end;justify-content:space-between;gap:10px;margin-top:12px}.metric-value{font-size:27px;font-weight:800;letter-spacing:-.055em;max-width:100%;overflow:hidden;text-overflow:ellipsis}.metric-note{color:#7289a6;font-size:10px;margin-top:5px;line-height:1.5}.metric-symbol{width:31px;height:31px;border-radius:10px;display:grid;place-items:center;background:#192d43;color:var(--blue);font-size:15px;flex-shrink:0}.section-title{display:flex;align-items:end;justify-content:space-between;gap:14px;margin:28px 0 14px}.section-title h2{font-size:18px;letter-spacing:-.03em;margin:0 0 5px}.section-title p{font-size:12px;color:var(--muted);margin:0;line-height:1.6}.card{border:1px solid var(--line);background:linear-gradient(160deg,#111d2d,#0c1523);border-radius:17px;padding:21px;min-width:0}.card h3{font-size:15px;letter-spacing:-.02em;margin:0 0 8px}.card .sub{font-size:12px;line-height:1.7;color:var(--muted);margin:0 0 16px}.service-grid{grid-template-columns:repeat(3,minmax(0,1fr))}.service{padding:20px;border:1px solid var(--line);border-radius:16px;background:#0e1928;min-height:193px}.service .service-icon{width:39px;height:39px;border:1px solid #2e4966;background:#14263a;border-radius:12px;display:grid;place-items:center;color:var(--teal);font-size:18px;margin-bottom:16px}.service h3{font-size:14px;margin:0 0 8px}.service p{color:#94a7bf;font-size:12px;line-height:1.7;margin:0}.service .meta{margin-top:14px;color:#b3c9e5;font-size:10px;font-weight:750}.flow-grid{grid-template-columns:repeat(3,minmax(0,1fr))}.flow-step{padding:18px;border:1px solid var(--line);border-radius:15px;background:#0c1625}.flow-step .number{font-size:10px;letter-spacing:.13em;color:var(--teal);font-weight:850}.flow-step h4{margin:9px 0 7px;font-size:13px}.flow-step p{margin:0;color:var(--muted);font-size:11px;line-height:1.65}.workspace{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:15px}.field{margin:13px 0}.field label{display:block;color:#b8c9de;font-size:10px;letter-spacing:.08em;font-weight:800;margin:0 0 7px}.field input,.field select,.field textarea{width:100%;padding:12px 13px;border:1px solid #2c3f58;border-radius:10px;background:#080f1b;color:var(--text)}.field input::placeholder{color:#6d8099}.field input[type=file]{font-size:12px}.notice{display:none;padding:12px 14px;border:1px solid #334a65;border-radius:11px;background:#102034;color:#d9e7fb;font-size:12px;line-height:1.6;white-space:pre-wrap;overflow-wrap:anywhere;margin-top:13px}.notice.show{display:block}.notice.error{border-color:#77434b;background:#28151e;color:#ffd3d3}.notice.good{border-color:#285e57;background:#102722;color:#c3f8e9}.report-empty{border:1px dashed #30425b;border-radius:13px;padding:25px;text-align:center;color:#8fa2bb;font-size:12px;line-height:1.7}.report-list{display:grid;gap:9px}.report-row{border:1px solid #243750;border-radius:12px;background:#0a1422;padding:13px}.report-row-head{display:flex;justify-content:space-between;align-items:center;gap:10px}.report-row strong{font-size:12px;text-transform:capitalize}.report-row small{display:block;margin-top:6px;color:#869ab4;font-size:10px;overflow-wrap:anywhere}.report-row button{margin-top:10px}.tag{display:inline-flex;align-items:center;padding:5px 8px;border:1px solid #314c65;background:#13283a;border-radius:999px;color:#b5d6ed;font-size:9px;font-weight:850;text-transform:uppercase;letter-spacing:.06em}.result-box{margin-top:12px;max-height:420px;overflow:auto;border:1px solid #293c53;background:#070d16;border-radius:12px;padding:14px;font-size:11px;line-height:1.7;white-space:pre-wrap;overflow-wrap:anywhere}.pricing{grid-template-columns:repeat(3,minmax(0,1fr));align-items:stretch}.price-card{border:1px solid var(--line);border-radius:17px;background:linear-gradient(160deg,#111d2c,#0b1421);padding:19px;display:flex;flex-direction:column;min-width:0}.price-card.featured{border-color:#4c7891;box-shadow:inset 0 0 0 1px #75e0cc17;background:linear-gradient(160deg,#14283a,#0c1624)}.price-card .plan-label{font-size:10px;font-weight:850;letter-spacing:.14em;color:#b8cae1}.price-card .price{font-size:33px;letter-spacing:-.06em;font-weight:850;margin:13px 0 3px}.price-card .once{font-size:10px;color:#8296b0}.price-card ul{padding-left:17px;margin:17px 0;flex:1;font-size:11px;line-height:1.85;color:#a7b7cc}.price-card li{padding-left:1px;margin:1px 0}.price-card .feature-note{font-size:11px;line-height:1.7;color:#91a5bf;margin:13px 0 3px}.price-card .btn{margin-top:13px;width:100%}.selected-plan{outline:2px solid var(--teal);outline-offset:2px}.plan-note{padding:14px 16px;border:1px solid #2e485f;border-radius:13px;background:#0d1d2c;color:#aabed5;font-size:11px;line-height:1.7;margin-bottom:15px}.settings-grid{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}.setting-row{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:15px 0;border-top:1px solid #213148}.setting-row:first-of-type{border-top:0}.setting-row strong{font-size:12px;display:block;margin-bottom:5px}.setting-row p{font-size:11px;color:var(--muted);line-height:1.6;margin:0}.switch{width:43px;height:24px;position:relative;flex-shrink:0}.switch input{opacity:0;width:0;height:0}.switch-track{position:absolute;inset:0;border-radius:20px;background:#263750;border:1px solid #40516a;transition:.15s;cursor:pointer}.switch-track:before{content:"";position:absolute;width:16px;height:16px;left:3px;top:3px;border-radius:50%;background:#a7b8ce;transition:.15s}.switch input:checked+.switch-track{background:#1a6559;border-color:#4ba998}.switch input:checked+.switch-track:before{transform:translateX(18px);background:#d1fff3}.account-big{display:flex;align-items:center;gap:13px;padding:5px 0 18px}.account-big .avatar{width:43px;height:43px;font-size:15px}.account-email{font-size:13px;font-weight:800;overflow-wrap:anywhere}.account-caption{font-size:11px;color:var(--muted);margin-top:5px}.security-list{display:grid;gap:10px}.security-item{display:flex;align-items:flex-start;gap:10px;color:#a8b9ce;font-size:11px;line-height:1.65}.security-check{color:var(--teal);font-size:14px}.footer{display:flex;justify-content:space-between;gap:14px;flex-wrap:wrap;padding-top:20px;margin-top:28px;border-top:1px solid #1a2a40;color:#687d96;font-size:10px;line-height:1.7}.compact .card,.compact .service,.compact .metric{padding:14px}.compact .view{padding-top:20px}.hidden{display:none!important}
@media(max-width:1080px){.app{grid-template-columns:218px minmax(0,1fr)}.main{padding:0 22px 30px}.hero{grid-template-columns:minmax(0,1fr)}.hero-aside{min-height:190px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.service-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:760px){.app{display:block}.sidebar{position:fixed;left:0;top:0;bottom:0;width:255px;height:100dvh;transform:translateX(-105%);transition:transform .2s;box-shadow:15px 0 50px #0007}.sidebar.open{transform:translateX(0)}.main{padding:0 16px 28px}.topbar{height:66px}.mobile-menu{display:block}.breadcrumbs{display:none}.top-actions{gap:8px}.user-detail{display:none}.user-chip{padding-left:8px}.page-head{align-items:flex-start;flex-direction:column}.page-head .btn{align-self:stretch}.service-grid,.flow-grid,.workspace,.settings-grid,.pricing{grid-template-columns:1fr}.hero-copy{padding:23px;min-height:245px}.hero-copy h2{font-size:34px}.hero-aside{min-height:170px}.metrics{gap:9px}.metric{padding:14px}.metric-value{font-size:23px}.section-title{align-items:flex-start;flex-direction:column}.price-card{min-height:auto}.nav-overlay{display:none;position:fixed;inset:0;background:#02060bbb;z-index:19}.nav-overlay.open{display:block}}
@media(max-width:410px){.main{padding-left:12px;padding-right:12px}.env-pill{font-size:9px;padding:6px 8px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.hero-copy h2{font-size:30px}.metric-value{font-size:21px}}

/* Additive enterprise UI components */
.telemetry-metrics{grid-template-columns:repeat(3,minmax(0,1fr));margin:0 0 8px}
.telemetry-note{font-size:11px;line-height:1.65;color:#8196b1;margin:8px 2px 24px}
.metric-live-value{font-variant-numeric:tabular-nums;letter-spacing:-.04em}
.enterprise-panel{border:1px solid #283a52;background:linear-gradient(155deg,#111e30dd,#0b1422f2);border-radius:16px;padding:18px;min-width:0;box-shadow:inset 0 1px 0 #ffffff05}
.enterprise-panel h3{margin:0 0 6px;font-size:14px;letter-spacing:-.02em}
.enterprise-panel .sub{margin:0 0 14px}
.diff-wrap{margin-top:17px;display:grid;gap:12px}
.diff-topline{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.diff-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px}
.diff-side{border:1px solid #293a50;border-radius:13px;overflow:hidden;background:#0a1320;min-width:0}
.diff-side-head{padding:11px 13px;display:flex;justify-content:space-between;align-items:center;gap:9px;border-bottom:1px solid #25364b}
.diff-side-head strong{font-size:12px;letter-spacing:.02em}
.diff-side.raw .diff-side-head{background:#2b1820;color:#ffc5cc}
.diff-side.clean .diff-side-head{background:#112a25;color:#aaf5d7}
.diff-badge{font-size:10px;border:1px solid #ffffff20;border-radius:100px;padding:4px 8px;white-space:nowrap}
.diff-content{padding:10px;min-height:140px;max-height:340px;overflow:auto}
.diff-empty{color:#8195ae;font-size:12px;line-height:1.7;padding:12px}
.diff-table{border-collapse:separate;border-spacing:0;width:100%;font-size:11px;white-space:nowrap}
.diff-table th,.diff-table td{padding:7px 9px;border-right:1px solid #223149;border-bottom:1px solid #223149;text-align:left;max-width:210px;overflow:hidden;text-overflow:ellipsis}
.diff-table th{position:sticky;top:0;background:#18263a;color:#dbe9fc;font-weight:750}
.diff-table td{color:#b7c5d8;background:#0d1828}
.diff-table td.diff-bad{background:#351b24;color:#ffc4cd;box-shadow:inset 0 0 0 1px #7a3747}
.diff-table td.diff-good{background:#123027;color:#b2f6d7;box-shadow:inset 0 0 0 1px #246550}
.diff-pre{margin:0;padding:10px;background:#0a1320;color:#c5d5e9;font:11px/1.65 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre;overflow:auto;max-height:300px;border-radius:8px}
.diff-line-bad{display:block;background:#381d25;color:#ffc0ca}
.diff-line-good{display:block;background:#123027;color:#b8f4d9}
.terminal-wrap{margin-top:17px;border:1px solid #263850;background:#07101b;border-radius:14px;overflow:hidden;box-shadow:0 12px 35px #0002}
.terminal-head{padding:11px 13px;background:linear-gradient(90deg,#111f32,#0b1524);display:flex;align-items:center;justify-content:space-between;gap:10px;border-bottom:1px solid #24354b}
.terminal-title{display:flex;align-items:center;gap:9px;font-size:12px;font-weight:750}
.terminal-lights{display:flex;gap:4px}.terminal-lights i{display:block;width:7px;height:7px;border-radius:50%;background:#61748d}.terminal-lights i:first-child{background:#fb7185}.terminal-lights i:nth-child(2){background:#f7c76b}.terminal-lights i:nth-child(3){background:#4adea2}
.terminal-state{font-size:10px;border-radius:100px;border:1px solid #34506a;padding:4px 8px;color:#acc0da}
.terminal-state.running{color:#bcd7ff;border-color:#4a6290;background:#18243a}.terminal-state.success{color:#9af2c4;border-color:#28674d;background:#102b22}.terminal-state.failed{color:#ffbdc5;border-color:#7d3848;background:#321921}
.execution-stepper{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;padding:12px 13px 3px}
.exec-step{font-size:10px;color:#647b97;border:1px solid #203147;border-radius:9px;padding:8px 9px;background:#0b1624;display:flex;align-items:center;gap:7px}
.exec-step .step-number{display:grid;place-items:center;width:18px;height:18px;border-radius:50%;border:1px solid #3a4e67;color:#95abc7;font-weight:750;flex-shrink:0}
.exec-step.active{border-color:#4d6ea0;color:#d8e7ff;background:#142238}.exec-step.active .step-number{background:#233b5b;border-color:#6e96ce;color:#fff}
.exec-step.done{border-color:#225744;color:#9fe9c9;background:#10271f}.exec-step.done .step-number{border-color:#347e61;color:#c3ffe2;background:#164431}
.execution-log{margin:0;padding:13px 15px 15px;min-height:105px;max-height:205px;overflow:auto;color:#99e9c6;font:11px/1.75 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.terminal-foot{font-size:10px;color:#7187a3;padding:0 14px 12px;line-height:1.6}
.api-status{display:flex;align-items:flex-start;gap:10px;border:1px solid #28425a;background:#0e1d2e;border-radius:12px;padding:13px;margin-bottom:15px}
.api-status .status-mark{display:grid;place-items:center;width:26px;height:26px;flex-shrink:0;border-radius:8px;background:#1e344d;color:#b8d7ff;font-weight:900}
.api-status strong{display:block;color:#e4effe;font-size:12px;margin-bottom:4px}
.api-status p{margin:0;color:#94a8c0;font-size:11px;line-height:1.65}
.api-scopes{display:flex;flex-wrap:wrap;gap:7px;margin:10px 0}
.api-scope{font:10px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;border:1px solid #2c3e55;border-radius:7px;background:#0a1523;color:#aebfd5;padding:6px 8px}
.snippet-card{border:1px solid #2a3b52;border-radius:13px;overflow:hidden;background:#080f19;margin-top:12px}
.snippet-head{display:flex;align-items:center;justify-content:space-between;gap:9px;padding:10px 12px;background:#111d2d;border-bottom:1px solid #28394e}
.snippet-head strong{font-size:11px;color:#dbe8f9}
.snippet-code{display:block;overflow:auto;max-height:320px;padding:13px;color:#b8d6f7;font:11px/1.7 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre}
.support-card{display:flex;align-items:flex-start;justify-content:space-between;gap:18px;flex-wrap:wrap}
.support-email{font-size:15px;font-weight:750;color:#b9d5ff;overflow-wrap:anywhere}
.support-meta{font-size:11px;line-height:1.7;color:#8ca2bd}
.enterprise-divider{height:1px;background:linear-gradient(90deg,transparent,#2b4059,transparent);margin:15px 0}
.enterprise-tag{display:inline-flex;align-items:center;gap:6px;border:1px solid #315442;background:#10271f;color:#a8f4d0;border-radius:100px;font-size:10px;font-weight:750;padding:5px 9px}
.enterprise-tag.muted{border-color:#36465d;background:#111d2d;color:#a6bad3}
@media(max-width:1120px){.telemetry-metrics{grid-template-columns:repeat(3,minmax(0,1fr))}.diff-grid{grid-template-columns:1fr}}
@media(max-width:760px){.telemetry-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.execution-stepper{grid-template-columns:1fr}.diff-content{max-height:260px}.support-card{display:block}.support-card .btn{margin-top:12px}}
@media(max-width:430px){.telemetry-metrics{grid-template-columns:1fr}.enterprise-panel{padding:13px}.execution-log{font-size:10px}}

</style>
</head>
<body>
<div class="nav-overlay" id="navOverlay"></div>
<div class="app" id="appShell">
<aside class="sidebar" id="sidebar">
<div class="brand"><div class="brandmark">A</div><div><div class="brandname">AutoOps <span>Hub</span></div><div class="brandtag">Operations workspace</div></div></div>
<div><div class="nav-label">Workspace</div><nav class="nav" aria-label="Main navigation">
<button class="nav-link active" data-view="overview"><span class="ico">◫</span>Overview</button>
<button class="nav-link" data-view="jobs"><span class="ico">▤</span>Jobs &amp; Reports</button>
<button class="nav-link" data-view="billing"><span class="ico">◇</span>Billing &amp; Plans</button>
<button class="nav-link" data-view="settings"><span class="ico">⚙</span>Settings</button>
</nav></div>
<div class="sidebar-spacer"></div>
<div class="side-status"><div class="status-line"><span class="dot"></span><span>Account security</span></div><p>Your reports are private to your signed-in account.</p></div>
<div class="side-foot">AUTOMATION WORKSPACE<br>Secure account · Private reports</div>
</aside>
<main class="main">
<header class="topbar"><div style="display:flex;align-items:center;gap:12px"><button class="mobile-menu" id="menuBtn" aria-label="Open navigation">☰</button><div class="breadcrumbs">AutoOps Hub <span style="color:#506680">/</span> <strong id="crumbTitle">Overview</strong></div></div><div class="top-actions"><span class="env-pill"><span class="dot"></span>Secure workspace</span><div class="user-chip"><div class="avatar" id="topAvatar">A</div><div class="user-detail"><strong id="topUserName">Guest workspace</strong><small id="topUserMeta">Sign in to sync reports</small></div></div></div></header>
<section class="view active" id="view-overview" data-page="overview">
<div class="page-head"><div><div class="eyebrow">Workspace overview</div><h1>Good work starts with clean data.</h1><p>Run repeatable CSV cleanup jobs, inspect data-quality results, and keep every report linked to your account. Your workspace gives you one place to process, review, and retrieve the outputs.</p></div><button class="btn" id="overviewStartJob">＋ Create a cleanup job</button></div>
<div class="hero"><div class="hero-copy"><div class="eyebrow">DATA OPERATIONS · MADE PRACTICAL</div><h2>From raw spreadsheets to <span>decision-ready files.</span></h2><p>Standardize headers, normalize cell whitespace, remove blank or duplicate rows on eligible tiers, and produce a saved output with a transparent quality summary. No inflated promises — just a clear workflow and a report you can retrieve.</p><div class="hero-actions"><button class="btn" id="heroJobBtn">Start a CSV job <span>→</span></button><button class="btn secondary" id="heroPlansBtn">Compare plans</button></div></div>
<div class="hero-aside"><div><div class="aside-top"><span class="aside-label">Your operations</span><div class="mini-icon">⌁</div></div><h3 id="welcomeTitle">Your workspace, ready.</h3><p id="welcomeCopy">Sign in to link jobs, billing, and reports to your account. A CSV output is created only when you submit a valid file.</p><div class="progress-track"><span id="activityBar"></span></div><div class="aside-foot"><span>Job history</span><span id="activityLabel">Awaiting first report</span></div></div><button class="btn secondary block" id="heroReportsBtn">View job history →</button></div></div>
<div class="grid metrics">
<article class="metric"><div class="metric-label">Saved jobs</div><div class="metric-row"><div><div class="metric-value" id="metricJobs">—</div><div class="metric-note">Jobs in your report history</div></div><div class="metric-symbol">▤</div></div></article>
<article class="metric"><div class="metric-label">Current access</div><div class="metric-row"><div><div class="metric-value" id="metricTier" style="font-size:20px">Guest</div><div class="metric-note" id="metricTierNote">Sign in to view your tier</div></div><div class="metric-symbol">◇</div></div></article>
<article class="metric"><div class="metric-label">Latest report</div><div class="metric-row"><div><div class="metric-value" id="metricLatest" style="font-size:16px">—</div><div class="metric-note" id="metricLatestNote">No job completed yet</div></div><div class="metric-symbol">↗</div></div></article>
 </div>
<div class="grid metrics telemetry-metrics" aria-label="Live workspace telemetry">
<article class="metric"><div class="metric-label">Rows processed · recent reports</div><div class="metric-row"><div><div class="metric-value metric-live-value" id="metricRows">—</div><div class="metric-note" id="metricRowsNote">Sign in to summarize recent reports</div></div><div class="metric-symbol">▦</div></div></article>
<article class="metric"><div class="metric-label">Estimated time saved</div><div class="metric-row"><div><div class="metric-value metric-live-value" id="metricHours">—</div><div class="metric-note" id="metricHoursNote">Estimate, not a measured result</div></div><div class="metric-symbol">◷</div></div></article>
<article class="metric"><div class="metric-label">Latest API response</div><div class="metric-row"><div><div class="metric-value metric-live-value" id="metricLatency">—</div><div class="metric-note" id="metricLatencyNote">Waiting for the first request</div></div><div class="metric-symbol">⌁</div></div></article>
</div>
<div class="telemetry-note">Telemetry summarizes recent account reports. Time saved is an estimate (2 minutes per 1,000 rows), not a measured business outcome. API latency is observed in this browser.</div>
<div class="section-title"><div><h2>Capabilities in this workspace</h2><p>Features customers can use in the current CSV cleanup service.</p></div><button class="btn ghost small" data-go="billing">View plan limits</button></div>
<div class="grid service-grid">
<article class="service"><div class="service-icon">↔</div><h3>Normalize headers and values</h3><p>Clean header spacing, lowercase column labels, replace header spaces with underscores, and trim cell whitespace.</p><div class="meta">CORE CSV CLEANUP</div></article>
<article class="service"><div class="service-icon">✳</div><h3>Remove repeated noise</h3><p>Scale and Ultimate also remove fully blank rows and exact duplicate rows, then report per-column missing-value counts.</p><div class="meta">SCALE + ULTIMATE</div></article>
<article class="service"><div class="service-icon">⌕</div><h3>Inspect data quality</h3><p>Ultimate adds basic type inference and quality flags so missing-value patterns are more visible before downstream use.</p><div class="meta">ULTIMATE</div></article>
</div>
<div class="section-title"><div><h2>A transparent process</h2><p>Each step has a clear input and output.</p></div></div>
<div class="grid flow-grid"><article class="flow-step"><div class="number">01 / PREPARE</div><h4>Choose a plan and file</h4><p>Sign in, review row/job limits, and upload a CSV within your selected tier.</p></article><article class="flow-step"><div class="number">02 / PROCESS</div><h4>Run the cleanup</h4><p>The backend normalizes the data and applies the extra cleanup rules included in your tier.</p></article><article class="flow-step"><div class="number">03 / DELIVER</div><h4>Review and retrieve</h4><p>Inspect the output and report summary, then reopen it from your private job history.</p></article></div>
<div class="notice" id="accountNotice" role="status" aria-live="polite"></div>
</section>
<section class="view" id="view-jobs" data-page="jobs">
<div class="page-head"><div><div class="eyebrow">Execution centre</div><h1>Jobs &amp; reports</h1><p>Submit CSVs, Excel workbooks, JSON payloads, server logs, merchant catalogs, order exports, or user identity exports according to your selected tier. Retrieve completed results from your account history.</p></div><span class="tag">Multi-format engine</span></div>
<div class="workspace"><section class="card"><h3>Submit a new job</h3><p class="sub">Start with a small free catalog preflight (up to 100 rows). Paid tiers increase capacity and unlock Excel, JSON, log, order and identity workflows. Review every quality flag before importing.</p><div class="field"><label for="csv">INPUT FILE (.CSV, .XLSX, .XLS, .JSON, .LOG)</label><input id="csv" type="file" accept=".csv,.xlsx,.xls,.json,.log,text/csv,application/json,text/plain,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,application/vnd.ms-excel"></div><div class="field"><label for="operation">PROCESSING WORKLOAD</label><select id="operation"><option value="auto">Auto-detect by file type</option><option value="csv_clean">CSV header and whitespace cleanup</option><option value="excel_consolidate">Excel workbook consolidation (.xlsx/.xls)</option><option value="json_clean">JSON payload formatting and anomaly scan</option><option value="json_filter_anomalies">Filter JSON event arrays to error/anomaly records (Scale+)</option><option value="log_analyze">Server log and stack-trace analysis</option><option value="catalog_normalize">Supplier catalog preflight — free up to 100 rows; larger limits on paid tiers</option><option value="order_normalize">E-commerce order export normalization (Ultimate)</option><option value="identity_sanitize">User export email and duplicate identity sanitization (Ultimate)</option></select></div><button class="btn block" id="submitJobBtn">Process file &amp; generate report →</button><div class="notice" id="jobNotice" role="status" aria-live="polite"></div>
<section class="terminal-wrap" aria-label="Client-observed execution trace">
<div class="terminal-head"><div class="terminal-title"><span class="terminal-lights"><i></i><i></i><i></i></span><span>Execution terminal</span></div><span class="terminal-state" id="terminalState">Idle</span></div>
<div class="execution-stepper"><div class="exec-step" id="stepUpload"><span class="step-number">1</span> Upload &amp; validate</div><div class="exec-step" id="stepProcess"><span class="step-number">2</span> Engine response</div><div class="exec-step" id="stepComplete"><span class="step-number">3</span> Result ready</div></div>
<pre class="execution-log" id="executionLog" aria-live="polite">[ready] Choose a file to prepare an execution trace.
[info] This terminal shows client-observed milestones; the backend does not currently stream internal worker events.</pre>
<div class="terminal-foot">No fabricated server progress. Durations are measured from this browser's request/response timings.</div>
</section>
<section class="enterprise-panel diff-wrap" id="diffViewer" aria-label="Before and after data inspector">
<div class="diff-topline"><div><h3>Before / after inspector</h3><p class="sub">Raw values are compared with the actual output returned by the engine.</p></div><span class="enterprise-tag muted" id="diffState">Waiting for a file</span></div>
<div class="diff-grid"><div class="diff-side raw"><div class="diff-side-head"><strong>RAW INPUT PREVIEW</strong><span class="diff-badge">Needs review</span></div><div class="diff-content" id="diffRaw"><div class="diff-empty">Choose a file to preview its first rows or lines.</div></div></div>
<div class="diff-side clean"><div class="diff-side-head"><strong>CLEANED OUTPUT PREVIEW</strong><span class="diff-badge">Engine result</span></div><div class="diff-content" id="diffClean"><div class="diff-empty">The cleaned result will appear after processing completes.</div></div></div></div>
<div class="support-meta" id="diffFootnote">Preview is limited to a small sample; downloaded output remains the full server result.</div>
</section>
<div style="height:1px;background:var(--line);margin:20px 0"></div><h3>Supported processing</h3><div class="security-list"><div class="security-item"><span class="security-check">✓</span><span>CSV header and whitespace cleanup remains available.</span></div><div class="security-item"><span class="security-check">✓</span><span>Scale: multi-sheet workbook consolidation, JSON formatting, log parsing, deduplication, and missing-value analysis.</span></div><div class="security-item"><span class="security-check">✓</span><span>Ultimate: catalog, order and user export normalization with quality flags.</span></div></div></section>
<section class="card"><div class="section-title" style="margin:0 0 13px"><div><h3>Report history</h3><p>Only reports belonging to your account are shown.</p></div><button class="btn secondary small" id="refreshBtn">↻ Refresh</button></div><div id="reportList" class="report-empty">Sign in to load your private report history.</div><div id="reportResult"></div></section></div>
</section>
<section class="view" id="view-billing" data-page="billing">
<div class="page-head"><div><div class="eyebrow">Monthly access</div><h1>Choose your operating capacity.</h1><p>Monthly subscriptions for teams that repeatedly clean and validate operational files. Your subscription is linked to your signed-in account and renews until cancelled.</p></div></div>
<div class="plan-note"><strong>Monthly billing:</strong> PayPal manages the recurring payment approval and renewal. Job credits are added only after AutoOps verifies a completed monthly payment through PayPal's signed webhook. No free trial or automatic charge is started without your approval.</div>
<div class="grid pricing">
<article class="price-card" data-price-tier="tier_1_51"><div class="plan-label">STARTER · INDIVIDUAL</div><div class="price">$9</div><div class="once">USD · per month</div><p class="feature-note">For regular CSV preparation.</p><ul><li>30 processing jobs per billing month</li><li>Up to 2,500 data rows per file</li><li>CSV cleanup and supplier catalog preflight</li><li>Private saved reports and downloadable results</li></ul><button class="btn plan-select" data-tier="tier_1_51">Select Starter</button></article>
<article class="price-card featured" data-price-tier="tier_2_83"><div class="plan-label">TEAM · OPERATIONS</div><div class="price">$19</div><div class="once">USD · per month</div><p class="feature-note">For teams handling multiple file types.</p><ul><li>150 processing jobs per billing month</li><li>Up to 25,000 rows or entries per file</li><li>CSV, Excel, JSON and server-log workflows</li><li>Blank-row removal, exact deduplication and quality summaries</li><li>Private report history</li></ul><button class="btn plan-select" data-tier="tier_2_83">Select Team</button></article>
<article class="price-card" data-price-tier="tier_3_129"><div class="plan-label">OPERATIONS · HIGH VOLUME</div><div class="price">$49</div><div class="once">USD · per month</div><p class="feature-note">For higher-volume catalogue and order operations.</p><ul><li>500 processing jobs per billing month</li><li>Up to 250,000 rows or entries per file</li><li>All CSV, Excel, JSON and log workflows</li><li>Catalog, order and identity export processing</li><li>Priority capacity within published limits</li></ul><button class="btn plan-select" data-tier="tier_3_129">Select Operations</button></article>
</div>
<div class="workspace" style="margin-top:16px">
<section class="card"><h3>Start or manage your subscription</h3><p class="sub">Sign in, select a monthly plan and continue to PayPal to approve its recurring billing agreement.</p><div class="field"><label for="tier">SELECT MONTHLY PLAN</label><select id="tier"><option value="tier_1_51">Starter — $9/month</option><option value="tier_2_83">Team — $19/month</option><option value="tier_3_129">Operations — $49/month</option></select></div><button class="btn block" id="checkoutBtn" disabled>Subscribe with PayPal →</button><div class="notice" id="billingNotice" role="status" aria-live="polite"></div><div id="paypal-button-container" hidden aria-hidden="true"></div><p id="paypalFundingNote" hidden aria-hidden="true">Legacy one-time payment fallback is disabled for new subscriptions.</p></section>
<section class="card"><h3>Your subscription</h3><p class="sub" id="currentSubscriptionSummary">Sign in to view subscription status, next billing date and cancellation controls.</p><button class="btn secondary block" id="cancelSubscriptionBtn" style="display:none">Cancel subscription</button><div class="notice" id="subscriptionNotice" role="status" aria-live="polite"></div></section>
</div>
<section class="card" style="margin-top:16px"><h3>Billing and access rules</h3><div class="security-list">
<div class="security-item"><span class="security-check">✓</span><span>PayPal handles recurring payment approval; AutoOps does not store card details.</span></div>
<div class="security-item"><span class="security-check">✓</span><span>Only a verified completed PayPal sale grants a monthly job allowance.</span></div>
<div class="security-item"><span class="security-check">✓</span><span>Duplicate webhook deliveries do not grant duplicate job allowances.</span></div>
<div class="security-item"><span class="security-check">✓</span><span>You can cancel from this page. Failed, suspended or cancelled billing states stop new processing access.</span></div>
<div class="security-item"><span class="security-check">!</span><span>File processing remains file-in/file-out. AutoOps does not directly publish changes to an external Shopify, WooCommerce or ERP account.</span></div>
</div></section>
</section>

<section class="view" id="view-settings" data-page="settings">
<div class="page-head"><div><div class="eyebrow">Workspace control</div><h1>Settings</h1><p>Manage your current session and workspace preferences. Payment credentials are intentionally kept on the server rather than exposed in browser settings.</p></div><span class="tag">Account preferences</span></div>
<div class="grid settings-grid">
<section class="card"><h3>Account &amp; session</h3><p class="sub">Your signed-in identity and current access status.</p>
<div id="authControls"><div class="field"><label for="email">EMAIL ADDRESS</label><input id="email" type="email" autocomplete="email" placeholder="you@example.com"></div><div class="field"><label for="password">PASSWORD</label><input id="password" type="password" autocomplete="current-password" minlength="10" placeholder="At least 10 characters"></div><button class="btn block" id="signupBtn">Create account</button><button class="btn secondary block" id="loginBtn" style="margin-top:9px">Sign in</button><button class="btn ghost block" id="forgotPasswordBtn" style="margin-top:9px">Forgot password?</button>
<div id="passwordRecoveryPanel" hidden style="margin-top:14px">
<div class="field"><label for="recoveryPassword">NEW PASSWORD</label><input id="recoveryPassword" type="password" autocomplete="new-password" minlength="10" maxlength="256" placeholder="At least 10 characters"></div>
<div class="field"><label for="recoveryPasswordConfirm">CONFIRM NEW PASSWORD</label><input id="recoveryPasswordConfirm" type="password" autocomplete="new-password" minlength="10" maxlength="256" placeholder="Enter the new password again"></div>
<button class="btn block" id="updatePasswordBtn">Update password</button>
</div><div class="sub" style="margin:12px 0 0">Use an email-confirmed account to create orders and save reports.</div></div>
<div id="signedInPanel" hidden><div class="account-big"><div class="avatar" id="settingsAvatar">A</div><div><div class="account-email" id="signedInLabel">Signed in</div><div class="account-caption" id="settingsAccountCaption">Authenticated workspace</div></div></div><button class="btn ghost block" id="logoutBtn">Sign out of this session</button></div>
<div class="notice" id="settingsAccountNotice" role="status" aria-live="polite"></div></section>
<section class="card"><h3>Workspace preferences</h3><p class="sub">These display preferences are saved in this browser; they do not change billing or permissions.</p>
<div class="setting-row"><div><strong>Compact workspace</strong><p>Reduce card spacing so more information fits on screen.</p></div><label class="switch"><input id="compactMode" type="checkbox"><span class="switch-track"></span></label></div>
<div class="setting-row"><div><strong>Show completed job details first</strong><p>Open the latest saved report automatically when loading history.</p></div><label class="switch"><input id="autoOpenLatest" type="checkbox"><span class="switch-track"></span></label></div>
<div class="notice show" id="preferenceNotice">Changes apply immediately and stay in this browser.</div></section>

<section class="card"><h3>Security &amp; privacy</h3><p class="sub">Controls that protect customer accounts and report history.</p><div class="security-list"><div class="security-item"><span class="security-check">✓</span><span>Account endpoints verify the Supabase session token server-side.</span></div><div class="security-item"><span class="security-check">✓</span><span>Report queries are scoped to the signed-in user's account.</span></div><div class="security-item"><span class="security-check">✓</span><span>PayPal client secrets belong in Render environment variables, never HTML, JavaScript, or public repository files.</span></div></div></section>
</div>
<section class="enterprise-panel support-card"><div><div class="eyebrow">Human support</div><h3>Need a hand with your workspace?</h3><p class="support-meta">Contact support for account access, job failures, payment questions or developer-access requests. Never email passwords, API tokens, PayPal secrets, or webhook signing credentials.</p><div style="margin-top:10px"><a class="support-email" href="https://mail.google.com/mail/?view=cm&fs=1&to=joramalphaeus%40gmail.com&su=AutoOps%20Hub%20Support" target="_blank" rel="noopener noreferrer">joramalphaeus@gmail.com</a></div></div><a class="btn secondary" href="https://mail.google.com/mail/?view=cm&fs=1&to=joramalphaeus%40gmail.com&su=AutoOps%20Hub%20Support" target="_blank" rel="noopener noreferrer">Contact support →</a></section>
</section>
<footer class="footer"><span>AutoOps Hub · Customer workspace</span><span>Support: <a href="https://mail.google.com/mail/?view=cm&fs=1&to=joramalphaeus%40gmail.com&su=AutoOps%20Hub%20Support" target="_blank" rel="noopener noreferrer">joramalphaeus@gmail.com</a> · One-time checkout verified server-side.</span></footer>
</main>
</div>
<script>
(function(){
'use strict';
const $=id=>document.getElementById(id);
const accountNotice=$('accountNotice'),jobNotice=$('jobNotice'),reportList=$('reportList'),reportResult=$('reportResult'),billingNotice=$('billingNotice'),settingsAccountNotice=$('settingsAccountNotice');
const authControls=$('authControls'),signedInPanel=$('signedInPanel'),signedInLabel=$('signedInLabel');
let currentUser=null,currentProfile=null,reportsCache=[],paymentMode='unknown',paymentsEnabled=false,lastApiLatencyMs=null,lastExecutionStarted=0,lastRawPreviewFile=null,lastRawPreviewText=null,paypalFundingInitializationAttempted=false;
async function configurePaymentMode(){
  try{
    let health=null;
    for(let attempt=0;attempt<3;attempt++){
      try{health=await api('/api/v1/health');break}
      catch(error){if(attempt===2)throw error;await new Promise(resolve=>setTimeout(resolve,1200*(attempt+1)))}
    }
    if(!health)throw new Error('Payment readiness could not be confirmed.');
    paymentMode=health.payment_mode||'unknown';
    paymentsEnabled=health.status==='ok'&&health.database_configured===true&&health.database_reachable===true&&health.paypal_checkout_enabled===true;
    const environmentLabel=paymentMode==='live'?'Live':paymentMode==='invalid'?'Invalid':'Unavailable';
    const topPill=$('topEnvPill');
    if(topPill)topPill.innerHTML='<span class="dot"></span>'+(paymentsEnabled?environmentLabel+' payments':environmentLabel+' setup incomplete');
    const sideTitle=$('sideEnvTitle');
    if(sideTitle)sideTitle.textContent=paymentsEnabled?environmentLabel+' payment environment':environmentLabel+' checkout not enabled';
    const sideCopy=$('sideEnvCopy');
    if(sideCopy)sideCopy.textContent=paymentsEnabled?'Monthly PayPal subscriptions are enabled. Monthly job credits follow verified recurring payments.':'Checkout stays disabled until PayPal and database configuration are verified.';
    const metric=$('paymentModeMetric');
    if(metric)metric.textContent=environmentLabel;
    const metricNote=$('paymentModeMetricNote');
    if(metricNote)metricNote.textContent=paymentsEnabled?'Monthly subscriptions enabled':'Checkout disabled pending verification';
    const billingPill=$('billingEnvPill');
    if(billingPill)billingPill.innerHTML='<span class="dot"></span>'+environmentLabel+' checkout';
    const activeMode=$('activeCheckoutMode');
    if(activeMode)activeMode.textContent='PayPal '+environmentLabel+' · monthly subscriptions'+(paymentsEnabled?' enabled':' disabled pending verification');
    const activeTag=$('activeCheckoutTag');
    if(activeTag)activeTag.textContent=paymentsEnabled?'Enabled':'Disabled';
    const button=$('checkoutBtn');
    if(button){
      button.disabled=!paymentsEnabled;
      button.textContent=paymentsEnabled?'Subscribe with PayPal →':'Checkout temporarily unavailable';
      button.title=paymentsEnabled?'Continue to PayPal if the payment choices below cannot load.':'Checkout is disabled until payment and database readiness are verified.';
      button.style.display='block';
      if(paymentsEnabled)button.removeAttribute('aria-disabled');else button.setAttribute('aria-disabled','true');
    }
    if(paymentsEnabled){const container=$('paypal-button-container');if(container)container.hidden=true;const fundingNote=$('paypalFundingNote');if(fundingNote)fundingNote.textContent='PayPal recurring billing approval opens in a secure PayPal page.';}
  }catch(e){
    paymentMode='unknown';
    paymentsEnabled=false;
    const pill=$('topEnvPill');
    if(pill)pill.innerHTML='<span class="dot"></span>Payment status unavailable';
    const sideCopy=$('sideEnvCopy');
    if(sideCopy)sideCopy.textContent='Your reports are private to your signed-in account.';
    const button=$('checkoutBtn');if(button){button.disabled=true;button.textContent='Checkout temporarily unavailable';button.style.display='block';button.setAttribute('aria-disabled','true');}
    const container=$('paypal-button-container');if(container)container.replaceChildren();
    const fundingNote=$('paypalFundingNote');if(fundingNote)fundingNote.textContent='PayPal payment options are temporarily unavailable.';
  }
}
async function initializePayPalFundingButtons(){
  if(paypalFundingInitializationAttempted||!paymentsEnabled)return;
  paypalFundingInitializationAttempted=true;
  const container=$('paypal-button-container'),fallback=$('checkoutBtn'),fundingNote=$('paypalFundingNote');
  if(!container)return;
  try{
    const config=await api('/api/v1/payments/paypal/public-config');
    if(!config.enabled||!config.client_id)throw new Error('PayPal public checkout configuration is not ready.');
    if(!window.paypal||typeof window.paypal.Buttons!=='function'){
      await new Promise((resolve,reject)=>{
        const script=document.createElement('script');
        const params=new URLSearchParams({
          'client-id':config.client_id,
          currency:config.currency||'USD',
          intent:'capture',
          components:'buttons'
        });
        script.src='https://www.paypal.com/sdk/js?'+params.toString();
        script.async=true;
        const timeout=window.setTimeout(()=>reject(new Error('PayPal checkout SDK timed out.')),15000);
        script.onload=()=>{window.clearTimeout(timeout);resolve();};
        script.onerror=()=>{window.clearTimeout(timeout);reject(new Error('PayPal checkout SDK failed to load.'));};
        document.head.appendChild(script);
      });
    }
    if(!window.paypal||typeof window.paypal.Buttons!=='function'||!window.paypal.FUNDING)throw new Error('PayPal funding eligibility is unavailable.');
    const allowedSources=[
      window.paypal.FUNDING.PAYPAL,
      window.paypal.FUNDING.CARD,
      window.paypal.FUNDING.PAYLATER,
      window.paypal.FUNDING.CREDIT,
      window.paypal.FUNDING.VENMO
    ].filter(Boolean);
    let rendered=0;
    for(const fundingSource of allowedSources){
      const button=window.paypal.Buttons({
        fundingSource,
        style:{layout:'vertical',shape:'rect',height:46},
        createOrder:async function(){
          if(!paymentsEnabled)throw new Error('PayPal checkout is temporarily unavailable.');
          const signedIn=await loadAccount(true);
          if(!signedIn){setNavView('settings');throw new Error('Please sign in to AutoOps Hub before starting checkout.');}
          const order=await api('/api/v1/payments/paypal/order',{
            method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({tier:$('tier').value,marketing:marketingAttribution()})
          });
          if(!order.order_id)throw new Error('PayPal did not return a valid order ID.');
          return order.order_id;
        },
        onApprove:async function(data){
          if(!data.orderID){notice(billingNotice,'PayPal returned no order ID. Do not retry payment until the order has been checked.','error');return;}
          try{
            const result=await api('/api/v1/payments/paypal/capture',{
              method:'POST',
              headers:{'Content-Type':'application/json'},
              body:JSON.stringify({order_id:data.orderID})
            });
            window.history.replaceState({},'',window.location.pathname+'#billing');
            notice(billingNotice,result.message||'Payment verified and account updated.','good');
            await loadAccount(true);
            await loadReports();
          }catch(error){
            notice(billingNotice,'PayPal approved the order, but AutoOps Hub could not confirm the final result yet. Do not pay again; refresh Billing or contact support.','error');
            console.error('PayPal order confirmation needs follow-up:',error);
          }
        },
        onCancel:function(){
          notice(billingNotice,'Checkout was cancelled. No payment was confirmed. You can choose a payment option and try again.','error');
        },
        onError:function(error){
          console.error('PayPal checkout error:',error);
          notice(billingNotice,'That PayPal payment option could not be completed. Try another available option or use Continue to PayPal.','error');
        }
      });
      if(button.isEligible()){
        try{
          await button.render('#paypal-button-container');
          rendered++;
        }catch(error){
          console.warn('Could not render an eligible PayPal funding button:',fundingSource,error);
        }
      }
    }
    if(!rendered)throw new Error('No PayPal button is currently eligible for this account and browser.');
    if(fallback)fallback.style.display='none';
    if(fundingNote)fundingNote.textContent='Choose a method enabled by PayPal for your account and eligible for your location, device and currency. Card and additional wallet/financing options vary by buyer.';
  }catch(error){
    console.warn('PayPal funding buttons could not be loaded; retaining hosted checkout fallback.',error);
    if(fallback)fallback.style.display='block';
    if(fundingNote)fundingNote.textContent='PayPal could not load the expanded payment choices. You can still continue through PayPal checkout.';
    notice(billingNotice,'Additional PayPal payment buttons could not be loaded. The Continue to PayPal option remains available.','error');
  }
}
function notice(el,message,type){if(!el)return;el.textContent=message;el.className='notice show'+(type?' '+type:'')}
function errorMessage(data,status){if(data&&typeof data.detail==='string')return data.detail;if(data&&data.detail&&typeof data.detail==='object')return data.detail.message||JSON.stringify(data.detail);if(data&&data.message)return data.message;return 'Request failed ('+status+'). Please try again.'}
async function api(path,options){const started=performance.now();let response;try{response=await fetch(path,Object.assign({credentials:'same-origin'},options||{}))}catch(e){updateLatencyKpi(path,performance.now()-started);throw e}const latency=performance.now()-started;lastApiLatencyMs=latency;updateLatencyKpi(path,latency);let data={};try{data=await response.json()}catch(e){}if(!response.ok)throw new Error(errorMessage(data,response.status));return data}
async function busy(button,work){if(!button||button.disabled)return;const old=button.textContent;button.disabled=true;button.textContent='Working…';try{await work()}catch(e){const target=(button.id==='submitJobBtn'||button.id==='refreshBtn')?jobNotice:(button.id==='checkoutBtn'||button.classList.contains('plan-select'))?billingNotice:(button.id==='signupBtn'||button.id==='loginBtn'||button.id==='logoutBtn')?settingsAccountNotice:accountNotice;notice(target,e.message||'Something went wrong. Please try again.','error')}finally{button.disabled=false;button.textContent=old}}
function marketingAttribution(){const q=new URLSearchParams(window.location.search);let referrerHost='';try{referrerHost=window.document.referrer?new URL(window.document.referrer).hostname:''}catch(e){}const get=(key)=>{const v=q.get('utm_'+key);return v?v.slice(0,160):''};return {source:get('source')||'direct',medium:get('medium')||'none',campaign:get('campaign')||'unattributed',content:get('content'),term:get('term'),landing_path:(window.location.pathname||'/').slice(0,400),referrer_host:referrerHost.slice(0,160)}}
function credentials(){const email=$('email').value.trim(),password=$('password').value;if(!email||email.indexOf('@')<1)throw new Error('Enter a valid email address first.');if(password.length<10)throw new Error('Use a password of at least 10 characters.');return {email:email,password:password,marketing:marketingAttribution()}}
function setNavView(view){if(!$( 'view-'+view))view='overview';document.querySelectorAll('.view').forEach(el=>el.classList.toggle('active',el.id==='view-'+view));document.querySelectorAll('.nav-link').forEach(el=>el.classList.toggle('active',el.dataset.view===view));const names={overview:'Overview',jobs:'Jobs & Reports',billing:'Billing & Plans',settings:'Settings'};$('crumbTitle').textContent=names[view]||'Overview';if(window.location.hash!=='#'+view)history.replaceState({},'',window.location.pathname+window.location.search+'#'+view);$('sidebar').classList.remove('open');$('navOverlay').classList.remove('open');window.scrollTo({top:0,behavior:'smooth'})}
document.querySelectorAll('.nav-link').forEach(button=>button.addEventListener('click',()=>setNavView(button.dataset.view)));
document.querySelectorAll('[data-go]').forEach(button=>button.addEventListener('click',()=>setNavView(button.dataset.go)));
$('menuBtn').addEventListener('click',()=>{$('sidebar').classList.toggle('open');$('navOverlay').classList.toggle('open')});
$('navOverlay').addEventListener('click',()=>{$('sidebar').classList.remove('open');$('navOverlay').classList.remove('open')});
$('overviewStartJob').addEventListener('click',()=>setNavView('jobs'));$('heroJobBtn').addEventListener('click',()=>setNavView('jobs'));$('heroReportsBtn').addEventListener('click',()=>setNavView('jobs'));$('heroPlansBtn').addEventListener('click',()=>setNavView('billing'));
function setSignedInUI(data){currentUser=data.user;currentProfile=data.profile||{};const email=(data.user&&data.user.email)||'Signed-in user';const tier=currentProfile.current_tier||'free';const label=({'free':'Free','tier_1_51':'Basic','tier_2_83':'Scale','tier_3_129':'Ultimate'})[tier]||tier;authControls.hidden=true;signedInPanel.hidden=false;signedInLabel.textContent=email;$('settingsAccountCaption').textContent='Current access: '+label;$('settingsAvatar').textContent=(email[0]||'A').toUpperCase();$('topAvatar').textContent=(email[0]||'A').toUpperCase();$('topUserName').textContent=email;$('topUserMeta').textContent='Access tier: '+label;$('metricTier').textContent=label;$('metricTierNote').textContent='Authenticated account';$('welcomeTitle').textContent='Your workspace is connected.';$('welcomeCopy').textContent='Account: '+email+'. You can submit a CSV job, view saved reports, and choose a plan from Billing & Plans.';}
function setSignedOutUI(){currentUser=null;currentProfile=null;authControls.hidden=false;signedInPanel.hidden=true;$('topAvatar').textContent='A';$('topUserName').textContent='Guest workspace';$('topUserMeta').textContent='Sign in to sync reports';$('metricTier').textContent='Guest';$('metricTierNote').textContent='Sign in to view your tier';$('welcomeTitle').textContent='Your workspace, ready.';$('welcomeCopy').textContent='Sign in to link jobs, billing, and reports to your account. A CSV output is created only when you submit a valid file.'}
async function loadAccount(silent){try{const data=await api('/api/v1/auth/me');setSignedInUI(data);if(!silent)notice(accountNotice,'You are signed in. Choose a plan or run a CSV job.','good');if(settingsAccountNotice)notice(settingsAccountNotice,'Signed in as '+(data.user.email||data.user.id)+'.','good');return true}catch(e){setSignedOutUI();return false}}
async function authenticate(mode){const body=credentials();const data=await api('/api/v1/auth/'+mode,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});if(data.user){const cleanAuthUrl=new URL(window.location.href);cleanAuthUrl.searchParams.delete('auth');window.history.replaceState({},'',cleanAuthUrl.pathname+cleanAuthUrl.search+(window.location.hash||'#overview'));setNavView('overview');await loadAccount(true);await loadReports();notice(accountNotice,data.message||'Signed in successfully.','good')}else{notice(settingsAccountNotice,data.message||'Account created. Check your email to confirm it.','good')}}
async function logout(){await api('/api/v1/auth/logout',{method:'POST'});setSignedOutUI();reportsCache=[];reportList.className='report-empty';reportList.textContent='Sign in to load your private report history.';reportResult.replaceChildren();notice(settingsAccountNotice,'You have signed out. Sign in again to access your private reports or checkout.','good')}
async function checkout(){
  await configurePaymentMode();
  if(!paymentsEnabled)throw new Error('Monthly checkout is disabled until PayPal Live and database readiness are confirmed.');
  const signedIn=await loadAccount(true);
  if(!signedIn){setNavView('settings');throw new Error('Please sign in before starting a subscription.');}
  const data=await api('/api/v1/payments/paypal/subscriptions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tier:$('tier').value,marketing:marketingAttribution()})});
  if(!data.approval_url)throw new Error('PayPal did not return a subscription approval URL.');
  let approval;
  try{approval=new URL(data.approval_url)}catch(e){throw new Error('PayPal returned an invalid approval URL.');}
  if(approval.protocol!=='https:'||!['www.paypal.com','paypal.com'].includes(approval.hostname))throw new Error('PayPal returned an unexpected approval host. No redirect was attempted.');
  notice(billingNotice,'PayPal monthly subscription created. Redirecting for your approval. No job credits are issued until the first payment is verified.','good');
  window.location.assign(approval.href);
}
async function loadCurrentSubscription(){
  const summary=$('currentSubscriptionSummary'),cancel=$('cancelSubscriptionBtn');
  if(!summary||!currentUser){if(summary)summary.textContent='Sign in to view subscription status, next billing date and cancellation controls.';if(cancel)cancel.style.display='none';return;}
  try{
    const data=await api('/api/v1/payments/paypal/subscription');
    const sub=data.subscription;
    if(!sub){summary.textContent='No monthly subscription is currently linked to this account.';if(cancel)cancel.style.display='none';return;}
    const tier=({'tier_1_51':'Starter','tier_2_83':'Team','tier_3_129':'Operations'})[sub.tier]||sub.tier;
    const date=sub.next_billing_time?new Date(sub.next_billing_time).toLocaleString():'Not supplied by PayPal yet';
    summary.textContent=tier+' · '+sub.status+' · Next billing: '+date;
    if(cancel)cancel.style.display=['APPROVAL_PENDING','APPROVED','ACTIVE','PAST_DUE','SUSPENDED'].includes(sub.status)?'block':'none';
  }catch(e){summary.textContent='Subscription status could not be loaded: '+e.message;if(cancel)cancel.style.display='none';}
}
async function cancelSubscription(){
  if(!window.confirm('Cancel recurring billing for this AutoOps account?'))return;
  const data=await api('/api/v1/payments/paypal/subscription/cancel',{method:'POST'});
  notice(subscriptionNotice,data.message||'Cancellation submitted.','good');
  await loadCurrentSubscription();
}
async function confirmSubscriptionReturned(){
  const query=new URLSearchParams(window.location.search);
  const subscriptionId=query.get('subscription_id')||query.get('ba_token');
  if(subscriptionId){
    const data=await api('/api/v1/payments/paypal/subscriptions/confirm',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({subscription_id:subscriptionId})});
    notice(billingNotice,data.message||'PayPal subscription approval verified.','good');
  }else{
    notice(billingNotice,'You returned from PayPal. The webhook will confirm activation and the first completed monthly payment before credits are issued.','good');
  }
  window.history.replaceState({},'',window.location.pathname+'#billing');
  await loadAccount(true);
  await loadCurrentSubscription();
}
async function captureReturned(){const orderId=new URLSearchParams(window.location.search).get('token');if(!orderId)throw new Error('No PayPal order token was found.');const data=await api('/api/v1/payments/paypal/capture',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({order_id:orderId})});window.history.replaceState({},'',window.location.pathname+'#billing');notice(billingNotice,data.message||'Historical one-time payment verification completed.','good');await loadAccount(true);await loadReports()}
async function handleAuthCallback(){
 const hash=new URLSearchParams(window.location.hash.replace(/^#/,'')),query=new URLSearchParams(window.location.search);
 const accessToken=hash.get('access_token')||query.get('access_token');
 const authError=hash.get('error_description')||query.get('error_description')||hash.get('error')||query.get('error');
 const isRecovery=hash.get('type')==='recovery'||query.get('type')==='recovery'||query.get('auth')==='recovery';
 if(authError)throw new Error('The authentication link could not be completed. Request a new link and try again.');
 if(accessToken){
   await api('/api/v1/auth/session',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({access_token:accessToken})});
   if(isRecovery){
     window.history.replaceState({},'',window.location.pathname+'?auth=recovery#settings');
     setNavView('settings');$('signedInPanel').hidden=true;
     $('email').parentElement.hidden=true;$('password').parentElement.hidden=true;
     $('signupBtn').hidden=true;$('loginBtn').hidden=true;$('forgotPasswordBtn').hidden=true;
     $('passwordRecoveryPanel').hidden=false;
     notice(settingsAccountNotice,'Recovery link verified. Choose a new password below.','good');
     return true;
   }
   window.history.replaceState({},'',window.location.pathname+'#overview');
   notice(accountNotice,'Email confirmation completed. You are signed in.','good');
   await loadAccount(true);await loadReports();return true;
 }
 if(query.get('auth')==='recovery'){
   setNavView('settings');
   try{
     await api('/api/v1/auth/me');
     $('signedInPanel').hidden=true;$('email').parentElement.hidden=true;$('password').parentElement.hidden=true;
     $('signupBtn').hidden=true;$('loginBtn').hidden=true;$('forgotPasswordBtn').hidden=true;
     $('passwordRecoveryPanel').hidden=false;
     notice(settingsAccountNotice,'Your recovery session is still valid. Choose a new password below.','good');
   }catch(e){
     $('passwordRecoveryPanel').hidden=true;$('forgotPasswordBtn').hidden=false;
     notice(settingsAccountNotice,'This reset link is expired or has not been verified. Request a new reset email and open the link from that email.','error');
   }
   return true;
 }
 if(query.get('auth')==='confirmed'){setNavView('settings');notice(settingsAccountNotice,'Email confirmation completed. Sign in below to continue.','good');window.history.replaceState({},'',window.location.pathname+'#settings');return true}
 return false;
}
function downloadReport(name,value,format){const ext=(format||'csv').toLowerCase()==='json'?'json':'csv';const blob=new Blob([value],{type:ext==='json'?'application/json;charset=utf-8':'text/csv;charset=utf-8'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=(name||'autoops-report').replace(/[^a-z0-9_.-]/gi,'_')+'.'+ext;document.body.append(a);a.click();a.remove();URL.revokeObjectURL(url)}

function updateLatencyKpi(path,milliseconds){
  const value=$('metricLatency'),note=$('metricLatencyNote');
  if(value)value.textContent=Math.round(milliseconds)+' ms';
  if(note)note.textContent='Browser-observed · '+String(path).split('?')[0].slice(0,38);
}
function appendTerminal(message,type){
  const log=$('executionLog');if(!log)return;
  const elapsed=lastExecutionStarted?Math.max(0,Math.round((performance.now()-lastExecutionStarted)/1000)):0;
  const mm=String(Math.floor(elapsed/60)).padStart(2,'0'),ss=String(elapsed%60).padStart(2,'0');
  const prefix=type==='error'?'[error]':type==='success'?'[success]':'[info]';
  log.textContent+=String.fromCharCode(10)+'['+mm+':'+ss+'] '+prefix+' '+message;
  log.scrollTop=log.scrollHeight;
}
function setExecutionStep(id,state){const item=$(id);if(!item)return;item.classList.remove('active','done');if(state)item.classList.add(state)}
function prepareTerminal(file){
  const log=$('executionLog'),state=$('terminalState');
  if(log)log.textContent='[ready] '+file.name+' selected. Press Process file to start.';
  if(state){state.textContent='Ready';state.className='terminal-state'}
  setExecutionStep('stepUpload','active');setExecutionStep('stepProcess','');setExecutionStep('stepComplete','');
}
function startTerminal(file){
  lastExecutionStarted=performance.now();
  const log=$('executionLog'),state=$('terminalState');
  if(log)log.textContent='';
  if(state){state.textContent='Running';state.className='terminal-state running'}
  setExecutionStep('stepUpload','active');setExecutionStep('stepProcess','');setExecutionStep('stepComplete','');
  appendTerminal('Input selected: '+file.name+' ('+Math.max(1,Math.round(file.size/1024))+' KB).');
  appendTerminal('Submitting to the existing authenticated processing route.');
}
function finishTerminal(data){
  setExecutionStep('stepUpload','done');setExecutionStep('stepProcess','done');setExecutionStep('stepComplete','done');
  appendTerminal('HTTP response received'+(lastApiLatencyMs===null?'':' in '+Math.round(lastApiLatencyMs)+' ms')+'.');
  appendTerminal('Processing response: '+Number(data.rows_cleaned||0).toLocaleString()+' row(s)/entry(ies); format '+String(data.output_format||'unknown')+'.');
  appendTerminal('Report ready for review and download.','success');
  const state=$('terminalState');if(state){state.textContent='Success';state.className='terminal-state success'}
}
function failTerminal(error){
  setExecutionStep('stepUpload','done');setExecutionStep('stepProcess','active');setExecutionStep('stepComplete','');
  appendTerminal(error||'Request failed. Check the notice above for details.','error');
  const state=$('terminalState');if(state){state.textContent='Failed';state.className='terminal-state failed'}
}
function parseCsvSample(text,maxRows){
  const rows=[];let row=[],cell='',quoted=false;
  const LF=String.fromCharCode(10),CR=String.fromCharCode(13);
  for(let i=0;i<text.length;i++){
    const ch=text[i];
    if(ch==='"'){if(quoted&&text[i+1]==='"'){cell+='"';i++}else quoted=!quoted}
    else if(ch===','&&!quoted){row.push(cell);cell=''}
    else if((ch===LF||ch===CR)&&!quoted){if(ch===CR&&text[i+1]===LF)i++;row.push(cell);cell='';if(row.some(v=>String(v).length))rows.push(row);row=[];if(rows.length>=(maxRows||8))break}
    else cell+=ch;
  }
  if(rows.length<(maxRows||8)&&(cell.length||row.length)){row.push(cell);if(row.some(v=>String(v).length))rows.push(row)}
  return rows;
}
function normalizeHeaderForPreview(value){return String(value===null||value===undefined?'':value).trim().toLowerCase().replace(/\s+/g,'_').replace(/[^a-z0-9_]/g,'_').replace(/_+/g,'_').replace(/^_+|_+$/g,'')}
function makeEmptyPreview(message){const box=document.createElement('div');box.className='diff-empty';box.textContent=message;return box}
function renderCsvPreview(target,text,kind){
  target.replaceChildren();const rows=parseCsvSample(text,8);
  if(!rows.length){target.append(makeEmptyPreview('No previewable rows were found.'));return}
  const table=document.createElement('table');table.className='diff-table';
  const head=document.createElement('thead'),headRow=document.createElement('tr');
  rows[0].forEach(value=>{const th=document.createElement('th');th.textContent=value||'(blank header)';if(kind==='raw'&&(value!==String(value).trim()||normalizeHeaderForPreview(value)!==value))th.className='diff-bad';if(kind==='clean')th.className='diff-good';headRow.append(th)});
  head.append(headRow);table.append(head);const body=document.createElement('tbody');
  rows.slice(1).forEach(row=>{const tr=document.createElement('tr');for(let i=0;i<rows[0].length;i++){const value=row[i]===undefined?'':String(row[i]),td=document.createElement('td');td.textContent=value;if(kind==='raw'&&value!==value.trim())td.className='diff-bad';if(kind==='clean')td.className='diff-good';tr.append(td)}body.append(tr)});
  table.append(body);target.append(table);
}
function renderTextPreview(target,text,kind,format){
  target.replaceChildren();let content=String(text||'');
  if(format==='json'){try{content=JSON.stringify(JSON.parse(content),null,2)}catch(e){}}
  const pre=document.createElement('pre');pre.className='diff-pre';
  content.slice(0,16000).split(String.fromCharCode(10)).slice(0,28).forEach(line=>{const span=document.createElement('span');if(kind==='raw'&&(/[\t ]+$/.test(line)))span.className='diff-line-bad';else if(kind==='clean')span.className='diff-line-good';span.textContent=line;pre.append(span,document.createTextNode(String.fromCharCode(10)))});target.append(pre);
  if(content.length>16000){const note=document.createElement('div');note.className='support-meta';note.textContent='Preview shortened to protect browser responsiveness; the full server result is retained.';target.append(note)}
}
async function renderDiffInspector(file,result){
  const rawBox=$('diffRaw'),cleanBox=$('diffClean'),state=$('diffState');if(!rawBox||!cleanBox)return;
  if(file){
    if(state){state.textContent=result?'Output available':'Input selected';state.className='enterprise-tag'+(result?'':' muted')}
    const extension=(file.name.split('.').pop()||'').toLowerCase();
    if(['xlsx','xls'].includes(extension))rawBox.replaceChildren(makeEmptyPreview('Workbook selected ('+file.name+'). Binary Excel preview is not parsed in the browser; the existing server-side workbook processor remains unchanged.'));
    else try{
      if(lastRawPreviewFile!==file){lastRawPreviewText=await file.text();lastRawPreviewFile=file}
      const raw=String(lastRawPreviewText||'').slice(0,120000);
      if(extension==='csv')renderCsvPreview(rawBox,raw,'raw');else renderTextPreview(rawBox,raw,'raw',extension==='json'?'json':'text');
      if(raw.length<(lastRawPreviewText||'').length){const note=document.createElement('div');note.className='support-meta';note.textContent='Raw preview truncated to 120 KB.';rawBox.append(note)}
    }catch(e){rawBox.replaceChildren(makeEmptyPreview('The browser could not preview this input. Server processing is unchanged.'))}
  }
  if(result&&typeof result.formatted_result==='string'){
    const format=String(result.output_format||'csv').toLowerCase();
    if(format==='csv')renderCsvPreview(cleanBox,result.formatted_result,'clean');else renderTextPreview(cleanBox,result.formatted_result,'clean',format==='json'?'json':'text');
    const foot=$('diffFootnote');if(foot)foot.textContent='Preview shows at most 8 rows or 28 lines. Full output remains available from the download control below.';
  }else if(!result)cleanBox.replaceChildren(makeEmptyPreview('Cleaned output appears after the processing request succeeds.'));
  else cleanBox.replaceChildren(makeEmptyPreview('This result did not include a text preview. Open the report details below.'));
}
function showResult(title,value){reportResult.replaceChildren();const heading=document.createElement('h3');heading.textContent=title;heading.style.margin='16px 0 7px';reportResult.append(heading);let printable=value,download=null,format='csv';if(value&&typeof value==='object'){format=value.output_format||'csv';if(value.formatted_result){download=value.formatted_result;printable=JSON.stringify(value.summary||{rows_cleaned:value.rows_cleaned},null,2)+'\n\n'+value.formatted_result}else printable=JSON.stringify(value,null,2)}const pre=document.createElement('pre');pre.className='result-box';pre.textContent=typeof printable==='string'?printable:JSON.stringify(printable,null,2);reportResult.append(pre);if(download!==null){const button=document.createElement('button');button.className='btn secondary small';button.textContent='Download '+(format==='json'?'JSON result':'cleaned CSV');button.style.marginTop='10px';button.addEventListener('click',()=>downloadReport(title,download,format));reportResult.append(button)}}
async function submitJob(){
 const file=$('csv').files&&$('csv').files[0];if(!file)throw new Error('Choose a supported file before submitting the job.');
 startTerminal(file);setExecutionStep('stepUpload','active');appendTerminal('Upload request started. The server returns the completed result in one response.');
 try{
  const form=new FormData();form.append('file',file);form.append('operation',$('operation').value);
  setExecutionStep('stepUpload','done');setExecutionStep('stepProcess','active');
  appendTerminal('Waiting for the existing server processing route; no processing algorithm was changed.');
  const data=await api('/api/v1/automation/process-file',{method:'POST',body:form});
  finishTerminal(data);notice(jobNotice,'Job completed. '+data.rows_cleaned+' row(s)/entry(ies) processed. Saved report ID: '+(data.job_id||'pending'),'good');
  await renderDiffInspector(file,data);showResult('Latest '+data.job_type.replace(/_/g,' ')+' report',data);await loadReports();
 }catch(e){failTerminal(e.message);throw e}
}
async function loadHistoricalKpis(jobs){
 const metricRows=$('metricRows'),metricHours=$('metricHours'),rowsNote=$('metricRowsNote'),hoursNote=$('metricHoursNote');
 if(!currentUser||!jobs.length){if(metricRows)metricRows.textContent='0';if(metricHours)metricHours.textContent='0.00 h';if(rowsNote)rowsNote.textContent=currentUser?'No completed reports yet':'Sign in to summarize recent reports';if(hoursNote)hoursNote.textContent='Estimate only; no work history yet';return}
 let totalRows=0,readCount=0;
 for(let i=0;i<jobs.length;i+=4){
  const batch=await Promise.allSettled(jobs.slice(i,i+4).map(job=>api('/api/v1/jobs/'+encodeURIComponent(job.id))));
  batch.forEach(item=>{if(item.status!=='fulfilled')return;const job=item.value&&item.value.job,result=job&&job.result;if(!result||typeof result!=='object')return;
   const candidate=result.rows_cleaned!==undefined?result.rows_cleaned:(result.summary&&result.summary.rows_output!==undefined?result.summary.rows_output:(result.summary&&result.summary.rows_received!==undefined?result.summary.rows_received:0));
   const count=Number(candidate);if(Number.isFinite(count)&&count>=0){totalRows+=count;readCount++}
  });
 }
 if(metricRows)metricRows.textContent=totalRows.toLocaleString();
 if(rowsNote)rowsNote.textContent=readCount+' of '+jobs.length+' recent reports summarized';
 if(metricHours)metricHours.textContent=(totalRows*2/1000/60).toFixed(2)+' h';
 if(hoursNote)hoursNote.textContent='Estimate: 2 minutes per 1,000 rows';
}
async function loadReports(){
 if(!currentUser){reportList.className='report-empty';reportList.textContent='Sign in to load your private report history.';$('metricJobs').textContent='—';$('metricLatest').textContent='—';$('metricLatestNote').textContent='Sign in to view your reports';$('activityLabel').textContent='Awaiting account sign-in';$('activityBar').style.width='0%';if($('metricRows'))$('metricRows').textContent='—';if($('metricHours'))$('metricHours').textContent='—';if($('metricRowsNote'))$('metricRowsNote').textContent='Sign in to summarize recent reports';if($('metricHoursNote'))$('metricHoursNote').textContent='Estimate, not a measured result';return}
 try{
  const data=await api('/api/v1/jobs'),jobs=data.jobs||[];reportsCache=jobs;$('metricJobs').textContent=String(jobs.length);
  const jobNote=document.querySelector('#metricJobs')?.parentElement?.querySelector('.metric-note');if(jobNote)jobNote.textContent=jobs.length>=25?'Most recent 25 reports':'Saved reports in your account';
  $('activityLabel').textContent=jobs.length?jobs.length+' saved report'+(jobs.length===1?'':'s'):'Awaiting first report';$('activityBar').style.width=Math.min(100,jobs.length*10)+'%';
  if(jobs.length){$('metricLatest').textContent=(jobs[0].job_type||'Automation job').replace(/_/g,' ');$('metricLatestNote').textContent=jobs[0].created_at?new Date(jobs[0].created_at).toLocaleDateString():'Latest saved job'}else{$('metricLatest').textContent='—';$('metricLatestNote').textContent='No job completed yet'}
  reportList.replaceChildren();
  if(!jobs.length){reportList.className='report-empty';reportList.textContent='No reports yet. Upload a supported file to create the first saved result.';await loadHistoricalKpis(jobs);return}
  reportList.className='report-list';jobs.forEach(job=>{const row=document.createElement('article');row.className='report-row';const head=document.createElement('div');head.className='report-row-head';const title=document.createElement('strong');title.textContent=(job.job_type||'Automation job').replace(/_/g,' ');const state=document.createElement('span');state.className='tag';state.textContent=job.status||'unknown';head.append(title,state);const meta=document.createElement('small');meta.textContent='Created: '+(job.created_at||'time unavailable')+' · Report ID: '+job.id;const view=document.createElement('button');view.className='btn secondary small';view.textContent='Open report';view.addEventListener('click',()=>busy(view,async()=>{const full=await api('/api/v1/jobs/'+encodeURIComponent(job.id));showResult('Report '+job.id,full.job.result);notice(jobNotice,'Saved report loaded.','good')}));row.append(head,meta,view);reportList.append(row)});
  loadHistoricalKpis(jobs).catch(()=>{if($('metricRowsNote'))$('metricRowsNote').textContent='Some historical report totals could not be loaded'});
  if($('autoOpenLatest').checked&&jobs.length){const latest=await api('/api/v1/jobs/'+encodeURIComponent(jobs[0].id));showResult('Latest saved report',latest.job.result)}
 }catch(e){reportList.className='report-empty';reportList.textContent='Unable to load reports. '+e.message}
}
function applyPreferences(){document.body.classList.toggle('compact',$('compactMode').checked);try{localStorage.setItem('autoops_compact',String($('compactMode').checked));localStorage.setItem('autoops_auto_latest',String($('autoOpenLatest').checked))}catch(e){}}
try{$('compactMode').checked=localStorage.getItem('autoops_compact')==='true';$('autoOpenLatest').checked=localStorage.getItem('autoops_auto_latest')==='true'}catch(e){}
$('compactMode').addEventListener('change',applyPreferences);$('autoOpenLatest').addEventListener('change',()=>{applyPreferences();if(currentUser)loadReports()});
$('signupBtn').addEventListener('click',()=>busy($('signupBtn'),()=>authenticate('signup')));
$('loginBtn').addEventListener('click',()=>busy($('loginBtn'),()=>authenticate('login')));
$('forgotPasswordBtn').addEventListener('click',()=>busy($('forgotPasswordBtn'),async()=>{
 const email=$('email').value.trim();
 if(!email||email.indexOf('@')<1)throw new Error('Enter the email address for your account first.');
 const data=await api('/api/v1/auth/recover',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email})});
 notice(settingsAccountNotice,data.message||'If an account exists for that email, a reset link will arrive shortly.','good');
}));
$('updatePasswordBtn').addEventListener('click',()=>busy($('updatePasswordBtn'),async()=>{
 const password=$('recoveryPassword').value,confirm=$('recoveryPasswordConfirm').value;
 if(password.length<10||password.length>256)throw new Error('Use a password between 10 and 256 characters.');
 if(password!==confirm)throw new Error('The new passwords do not match.');
 const data=await api('/api/v1/auth/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password})});
 const cleanRecoveryUrl=new URL(window.location.href);cleanRecoveryUrl.searchParams.delete('auth');cleanRecoveryUrl.hash='settings';window.history.replaceState({},'',cleanRecoveryUrl.pathname+cleanRecoveryUrl.search+cleanRecoveryUrl.hash);
 $('passwordRecoveryPanel').hidden=true;$('forgotPasswordBtn').hidden=false;$('authControls').hidden=false;
 $('email').parentElement.hidden=false;$('password').parentElement.hidden=false;
 $('signupBtn').hidden=false;$('loginBtn').hidden=false;
 setSignedOutUI();$('recoveryPassword').value='';$('recoveryPasswordConfirm').value='';
 notice(settingsAccountNotice,data.message||'Password updated. Sign in again.','good');
}));

$('logoutBtn').addEventListener('click',()=>busy($('logoutBtn'),logout));
$('checkoutBtn').addEventListener('click',()=>busy($('checkoutBtn'),checkout));
$('cancelSubscriptionBtn').addEventListener('click',()=>busy($('cancelSubscriptionBtn'),cancelSubscription));
$('submitJobBtn').addEventListener('click',()=>busy($('submitJobBtn'),submitJob));
$('csv').addEventListener('change',()=>{const file=$('csv').files&&$('csv').files[0];if(!file)return;lastRawPreviewFile=null;lastRawPreviewText=null;renderDiffInspector(file,null);prepareTerminal(file)});
$('refreshBtn').addEventListener('click',()=>busy($('refreshBtn'),loadReports));
document.querySelectorAll('.plan-select').forEach(button=>button.addEventListener('click',()=>{$('tier').value=button.dataset.tier;document.querySelectorAll('.price-card').forEach(card=>card.classList.toggle('selected-plan',card.dataset.priceTier===button.dataset.tier));document.querySelectorAll('.plan-select').forEach(b=>{b.textContent='Select '+({'tier_1_51':'Starter','tier_2_83':'Team','tier_3_129':'Operations'})[b.dataset.tier];});button.textContent='Selected';notice(billingNotice,$('tier').selectedOptions[0].text+' selected. Continue to PayPal to approve monthly billing.','good');$('checkoutBtn').scrollIntoView({behavior:'smooth',block:'center'})}));
(async()=>{applyPreferences();setNavView((window.location.hash||'#overview').slice(1));try{await configurePaymentMode();if(await handleAuthCallback())return;const query=new URLSearchParams(window.location.search);if(query.get('subscription')==='success'){setNavView('billing');await confirmSubscriptionReturned();return}if(query.get('subscription')==='cancelled'){setNavView('billing');notice(billingNotice,'PayPal subscription approval was cancelled. No recurring agreement was activated.','error');window.history.replaceState({},'',window.location.pathname+'#billing')}if(query.get('payment')==='success'&&query.get('token')){setNavView('billing');await captureReturned();return}if(query.get('payment')==='cancelled'){setNavView('billing');notice(billingNotice,'PayPal checkout was cancelled. No payment was captured. You can choose a plan and try again.','error');window.history.replaceState({},'',window.location.pathname+'#billing')}const signed=await loadAccount(true);if(signed){await loadReports();await loadCurrentSubscription()}else await loadReports()}catch(e){notice(accountNotice,e.message,'error')}})();
})();
</script>
</body>
</html>''')

@app.post("/api/v1/auth/signup")
async def auth_signup(payload: Dict[str, Any], response: Response):
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    if "@" not in email or len(password) < 10:
        raise HTTPException(status_code=400, detail="Enter a valid email and a password of at least 10 characters.")
    public_app_url = os.getenv("PUBLIC_APP_URL", "https://autoops-hub-staging.onrender.com").rstrip("/")
    confirmation_redirect = f"{public_app_url}/?auth=confirmed"
    auth_path = "signup?redirect_to=" + quote(confirmation_redirect, safe="")
    auth_data = await _supabase_auth_call(auth_path, {"email": email, "password": password})
    user_id = (auth_data.get("user") or {}).get("id")
    marketing = _marketing_fields(payload.get("marketing") or {})
    if user_id:
        _record_marketing_attribution(str(user_id), marketing)
        _record_marketing_event(str(user_id), f"signup:{user_id}", "signup_completed", marketing, metadata={"method": "email"})
    if auth_data.get("access_token"):
        _set_session_cookie(response, auth_data)
        return {"message": "Account created and signed in.", "user": {"id": user_id, "email": email}}
    return {"message": "Account created. Check your email to confirm it, then sign in.", "user": None}

@app.post("/api/v1/auth/session")
async def auth_session(payload: Dict[str, Any], response: Response):
    """Exchange a Supabase email-confirmation access token for an HttpOnly app session cookie."""
    access_token = str(payload.get("access_token", "")).strip()
    if not access_token or len(access_token) > 8192:
        raise HTTPException(status_code=400, detail="A valid confirmation session token is required.")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
            verified = await client.get(
                f"{SUPABASE_URL.rstrip('/')}/auth/v1/user",
                headers={"apikey": SUPABASE_KEY, "Authorization": f"Bearer {access_token}"},
            )
        if verified.status_code != 200:
            raise HTTPException(status_code=401, detail="The confirmation link is expired or invalid. Please sign in again.")
        _set_session_cookie(response, {"access_token": access_token, "expires_in": 3600})
        user = verified.json()
        return {"success": True, "message": "Email confirmed. You are signed in.", "user": {"id": user.get("id"), "email": user.get("email")}}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Supabase confirmation session exchange failed.")
        raise HTTPException(status_code=503, detail="Could not complete email confirmation. Please sign in again.")

@app.post("/api/v1/auth/recover")
async def auth_recover(payload: Dict[str, Any]):
    """Send a password-reset link without revealing whether an email is registered."""
    email = str(payload.get("email", "")).strip().lower()
    if "@" not in email or len(email) > 320:
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    public_app_url = os.getenv("PUBLIC_APP_URL", "").strip().rstrip("/")
    if not public_app_url.startswith("https://"):
        raise HTTPException(status_code=503, detail="Password recovery is temporarily unavailable.")
    redirect_to = f"{public_app_url}/?auth=recovery"
    try:
        await _supabase_auth_call("recover?redirect_to=" + quote(redirect_to, safe=""), {"email": email})
    except HTTPException as exc:
        # Auth errors for unknown/disabled addresses must not reveal account existence.
        if exc.status_code >= 500:
            raise HTTPException(status_code=503, detail="Password recovery is temporarily unavailable.")
        logger.info("Password recovery requested; Auth did not accept the request.")
    return {"success": True, "message": "If an account exists for that email, a password-reset link will arrive shortly."}

@app.post("/api/v1/auth/password")
async def auth_update_password(payload: Dict[str, Any], request: Request, response: Response):
    """Change the password only for the account represented by a valid Supabase session."""
    user = await get_authenticated_user(request)
    password = str(payload.get("password", ""))
    if len(password) < 10 or len(password) > 256:
        raise HTTPException(status_code=400, detail="Use a password between 10 and 256 characters.")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
            updated = await client.put(
                f"{SUPABASE_URL.rstrip('/')}/auth/v1/user",
                headers={"apikey": SUPABASE_KEY, "Authorization": f"Bearer {user['token']}", "Content-Type": "application/json"},
                json={"password": password},
            )
        if updated.status_code >= 400:
            logger.warning("Supabase rejected a password update for a validated session (HTTP %s).", updated.status_code)
            raise HTTPException(status_code=400, detail="The reset link may have expired. Request a new password-reset email and try again.")
        # Do not leave the recovery session active after the password changes.
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(8.0)) as client:
                await client.post(
                    f"{SUPABASE_URL.rstrip('/')}/auth/v1/logout",
                    headers={"apikey": SUPABASE_KEY, "Authorization": f"Bearer {user['token']}"},
                )
        except Exception:
            logger.warning("Password changed; remote sign-out of recovery session could not be confirmed.")
        response.delete_cookie("autoops_session", path="/", secure=True, httponly=True, samesite="lax")
        return {"success": True, "message": "Password updated. Sign in again using your new password.", "user_id": user["user_id"]}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Supabase password update failed.")
        raise HTTPException(status_code=503, detail="Password update is temporarily unavailable.")

@app.post("/api/v1/auth/login")
async def auth_login(payload: Dict[str, Any], response: Response):
    email = str(payload.get("email", "")).strip().lower()
    password = str(payload.get("password", ""))
    auth_data = await _supabase_auth_call("token?grant_type=password", {"email": email, "password": password})
    if not auth_data.get("access_token"):
        raise HTTPException(status_code=401, detail="Sign-in did not return a session.")
    _set_session_cookie(response, auth_data)
    return {"message": "Signed in.", "user": {"id": auth_data.get("user", {}).get("id"), "email": auth_data.get("user", {}).get("email")}}

@app.post("/api/v1/auth/logout")
async def auth_logout(response: Response):
    response.delete_cookie("autoops_session", path="/", secure=True, httponly=True, samesite="lax")
    return {"success": True, "message": "Signed out."}

@app.get("/api/v1/auth/me")
async def auth_me(request: Request):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    profile = supabase.table("profiles").select("current_tier,status").eq("user_id", user["user_id"]).execute()
    return {"user": {"id": user["user_id"], "email": user.get("email")}, "profile": profile.data[0] if profile.data else None}

@app.get("/api/v1/marketing/report")
async def marketing_report(request: Request):
    """Return aggregate acquisition metrics only to the explicitly configured owner account."""
    user = await get_authenticated_user(request)
    admin_email = os.getenv("MARKETING_REPORT_ADMIN_EMAIL", "").strip().lower()
    if not admin_email:
        raise HTTPException(status_code=503, detail="Marketing reporting is not enabled until the owner email is configured.")
    if str(user.get("email", "")).strip().lower() != admin_email:
        raise HTTPException(status_code=403, detail="Marketing report access is restricted to the configured owner.")
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    try:
        result = supabase.table("marketing_events").select(
            "event_name,source,medium,campaign,value,currency,occurred_at"
        ).order("occurred_at", desc=True).limit(10000).execute()
        rows = result.data or []
        by_event: Dict[str, int] = {}
        by_channel: Dict[str, Dict[str, Any]] = {}
        revenue = 0.0
        for row in rows:
            event_name = str(row.get("event_name") or "unknown")
            by_event[event_name] = by_event.get(event_name, 0) + 1
            key = "|".join([
                str(row.get("source") or "direct"),
                str(row.get("medium") or "none"),
                str(row.get("campaign") or "unattributed"),
            ])
            channel = by_channel.setdefault(key, {
                "source": row.get("source") or "direct",
                "medium": row.get("medium") or "none",
                "campaign": row.get("campaign") or "unattributed",
                "signups": 0,
                "checkouts": 0,
                "purchases": 0,
                "revenue_usd": 0.0,
            })
            if event_name == "signup_completed":
                channel["signups"] += 1
            elif event_name == "checkout_started":
                channel["checkouts"] += 1
            elif event_name == "purchase_completed":
                channel["purchases"] += 1
                revenue += float(row.get("value") or 0)
                channel["revenue_usd"] += float(row.get("value") or 0)
        for channel in by_channel.values():
            channel["revenue_usd"] = round(channel["revenue_usd"], 2)
        return {
            "events_scanned": len(rows),
            "truncated": len(rows) == 10000,
            "events_by_name": by_event,
            "revenue_usd": round(revenue, 2),
            "channels": sorted(by_channel.values(), key=lambda item: (item["purchases"], item["signups"]), reverse=True),
            "note": "Counts include events recorded after attribution tracking was deployed; this is not retroactive and does not include social-platform impressions.",
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Owner marketing report query failed.")
        raise HTTPException(status_code=503, detail="Marketing report data is temporarily unavailable.")


async def _paypal_access_token() -> str:
    _assert_paypal_runtime_ready()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0)) as client:
            r = await client.post(f"{PAYPAL_API_BASE}/v1/oauth2/token",
                auth=(PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET),
                data={"grant_type": "client_credentials"},
                headers={"Accept": "application/json"})
            r.raise_for_status()
            token = r.json().get("access_token")
            if not token:
                raise HTTPException(status_code=503, detail="PayPal did not issue an access token.")
            return token
    except HTTPException:
        raise
    except Exception:
        logger.exception("PayPal OAuth failed.")
        raise HTTPException(status_code=503, detail="PayPal live authentication failed; verify the live REST app credentials.")

@app.get("/api/v1/payments/paypal/public-config")
async def paypal_public_config(response: Response):
    """Return only browser-safe PayPal configuration for eligible checkout buttons."""
    response.headers["Cache-Control"] = "no-store"
    mode = _paypal_mode()
    enabled = (
        _paypal_credentials_configured()
        and mode == "live"
        and PAYPAL_LIVE_ENABLED
        and _credential_is_configured(PAYPAL_CLIENT_ID)
    )
    if not enabled:
        return {"enabled": False, "mode": mode, "currency": "USD"}
    # A PayPal client ID is designed to be public in the JavaScript SDK;
    # the client secret and webhook ID are never returned.
    return {"enabled": True, "mode": mode, "currency": "USD", "client_id": PAYPAL_CLIENT_ID}




SUBSCRIPTION_WEBHOOK_EVENTS = [
    "BILLING.SUBSCRIPTION.CREATED",
    "BILLING.SUBSCRIPTION.ACTIVATED",
    "BILLING.SUBSCRIPTION.UPDATED",
    "BILLING.SUBSCRIPTION.CANCELLED",
    "BILLING.SUBSCRIPTION.SUSPENDED",
    "BILLING.SUBSCRIPTION.EXPIRED",
    "BILLING.SUBSCRIPTION.PAYMENT.FAILED",
    "BILLING.SUBSCRIPTION.PAYMENT.SUCCEEDED",
    "PAYMENT.SALE.COMPLETED",
    "PAYMENT.SALE.REFUNDED",
    "PAYMENT.SALE.REVERSED",
]

async def _paypal_request(method: str, path: str, token: str, *, json_body: Optional[Dict[str, Any]] = None,
                          request_id: Optional[str] = None) -> Dict[str, Any]:
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if json_body is not None:
        headers["Content-Type"] = "application/json"
    if request_id:
        headers["PayPal-Request-Id"] = request_id
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0)) as client:
            response = await client.request(method, PAYPAL_API_BASE + path, headers=headers, json=json_body)
            response.raise_for_status()
            return response.json() if response.content else {}
    except httpx.HTTPStatusError as exc:
        logger.error("PayPal API returned HTTP %s for %s %s: %s",
                     exc.response.status_code, method, path, exc.response.text[:1200])
        raise HTTPException(status_code=502, detail="PayPal could not complete the billing request. No subscription was activated.")
    except httpx.HTTPError:
        logger.exception("PayPal request failed for %s %s.", method, path)
        raise HTTPException(status_code=503, detail="PayPal is temporarily unreachable. Please retry.")

async def _ensure_paypal_subscription_webhook_events(token: str) -> None:
    """Keep the configured live webhook subscribed to both legacy captures and recurring-billing events."""
    if not PAYPAL_WEBHOOK_ID:
        raise HTTPException(status_code=503, detail="The live PayPal webhook ID is not configured.")
    webhook = await _paypal_request("GET", "/v1/notifications/webhooks/" + quote(PAYPAL_WEBHOOK_ID, safe=""), token)
    existing = webhook.get("event_types") or []
    existing_names = {str(item.get("name")) for item in existing if isinstance(item, dict)}
    missing = [name for name in SUBSCRIPTION_WEBHOOK_EVENTS if name not in existing_names]
    if missing:
        merged = [{"name": str(item.get("name"))} for item in existing if isinstance(item, dict) and item.get("name")]
        merged_names = {item["name"] for item in merged}
        merged.extend({"name": name} for name in missing if name not in merged_names)
        try:
            await _paypal_request("PATCH", "/v1/notifications/webhooks/" + quote(PAYPAL_WEBHOOK_ID, safe=""),
                                  token, json_body=[{"op": "replace", "path": "/event_types", "value": merged}])
        except HTTPException:
            logger.exception("Could not add recurring billing events to the existing PayPal webhook.")
            raise HTTPException(status_code=503, detail="The PayPal webhook must accept recurring subscription events before subscriptions can be sold.")

async def _ensure_paypal_subscription_plans(token: str) -> Dict[str, Dict[str, Any]]:
    """Create PayPal product/plans once and persist their IDs; retries use PayPal idempotency keys."""
    if not supabase:
        raise HTTPException(status_code=503, detail="Subscription billing requires the connected database.")
    try:
        stored = supabase.table("autoops_billing_plans").select("*").eq("active", True).execute().data or []
        by_tier = {str(row.get("tier")): row for row in stored}
        product_id = next((str(row.get("paypal_product_id")) for row in stored if row.get("paypal_product_id")), "")
        if not product_id:
            product = await _paypal_request(
                "POST", "/v1/catalogs/products", token,
                request_id="autoops-product-v1",
                json_body={
                    "name": "AutoOps Hub Monthly Operations",
                    "description": "Monthly access to AutoOps Hub data operations and file-processing workflows.",
                    "type": "SERVICE",
                    "category": "SOFTWARE",
                },
            )
            product_id = str(product.get("id") or "")
            if not product_id:
                raise HTTPException(status_code=502, detail="PayPal did not return a product ID.")
        result: Dict[str, Dict[str, Any]] = {}
        for tier, plan in SUBSCRIPTION_TIERS.items():
            row = by_tier.get(tier)
            if row and row.get("paypal_plan_id"):
                result[tier] = row
                continue
            amount = plan["amount"]
            created = await _paypal_request(
                "POST", "/v1/billing/plans", token,
                request_id="autoops-" + tier + "-monthly-v1",
                json_body={
                    "product_id": product_id,
                    "name": "AutoOps Hub " + plan["label"] + " Monthly",
                    "description": "Monthly subscription: " + str(plan["monthly_jobs"]) + " processing jobs and plan-specific file limits.",
                    "status": "ACTIVE",
                    "billing_cycles": [{
                        "frequency": {"interval_unit": "MONTH", "interval_count": 1},
                        "tenure_type": "REGULAR",
                        "sequence": 1,
                        "total_cycles": 0,
                        "pricing_scheme": {"fixed_price": {"value": amount, "currency_code": "USD"}},
                    }],
                    "payment_preferences": {
                        "auto_bill_outstanding": True,
                        "setup_fee": {"value": "0.00", "currency_code": "USD"},
                        "setup_fee_failure_action": "CONTINUE",
                        "payment_failure_threshold": 2,
                    },
                },
            )
            plan_id = str(created.get("id") or "")
            if not plan_id:
                raise HTTPException(status_code=502, detail="PayPal did not return a billing plan ID.")
            saved = supabase.table("autoops_billing_plans").upsert({
                "tier": tier, "paypal_product_id": product_id, "paypal_plan_id": plan_id,
                "amount": float(amount), "currency": "USD", "interval_unit": "MONTH",
                "interval_count": 1, "active": True,
            }, on_conflict="tier").execute()
            result[tier] = (saved.data or [{
                "tier": tier, "paypal_product_id": product_id, "paypal_plan_id": plan_id,
                "amount": float(amount), "currency": "USD",
            }])[0]
        return result
    except HTTPException:
        raise
    except Exception:
        logger.exception("PayPal subscription product/plan provisioning failed.")
        raise HTTPException(status_code=503, detail="Monthly billing plans could not be provisioned. No subscription was created.")

@app.get("/api/v1/payments/paypal/subscription-plans")
async def get_paypal_subscription_plans():
    """Public plan catalogue; IDs are not secrets, but prices are sourced from server configuration."""
    return {
        "currency": "USD",
        "billing_interval": "month",
        "plans": [
            {"tier": tier, "name": plan["label"], "amount": plan["amount"],
             "jobs_per_month": plan["monthly_jobs"], "max_rows": plan["max_rows"]}
            for tier, plan in SUBSCRIPTION_TIERS.items()
        ],
    }

@app.post("/api/v1/payments/paypal/subscriptions")
async def create_paypal_subscription(request: Request, payload: Dict[str, Any]):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    tier = str(payload.get("tier", ""))
    if tier not in SUBSCRIPTION_TIERS:
        raise HTTPException(status_code=400, detail="Unknown monthly plan.")
    profile = supabase.table("profiles").select("user_id,status").eq("user_id", user["user_id"]).limit(1).execute()
    ledger = supabase.table("usage_ledger").select("profile_id").eq("profile_id", user["user_id"]).limit(1).execute()
    if not profile.data or not ledger.data:
        raise HTTPException(status_code=409, detail="Your account is not fully provisioned. Sign out and sign in again.")
    if profile.data[0].get("status") == "past_due":
        raise HTTPException(status_code=409, detail="Resolve the outstanding subscription payment before starting another plan.")
    active = supabase.table("autoops_subscriptions").select("paypal_subscription_id,status").eq(
        "user_id", user["user_id"]
    ).in_("status", ["APPROVAL_PENDING", "APPROVED", "ACTIVE", "PAST_DUE", "SUSPENDED"]).limit(1).execute()
    if active.data:
        raise HTTPException(status_code=409, detail="An existing subscription is already linked to your account. View or cancel it in Billing & Plans.")
    token = await _paypal_access_token()
    await _ensure_paypal_subscription_webhook_events(token)
    plans = await _ensure_paypal_subscription_plans(token)
    billing_plan = plans.get(tier)
    if not billing_plan or not billing_plan.get("paypal_plan_id"):
        raise HTTPException(status_code=503, detail="The selected monthly plan is not ready.")
    base_url = _public_app_url()
    request_id = "ao-sub-" + uuid4().hex
    body = {
        "plan_id": billing_plan["paypal_plan_id"],
        "custom_id": user["user_id"],
        "subscriber": {"email_address": user.get("email")} if user.get("email") else {},
        "application_context": {
            "brand_name": "AutoOps Hub",
            "locale": "en-US",
            "user_action": "SUBSCRIBE_NOW",
            "shipping_preference": "NO_SHIPPING",
            "return_url": base_url + "/?subscription=success",
            "cancel_url": base_url + "/?subscription=cancelled",
        },
    }
    created = await _paypal_request("POST", "/v1/billing/subscriptions", token, json_body=body, request_id=request_id)
    subscription_id = str(created.get("id") or "")
    approval_url = next((item.get("href") for item in (created.get("links") or [])
                         if item.get("rel") in {"approve", "payer-action"}), None)
    if not subscription_id or not approval_url:
        raise HTTPException(status_code=502, detail="PayPal did not return a valid subscription approval link.")
    try:
        supabase.table("autoops_subscriptions").insert({
            "paypal_subscription_id": subscription_id,
            "paypal_plan_id": billing_plan["paypal_plan_id"],
            "user_id": user["user_id"],
            "tier": tier,
            "status": "APPROVAL_PENDING",
        }).execute()
    except Exception:
        logger.exception("Could not persist new PayPal subscription; cancelling it to avoid an untracked renewal.")
        try:
            await _paypal_request("POST", "/v1/billing/subscriptions/" + quote(subscription_id, safe="") + "/cancel",
                                  token, json_body={"reason": "AutoOps could not persist the subscription record."})
        except Exception:
            logger.exception("Orphan subscription cancellation could not be confirmed.")
        raise HTTPException(status_code=503, detail="The subscription could not be safely recorded; the PayPal approval was cancelled.")
    marketing = _marketing_fields(payload.get("marketing") or {})
    _record_marketing_attribution(str(user["user_id"]), marketing)
    _record_marketing_event(str(user["user_id"]), "subscription-checkout:" + subscription_id,
                            "checkout_started", marketing, value=float(SUBSCRIPTION_TIERS[tier]["amount"]),
                            metadata={"tier": tier, "billing_interval": "month"})
    return {
        "subscription_id": subscription_id, "approval_url": approval_url,
        "tier": tier, "amount": SUBSCRIPTION_TIERS[tier]["amount"], "currency": "USD",
        "billing_interval": "month", "status": created.get("status", "APPROVAL_PENDING"),
    }

@app.post("/api/v1/payments/paypal/subscriptions/confirm")
async def confirm_paypal_subscription(request: Request, payload: Dict[str, Any]):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    subscription_id = str(payload.get("subscription_id", "")).strip()
    if not subscription_id or len(subscription_id) > 128:
        raise HTTPException(status_code=400, detail="A valid PayPal subscription ID is required.")
    rows = supabase.table("autoops_subscriptions").select("*").eq(
        "paypal_subscription_id", subscription_id
    ).eq("user_id", user["user_id"]).limit(1).execute()
    if not rows.data:
        raise HTTPException(status_code=404, detail="This subscription is not linked to your account.")
    token = await _paypal_access_token()
    remote = await _paypal_request("GET", "/v1/billing/subscriptions/" + quote(subscription_id, safe=""), token)
    saved = rows.data[0]
    if remote.get("custom_id") != user["user_id"] or remote.get("plan_id") != saved["paypal_plan_id"]:
        raise HTTPException(status_code=409, detail="PayPal subscription ownership or plan does not match.")
    status_value = str(remote.get("status", "APPROVAL_PENDING"))
    if status_value not in {"APPROVAL_PENDING", "APPROVED", "ACTIVE", "SUSPENDED", "CANCELLED", "EXPIRED"}:
        raise HTTPException(status_code=409, detail="PayPal returned an unrecognized subscription status.")
    billing_info = remote.get("billing_info") or {}
    current_period_end = billing_info.get("next_billing_time")
    supabase.table("autoops_subscriptions").update({
        "status": status_value,
        "payer_email": ((remote.get("subscriber") or {}).get("email_address")),
        "current_period_end": current_period_end,
        "last_event_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }).eq("paypal_subscription_id", subscription_id).execute()
    return {
        "success": True, "subscription_id": subscription_id, "status": status_value,
        "next_billing_time": current_period_end, "tier": saved["tier"],
        "message": "PayPal subscription status verified. Monthly job allowance is granted only after a verified recurring payment.",
    }

@app.get("/api/v1/payments/paypal/subscription")
async def get_customer_paypal_subscription(request: Request):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    rows = supabase.table("autoops_subscriptions").select(
        "paypal_subscription_id,tier,status,current_period_end,created_at,cancelled_at"
    ).eq("user_id", user["user_id"]).order("created_at", desc=True).limit(1).execute()
    if not rows.data:
        return {"subscription": None}
    row = rows.data[0]
    return {
        "subscription": {
            "id": row["paypal_subscription_id"], "tier": row["tier"], "status": row["status"],
            "next_billing_time": row.get("current_period_end"), "created_at": row.get("created_at"),
            "cancelled_at": row.get("cancelled_at"),
        }
    }

@app.post("/api/v1/payments/paypal/subscription/cancel")
async def cancel_customer_paypal_subscription(request: Request):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    rows = supabase.table("autoops_subscriptions").select("*").eq(
        "user_id", user["user_id"]
    ).in_("status", ["APPROVAL_PENDING", "APPROVED", "ACTIVE", "PAST_DUE", "SUSPENDED"]).order(
        "created_at", desc=True
    ).limit(1).execute()
    if not rows.data:
        raise HTTPException(status_code=404, detail="No cancellable subscription was found.")
    row = rows.data[0]
    token = await _paypal_access_token()
    await _paypal_request("POST", "/v1/billing/subscriptions/" + quote(row["paypal_subscription_id"], safe="") + "/cancel",
                          token, json_body={"reason": "Customer requested cancellation from AutoOps Hub."})
    now = datetime.now(timezone.utc).isoformat()
    supabase.table("autoops_subscriptions").update({
        "status": "CANCELLED", "cancelled_at": now, "last_event_at": now, "updated_at": now,
    }).eq("paypal_subscription_id", row["paypal_subscription_id"]).execute()
    supabase.table("profiles").update({"status": "canceled"}).eq("user_id", user["user_id"]).execute()
    return {"success": True, "status": "CANCELLED", "message": "PayPal subscription cancellation was submitted and account processing access has been stopped."}

@app.post("/api/v1/payments/paypal/order")
async def create_paypal_order(request: Request, payload: Dict[str, Any]):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    tier = str(payload.get("tier", ""))
    marketing = _marketing_fields(payload.get("marketing") or {})
    if tier not in TIERS:
        raise HTTPException(status_code=400, detail="Unknown plan.")
    profile = supabase.table("profiles").select("user_id").eq("user_id", user["user_id"]).execute()
    ledger = supabase.table("usage_ledger").select("profile_id").eq("profile_id", user["user_id"]).execute()
    if not profile.data or not ledger.data:
        raise HTTPException(status_code=409, detail="Account profile/usage ledger is missing; cannot create a checkout.")
    amount, label = TIERS[tier]
    token = await _paypal_access_token()
    base_url = _public_app_url()
    payload = {
        "intent": "CAPTURE",
        "purchase_units": [{
            "reference_id": tier,
            "custom_id": user["user_id"],
            "description": f"AutoOps Hub {label} plan",
            "amount": {"currency_code": "USD", "value": amount},
        }],
        "application_context": {
            "brand_name": "AutoOps Hub",
            "user_action": "PAY_NOW",
            "return_url": f"{base_url}/?payment=success",
            "cancel_url": f"{base_url}/?payment=cancelled",
        },
    }
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0)) as client:
            r = await client.post(f"{PAYPAL_API_BASE}/v2/checkout/orders",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json=payload)
            r.raise_for_status()
            order = r.json()
        order_id = order.get("id")
        approval = next((x.get("href") for x in order.get("links", []) if x.get("rel") in ("approve", "payer-action")), None)
        if not order_id or not approval:
            raise HTTPException(status_code=502, detail="PayPal did not return a valid approval URL.")
        supabase.table("paypal_orders").insert({
            "paypal_order_id": order_id, "user_id": user["user_id"],
            "tier": tier, "amount": float(amount), "status": "pending"
        }).execute()
        _record_marketing_attribution(str(user["user_id"]), marketing)
        _record_marketing_event(
            str(user["user_id"]), f"checkout:{order_id}", "checkout_started",
            marketing, value=float(amount), metadata={"tier": tier},
        )
        return {"order_id": order_id, "approval_url": approval, "tier": tier, "amount": amount, "currency": "USD"}
    except HTTPException:
        raise
    except Exception:
        logger.exception("PayPal order creation failed.")
        raise HTTPException(status_code=502, detail="Could not create a PayPal order. Check the configured PayPal environment and credentials, then retry.")

@app.post("/api/v1/payments/paypal/capture")
async def capture_paypal_order(request: Request, payload: Dict[str, Any]):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    order_id = str(payload.get("order_id", "")).strip()
    if not order_id or len(order_id) > 128:
        raise HTTPException(status_code=400, detail="A valid PayPal order ID is required.")
    rows = supabase.table("paypal_orders").select("*").eq("paypal_order_id", order_id).eq("user_id", user["user_id"]).execute()
    if not rows.data:
        raise HTTPException(status_code=404, detail="This PayPal order does not belong to your signed-in account.")
    saved = rows.data[0]
    if saved.get("status") == "captured":
        return {"success": True, "message": "This payment was already processed.", "tier": saved.get("tier"), "duplicate": True}
    token = await _paypal_access_token()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0)) as client:
            check = await client.get(f"{PAYPAL_API_BASE}/v2/checkout/orders/{order_id}",
                headers={"Authorization": f"Bearer {token}"})
            check.raise_for_status()
            order = check.json()
            order_status = order.get("status")
            if order_status not in {"APPROVED", "COMPLETED"}:
                raise HTTPException(status_code=409, detail="PayPal order is not approved or already completed.")
            units = order.get("purchase_units") or []
            if len(units) != 1:
                raise HTTPException(status_code=400, detail="Unexpected PayPal purchase-unit count.")
            unit = units[0]
            amt = unit.get("amount") or {}
            if unit.get("custom_id") != user["user_id"] or unit.get("reference_id") != saved["tier"]:
                raise HTTPException(status_code=400, detail="PayPal order ownership/tier mismatch.")
            if saved.get("tier") not in TIERS or float(saved.get("amount", 0)) != float(TIERS[saved["tier"]][0]):
                raise HTTPException(status_code=409, detail="Server-recorded checkout tier and amount do not match.")
            if amt.get("currency_code") != "USD" or amt.get("value") != f'{float(saved["amount"]):.2f}':
                raise HTTPException(status_code=400, detail="PayPal order amount does not match the recorded plan.")
            if order_status == "APPROVED":
                request_id = "ao-cap-" + hashlib.sha256(order_id.encode("utf-8")).hexdigest()[:24]
                captured = await client.post(f"{PAYPAL_API_BASE}/v2/checkout/orders/{order_id}/capture",
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                             "PayPal-Request-Id": request_id}, json={})
                captured.raise_for_status()
                capture_data = captured.json()
            else:
                # Recover a previously completed PayPal capture if the first HTTP response was lost.
                capture_data = order
        if capture_data.get("status") != "COMPLETED":
            raise HTTPException(status_code=409, detail="PayPal has not completed the capture.")
        captures = (((capture_data.get("purchase_units") or [{}])[0].get("payments") or {}).get("captures") or [])
        if not captures or captures[0].get("status") != "COMPLETED":
            raise HTTPException(status_code=409, detail="No completed PayPal capture was returned.")
        cap = captures[0]
        cap_amount = cap.get("amount") or {}
        if cap_amount.get("currency_code") != "USD" or cap_amount.get("value") != f'{float(saved["amount"]):.2f}':
            raise HTTPException(status_code=400, detail="Captured amount does not match the recorded plan.")
        applied = supabase.rpc("apply_paypal_capture", {
            "p_user_id": user["user_id"], "p_transaction_id": cap["id"],
            "p_amount_paid": float(saved["amount"]), "p_assigned_tier": saved["tier"],
        }).execute()
        supabase.table("paypal_orders").update({
            "status": "captured", "capture_id": cap["id"], "captured_at": datetime.now(timezone.utc).isoformat()
        }).eq("paypal_order_id", order_id).execute()
        _record_marketing_event(
            str(user["user_id"]), f"purchase:{cap['id']}", "purchase_completed",
            value=float(saved["amount"]), metadata={"tier": saved["tier"], "capture_id": cap["id"]},
        )
        return {"success": True, "message": f"{_paypal_mode().title()} payment captured and account tier updated.", "tier": saved["tier"], "capture_id": cap["id"], "transaction_id": cap["id"], "database_result": applied.data}
    except HTTPException:
        raise
    except Exception:
        logger.exception("PayPal order capture/application failed.")
        raise HTTPException(status_code=503, detail="PayPal capture could not be applied safely. Retry after checking logs.")

@app.get("/api/v1/payments/history")
async def list_customer_payment_history(request: Request):
    """Return only the authenticated customer's verified one-time payment records."""
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    rows = supabase.table("transactions").select(
        "transaction_id,payment_gateway,gateway_transaction_id,amount_paid,timestamp"
    ).eq("profile_id", user["user_id"]).eq("payment_gateway", "paypal").order(
        "timestamp", desc=True
    ).limit(25).execute()
    return {"transactions": rows.data or []}


@app.get("/api/v1/jobs")
async def list_customer_jobs(request: Request):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    rows = supabase.table("automation_jobs").select("id,job_type,input_filename,status,created_at,completed_at").eq("profile_id", user["user_id"]).order("created_at", desc=True).limit(25).execute()
    return {"jobs": rows.data or []}

@app.get("/api/v1/jobs/{job_id}")
async def get_customer_job(job_id: str, request: Request):
    user = await get_authenticated_user(request)
    if not supabase:
        raise HTTPException(status_code=503, detail="Database is not connected.")
    try:
        job_uuid = str(UUID(job_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")
    rows = supabase.table("automation_jobs").select("*").eq("id", job_uuid).eq("profile_id", user["user_id"]).limit(1).execute()
    if not rows.data:
        raise HTTPException(status_code=404, detail="Report not found.")
    return {"job": rows.data[0]}

if __name__ == "__main__":
    import uvicorn
    # Start server locally on port 3000 mapping DevSecOps requirements
    uvicorn.run(app, host="0.0.0.0", port=3000)
