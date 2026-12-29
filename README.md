# CentralPay — Payment Operations Platform

CentralPay is a local-first payment operations application built with FastAPI, SQLAlchemy, SQLite and a responsive browser interface. This upgrade adds portfolio-level Admin assignment, multi-currency reporting, stricter account sessions, payment-record pagination, an Android SMS inbox companion source project, and a searchable transaction ID registry.

> **Payment boundary:** This application manages payment orders, receiving instructions, transaction references and manual verification. It is not itself a bank, wallet, payment processor or licensed payment service provider. Live JazzCash/Easypaisa/bank transactions, provider-authenticated dynamic QR generation and automatic payment confirmation are not connected in this build. Do not use the application as a public payment processor or expose the local server to the internet.

## What's included in this upgrade

- Header-level Search and manual Refresh actions on workspace pages.
- Expandable/collapsible sidebar, with its state saved in the browser. On mobile the compact sidebar remains visible as an icon rail.
- A one-hour login session for all roles. Only one active session is allowed per Login ID; a later successful login revokes the earlier session, and the earlier browser is redirected to login when its session check detects the revocation.
- Login ID + password + TOTP authenticator; email login is not used.
- Super Admin can create Admins and Agents, disable/enable accounts, reset passwords, reset authenticators, and soft-delete accounts. Deleted accounts disappear from active user lists while their historical orders and activity records remain.
- Multiple websites can be assigned to different Admins and Agents. Admins see only their assigned websites and related orders.
- Each website stores its own currency and a PKR conversion rate. New orders save a rate snapshot; Super Admin portfolio summaries and balances use the saved PKR equivalent, so historical reports do not change when a future rate is edited.
- Super Admin can filter Dashboard, Orders, Reviews and Agent Balances by Admin portfolio.
- Website credentials can be created and copied once, disabled, revoked by deletion, or rotated by Super Admin. Admins can see their assigned website and API-assignment state but cannot rotate or revoke keys.
- Multiple receiving accounts can be stored for each supported payment category and currency. Account fields include account title, provider/bank name, account holder, account number, optional IBAN, optional branch code, mobile/wallet number, currency, instructions and an optional QR image.
- One enabled default receiving account is selected per payment category and currency. A customer sees the matching account for the order currency.
- Every order stores a receiving-account snapshot after account selection; later changes to account settings do not rewrite older orders.
- Customer payment links, mobile-number capture, 10-minute payment timer (starting after the customer confirms the mobile number), transaction-reference submission, pending/review/verified/rejected/expired states.
- Payment Records use server-side pages of 10 entries, numeric page controls, search and date-range filters. The review queue is also server-paginated.
- Activity Logs show the last 24 hours by default, with an option to open older history. Logs are paginated in groups of 10 and can be filtered by date.
- Agent dashboards show Pending, Under Review and Verified totals separately. Verified account totals are based on approved ledger credits; pending and review amounts are not included in verified balance.
- Copy buttons have a fallback for browsers opened over a local HTTP Wi-Fi address. Modal dialogs close only through the visible X control, not by clicking the dark area around them.
- Toast notifications appear at the top-right for success, warning, request errors and login/session problems.

## Payment account setup

Add receiving accounts under **Payment Accounts**. The Bank / wallet name is free text, so you can enter a bank or wallet name that is not in a preset list. The Payment method category determines which customer checkout option it belongs to (for example JazzCash, Easypaisa, Bank Transfer or Raast). IBAN and Branch code can be left blank when the receiving account does not use them.

You can save several accounts under the same payment category. For each currency, one enabled account is marked as the default. For example, one default JazzCash account can exist for PKR and another separate default JazzCash account for USD. Existing orders retain the account snapshot chosen during that order.

## Website currencies and PKR reporting

Super Admin assigns each website to an Admin, optionally assigns an Agent, sets its local currency, and enters the PKR rate per one unit of that currency. For example, if a website currency is USD and the configured rate is `280`, a USD 10 order is stored as USD 10 and its report equivalent is PKR 2,800. This is an operational conversion rate entered by Super Admin, not a live foreign-exchange feed. Update it when your reporting policy requires; existing orders continue to use the rate saved when they were created.

Agents must create payment requests against one of their assigned websites. This keeps the order inside the correct Admin portfolio and makes its currency and reporting ownership explicit.

## Dynamic QR: what can and cannot be generated here

A general QR generator can turn any text or URL into a QR image, but that does **not** make the image a valid payment request for JazzCash, Easypaisa, a bank app or Raast. A real per-order Dynamic QR must be created in the exact payment format supported by the receiving bank/acquirer or merchant provider, and usually has to be linked to an approved merchant profile and a provider-generated payment/reference session. The safe flow is: CentralPay sends the order amount, currency and reference to the approved provider's server API; the provider returns its signed/standard payment QR payload or hosted checkout session; CentralPay displays that returned QR; the provider later confirms payment through a signed server webhook or authenticated status inquiry. Without the bank/provider's merchant documentation, sandbox/live credentials and onboarding, the app cannot safely invent that QR payload. The QR upload in this release is therefore a **static merchant QR image** only; it is not unique to each order and does not automatically verify payment.

## Install and run on Windows

1. Install Python 3.11 or newer.
2. Extract the ZIP into a normal folder.
3. Double-click `server.bat`.
4. The terminal displays the laptop address and, when detected, the Wi-Fi/hotspot LAN address.
5. On the laptop open `http://127.0.0.1:8000`. On a phone connected to the same Wi-Fi/hotspot open the LAN address shown in the terminal, such as `http://192.168.1.5:8000`.
6. Keep the server window open while using CentralPay. Stop it with `Ctrl+C`.

If Windows Firewall asks, allow Python on **Private networks**. Both devices must be connected to the same Wi-Fi/hotspot. This is a development server: do not port-forward it or expose it to the public internet.

## Update your existing CentralPay folder without losing data

1. Stop the old server window with `Ctrl+C`.
2. Make a backup copy of your complete old CentralPay folder.
3. Extract this update to a new folder (recommended) or overwrite the old application files.
4. Copy these items from the old folder into the updated folder:
   - `payment_platform.db`
   - `.fernet_key`
   - the contents of `app/uploads/` if you have uploaded QR images
5. Start the updated `server.bat`.

The app adds the new database columns automatically at startup. Keep the old `.fernet_key` with the old database: it protects encrypted authenticator secrets and website API-key storage. If you lose or replace that key, encrypted values from the old database may no longer be decryptable. Do not share the database or key file.

## Initial Super Admin

The first initialization creates a development account:

- **Login ID:** `superadmin`
- **Temporary password:** `ChangeMe!2026`

On first login, scan the authenticator QR, enter its current six-digit code, then change the temporary password. Change the initial password immediately. If you already have an existing database, your existing users and credentials remain; the initial account is not recreated over an existing user record.

## Customer checkout flow

1. An authorized Admin or Agent creates an Online order for an assigned website and copies its unique payment link.
2. The customer opens the link and enters a Pakistani mobile number.
3. The 10-minute timer begins. The customer chooses an available payment method matching the order currency.
4. CentralPay displays the default receiving account for that payment category/currency, including bank/wallet details and optional static QR image.
5. The customer transfers outside CentralPay and submits the transaction reference.
6. The order becomes Pending Verification. An authorized Admin must independently check the actual receiving account transaction and then verify, move to review or reject it.
7. After verification, the agent ledger receives one credit for that order. Duplicate approval cannot create another credit.

The customer's browser redirect, a screenshot, an SMS notification or a typed reference is not by itself proof that funds were received. Late transfers against expired sessions should be checked separately and manually reviewed before approval.

## Website API credentials: current scope

Super Admin can create a website record and generate a random API credential, copy it once, rotate it (immediately invalidating the previous stored credential), disable access or delete the website record while retaining historical orders. Admins can inspect their assigned website and API-assignment status only.

The credential-management interface is present, but the external website order-creation API, signed callback/webhook contract and production API-key authentication middleware are **not yet connected**. Do not paste these keys into a public frontend or treat them as working integration credentials until that server-to-server integration is implemented and tested.

## Features that still require external integration

### Live payment provider and dynamic QR

No provider merchant account, official API documentation or credentials have been supplied. Real payment initiation, provider-generated dynamic QR, webhook signature validation and transaction status inquiry must be implemented against the current documentation for the approved bank/payment provider. This build deliberately does not simulate a successful payment.

### Android notification companion

The update bundle contains a separate Android Studio source project at `CentralPay_Android_Companion/`. Version 0.2.0 requests `READ_SMS` for owner-initiated scanning of the existing inbox and `RECEIVE_SMS` for incoming-message capture. It scans only sender IDs / short codes approved by the Super Admin. SMS parsing happens on the phone. The server receives only sender, time, scan status, a one-way fingerprint, and any parsed transaction ID / amount; the full message body and OTPs are not uploaded. The app does not send or delete messages and does not access contacts or banking credentials.

The source project is not a prebuilt APK. Building requires Android Studio and Android SDK. Android's SMS permissions are sensitive and hard-restricted; depending on Android version and installer, the OS may refuse to grant them. If `READ_SMS` is not granted, inbox scanning cannot run. If only `RECEIVE_SMS` is unavailable, manual inbox sync can still work but live capture of new messages cannot. Google Play restricts these permissions to qualifying default SMS / Assistant handlers or approved exceptions; this companion is not a full SMS client, so Play Store distribution is not assumed.

The portal now records scan outcomes such as `PARSED`, `NO_REFERENCE`, `NO_AMOUNT`, `NEEDS_DIRECTION_CHECK` and `IGNORED_NOT_CREDIT`, so approved-sender messages are visible even when the parser does not recognize a transaction ID. Open **Mobile Registry** to pair the phone and configure approved senders; open **Transaction IDs** to view, filter and export scan records. A detected transaction is still unverified evidence: it never marks an order verified or credits an agent. Confirm the actual receiving-account credit or use an authenticated provider integration.

### Third-party money collection and settlement

Agent balances in this application are internal accounting totals, not withdrawable wallet balances or e-money. Collecting and settling funds for independent third-party websites may require an approved bank/payment-provider arrangement and regulatory review in Pakistan. Confirm the exact fund flow and legal requirements before using it for real customer collections.

## Useful routes

- `/` — Login and dashboard
- `/pay/{secure-token}` — Customer payment page
- `/docs` — Local API documentation
- `/api/health` — Health check

## Transaction matching and duplicate reference protection

The new **Transaction IDs** workspace is Super Admin-only. It shows scan records from approved SMS senders, including successfully parsed transaction references and messages where a reference or amount could not be extracted. The list can be filtered by provider and SMS sender, searched and exported as CSV. A parsed reference is only an unverified candidate; it is not proof of money received.

The Super Admin-only emergency reconciliation API remains available for cases where the actual receiving-account credit has been independently checked. It requires the Order ID, transaction reference, exact amount/currency/provider, receiving-account note, reconciliation note and explicit confirmation. It then verifies the order and creates at most one agent ledger credit. It does not create a bank transaction; only record a reference visible in the actual account history.

Customer transaction references are normalized (case and punctuation-insensitive) and globally reserved in a unique database table. Submitting the same reference on another order returns `409 Transaction ID already used`. A database unique constraint makes the reservation race-safe. Existing legacy references are backfilled at startup where possible.

## Pairing the Android SMS companion

1. Sign in as Super Admin and open **Mobile Registry**.
2. Add the exact sender name / short code shown on the bank or wallet SMS and select its provider.
3. Click **Connect phone** and copy the one-time pairing code (valid for 10 minutes).
4. Build and install the Android Studio project in `CentralPay_Android_Companion/`.
5. On the phone, enter the CentralPay HTTPS address (Render) or local laptop LAN URL, phone name and pairing code. Tap **1. Connect phone**.
6. Tap **2. Allow SMS access** and grant the permissions Android makes available.
7. Tap **3. Sync inbox now** to scan previously received SMS from approved senders. If `RECEIVE_SMS` is granted, new approved-sender messages are captured as they arrive.
8. Open **Transaction IDs** in the portal to see scan results. Use provider / sender filters or export the CSV.

The app does not transmit the raw SMS body. It stores only approved-sender scan metadata and any parsed transaction ID / amount. If Android denies restricted SMS permissions, the feature cannot read the inbox; the app does not bypass the OS restriction. Use the actual account history to confirm funds before approving an order.

## Before any public or production deployment

A qualified engineer must complete an independent security and operational review: HTTPS and secure cookies, stable secret management and backups, a production database, rate limiting and login lockout, recovery-code lifecycle, file-upload hardening, authorization testing, origin/CSRF controls, provider webhook signature verification and idempotency, a real merchant arrangement, and regulatory review of the intended payment flow. The local LAN development server is not a production deployment.


## CentralPay Mobile PWA (no Android companion required)

This update makes the existing responsive CentralPay portal installable as a Progressive Web App (PWA) on supported browsers. It uses the same FastAPI server, authentication, database and `/api/*` endpoints. Staff sign in with their existing Login ID, password and authenticator. No separate device pairing code is used for PWA access.

### Install / open on a phone

1. Start the same `server.bat` on the laptop.
2. Open the LAN URL shown in the server window on the phone while both devices are on the same Wi-Fi/hotspot.
3. Sign in to the existing CentralPay account.
4. In the portal, open **Mobile Access** for installation guidance. In Chrome, use the browser menu and choose **Install app** or **Add to Home screen** when offered.

**HTTPS requirement:** full PWA installability and service-worker features require HTTPS, or localhost/127.0.0.1 for development. A phone accessing the laptop by a normal LAN address such as `http://192.168.x.x:8000` can still use the responsive web portal, but that HTTP LAN origin is not a trusted PWA origin. A browser may offer only a basic shortcut. For a full PWA installation, deploy the portal behind HTTPS with a valid certificate and secure production settings.

### What the PWA does and does not do

- It opens the existing CentralPay web portal in an app-like window when installed.
- It uses the existing login, authenticator flow, roles, orders, reviews and database. There is no second API server and no device pairing.
- It does **not** read Android SMS, inspect the messaging inbox, or continuously monitor bank messages. Chrome/PWA does not provide general SMS-inbox access to websites.
- Customers can continue submitting their transaction reference through the existing payment page. Authorized staff continue reviewing orders in the portal.
- The service worker caches only the static application shell. It does not cache authenticated API responses, sessions, uploads, customer payment details or transaction data. The portal still needs the server and a network connection to read or update live data.

### Existing Android companion tables / endpoints

The old `/api/devices/*`, `/api/sms-senders` and transaction-notification endpoints remain in the backend for backward compatibility with any previously paired companion build. The PWA UI hides the Android Device Registry and Transaction Matching screens because the PWA does not generate device notification events. No old database tables or records are deleted by this update.

### Payment safety

An SMS, notification, screenshot or typed transaction reference is not proof of funds received. Verify the actual receiving-account transaction or use a contracted provider's official signed API/webhook before marking a payment verified. The PWA does not automatically approve payments.
