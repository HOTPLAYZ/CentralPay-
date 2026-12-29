# CentralPay Upgrade — Change Log

## Workspace and navigation
- Added manual refresh and workspace search controls.
- Added collapsible sidebar state, including compact mobile navigation.
- Updated modal behavior so outside clicks do not dismiss an open dialog; use the larger close button.
- Improved copy-to-clipboard fallback for local HTTP/LAN browser sessions.
- Removed visible demo/prototype labels from the application interface.

## Identity and security
- Added one-hour sessions and one active session per Login ID. A later successful login revokes the previous session.
- Preserved Login ID + password + authenticator flow; no email login.
- Added account soft deletion, preserving related historical records.

## Admin and currency portfolios
- Added Admin ownership and Agent assignment to websites.
- Added per-website currency and PKR conversion-rate snapshots for new orders.
- Added Super Admin portfolio filtering and PKR-equivalent rollups.
- Admins are restricted to their assigned websites and related orders.

## Records and operations
- Added 10-record pagination, numeric page navigation, search and date filters for payment records.
- Activity logs default to the last 24 hours, with older history available on demand.
- Separated Pending, Under Review and Verified figures in Agent and Admin views.
- Removed customer-entered payment date/time; submission timestamps are recorded by the server.

## Accounts and website credentials
- Added multiple payment receiving accounts, free-text bank/provider names, currency, optional IBAN/branch code and account snapshots.
- Added Super Admin website API-key creation, copy-once display, rotation and revocation controls; Admins can inspect assignments only.

## Integration boundary
- Live payment-provider APIs, provider-generated per-order dynamic QR, signed webhooks, external website API-key middleware and the Android SMS companion are not connected in this build. See README.md for details.


## Transaction matching and Android companion integration (source)
- Added Super Admin-only Transaction Matching workspace with SMS-notification events, candidate/mismatch states and emergency manual reconciliation.
- Added device pairing codes, device registry, sender allowlist, device heartbeat/config sync and device event ingestion endpoints.
- Device notifications are stored as unverified evidence only; no SMS event can automatically approve a payment or credit an agent.
- Added Super Admin emergency match requiring an explicit confirmation of the actual account credit, exact amount/currency/provider match, audit log and one-time ledger credit.
- Added normalized transaction reference claims with a database uniqueness constraint to prevent the same reference being submitted to multiple orders (including case/spacing/punctuation variants).
- Added a separate Android Studio Kotlin source project using explicitly enabled Notification Access; raw message text and OTPs are not uploaded. This bundle does not include a compiled APK.


## Mobile PWA update
- Added installable PWA manifest, 192px/512px icons and root-scoped service worker.
- Added Mobile Access screen with install status and clear SMS/pairing limitations.
- PWA reuses the existing portal session, backend and API; no pairing code or Android APK is required for web access.
- Removed Android Device Registry and Transaction Matching from the PWA navigation. Existing backend routes and database records are retained for backward compatibility.
- Service worker caches only the static app shell; authenticated API responses, uploads and payment data are never cached.
- Full PWA installation requires HTTPS (localhost/127.0.0.1 for local development); a normal phone-to-laptop LAN HTTP address is not a secure PWA origin.

## CentralPay 0.6.0 — workspace and record-management update (2026-12-29)
- Added a profile menu with Change password and Log out actions.
- Kept the existing minimum password length at 10 characters. Two-character passwords are not accepted.
- Reworked the mobile top bar so Search, Refresh and Profile stay separated; Refresh no longer generates a success toast.
- Moved the sidebar collapse control below the brand so it no longer covers the logo in compact mode.
- Removed selected dashboard and sidebar helper copy; simplified the Mobile Access panel without changing the underlying PWA/SMS capability boundary.
- Replaced paired date-range controls with one Pakistan-local date filter and one Pakistan-local time filter on Orders, Payment Links, Transactions, Reviews, Agent Balances and Activity Logs.
- Removed COD from new order creation and visible payment-method selection. Legacy COD records remain preserved and are labelled as legacy records.
- Reworked Payment Accounts to accept a free-text Bank / Wallet Name, Account Holder Name, Account Number and optional IBAN, plus custom instructions, optional QR image, Enabled and Make Default controls. Custom payment-provider names are accepted on checkout.
- Added the Super Admin Deleted Orders / Recycle Bin. Deleting an order is a soft delete; it can be restored.
- Linked ledger rows are archived from the active Agent Balances list when their order is moved to the Recycle Bin. The original ledger records and verified balances are retained; restoring the order restores the ledger row.
- Added CSV exports for orders, payment links, transactions, reviews, deleted orders, agent ledger and activity logs. CSV files are UTF-8 and Excel-compatible.
- Added double-confirmation Activity Logs clearing. Logs are archived, not permanently erased; the archive action itself is retained in the archive.
- Added additive database migrations for the new order, activity-log and ledger archive flags. Existing records are not intentionally deleted.


## CentralPay 0.7.0 — SMS inbox companion and transaction ID registry (2026-12-29)
- Replaced the companion's Notification Access implementation with explicit `READ_SMS` inbox scanning and `RECEIVE_SMS` live-message capture requests.
- Added a simple Android flow: Connect phone, Allow SMS access, Sync inbox now. Manual inbox scanning works when `READ_SMS` is granted; live capture additionally requires `RECEIVE_SMS`.
- The phone scans only Super Admin-approved sender IDs. Raw SMS text is parsed locally and is never uploaded; only sender, time, scan result, one-way fingerprint and parsed transaction fields are synchronized.
- Added scan audit records with `PARSED`, `NO_REFERENCE`, `NO_AMOUNT`, `NEEDS_DIRECTION_CHECK` and `IGNORED_NOT_CREDIT` outcomes, making parser misses visible instead of silently dropping all records.
- Added Mobile Registry and Transaction IDs navigation for Super Admin. Transaction ID records can be filtered by provider, SMS sender and search text, paginated and exported as CSV.
- Kept SMS records as unverified evidence only. No SMS event can automatically verify an order or credit an agent ledger.
- Added an additive `sms_scan_records` table; existing device, payment, order and ledger records are preserved.
- Android permissions remain subject to Android OS / installer restrictions and Google Play policy; the source project is not a prebuilt or device-tested APK.
