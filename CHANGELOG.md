# Changelog

## 0.8.1 — SMS auto-capture and safer cross-wallet candidate matching
- Android companion captures allowlisted incoming SMS event-first and queues parsed records with WorkManager for network-aware retry. Manual inbox scan remains for historical recovery.
- Live SMS receiver now uses the provider configured for its allowlisted sender ID instead of labelling all live messages OTHER.
- Parser can extract a payer mobile only when explicitly labelled in the SMS; raw SMS text is not uploaded or stored.
- Backend distinguishes sender-side submitted reference from receiving-side SMS reference. When IDs differ across wallets, it can create a candidate using receiving provider, amount, currency, payment time and payer mobile if available.
- Transaction ID page shows receiving-side ID, detected payer mobile, match outcome and reason; labels are simplified.
- Additive database migration adds SMS identity / match explanation fields. Existing financial order statuses and ledger entries are not automatically changed.
- SMS matching never marks an order VERIFIED or credits an agent. Admin must independently confirm the credit in the actual receiving account.

## 0.7.0
- SMS inbox scanning, approved sender registry, transaction ID list and CSV export.
