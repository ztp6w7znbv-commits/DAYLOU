# DAYLO 3.2 — linked email + phone accounts

This package continues the DAYLO 3.1 project and keeps its black-and-purple iPhone-first UI.

## What's implemented

- One DAYLO account can hold an independently verified email address and phone number.
- Sign in / account creation can use either already-verified contact method.
- Signed-in users can add or replace either contact method from Profile → Manage account.
- Contact changes require a fresh one-time code sent to an already-verified contact, followed by a separate code sent to the new contact.
- A contact cannot be linked to two different accounts.
- Six-digit cryptographically generated codes; only keyed hashes are persisted.
- Ten-minute code expiry, one-time use, five-attempt limit, 30-second resend cooldown, per-IP/contact send caps, and endpoint rate limiting.
- HttpOnly, SameSite=Strict session cookie; separate short-lived re-authentication cookie.
- Atomic local JSON writes and migration of the earlier DAYLO 3.1 `[{channel,destination,...}]` account-file format. Existing separate one-contact accounts are preserved as separate accounts; a user must sign in to one and explicitly link the other contact (the system never auto-merges identities).
- Automated API tests for linking both contacts, expiry, replay, resend cooldown, wrong-code limits, duplicate contact ownership and unauthenticated access.

## Run locally

1. Install Node.js 20+.
2. `npm install`
3. `cp .env.example .env`
4. Set `JWT_SECRET` to a random secret: `openssl rand -hex 32`.
5. Configure SMTP and Twilio settings as described below.
6. `npm test`
7. `npm start`
8. Open the app through the same HTTPS origin as the API (or configure a deliberate same-site reverse proxy). The browser app calls `/api/...` on its own origin by default.

For local testing without real message delivery, run the tests with `npm test`; the test environment captures codes in memory and does not contact providers. Do not use `NODE_ENV=test` in a deployed app.

## Email provider setup

Use a transactional SMTP provider. Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS` and a sender address you control in `MAIL_FROM`. Keep `.env` out of source control. Confirm SPF, DKIM and DMARC for your sending domain and test delivery to major mailbox providers.

## SMS provider setup

Create a Twilio account, configure an approved sender/phone number for your destination countries, then set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` and `TWILIO_PHONE_NUMBER`. E.164 phone formatting is required (for example `+5511999999999`). Country-specific sender registration, consent and messaging rules apply. Verify delivery on real numbers before launch.

## Account storage and production architecture

The current implementation stores account records, pending code hashes and send timestamps in an atomic JSON file (`ACCOUNTS_FILE`). It is a single-process starter suitable for development and a controlled single-instance pilot. It is **not** a production multi-instance database: do not run multiple API replicas against this file or place it on ephemeral storage. Before public launch, move accounts/challenges/rate-limit state to PostgreSQL (unique indexes on normalized email and phone) and Redis or equivalent shared rate-limit storage; use transactions for contact ownership changes. Add backups, monitoring, retention/deletion, account recovery and operational alerting.

The server intentionally refuses to start without a 32+ character `JWT_SECRET`. Serve over HTTPS in production so secure cookies are enabled. Keep the web app and API same-site where possible; cross-site cookie configurations require careful review and physical-device testing, especially in WKWebView/Capacitor.

## Tests and verification status

- `node --check app.js` and `node --check server.js` are static syntax checks.
- `npm test` runs API integration tests using a temporary local data file and mock delivery; it does not send real email/SMS.
- Real email/SMS delivery is **not verified** until SMTP and Twilio credentials are supplied and end-to-end messages are received.
- No live provider credentials, production database, hosting, Apple signing, App Store submission or approval are included.

## App Store checklist still required

- Deploy API with PostgreSQL/Redis, HTTPS, secrets management, backups and monitoring.
- Complete email and SMS provider onboarding and real-device delivery tests.
- Add account recovery, account deletion, privacy policy, terms, support URL and accurate privacy disclosures.
- Test session cookies, re-authentication, contact changes, accessibility and all core flows on physical iPhones.
- Configure the Capacitor bundle ID, signing, app icons, launch screen and App Store Connect metadata; submit for review.

## PostgreSQL migration target

`db/schema.postgres.sql` defines the normalized production account, verification-challenge and send-limit tables, including unique normalized email and E.164 phone indexes. It is a migration target/reference only: the current executable API has not yet been switched from JSON storage to PostgreSQL. Do not mistake the SQL file for a connected database adapter. Existing 3.1 one-contact accounts are not automatically merged because that would risk combining identities without proof; sign into one account and link the second contact after verifying it.
