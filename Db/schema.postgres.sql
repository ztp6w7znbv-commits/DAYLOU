-- Production PostgreSQL target schema for DAYLO account/contact linking.
-- The current server.js uses the documented single-process JSON store; this
-- schema is supplied for the production database migration and is not yet wired.
CREATE TABLE IF NOT EXISTS daylo_accounts (
  id UUID PRIMARY KEY,
  display_name VARCHAR(40) NOT NULL DEFAULT '',
  email VARCHAR(254),
  email_verified_at TIMESTAMPTZ,
  phone_e164 VARCHAR(16),
  phone_verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT daylo_email_verification_pair CHECK ((email IS NULL AND email_verified_at IS NULL) OR email IS NOT NULL),
  CONSTRAINT daylo_phone_verification_pair CHECK ((phone_e164 IS NULL AND phone_verified_at IS NULL) OR phone_e164 IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS daylo_accounts_email_unique ON daylo_accounts (LOWER(email)) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS daylo_accounts_phone_unique ON daylo_accounts (phone_e164) WHERE phone_e164 IS NOT NULL;

CREATE TABLE IF NOT EXISTS daylo_verification_challenges (
  id UUID PRIMARY KEY,
  account_id UUID REFERENCES daylo_accounts(id) ON DELETE CASCADE,
  purpose VARCHAR(16) NOT NULL CHECK (purpose IN ('signup','reauth','link')),
  channel VARCHAR(8) NOT NULL CHECK (channel IN ('email','sms')),
  destination VARCHAR(254) NOT NULL,
  code_salt CHAR(32) NOT NULL,
  code_hash CHAR(64) NOT NULL,
  attempts SMALLINT NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (purpose, account_id, channel, destination)
);
CREATE INDEX IF NOT EXISTS daylo_challenges_expiry_idx ON daylo_verification_challenges (expires_at);

CREATE TABLE IF NOT EXISTS daylo_send_limits (
  scope_hash CHAR(64) PRIMARY KEY,
  last_sent_at TIMESTAMPTZ NOT NULL,
  hourly_count SMALLINT NOT NULL DEFAULT 1,
  window_started_at TIMESTAMPTZ NOT NULL
);
