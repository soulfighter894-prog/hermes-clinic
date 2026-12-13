-- HermES: service-level booking capacity without operator accounts.
-- Run once in the Cloudflare D1 Console against hermes-db.
ALTER TABLE appointments ADD COLUMN service_slot_key TEXT;

DROP INDEX IF EXISTS idx_appointments_operator_slot_booked;

CREATE UNIQUE INDEX IF NOT EXISTS idx_appointments_service_slot_key
ON appointments(service_slot_key)
WHERE service_slot_key IS NOT NULL AND status = 'booked';
