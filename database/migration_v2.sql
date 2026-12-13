PRAGMA foreign_keys = ON;

-- Prevent two active bookings for the same operator at the same instant.
-- Run only after confirming there are no duplicate booked slots.
CREATE UNIQUE INDEX IF NOT EXISTS idx_appointments_operator_slot_booked
ON appointments(operator_id, starts_at)
WHERE status = 'booked';

CREATE INDEX IF NOT EXISTS idx_appointments_customer_service_status
ON appointments(customer_id, service_id, status, starts_at);

CREATE INDEX IF NOT EXISTS idx_requests_status_created
ON appointment_requests(status, created_at);

CREATE INDEX IF NOT EXISTS idx_users_role_specialty_active
ON users(role, specialty, active);
