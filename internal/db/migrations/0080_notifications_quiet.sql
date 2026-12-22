-- Quiet hours per notification channel, and notification history details.
-- Never seeded.
ALTER TABLE notify_channels ADD COLUMN quiet_from TEXT NOT NULL DEFAULT '';
ALTER TABLE notify_channels ADD COLUMN quiet_to TEXT NOT NULL DEFAULT '';
