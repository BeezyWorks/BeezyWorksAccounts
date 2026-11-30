-- When a report went out in the daily digest email (epoch ms); null = not yet. Triage `status`
-- is separate: a digested report stays `open` until it is resolved.
alter table "feedback" add column "digested_at" integer;
create index "feedback_digest_pending" on "feedback" ("digested_at", "created_at");
