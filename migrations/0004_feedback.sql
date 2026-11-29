-- In-app feedback from every app (POST /api/feedback), read and triaged with the admin token
-- (GET/PATCH /api/feedback). `user_id` is set when the report came with a session and is
-- cleared, with `contact`, when the account is deleted; no FK so anonymous reports are allowed.
-- `context` is the app's JSON (where the user was, settings, ...); `ip_hash` is a salted
-- SHA-256 of the client IP, kept only for rate limiting. Times are epoch milliseconds.

create table "feedback" (
  "id" text not null primary key,
  "app" text not null,
  "kind" text not null,
  "message" text not null,
  "context" text,
  "contact" text,
  "user_id" text,
  "app_version" text,
  "platform" text,
  "locale" text,
  "ip_hash" text,
  "status" text not null default 'open',
  "resolution" text,
  "created_at" integer not null,
  "updated_at" integer not null
);

create index "feedback_app_status_created" on "feedback" ("app", "status", "created_at");
create index "feedback_ip_created" on "feedback" ("ip_hash", "created_at");
