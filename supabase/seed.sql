-- FAKE data for the RLS lab. Every value is invented.
-- alice and bob: team Alpha. carol: team Beta. mallory: no team, plays the attacker.

insert into auth.users (id, email) values
  ('11111111-1111-1111-1111-111111111111', 'alice@example.test'),
  ('22222222-2222-2222-2222-222222222222', 'bob@example.test'),
  ('33333333-3333-3333-3333-333333333333', 'carol@example.test'),
  ('44444444-4444-4444-4444-444444444444', 'mallory@example.test');

insert into public.teams (id, name) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Alpha'),
  ('aaaaaaaa-0000-0000-0000-000000000002', 'Beta');

insert into public.team_members (team_id, user_id, role) values
  ('aaaaaaaa-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 'owner'),
  ('aaaaaaaa-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222', 'member'),
  ('aaaaaaaa-0000-0000-0000-000000000002', '33333333-3333-3333-3333-333333333333', 'owner');

insert into public.projects (team_id, name, secret_roadmap) values
  ('aaaaaaaa-0000-0000-0000-000000000001', 'Alpha app', 'FAKE: ship v2 in Q1'),
  ('aaaaaaaa-0000-0000-0000-000000000002', 'Beta app', 'FAKE: acquire a competitor');

insert into public.notes (owner_id, body) values
  ('11111111-1111-1111-1111-111111111111', 'FAKE: alice private note'),
  ('22222222-2222-2222-2222-222222222222', 'FAKE: bob private note');

insert into public.posts (author_id, title, body) values
  ('11111111-1111-1111-1111-111111111111', 'Hello', 'FAKE public post by alice');

insert into public.admin_settings (key, value) values
  ('payment_webhook_secret', 'FAKE-not-a-real-secret'),
  ('maintenance_mode', 'off');

insert into public.waitlist (email) values
  ('fake.lead1@example.test'),
  ('fake.lead2@example.test');
