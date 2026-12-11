-- MISS (red-team round 7, SP7-1): credentials inside a larger literal: Discord and Telegram webhook URLs, and JSON header strings with an opaque Bearer token or an x-api-key. Values are fake and built at run time. The Slack case is a unit test: GitHub push protection blocks even a fake Slack URL in the fixture.
create schema if not exists private;
do $do$ begin
  -- m2 Discord webhook URL
  execute format($f$create function private.notify_discord() returns text language sql stable
    set search_path = '' as $b$ select %L $b$ $f$,
    'https://discord.com/api/webhooks/123456789012345678/' || repeat('Fk9-', 10));
  -- m3 Telegram bot token in the URL path
  execute format($f$create function private.notify_tg(p text) returns text language sql stable
    set search_path = '' as $b$ select %L || p $b$ $f$,
    'https://api.telegram.org/bot123456789:AA' || repeat('Fa1', 11) || '/sendMessage?text=');
  -- m4 pg_net JSON headers string with a non-JWT bearer token
  execute format($f$create function private.call_hook() returns jsonb language sql stable
    set search_path = '' as $b$ select %L::jsonb $b$ $f$,
    '{"Content-Type": "application/json", "Authorization": "Bearer ' || repeat('Fo7', 10) || '"}');
  -- m4b JSON x-api-key
  execute format($f$create function private.call_hook2() returns jsonb language sql stable
    set search_path = '' as $b$ select %L::jsonb $b$ $f$, '{"x-api-key": "' || repeat('Ky4', 10) || '"}');
end $do$;
