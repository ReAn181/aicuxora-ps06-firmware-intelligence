-- Apply only to an approved dedicated PS-06 staging project. Never to Christmas.
begin;
create table public.ps06_preferences(owner_id uuid primary key references auth.users(id) on delete cascade,preferences jsonb not null check(jsonb_typeof(preferences)='object'));
create table public.ps06_reports(id uuid primary key default gen_random_uuid(),owner_id uuid not null references auth.users(id) on delete cascade,sample_id text not null,data_type text not null check(data_type='synthetic'),report jsonb not null check(jsonb_typeof(report)='object' and report->>'data_type'='synthetic'),created_at timestamptz not null default now());
alter table public.ps06_preferences enable row level security;
alter table public.ps06_reports enable row level security;
revoke all on public.ps06_preferences,public.ps06_reports from public,anon,authenticated;
grant select,insert,update,delete on public.ps06_preferences to authenticated;
grant select,insert,delete on public.ps06_reports to authenticated;
create policy pref_read on public.ps06_preferences for select to authenticated using((select auth.uid())=owner_id);
create policy pref_add on public.ps06_preferences for insert to authenticated with check((select auth.uid())=owner_id);
create policy pref_edit on public.ps06_preferences for update to authenticated using((select auth.uid())=owner_id) with check((select auth.uid())=owner_id);
create policy pref_remove on public.ps06_preferences for delete to authenticated using((select auth.uid())=owner_id);
create policy report_read on public.ps06_reports for select to authenticated using((select auth.uid())=owner_id);
create policy report_add on public.ps06_reports for insert to authenticated with check((select auth.uid())=owner_id);
create policy report_delete on public.ps06_reports for delete to authenticated using((select auth.uid())=owner_id);
create index ps06_reports_owner_created on public.ps06_reports(owner_id,created_at desc);
commit;
