-- FOR3IGNATION platform: database schema + row-level security (Supabase / Postgres)
-- Run in Supabase SQL editor. Auth (password hashing, sessions) is handled by Supabase Auth.
-- Make your first admin manually:  update profiles set role='admin' where id='<auth user uuid>';

create type app_role as enum ('artist','admin');
create type sub_status as enum ('draft','submitted','under_review','changes_requested','approved','scheduled','published','rejected');

create table profiles (
  id uuid primary key references auth.users on delete cascade,
  role app_role not null default 'artist',
  legal_name text, artist_name text, phone text, country text,
  bio text, photo_url text, spotify_url text, instagram_url text, tiktok_url text,
  other_links jsonb default '{}',
  account_status text not null default 'active' check (account_status in ('active','suspended')),
  public_visible boolean not null default false,  -- admin-controlled
  created_at timestamptz default now());

create or replace function is_admin() returns boolean language sql security definer stable
as $$ select exists(select 1 from profiles where id=auth.uid() and role='admin' and account_status='active') $$;

-- Signup creates an ARTIST profile only; role can never come from client metadata.
create or replace function handle_new_user() returns trigger language plpgsql security definer as $$
begin
  insert into profiles(id,legal_name,artist_name,phone,country)
  values(new.id,new.raw_user_meta_data->>'legal_name',new.raw_user_meta_data->>'artist_name',
         new.raw_user_meta_data->>'phone',new.raw_user_meta_data->>'country');
  return new; end $$;
create trigger on_signup after insert on auth.users for each row execute function handle_new_user();

-- Block privilege escalation and self-publishing via profile edits
create or replace function guard_profile() returns trigger language plpgsql as $$
begin
  if not is_admin() and (new.role<>old.role or new.account_status<>old.account_status or new.public_visible<>old.public_visible)
  then raise exception 'not allowed'; end if;
  return new; end $$;
create trigger guard_profile before update on profiles for each row execute function guard_profile();

-- Membership agreement (legal text supplied separately; stored versioned and editable by admins)
create table contract_versions (version text primary key, contract_type text not null default 'FOR3IGNATION IMC(S) Membership Contract',
  body text not null, active boolean default false);
create table membership_agreements (
  id uuid primary key default gen_random_uuid(),
  artist_id uuid not null references profiles on delete cascade,
  version text not null references contract_versions,
  typed_name text, status text not null default 'pending' check (status in ('pending','signed')),
  accepted_at timestamptz, unique(artist_id,version));
-- "not started" = no row; "pending" / "signed" as stored.
create or replace function has_signed(uid uuid) returns boolean language sql security definer stable
as $$ select exists(select 1 from membership_agreements where artist_id=uid and status='signed') $$;

create or replace function ref_code() returns text language sql as
$$ select 'F3-'||upper(substr(md5(random()::text||clock_timestamp()::text),1,8)) $$;

create table distribution_submissions (
  id uuid primary key default gen_random_uuid(),
  reference text unique not null default ref_code(),
  artist_id uuid not null references profiles on delete cascade,
  artist_type text not null check (artist_type in ('existing','new')),
  spotify_url text, release_title text not null,
  release_type text not null check (release_type in ('Single','EP','Album')),
  language text, explicit boolean, genre text, subgenre text,
  main_artists text[], featured_artists text[],
  lyrics text, lyrics_language text,
  release_date date, release_time time,
  version text check (version in ('Original','Cover','Remix','Instrumental','Acoustic')),
  has_isrc boolean default false, isrc text, has_upc boolean default false, upc text,
  cover_path text, email text, phone text,
  rights_confirmed boolean default false,
  status sub_status not null default 'draft',
  reject_reason text, admin_notes text,
  created_at timestamptz default now(), updated_at timestamptz default now());

create table tracks (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid not null references distribution_submissions on delete cascade,
  position int not null, title text, audio_path text, duration_seconds int);
create table track_contributors (
  id uuid primary key default gen_random_uuid(),
  track_id uuid not null references tracks on delete cascade,
  name text not null,
  role text not null check (role in ('Composer','Producer','Recording Engineer','Mixing Engineer','Mastering Engineer','Performer','Songwriter')));

-- Server-side release-date validation: existing artists >= 11 days, new artists >= 17 days
create or replace function check_release_date() returns trigger language plpgsql as $$
begin
  if new.status='submitted' and (tg_op='INSERT' or old.status<>'submitted') then
    if new.release_date is null or new.release_date < current_date + (case new.artist_type when 'new' then 17 else 11 end)
    then raise exception 'Release date is inside the minimum preparation period'; end if;
    if not coalesce(new.rights_confirmed,false) then raise exception 'Rights confirmation required'; end if;
  end if;
  new.updated_at=now(); return new; end $$;
create trigger chk_release before insert or update on distribution_submissions for each row execute function check_release_date();

create table publishing_registrations (
  id uuid primary key default gen_random_uuid(),
  reference text unique not null default ref_code(),
  artist_id uuid not null references profiles on delete cascade,
  song_title text not null, alt_title text, lyrics text, language text,
  spotify_url text, genre text, release_date date,
  work_type text check (work_type in ('Original','Derivative','Adapted')),
  has_reference_audio boolean default false, reference_audio_path text, reference_audio_url text,
  isrc text, consent_confirmed boolean default false,
  status sub_status not null default 'draft', admin_notes text,
  created_at timestamptz default now());
create table publishing_contributors (
  id uuid primary key default gen_random_uuid(),
  registration_id uuid not null references publishing_registrations on delete cascade,
  legal_name text not null, stage_name text, email text, phone text, country text,
  role text not null check (role in ('Lyricist','Composer','Writer')),
  ownership_pct numeric(5,2) not null check (ownership_pct>0 and ownership_pct<=100),
  consent boolean not null default false);

-- Submission requires splits totalling exactly 100% and consent from every contributor
create or replace function check_splits() returns trigger language plpgsql as $$
begin
  if new.status='submitted' and (tg_op='INSERT' or old.status<>'submitted') then
    if (select coalesce(sum(ownership_pct),0) from publishing_contributors where registration_id=new.id)<>100
      then raise exception 'Ownership must total 100%%'; end if;
    if exists(select 1 from publishing_contributors where registration_id=new.id and not consent)
      or not coalesce(new.consent_confirmed,false) then raise exception 'Contributor consent required'; end if;
  end if; return new; end $$;
create trigger chk_splits before insert or update on publishing_registrations for each row execute function check_splits();

create table releases (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid references distribution_submissions,
  title text not null, main_artist text, featured_artists text[], release_type text,
  cover_path text, release_date date, streaming_links jsonb default '{}',
  is_public boolean not null default false);  -- admin-controlled; never auto-published

create table anr_enquiries (
  id uuid primary key default gen_random_uuid(),
  artist_id uuid references profiles, artist_name text, full_name text, email text, phone text,
  country text, enquiry_type text, message text, link text,
  status text default 'new', admin_notes text, created_at timestamptz default now());

create table notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles on delete cascade,
  title text, body text, read boolean default false, created_at timestamptz default now());
create table activity_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid, action text, entity text, entity_id uuid, meta jsonb, created_at timestamptz default now());

-- Status changes: notify the artist and write an audit log
create or replace function on_status_change() returns trigger language plpgsql security definer as $$
begin
  if tg_op='INSERT' or new.status<>old.status then
    insert into notifications(user_id,title,body) values(new.artist_id,'Status update: '||new.status, new.reference);
    insert into activity_logs(actor_id,action,entity,entity_id,meta)
      values(auth.uid(),'status_'||new.status,tg_table_name,new.id,jsonb_build_object('ref',new.reference));
  end if; return new; end $$;
create trigger st_d after insert or update on distribution_submissions for each row execute function on_status_change();
create trigger st_p after insert or update on publishing_registrations for each row execute function on_status_change();

-- Ownership amendments after submission are logged (and blocked for artists below)
create or replace function log_split_change() returns trigger language plpgsql security definer as $$
begin
  if new.ownership_pct<>old.ownership_pct then
    insert into activity_logs(actor_id,action,entity,entity_id,meta)
    values(auth.uid(),'split_amended','publishing_contributors',new.id,jsonb_build_object('from',old.ownership_pct,'to',new.ownership_pct));
  end if; return new; end $$;
create trigger split_log after update on publishing_contributors for each row execute function log_split_change();

-- ===== ROW LEVEL SECURITY =====
do $$ declare t text; begin
  foreach t in array array['profiles','contract_versions','membership_agreements','distribution_submissions','tracks','track_contributors',
    'publishing_registrations','publishing_contributors','releases','anr_enquiries','notifications','activity_logs']
  loop execute format('alter table %I enable row level security',t); end loop; end $$;

create policy p_own on profiles for select using (id=auth.uid() or is_admin());
create policy p_upd on profiles for update using (id=auth.uid() or is_admin());
create policy cv_read on contract_versions for select to authenticated using (true);
create policy cv_admin on contract_versions for all using (is_admin());
create policy ma_read on membership_agreements for select using (artist_id=auth.uid() or is_admin());
create policy ma_ins on membership_agreements for insert with check (artist_id=auth.uid());
create policy ma_admin on membership_agreements for update using (is_admin());

-- Submissions: artist can only create/edit their own, only after signing, and only while editable
create policy ds_read on distribution_submissions for select using (artist_id=auth.uid() or is_admin());
create policy ds_ins on distribution_submissions for insert with check (artist_id=auth.uid() and has_signed(auth.uid()) and status in ('draft','submitted'));
create policy ds_upd on distribution_submissions for update using (artist_id=auth.uid() and status in ('draft','changes_requested') and has_signed(auth.uid()))
  with check (artist_id=auth.uid() and status in ('draft','submitted'));
create policy ds_admin on distribution_submissions for all using (is_admin());

create policy pr_read on publishing_registrations for select using (artist_id=auth.uid() or is_admin());
create policy pr_ins on publishing_registrations for insert with check (artist_id=auth.uid() and has_signed(auth.uid()) and status in ('draft','submitted'));
create policy pr_upd on publishing_registrations for update using (artist_id=auth.uid() and status in ('draft','changes_requested'))
  with check (artist_id=auth.uid() and status in ('draft','submitted'));
create policy pr_admin on publishing_registrations for all using (is_admin());

create policy tr_all on tracks for all using (exists(select 1 from distribution_submissions s where s.id=submission_id and (s.artist_id=auth.uid() and s.status in ('draft','changes_requested') or is_admin())) );
create policy tr_read on tracks for select using (exists(select 1 from distribution_submissions s where s.id=submission_id and (s.artist_id=auth.uid() or is_admin())));
create policy tc_all on track_contributors for all using (exists(select 1 from tracks t join distribution_submissions s on s.id=t.submission_id where t.id=track_id and (s.artist_id=auth.uid() and s.status in ('draft','changes_requested') or is_admin())));
create policy tc_read on track_contributors for select using (exists(select 1 from tracks t join distribution_submissions s on s.id=t.submission_id where t.id=track_id and (s.artist_id=auth.uid() or is_admin())));
create policy pc_all on publishing_contributors for all using (exists(select 1 from publishing_registrations r where r.id=registration_id and (r.artist_id=auth.uid() and r.status in ('draft','changes_requested') or is_admin())));
create policy pc_read on publishing_contributors for select using (exists(select 1 from publishing_registrations r where r.id=registration_id and (r.artist_id=auth.uid() or is_admin())));

create policy rel_public on releases for select using (is_public or is_admin());
create policy rel_admin on releases for all using (is_admin());
create policy anr_ins on anr_enquiries for insert with check (artist_id=auth.uid() or artist_id is null);
create policy anr_read on anr_enquiries for select using (artist_id=auth.uid() or is_admin());
create policy anr_admin on anr_enquiries for update using (is_admin());
create policy n_own on notifications for select using (user_id=auth.uid());
create policy n_upd on notifications for update using (user_id=auth.uid());
create policy log_admin on activity_logs for select using (is_admin());

-- Public website: safe columns only (no email, phone, legal name, agreements)
create view public_artists as
  select id, artist_name, bio, photo_url, spotify_url, instagram_url, tiktok_url
  from profiles where public_visible and account_status='active';
grant select on public_artists to anon, authenticated;

-- ===== PRIVATE FILE STORAGE (files saved under <user_id>/<file>) =====
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values
 ('audio','audio',false,262144000,array['audio/wav','audio/x-wav','audio/mpeg']),
 ('artwork','artwork',false,10485760,array['image/jpeg','image/png'])
on conflict (id) do nothing;
create policy st_own_rw on storage.objects for all to authenticated
  using (bucket_id in ('audio','artwork') and ((storage.foldername(name))[1]=auth.uid()::text or is_admin()))
  with check (bucket_id in ('audio','artwork') and ((storage.foldername(name))[1]=auth.uid()::text) and has_signed(auth.uid()));
-- NOTE: artwork pixel dimensions (min 1400x1400) cannot be checked in SQL: validate in an Edge Function
-- or server route on upload. Public playback of approved releases must use signed URLs issued server-side.
