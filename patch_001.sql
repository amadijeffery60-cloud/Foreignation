-- Run after schema.sql. Makes agreement signing a controlled pending -> signed step with a server-side timestamp.
drop policy ma_ins on membership_agreements;
create policy ma_ins on membership_agreements for insert with check (artist_id=auth.uid() and status='pending');
create policy ma_sign on membership_agreements for update
  using (artist_id=auth.uid() and status='pending') with check (artist_id=auth.uid() and status='signed');
create or replace function set_accepted() returns trigger language plpgsql as $$
begin if new.status='signed' then new.accepted_at=now(); end if; return new; end $$;
create trigger ma_accept before update on membership_agreements for each row execute function set_accepted();
-- Add the agreement text once supplied (version label is yours to choose):
-- insert into contract_versions(version,body,active) values ('v1','<paste legal text>',true);
