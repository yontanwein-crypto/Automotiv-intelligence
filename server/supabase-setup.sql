-- Car365 real server (Supabase / Postgres) — run ONCE in Supabase SQL Editor.
-- Safe to re-run: creates objects if missing, replaces functions.
-- No secrets in this file. A random pepper is generated inside the DB.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
-- If an earlier run installed pgcrypto in another schema, move it so
-- extensions.gen_random_bytes() below always resolves.
do $$
begin
 if exists(select 1 from pg_extension e join pg_namespace n on n.oid=e.extnamespace
           where e.extname='pgcrypto' and n.nspname<>'extensions') then
  alter extension pgcrypto set schema extensions;
 end if;
end $$;
create schema if not exists car365_private;
revoke all on schema car365_private from public, anon, authenticated;

create table if not exists car365_private.config(
  id int primary key check(id=1), pepper text not null);
insert into car365_private.config(id,pepper)
values(1, encode(extensions.gen_random_bytes(32),'hex'))
on conflict(id) do nothing;

create table if not exists car365_private.admins(
  id uuid primary key default gen_random_uuid(),
  name text not null default 'מנהל מערכת',
  code_salt text not null, code_hash text not null,
  created_at timestamptz not null default now());
create table if not exists car365_private.users(
  id uuid primary key default gen_random_uuid(),
  name text not null, kind text not null default 'private' check(kind in('private','org')),
  org text not null default '', role text not null default 'enduser'
    check(role in('exec','safety','dealer','analyst','enduser')),
  code_plain text not null, -- admin-only display (see README trade-off); never exposed to anon directly
  code_salt text not null, code_hash text not null,
  notes text not null default '', active boolean not null default true,
  entry_count int not null default 0,
  first_entry_at timestamptz, last_entry_at timestamptz,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create table if not exists car365_private.sessions(
  id uuid primary key default gen_random_uuid(),
  token_hash text not null unique, subject_type text not null check(subject_type in('admin','user')),
  subject_id uuid not null, expires_at timestamptz not null,
  created_at timestamptz not null default now(), revoked_at timestamptz);
create table if not exists car365_private.entries(
  id bigint generated always as identity primary key,
  subject_type text not null, subject_id uuid not null, subject_name text not null default '',
  device text not null default '', at timestamptz not null default now());
create table if not exists car365_private.login_attempts(
  id bigint generated always as identity primary key,
  fingerprint text not null, ok boolean not null, at timestamptz not null default now());
create index if not exists car365_attempts_idx on car365_private.login_attempts(fingerprint,at desc);
create index if not exists car365_sessions_idx on car365_private.sessions(token_hash);
alter table car365_private.config enable row level security;
alter table car365_private.admins enable row level security;
alter table car365_private.users enable row level security;
alter table car365_private.sessions enable row level security;
alter table car365_private.entries enable row level security;
alter table car365_private.login_attempts enable row level security;
revoke all on all tables in schema car365_private from public, anon, authenticated;

create or replace function car365_private.hash_code(p_salt text,p_code text) returns text
language sql stable security definer set search_path=car365_private,public,extensions as $$
 select encode(sha256(convert_to((select pepper from car365_private.config where id=1)||':'||p_salt||':'||p_code,'UTF8')),'hex') $$;
create or replace function car365_private.new_salt() returns text
language sql volatile security definer set search_path=car365_private,public,extensions as $$
 select encode(extensions.gen_random_bytes(16),'hex') $$;
create or replace function car365_private.code_taken(p_code text,p_exclude uuid default null) returns boolean
language plpgsql stable security definer set search_path=car365_private,public,extensions as $$
begin
 if exists(select 1 from car365_private.admins a where a.code_hash=car365_private.hash_code(a.code_salt,p_code)) then return true; end if;
 return exists(select 1 from car365_private.users u where (p_exclude is null or u.id<>p_exclude)
   and u.code_hash=car365_private.hash_code(u.code_salt,p_code));
end $$;
create or replace function car365_private.make_session(p_type text,p_id uuid) returns text
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare v_token text:=encode(extensions.gen_random_bytes(32),'hex');
begin
 insert into car365_private.sessions(token_hash,subject_type,subject_id,expires_at)
 values(encode(sha256(convert_to(v_token,'UTF8')),'hex'),p_type,p_id,now()+interval '180 days');
 return v_token;
end $$;
create or replace function car365_private.session_subject(p_token text)
returns table(subject_type text,subject_id uuid)
language sql stable security definer set search_path=car365_private,public,extensions as $$
 select s.subject_type,s.subject_id from car365_private.sessions s
 where s.token_hash=encode(sha256(convert_to(coalesce(p_token,''),'UTF8')),'hex')
   and s.revoked_at is null and s.expires_at>now() limit 1 $$;
create or replace function car365_private.require_admin(p_token text) returns uuid
language plpgsql stable security definer set search_path=car365_private,public,extensions as $$
declare v_id uuid;
begin
 select subject_id into v_id from car365_private.session_subject(p_token) where subject_type='admin';
 if v_id is null then raise exception 'admin_required'; end if; return v_id;
end $$;
create or replace function car365_private.user_json(u car365_private.users) returns jsonb
language sql stable security definer set search_path=car365_private,public,extensions as $$
 select jsonb_build_object('id',u.id,'name',u.name,'kind',u.kind,'org',u.org,'role',u.role,
  'code',u.code_plain,'hash','srv:'||u.id::text,'notes',u.notes,'active',u.active,
  'entry_count',u.entry_count,'first',u.first_entry_at,'last',u.last_entry_at,
  'created',u.created_at,'published',true) $$;
create or replace function car365_private.record_entry(p_type text,p_id uuid,p_name text,p_device text) returns void
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
begin
 insert into car365_private.entries(subject_type,subject_id,subject_name,device)
 values(p_type,p_id,coalesce(p_name,''),left(coalesce(p_device,''),200));
 if p_type='user' then
  update car365_private.users set entry_count=entry_count+1,
   first_entry_at=coalesce(first_entry_at,now()),last_entry_at=now() where id=p_id;
 end if;
end $$;

-- ===== Public RPC API (anon key; every function enforces its own auth) =====
create or replace function public.car365_status() returns jsonb
language sql stable security definer set search_path=car365_private,public,extensions as $$
 select jsonb_build_object('ok',true,'server',true,
  'admin_exists',exists(select 1 from car365_private.admins)) $$;

create or replace function public.car365_setup_admin(p_code text,p_name text default 'מנהל מערכת') returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare v_salt text; v_id uuid;
begin
 if exists(select 1 from car365_private.admins) then return jsonb_build_object('ok',false,'error','admin_exists'); end if;
 if p_code !~ '^\d{4}$' then return jsonb_build_object('ok',false,'error','bad_code'); end if;
 v_salt:=car365_private.new_salt();
 insert into car365_private.admins(name,code_salt,code_hash)
 values(coalesce(nullif(trim(p_name),''),'מנהל מערכת'),v_salt,car365_private.hash_code(v_salt,p_code))
 returning id into v_id;
 return jsonb_build_object('ok',true,'token',car365_private.make_session('admin',v_id),
  'role','admin','name',coalesce(nullif(trim(p_name),''),'מנהל מערכת'),'org','');
end $$;

create or replace function public.car365_login(p_code text,p_fingerprint text default '',p_device text default '') returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare v_fp text:=left(coalesce(nullif(p_fingerprint,''),'unknown'),200);
 v_fails int; a car365_private.admins%rowtype; u car365_private.users%rowtype;
begin
 select count(*) into v_fails from car365_private.login_attempts
  where fingerprint=v_fp and not ok and at>now()-interval '10 minutes';
 if v_fails>=5 then return jsonb_build_object('ok',false,'error','locked'); end if;
 if p_code ~ '^\d{4}$' then
  select * into a from car365_private.admins
   where code_hash=car365_private.hash_code(code_salt,p_code) limit 1;
  if found then
   insert into car365_private.login_attempts(fingerprint,ok) values(v_fp,true);
   perform car365_private.record_entry('admin',a.id,a.name,p_device);
   return jsonb_build_object('ok',true,'token',car365_private.make_session('admin',a.id),
    'role','admin','name',a.name,'org','');
  end if;
  select * into u from car365_private.users
   where active and code_hash=car365_private.hash_code(code_salt,p_code) limit 1;
  if found then
   insert into car365_private.login_attempts(fingerprint,ok) values(v_fp,true);
   perform car365_private.record_entry('user',u.id,u.name,p_device);
   return jsonb_build_object('ok',true,'token',car365_private.make_session('user',u.id),
    'role',u.role,'name',u.name,'org',case when u.kind='org' then u.org else '' end,
    'user_id',u.id,'entry_count',u.entry_count+1);
  end if;
 end if;
 insert into car365_private.login_attempts(fingerprint,ok) values(v_fp,false);
 return jsonb_build_object('ok',false,'error','bad_code');
end $$;

create or replace function public.car365_validate(p_token text,p_count boolean default false,p_device text default '') returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare s record; a car365_private.admins%rowtype; u car365_private.users%rowtype;
begin
 select * into s from car365_private.session_subject(p_token);
 if not found then return jsonb_build_object('ok',false,'error','no_session'); end if;
 if s.subject_type='admin' then
  select * into a from car365_private.admins where id=s.subject_id;
  if not found then return jsonb_build_object('ok',false,'error','no_session'); end if;
  if p_count then perform car365_private.record_entry('admin',a.id,a.name,p_device); end if;
  return jsonb_build_object('ok',true,'role','admin','name',a.name,'org','');
 end if;
 select * into u from car365_private.users where id=s.subject_id and active;
 if not found then return jsonb_build_object('ok',false,'error','revoked'); end if;
 if p_count then perform car365_private.record_entry('user',u.id,u.name,p_device);
  select * into u from car365_private.users where id=s.subject_id; end if;
 return jsonb_build_object('ok',true,'role',u.role,'name',u.name,
  'org',case when u.kind='org' then u.org else '' end,'user_id',u.id,'entry_count',u.entry_count);
end $$;

create or replace function public.car365_logout(p_token text) returns jsonb
language sql volatile security definer set search_path=car365_private,public,extensions as $$
 update car365_private.sessions set revoked_at=now()
 where token_hash=encode(sha256(convert_to(coalesce(p_token,''),'UTF8')),'hex');
 select jsonb_build_object('ok',true) $$;

create or replace function public.car365_admin_list(p_token text) returns jsonb
language plpgsql stable security definer set search_path=car365_private,public,extensions as $$
begin
 perform car365_private.require_admin(p_token);
 return jsonb_build_object('ok',true,'users',coalesce((
  select jsonb_agg(car365_private.user_json(u) order by u.created_at)
  from car365_private.users u),'[]'::jsonb),
  'entries_total',(select count(*) from car365_private.entries));
end $$;

create or replace function public.car365_admin_upsert(p_token text,p_id uuid,p_name text,p_kind text,
 p_org text,p_role text,p_code text,p_notes text) returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare v_salt text; u car365_private.users%rowtype;
begin
 perform car365_private.require_admin(p_token);
 if coalesce(trim(p_name),'')='' then return jsonb_build_object('ok',false,'error','name_required'); end if;
 if p_code !~ '^\d{4}$' then return jsonb_build_object('ok',false,'error','bad_code'); end if;
 if car365_private.code_taken(p_code,p_id) then return jsonb_build_object('ok',false,'error','code_taken'); end if;
 v_salt:=car365_private.new_salt();
 if p_id is null then
  insert into car365_private.users(name,kind,org,role,code_plain,code_salt,code_hash,notes)
  values(trim(p_name),case when p_kind='org' then 'org' else 'private' end,
   case when p_kind='org' then coalesce(trim(p_org),'') else '' end,
   case when p_role in('exec','safety','dealer','analyst','enduser') then p_role else 'enduser' end,
   p_code,v_salt,car365_private.hash_code(v_salt,p_code),coalesce(p_notes,''))
  returning * into u;
 else
  update car365_private.users set name=trim(p_name),
   kind=case when p_kind='org' then 'org' else 'private' end,
   org=case when p_kind='org' then coalesce(trim(p_org),'') else '' end,
   role=case when p_role in('exec','safety','dealer','analyst','enduser') then p_role else 'enduser' end,
   code_plain=p_code,code_salt=v_salt,code_hash=car365_private.hash_code(v_salt,p_code),
   notes=coalesce(p_notes,''),updated_at=now() where id=p_id returning * into u;
  if not found then return jsonb_build_object('ok',false,'error','not_found'); end if;
  update car365_private.sessions set revoked_at=now()
   where subject_type='user' and subject_id=p_id and revoked_at is null;
 end if;
 return jsonb_build_object('ok',true,'user',car365_private.user_json(u));
end $$;

create or replace function public.car365_admin_set_active(p_token text,p_id uuid,p_active boolean) returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare u car365_private.users%rowtype;
begin
 perform car365_private.require_admin(p_token);
 update car365_private.users set active=p_active,updated_at=now() where id=p_id returning * into u;
 if not found then return jsonb_build_object('ok',false,'error','not_found'); end if;
 if not p_active then update car365_private.sessions set revoked_at=now()
  where subject_type='user' and subject_id=p_id and revoked_at is null; end if;
 return jsonb_build_object('ok',true,'user',car365_private.user_json(u));
end $$;

create or replace function public.car365_admin_delete(p_token text,p_id uuid) returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
begin
 perform car365_private.require_admin(p_token);
 update car365_private.sessions set revoked_at=now()
  where subject_type='user' and subject_id=p_id and revoked_at is null;
 delete from car365_private.users where id=p_id;
 return jsonb_build_object('ok',true);
end $$;

create or replace function public.car365_admin_change_code(p_token text,p_code text) returns jsonb
language plpgsql volatile security definer set search_path=car365_private,public,extensions as $$
declare v_admin uuid; v_salt text;
begin
 v_admin:=car365_private.require_admin(p_token);
 if p_code !~ '^\d{4}$' then return jsonb_build_object('ok',false,'error','bad_code'); end if;
 if exists(select 1 from car365_private.users u
   where u.code_hash=car365_private.hash_code(u.code_salt,p_code))
  then return jsonb_build_object('ok',false,'error','code_taken'); end if;
 v_salt:=car365_private.new_salt();
 update car365_private.admins set code_salt=v_salt,
  code_hash=car365_private.hash_code(v_salt,p_code) where id=v_admin;
 update car365_private.sessions set revoked_at=now()
  where subject_type='admin' and subject_id=v_admin and revoked_at is null
   and token_hash<>encode(sha256(convert_to(p_token,'UTF8')),'hex');
 return jsonb_build_object('ok',true);
end $$;

revoke all on function public.car365_status(),public.car365_setup_admin(text,text),
 public.car365_login(text,text,text),public.car365_validate(text,boolean,text),
 public.car365_logout(text),public.car365_admin_list(text),
 public.car365_admin_upsert(text,uuid,text,text,text,text,text,text),
 public.car365_admin_set_active(text,uuid,boolean),public.car365_admin_delete(text,uuid),
 public.car365_admin_change_code(text,text) from public;
grant execute on function public.car365_status(),public.car365_setup_admin(text,text),
 public.car365_login(text,text,text),public.car365_validate(text,boolean,text),
 public.car365_logout(text),public.car365_admin_list(text),
 public.car365_admin_upsert(text,uuid,text,text,text,text,text,text),
 public.car365_admin_set_active(text,uuid,boolean),public.car365_admin_delete(text,uuid),
 public.car365_admin_change_code(text,text) to anon, authenticated;
notify pgrst, 'reload schema';
select 'Car365 server ready' as result;
