-- Car365 patch: fix 'cannot cast type record to users' (run once in Supabase SQL Editor; safe to re-run)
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
notify pgrst, 'reload schema';
select 'Car365 patch ready' as result;
