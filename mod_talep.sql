-- =====================================================================
-- El Voxi: yardımcı moderatör (yalnızca ban talebi gönderir) ekleri
-- Mevcut moderasyon sistemine (mod_login(p_code), mod_check, mod_ban ...) DOKUNMAZ;
-- yalnızca "mx_" önekli yeni tablo ve işlevler ekler. Supabase SQL Editor'de
-- bir kez çalıştırın.
--   Tam yetkili mod  = mevcut moderatör (token ile; mod_check(p_token) doğrular)
--   Yardımcı mod     = yalnızca ban talebi gönderebilir (ad + şifre)
-- Şifreleri sohbete/repoya yazmayın; yardımcı modları tam yetkili mod oyundan ekler.
-- =====================================================================
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.mx_mods(
  name text primary key,
  secret_hash text not null,
  created_by text,
  created_at timestamptz not null default now());
create table if not exists public.mx_requests(
  id bigserial primary key,
  player_id text not null,
  nickname text,
  reason text not null,
  requested_by text not null,
  status text not null default 'bekliyor' check (status in ('bekliyor','onaylandi','reddedildi')),
  resolved_by text,
  note text,
  created_at timestamptz not null default now(),
  resolved_at timestamptz);
alter table public.mx_mods enable row level security;
alter table public.mx_requests enable row level security;
revoke all on public.mx_mods,public.mx_requests from anon,authenticated;

-- tam yetki: mevcut sistemdeki mod_check(p_token) true dönmeli
create or replace function public._mx_full(p_token text) returns boolean
language plpgsql security definer set search_path=public,extensions as $$
declare r text;
begin
  execute 'select public.mod_check($1)::text' into r using p_token;
  return lower(coalesce(r,'')) in ('true','t');
end $$;
create or replace function public._mx_help(p_name text,p_secret text) returns void
language plpgsql security definer set search_path=public,extensions as $$
begin
  if not exists(select 1 from mx_mods where name=p_name and secret_hash=crypt(p_secret,secret_hash)) then
    raise exception 'Giriş başarısız' using errcode='28000'; end if;
end $$;
create or replace function public._mx_need_full(p_token text) returns void
language plpgsql security definer set search_path=public,extensions as $$
begin
  if not public._mx_full(p_token) then raise exception 'Bu işlem için tam yetkili moderatör gerekir' using errcode='42501'; end if;
end $$;
revoke all on function public._mx_full(text),public._mx_help(text,text),public._mx_need_full(text) from public,anon,authenticated;

-- ---------- yardımcı mod ----------
create or replace function public.mx_login(p_name text,p_secret text) returns json
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_help(p_name,p_secret); return json_build_object('name',p_name); end $$;
create or replace function public.mx_request(p_name text,p_secret text,p_player text,p_nick text,p_reason text) returns bigint
language plpgsql security definer set search_path=public,extensions as $$
declare i bigint;
begin
  perform public._mx_help(p_name,p_secret);
  if coalesce(trim(p_reason),'')='' then raise exception 'Gerekçe yazmalısın'; end if;
  if exists(select 1 from mx_requests where player_id=p_player and status='bekliyor') then
    raise exception 'Bu oyuncu için zaten bekleyen bir talep var'; end if;
  insert into mx_requests(player_id,nickname,reason,requested_by) values(p_player,left(coalesce(p_nick,''),40),left(p_reason,300),p_name) returning id into i;
  return i;
end $$;
create or replace function public.mx_my(p_name text,p_secret text) returns setof public.mx_requests
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_help(p_name,p_secret);
  return query select * from mx_requests where requested_by=p_name order by id desc limit 50; end $$;

-- ---------- tam yetkili mod (token) ----------
create or replace function public.mx_pending(p_token text) returns setof public.mx_requests
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_need_full(p_token);
  return query select * from mx_requests where status='bekliyor' order by id; end $$;
-- not: onayda oyundan önce mevcut mod_ban(p_token,p_player,p_reason) çağrılır, sonra bu işlev talebi kapatır
create or replace function public.mx_done(p_token text,p_id bigint,p_approve boolean,p_by text,p_note text default null) returns void
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_need_full(p_token);
  update mx_requests set status=case when p_approve then 'onaylandi' else 'reddedildi' end,
    resolved_by=left(coalesce(p_by,'mod'),40),note=left(p_note,300),resolved_at=now()
  where id=p_id and status='bekliyor';
  if not found then raise exception 'Talep bulunamadı ya da işlenmiş'; end if;
end $$;
create or replace function public.mx_mods(p_token text) returns table(name text,created_by text,created_at timestamptz)
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_need_full(p_token);
  return query select m.name,m.created_by,m.created_at from mx_mods m order by m.created_at; end $$;
create or replace function public.mx_add_mod(p_token text,p_name text,p_secret text,p_by text default null) returns void
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_need_full(p_token);
  if length(coalesce(p_name,''))<2 or length(coalesce(p_secret,''))<6 then raise exception 'Ad en az 2, şifre en az 6 karakter olmalı'; end if;
  insert into mx_mods(name,secret_hash,created_by) values(p_name,crypt(p_secret,gen_salt('bf')),left(p_by,40))
  on conflict(name) do update set secret_hash=excluded.secret_hash;
end $$;
create or replace function public.mx_remove_mod(p_token text,p_target text) returns void
language plpgsql security definer set search_path=public,extensions as $$
begin perform public._mx_need_full(p_token); delete from mx_mods where name=p_target; end $$;

revoke all on function public.mx_login(text,text),public.mx_request(text,text,text,text,text),public.mx_my(text,text),
 public.mx_pending(text),public.mx_done(text,bigint,boolean,text,text),public.mx_mods(text),public.mx_add_mod(text,text,text,text),public.mx_remove_mod(text,text) from public;
grant execute on function public.mx_login(text,text),public.mx_request(text,text,text,text,text),public.mx_my(text,text),
 public.mx_pending(text),public.mx_done(text,bigint,boolean,text,text),public.mx_mods(text),public.mx_add_mod(text,text,text,text),public.mx_remove_mod(text,text) to anon,authenticated;
