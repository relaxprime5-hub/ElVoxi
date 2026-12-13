-- =====================================================================
-- El Voxi: moderasyon sunucu tarafı (giriş kodu, profil, uyarı, ban)
-- Supabase SQL Editor'de bir kez çalıştırın. Sonra en alttaki KOD satırını
-- kendi kodunuzla düzenleyip ayrıca çalıştırın (kodu sohbete yazmayın).
-- =====================================================================
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.mod_codes(
  id serial primary key,
  code_hash text not null,
  created_at timestamptz not null default now());
create table if not exists public.mod_tokens(
  token text primary key,
  created_at timestamptz not null default now());
create table if not exists public.mod_profiles(
  player_id text primary key,
  nickname text,
  av text,
  photo text,
  banned boolean not null default false,
  ban_reason text,
  updated_at timestamptz not null default now());
create table if not exists public.mod_warnings(
  id bigserial primary key,
  player_id text not null,
  kind text not null,
  message text not null,
  nick_at text,
  photo_at text,
  acked boolean not null default false,
  created_at timestamptz not null default now());
alter table public.mod_codes enable row level security;
alter table public.mod_tokens enable row level security;
alter table public.mod_profiles enable row level security;
alter table public.mod_warnings enable row level security;
revoke all on public.mod_codes,public.mod_tokens,public.mod_profiles,public.mod_warnings from anon,authenticated;

create or replace function public.mod_login(p_code text) returns text
language plpgsql security definer set search_path=public,extensions as $$
declare t text;
begin
  if coalesce(p_code,'')='' or not exists(select 1 from mod_codes where code_hash=crypt(p_code,code_hash)) then
    return null; end if;
  delete from mod_tokens where created_at<now()-interval '90 days';
  t:=encode(gen_random_bytes(24),'hex');
  insert into mod_tokens(token) values(t);
  return t;
end $$;
create or replace function public.mod_check(p_token text) returns boolean
language sql security definer set search_path=public as $$
  select exists(select 1 from mod_tokens where token=p_token and created_at>now()-interval '90 days') $$;
create or replace function public._mod_need(p_token text) returns void
language plpgsql security definer set search_path=public as $$
begin if not public.mod_check(p_token) then raise exception 'Yetkisiz' using errcode='42501'; end if; end $$;

create or replace function public.submit_profile(p_player text,p_nick text,p_av text,p_photo text) returns void
language plpgsql security definer set search_path=public as $$
begin
  if coalesce(p_player,'')='' then return; end if;
  insert into mod_profiles(player_id,nickname,av,photo) values(p_player,left(p_nick,40),left(p_av,20),left(p_photo,400000))
  on conflict(player_id) do update set nickname=excluded.nickname,av=excluded.av,photo=excluded.photo,updated_at=now();
end $$;

create or replace function public.get_status(p_player text) returns json
language plpgsql security definer set search_path=public as $$
declare pr mod_profiles;
begin
  select * into pr from mod_profiles where player_id=p_player;
  return json_build_object('banned',coalesce(pr.banned,false),'reason',pr.ban_reason,
    'warnings',coalesce((select json_agg(json_build_object('id',w.id,'kind',w.kind,'message',w.message) order by w.id)
       from mod_warnings w where w.player_id=p_player and not w.acked),'[]'::json));
end $$;
create or replace function public.ack_warning(p_player text,p_id bigint) returns void
language sql security definer set search_path=public as $$
  update mod_warnings set acked=true where id=p_id and player_id=p_player $$;

create or replace function public.mod_list(p_token text) returns json
language plpgsql security definer set search_path=public as $$
begin
  perform public._mod_need(p_token);
  return coalesce((select json_agg(x order by x.t desc) from (
    select p.player_id,p.nickname,p.av,(coalesce(p.photo,'')<>'') as has_photo,p.banned,p.ban_reason,
      (select count(*) from mod_warnings w where w.player_id=p.player_id) as warn_count,
      (select json_build_object('kind',w.kind,'message',w.message,'acked',w.acked,
          'name_changed',coalesce(w.nick_at,'')<>coalesce(p.nickname,''),
          'photo_changed',coalesce(w.photo_at,'')<>coalesce(md5(p.photo),''))
         from mod_warnings w where w.player_id=p.player_id order by w.id desc limit 1) as last_warn,
      p.updated_at as t
    from mod_profiles p) x),'[]'::json);
end $$;
create or replace function public.mod_photo(p_token text,p_player text) returns text
language plpgsql security definer set search_path=public as $$
begin perform public._mod_need(p_token); return (select photo from mod_profiles where player_id=p_player); end $$;
create or replace function public.mod_warn(p_token text,p_player text,p_kind text,p_message text) returns void
language plpgsql security definer set search_path=public as $$
declare pr mod_profiles;
begin
  perform public._mod_need(p_token);
  select * into pr from mod_profiles where player_id=p_player;
  insert into mod_warnings(player_id,kind,message,nick_at,photo_at) values(p_player,p_kind,left(p_message,500),pr.nickname,md5(pr.photo));
end $$;
create or replace function public.mod_ban(p_token text,p_player text,p_reason text) returns void
language plpgsql security definer set search_path=public as $$
begin
  perform public._mod_need(p_token);
  insert into mod_profiles(player_id,banned,ban_reason) values(p_player,true,left(p_reason,300))
  on conflict(player_id) do update set banned=true,ban_reason=left(p_reason,300);
end $$;
create or replace function public.mod_unban(p_token text,p_player text) returns void
language plpgsql security definer set search_path=public as $$
begin perform public._mod_need(p_token); update mod_profiles set banned=false,ban_reason=null where player_id=p_player; end $$;

revoke all on function public._mod_need(text) from public,anon,authenticated;
grant execute on function public.mod_login(text),public.mod_check(text),public.submit_profile(text,text,text,text),
 public.get_status(text),public.ack_warning(text,bigint),public.mod_list(text),public.mod_photo(text,text),
 public.mod_warn(text,text,text,text),public.mod_ban(text,text,text),public.mod_unban(text,text) to anon,authenticated;

-- banlı oyuncu skor gönderemesin (scores tablosu varsa)
create or replace function public._block_banned() returns trigger
language plpgsql security definer set search_path=public as $$
begin
  if exists(select 1 from mod_profiles where player_id=new.player_id and banned) then
    raise exception 'Bu hesap yasaklı'; end if;
  return new;
end $$;
do $$ begin
  if to_regclass('public.scores') is not null then
    drop trigger if exists block_banned_scores on public.scores;
    create trigger block_banned_scores before insert or update on public.scores
      for each row execute function public._block_banned();
  end if;
end $$;

-- =====================================================================
-- MODERATÖR KODUNU BELİRLE (ayrı çalıştır): tırnak içini kendi kodunla değiştir.
-- Eskisini silmek için önce:  delete from public.mod_codes;
-- insert into public.mod_codes(code_hash) values (extensions.crypt('BURAYA_KODUN', extensions.gen_salt('bf')));
-- =====================================================================
