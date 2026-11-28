drop table if exists plan_members, plans, posts, messages, profiles, settings cascade;
drop function if exists is_member(), is_admin(), join_company(text,text),
  set_role(uuid,text), remove_member(uuid), change_invite(text), get_invite() cascade;

create table profiles (
  id uuid primary key references auth.users on delete cascade,
  nick text not null check (char_length(nick) between 2 and 20),
  role text not null default 'member' check (role in ('admin','member')),
  created_at timestamptz default now()
);
create unique index profiles_nick_key on profiles (lower(nick));

create table settings (
  id int primary key default 1 check (id = 1),
  invite_code text not null
);

create table plans (
  id bigint generated always as identity primary key,
  title text not null check (char_length(title) <= 120),
  place_time text,
  author uuid default auth.uid() references profiles(id) on delete set null,
  created_at timestamptz default now()
);
create table plan_members (
  plan_id bigint references plans(id) on delete cascade,
  user_id uuid default auth.uid() references profiles(id) on delete cascade,
  primary key (plan_id, user_id)
);
create table posts (
  id bigint generated always as identity primary key,
  body text not null check (char_length(body) <= 500),
  author uuid default auth.uid() references profiles(id) on delete set null,
  created_at timestamptz default now()
);
create table messages (
  id bigint generated always as identity primary key,
  body text not null check (char_length(body) <= 1000),
  author uuid default auth.uid() references profiles(id) on delete set null,
  created_at timestamptz default now()
);

create function is_member() returns boolean language sql security definer
set search_path = public stable
as $$ select exists (select 1 from profiles where id = auth.uid()) $$;

create function is_admin() returns boolean language sql security definer
set search_path = public stable
as $$ select exists (select 1 from profiles where id = auth.uid() and role = 'admin') $$;

create function join_company(p_code text, p_nick text) returns text
language plpgsql security definer set search_path = public as $$
declare saved text; new_role text := 'member';
begin
  if auth.uid() is null then raise exception 'not_authenticated'; end if;
  perform pg_advisory_xact_lock(42);
  if exists (select 1 from profiles where id = auth.uid()) then return 'ok'; end if;
  select invite_code into saved from settings where id = 1;
  if saved is null then
    insert into settings (id, invite_code) values (1, p_code);
    new_role := 'admin';
  elsif saved <> p_code then
    raise exception 'wrong_code';
  end if;
  begin
    insert into profiles (id, nick, role) values (auth.uid(), p_nick, new_role);
  exception when unique_violation then
    raise exception 'nick_taken';
  end;
  return new_role;
end $$;

create function set_role(target uuid, new_role text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  if new_role not in ('admin','member') then raise exception 'bad_role'; end if;
  if new_role = 'member'
     and (select role from profiles where id = target) = 'admin'
     and (select count(*) from profiles where role = 'admin') <= 1
  then raise exception 'last_admin'; end if;
  update profiles set role = new_role where id = target;
end $$;

create function remove_member(target uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  if target = auth.uid() then raise exception 'cannot_remove_self'; end if;
  delete from auth.users where id = target;
end $$;

create function change_invite(new_code text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  if char_length(new_code) < 4 then raise exception 'short_code'; end if;
  update settings set invite_code = new_code where id = 1;
end $$;

create function get_invite() returns text
language plpgsql security definer set search_path = public as $$
declare c text;
begin
  if not is_admin() then raise exception 'forbidden'; end if;
  select invite_code into c from settings where id = 1;
  return c;
end $$;

revoke all on function join_company(text,text), set_role(uuid,text), remove_member(uuid),
  change_invite(text), get_invite(), is_member(), is_admin() from public, anon;
grant execute on function join_company(text,text), set_role(uuid,text), remove_member(uuid),
  change_invite(text), get_invite(), is_member(), is_admin() to authenticated;

alter table profiles enable row level security;
alter table settings enable row level security;
alter table plans enable row level security;
alter table plan_members enable row level security;
alter table posts enable row level security;
alter table messages enable row level security;

create policy "read profiles" on profiles for select using (is_member());

create policy "read plans" on plans for select using (is_member());
create policy "add plans" on plans for insert with check (is_member() and author = auth.uid());
create policy "delete plans" on plans for delete using (author = auth.uid() or is_admin());

create policy "read members" on plan_members for select using (is_member());
create policy "join plan" on plan_members for insert with check (is_member() and user_id = auth.uid());
create policy "leave plan" on plan_members for delete using (user_id = auth.uid() or is_admin());

create policy "read posts" on posts for select using (is_member());
create policy "add posts" on posts for insert with check (is_member() and author = auth.uid());
create policy "delete posts" on posts for delete using (author = auth.uid() or is_admin());

create policy "read messages" on messages for select using (is_member());
create policy "add messages" on messages for insert with check (is_member() and author = auth.uid());
create policy "delete messages" on messages for delete using (author = auth.uid() or is_admin());

alter publication supabase_realtime add table messages, plans, plan_members, posts, profiles;
