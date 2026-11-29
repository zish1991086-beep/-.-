-- Обновление 0.2.2: лайки и комментарии с ветками. Запусти один раз в SQL Editor.
create table if not exists post_likes (
  post_id bigint not null references posts(id) on delete cascade,
  user_id uuid not null default auth.uid() references profiles(id) on delete cascade,
  primary key (post_id, user_id)
);
create table if not exists comments (
  id bigint generated always as identity primary key,
  post_id bigint not null references posts(id) on delete cascade,
  parent_id bigint references comments(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 500),
  author uuid default auth.uid() references profiles(id) on delete set null,
  created_at timestamptz default now()
);

alter table post_likes enable row level security;
alter table comments enable row level security;

drop policy if exists "read likes" on post_likes;
drop policy if exists "add like" on post_likes;
drop policy if exists "remove like" on post_likes;
create policy "read likes" on post_likes for select using (is_member());
create policy "add like" on post_likes for insert with check (is_member() and user_id = auth.uid());
create policy "remove like" on post_likes for delete using (user_id = auth.uid());

drop policy if exists "read comments" on comments;
drop policy if exists "add comment" on comments;
drop policy if exists "delete comment" on comments;
create policy "read comments" on comments for select using (is_member());
create policy "add comment" on comments for insert with check (is_member() and author = auth.uid());
create policy "delete comment" on comments for delete using (author = auth.uid() or is_admin());

do $$ begin alter publication supabase_realtime add table post_likes; exception when duplicate_object then null; end $$;
do $$ begin alter publication supabase_realtime add table comments; exception when duplicate_object then null; end $$;
