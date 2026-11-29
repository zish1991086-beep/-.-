-- Обновление v2: фото, аватарки, публикации. НЕ запускай schema.sql повторно, он удаляет данные.
alter table profiles add column if not exists avatar_url text;
alter table posts add column if not exists kind text not null default 'story' check (kind in ('story','post'));
alter table posts add column if not exists image_url text;
alter table posts alter column body set default '';

-- Менять в профиле можно только свою аватарку
revoke update on profiles from authenticated, anon;
grant update (avatar_url) on profiles to authenticated;
drop policy if exists "update own profile" on profiles;
create policy "update own profile" on profiles for update using (id = auth.uid()) with check (id = auth.uid());

-- Хранилище фото
insert into storage.buckets (id, name, public) values ('media', 'media', true) on conflict (id) do nothing;
drop policy if exists "media read" on storage.objects;
drop policy if exists "media upload" on storage.objects;
drop policy if exists "media delete" on storage.objects;
create policy "media read" on storage.objects for select using (bucket_id = 'media');
create policy "media upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'media' and (storage.foldername(name))[1] = auth.uid()::text and public.is_member());
create policy "media delete" on storage.objects for delete to authenticated
  using (bucket_id = 'media' and (storage.foldername(name))[1] = auth.uid()::text);
