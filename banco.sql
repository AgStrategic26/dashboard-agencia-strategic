-- Banco online do dashboard Agência Strategic.
-- As tabelas ficam fora da API. O site só chega aos dados pelas funções abaixo, com a chave do link privado.
create schema if not exists strategic_privado;
revoke all on schema strategic_privado from public, anon, authenticated;
create table if not exists strategic_privado.acesso (hash text primary key, criado timestamptz not null default now());
create table if not exists strategic_privado.docs (
  col text not null check (col in ('clientes','vendas','numeros','recebimentos','metas','tarefas','lancamentos','prospeccao','conversas','sincronia','leituras')),
  id text not null check (length(id) between 1 and 120),
  data jsonb not null check (jsonb_typeof(data) = 'object' and length(data::text) < 60000),
  atualizado timestamptz not null default now(),
  primary key (col, id));
create table if not exists strategic_privado.versao (unica boolean primary key default true check (unica), n bigint not null default 0);
insert into strategic_privado.versao default values on conflict do nothing;
alter table strategic_privado.acesso enable row level security;
alter table strategic_privado.docs enable row level security;
alter table strategic_privado.versao enable row level security;

create or replace function strategic_privado.confere(chave text) returns void language plpgsql security definer set search_path = '' as $$
begin
  if chave is null or not exists (select 1 from strategic_privado.acesso a where a.hash = encode(sha256(convert_to(chave,'UTF8')),'hex')) then
    raise exception 'acesso negado' using errcode = '42501';
  end if;
end $$;

create or replace function public.strategic_ler(chave text, desde bigint default -1) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v bigint;
begin
  perform strategic_privado.confere(chave);
  select n into v from strategic_privado.versao;
  if v = desde then return jsonb_build_object('versao', v); end if;
  return jsonb_build_object('versao', v, 'docs', coalesce((select jsonb_agg(jsonb_build_array(d.col, d.id, d.data)) from strategic_privado.docs d), '[]'::jsonb));
end $$;

-- modo: 'set' troca o documento, 'update' junta campos, 'novo' só cria se não existir, 'delete' apaga
create or replace function public.strategic_gravar(chave text, modo text, c text, i text, d jsonb default '{}'::jsonb) returns bigint language plpgsql security definer set search_path = '' as $$
declare v bigint;
begin
  perform strategic_privado.confere(chave);
  if modo = 'set' then
    insert into strategic_privado.docs(col,id,data) values (c,i,d) on conflict (col,id) do update set data = excluded.data, atualizado = now();
  elsif modo = 'novo' then
    insert into strategic_privado.docs(col,id,data) values (c,i,d) on conflict (col,id) do nothing;
  elsif modo = 'update' then
    update strategic_privado.docs x set data = x.data || d, atualizado = now() where x.col = c and x.id = i;
    if not found then raise exception 'documento não existe' using errcode = 'P0002'; end if;
  elsif modo = 'delete' then
    delete from strategic_privado.docs x where x.col = c and x.id = i;
  else raise exception 'modo inválido'; end if;
  update strategic_privado.versao set n = n + 1 returning n into v;
  return v;
end $$;

revoke all on all functions in schema strategic_privado from public, anon, authenticated;
revoke all on function public.strategic_ler(text,bigint) from public, authenticated;
revoke all on function public.strategic_gravar(text,text,text,text,jsonb) from public, authenticated;
grant execute on function public.strategic_ler(text,bigint) to anon;
grant execute on function public.strategic_gravar(text,text,text,text,jsonb) to anon;
