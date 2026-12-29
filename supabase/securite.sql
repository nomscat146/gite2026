-- ════════════════════════════════════════════════════════════════════
--  Sécurisation de la table menage_state
--  Ce fichier est public (dépôt GitHub) : il ne contient aucune donnée
--  personnelle. Les accès sont accordés par identifiant de compte (UUID).
--
--  À exécuter UNE FOIS dans Supabase → SQL Editor, APRÈS avoir :
--    1. déployé la nouvelle version de index.html (connexion par compte)
--    2. créé les comptes dans Authentication → Users → Add user → Create new user
--       (cocher « Auto Confirm User ») :
--         - propriétaire : son e-mail
--         - Carine       : <numéro sans espaces>@telephone.invalid
--    3. désactivé les inscriptions : Authentication → Sign In / Providers
--       → décocher « Allow new users to sign up »
-- ════════════════════════════════════════════════════════════════════

begin;

-- ── Membres autorisés et leur rôle ──
create table if not exists public.menage_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role    text not null check (role in ('owner', 'carine'))
);

alter table public.menage_members enable row level security;
revoke all on table public.menage_members from anon, authenticated;
grant select on table public.menage_members to authenticated;

drop policy if exists "menage_members: chacun voit sa ligne" on public.menage_members;
create policy "menage_members: chacun voit sa ligne"
  on public.menage_members for select to authenticated
  using (user_id = auth.uid());

-- Enregistre les comptes existants (les inscriptions étant fermées, ce sont les vôtres).
-- Compte « …@telephone.invalid » → carine, tout autre compte → owner.
insert into public.menage_members (user_id, role)
select id, case when email like '%@telephone.invalid' then 'carine' else 'owner' end
from auth.users
on conflict (user_id) do update set role = excluded.role;

-- ── Table des données ──
alter table public.menage_state enable row level security;

-- Supprime toutes les politiques existantes (dont celle qui autorisait l'accès anonyme)
do $$
declare p record;
begin
  for p in
    select policyname from pg_policies
    where schemaname = 'public' and tablename = 'menage_state'
  loop
    execute format('drop policy %I on public.menage_state', p.policyname);
  end loop;
end $$;

-- Plus aucun droit pour les visiteurs non connectés (clé publique « anon »)
revoke all on table public.menage_state from anon;

-- Les comptes connectés peuvent seulement lire et modifier (ni créer ni supprimer)…
revoke all on table public.menage_state from authenticated;
grant select, update on table public.menage_state to authenticated;

-- … et seulement s'ils sont membres
create policy "menage_state: lecture par les membres"
  on public.menage_state for select to authenticated
  using (exists (select 1 from public.menage_members m where m.user_id = auth.uid()));

create policy "menage_state: modification par les membres"
  on public.menage_state for update to authenticated
  using      (exists (select 1 from public.menage_members m where m.user_id = auth.uid()))
  with check (exists (select 1 from public.menage_members m where m.user_id = auth.uid()));

commit;

-- ── Vérifications ──
-- Doit afficher 2 lignes (1 owner, 1 carine) :
--   select role, count(*) from public.menage_members group by role;
-- Doit lister uniquement les politiques ci-dessus :
--   select tablename, policyname, cmd from pg_policies where tablename in ('menage_state','menage_members');
