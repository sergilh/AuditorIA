-- AuditorIA: esquema inicial
-- Cada consultor ve solo sus clientes y todo lo que cuelga de ellos (RLS).
-- El catálogo de controles vive en YAML en el repositorio; aquí se guarda el id
-- del control (por ejemplo, 'MFA-01') y la versión del catálogo usada.

create type public.estado_control as enum ('cumple', 'parcial', 'no_cumple', 'no_aplica', 'no_evaluado');
create type public.respaldo as enum ('verificado', 'declarado');
create type public.severidad as enum ('baja', 'media', 'alta', 'critica');
create type public.estado_evaluacion as enum ('borrador', 'autorizada', 'en_curso', 'en_revision', 'entregada');

-- ------------------------------------------------------------------ tablas

create table public.clientes (
  id            uuid primary key default gen_random_uuid(),
  consultor_id  uuid not null default auth.uid() references auth.users (id) on delete cascade,
  nombre        text not null,
  nif           text,
  sector        text,
  empleados     integer check (empleados >= 0),
  dominio       text,
  creado_en     timestamptz not null default now()
);

create table public.evaluaciones (
  id                       uuid primary key default gen_random_uuid(),
  cliente_id               uuid not null references public.clientes (id) on delete cascade,
  estado                   public.estado_evaluacion not null default 'borrador',
  version_catalogo         text not null,
  alcance                  jsonb not null default '{}'::jsonb,
  autorizacion_firmada_en  timestamptz,
  autorizacion_ruta        text,
  creado_en                timestamptz not null default now(),
  actualizado_en           timestamptz not null default now(),
  -- Ninguna evaluación avanza sin autorización firmada del cliente.
  constraint autorizacion_obligatoria check (estado = 'borrador' or autorizacion_firmada_en is not null)
);

create table public.respuestas (
  id             uuid primary key default gen_random_uuid(),
  evaluacion_id  uuid not null references public.evaluaciones (id) on delete cascade,
  control_id     text not null,
  pregunta       text not null,
  respuesta      text not null,
  creado_en      timestamptz not null default now()
);

create table public.pruebas (
  id             uuid primary key default gen_random_uuid(),
  evaluacion_id  uuid not null references public.evaluaciones (id) on delete cascade,
  control_id     text not null,
  ruta           text not null,  -- objeto en el bucket privado 'pruebas': <evaluacion_id>/<fichero>
  descripcion    text,
  subido_en      timestamptz not null default now()
);

create table public.hallazgos (
  id             uuid primary key default gen_random_uuid(),
  evaluacion_id  uuid not null references public.evaluaciones (id) on delete cascade,
  control_id     text not null,
  estado         public.estado_control not null,
  respaldo       public.respaldo not null,
  severidad      public.severidad not null,
  resumen        text not null,
  detalles       text[] not null default '{}',
  evidencia      jsonb not null default '{}'::jsonb,
  origen         text not null check (origen in ('escaneo', 'agente', 'consultor')),
  revisado_por   uuid references auth.users (id),
  revisado_en    timestamptz,
  creado_en      timestamptz not null default now(),
  unique (evaluacion_id, control_id)
);

create table public.riesgos (
  id                      uuid primary key default gen_random_uuid(),
  evaluacion_id           uuid not null references public.evaluaciones (id) on delete cascade,
  escenario               text not null,
  probabilidad            smallint not null check (probabilidad between 1 and 5),
  impacto                 smallint not null check (impacto between 1 and 5),
  nivel                   smallint generated always as (probabilidad * impacto) stored,
  justificacion           text not null,
  hallazgos_relacionados  uuid[] not null default '{}'
);

create table public.acciones (
  id                 uuid primary key default gen_random_uuid(),
  evaluacion_id      uuid not null references public.evaluaciones (id) on delete cascade,
  control_id         text,
  descripcion        text not null,
  plazo_dias         smallint not null check (plazo_dias in (30, 90, 180)),
  esfuerzo           text not null check (esfuerzo in ('bajo', 'medio', 'alto')),
  responsable        text not null check (responsable in ('empresa', 'proveedor_it', 'consultor')),
  coste_orientativo  text,
  completada         boolean not null default false
);

create table public.informes (
  id             uuid primary key default gen_random_uuid(),
  evaluacion_id  uuid not null references public.evaluaciones (id) on delete cascade,
  version        integer not null default 1,
  contenido      jsonb not null,
  ruta_pdf       text,
  aprobado_por   uuid references auth.users (id),
  aprobado_en    timestamptz,
  creado_en      timestamptz not null default now(),
  unique (evaluacion_id, version),
  constraint aprobacion_completa check ((aprobado_por is null) = (aprobado_en is null))
);

create index on public.clientes (consultor_id);
create index on public.evaluaciones (cliente_id);
create index on public.respuestas (evaluacion_id);
create index on public.pruebas (evaluacion_id);
create index on public.riesgos (evaluacion_id);
create index on public.acciones (evaluacion_id);

-- ------------------------------------------------------------------ actualizado_en

create function public.marcar_actualizado() returns trigger
language plpgsql set search_path = '' as $$
begin
  new.actualizado_en := now();
  return new;
end;
$$;

create trigger evaluaciones_actualizado before update on public.evaluaciones
  for each row execute function public.marcar_actualizado();

-- ------------------------------------------------------------------ seguridad por filas

-- Esquema no expuesto por la API para la función auxiliar.
create schema if not exists privado;
revoke all on schema privado from public;
grant usage on schema privado to authenticated;

create function privado.es_mi_evaluacion(evaluacion uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1
    from public.evaluaciones e
    join public.clientes c on c.id = e.cliente_id
    where e.id = evaluacion and c.consultor_id = (select auth.uid())
  );
$$;
revoke all on function privado.es_mi_evaluacion(uuid) from public;
grant execute on function privado.es_mi_evaluacion(uuid) to authenticated;

alter table public.clientes     enable row level security;
alter table public.evaluaciones enable row level security;
alter table public.respuestas   enable row level security;
alter table public.pruebas      enable row level security;
alter table public.hallazgos    enable row level security;
alter table public.riesgos      enable row level security;
alter table public.acciones     enable row level security;
alter table public.informes     enable row level security;

create policy "consultor gestiona sus clientes" on public.clientes
  for all to authenticated
  using (consultor_id = (select auth.uid()))
  with check (consultor_id = (select auth.uid()));

create policy "consultor gestiona sus evaluaciones" on public.evaluaciones
  for all to authenticated
  using (exists (select 1 from public.clientes c where c.id = cliente_id and c.consultor_id = (select auth.uid())))
  with check (exists (select 1 from public.clientes c where c.id = cliente_id and c.consultor_id = (select auth.uid())));

create policy "por evaluacion propia" on public.respuestas for all to authenticated
  using (privado.es_mi_evaluacion(evaluacion_id)) with check (privado.es_mi_evaluacion(evaluacion_id));
create policy "por evaluacion propia" on public.pruebas for all to authenticated
  using (privado.es_mi_evaluacion(evaluacion_id)) with check (privado.es_mi_evaluacion(evaluacion_id));
create policy "por evaluacion propia" on public.hallazgos for all to authenticated
  using (privado.es_mi_evaluacion(evaluacion_id)) with check (privado.es_mi_evaluacion(evaluacion_id));
create policy "por evaluacion propia" on public.riesgos for all to authenticated
  using (privado.es_mi_evaluacion(evaluacion_id)) with check (privado.es_mi_evaluacion(evaluacion_id));
create policy "por evaluacion propia" on public.acciones for all to authenticated
  using (privado.es_mi_evaluacion(evaluacion_id)) with check (privado.es_mi_evaluacion(evaluacion_id));
create policy "por evaluacion propia" on public.informes for all to authenticated
  using (privado.es_mi_evaluacion(evaluacion_id)) with check (privado.es_mi_evaluacion(evaluacion_id));

-- ------------------------------------------------------------------ almacenamiento de pruebas

insert into storage.buckets (id, name, public) values ('pruebas', 'pruebas', false);

create policy "pruebas de evaluaciones propias" on storage.objects for all to authenticated
  using (
    bucket_id = 'pruebas' and case
      when (storage.foldername(name))[1] ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      then privado.es_mi_evaluacion(((storage.foldername(name))[1])::uuid)
      else false
    end
  )
  with check (
    bucket_id = 'pruebas' and case
      when (storage.foldername(name))[1] ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      then privado.es_mi_evaluacion(((storage.foldername(name))[1])::uuid)
      else false
    end
  );
