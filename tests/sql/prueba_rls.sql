-- Comprueba el aislamiento entre consultores. Falla con error si algo no cuadra.
grant usage on schema public to authenticated;
grant all on all tables in schema public to authenticated;
grant all on storage.objects to authenticated;

insert into auth.users values ('11111111-1111-1111-1111-111111111111'), ('22222222-2222-2222-2222-222222222222');

set role authenticated;
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', false);
insert into public.clientes (id, nombre, dominio) values ('aaaaaaaa-0000-0000-0000-000000000001', 'Pyme A', 'a.es');
insert into public.evaluaciones (id, cliente_id, version_catalogo)
  values ('eeeeeeee-0000-0000-0000-000000000001', 'aaaaaaaa-0000-0000-0000-000000000001', '0.1.0');
insert into public.hallazgos (evaluacion_id, control_id, estado, respaldo, severidad, resumen, origen)
  values ('eeeeeeee-0000-0000-0000-000000000001', 'COR-02', 'parcial', 'verificado', 'media', 'p=none', 'escaneo');
insert into storage.objects (bucket_id, name) values ('pruebas', 'eeeeeeee-0000-0000-0000-000000000001/backup.png');

do $$ begin
  -- no puede pasar de borrador sin autorización
  begin
    update public.evaluaciones set estado = 'en_curso' where id = 'eeeeeeee-0000-0000-0000-000000000001';
    raise exception 'FALLO: avanzó sin autorización';
  exception when check_violation then null;
  end;
end $$;

-- el consultor 2 no ve nada del consultor 1
select set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', false);
do $$ begin
  if (select count(*) from public.clientes) <> 0 then raise exception 'FALLO: ve clientes ajenos'; end if;
  if (select count(*) from public.evaluaciones) <> 0 then raise exception 'FALLO: ve evaluaciones ajenas'; end if;
  if (select count(*) from public.hallazgos) <> 0 then raise exception 'FALLO: ve hallazgos ajenos'; end if;
  if (select count(*) from storage.objects) <> 0 then raise exception 'FALLO: ve pruebas ajenas'; end if;
  begin
    insert into public.hallazgos (evaluacion_id, control_id, estado, respaldo, severidad, resumen, origen)
      values ('eeeeeeee-0000-0000-0000-000000000001', 'MFA-01', 'cumple', 'declarado', 'baja', 'x', 'agente');
    raise exception 'FALLO: escribe en evaluación ajena';
  exception when insufficient_privilege then null;
  end;
  begin
    insert into storage.objects (bucket_id, name) values ('pruebas', 'no-es-uuid/fichero.png');
    raise exception 'FALLO: sube pruebas fuera de una evaluación';
  exception when insufficient_privilege then null;
  end;
end $$;

-- el consultor 1 sí ve lo suyo
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', false);
do $$ begin
  if (select count(*) from public.hallazgos) <> 1 then raise exception 'FALLO: no ve sus hallazgos'; end if;
  if (select count(*) from storage.objects) <> 1 then raise exception 'FALLO: no ve sus pruebas'; end if;
end $$;

select 'RLS OK' as resultado;
