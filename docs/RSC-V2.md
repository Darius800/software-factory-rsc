# RSC v2 — primera entrega de simplificación multiproyecto

**No es una acreditación de producción.** Motor de partida E9, `ae9278439e335ac2164eed3aa1e1c33751d01c34`. No se utiliza el repositorio de pruebas Sandbox para ejecutar tareas reales. No se elimina el aislamiento de Linux que protege las credenciales de los agentes.

## Cambios

- Publicación en un repositorio bare temporal con Git nativo: fetch del SHA base, reconstrucción exacta de blobs/árboles/commits y push con lease a `factory/*`. La autoridad, el lock, la intención durable y la observación remota del SHA siguen siendo obligatorios. El transporte REST de objetos antiguo se mantiene únicamente como ruta de compatibilidad para simuladores de API; el cliente real `GitHubAPI` usa Git.
- CI Linux dirigida por archivos modificados. Los cambios de alto impacto o sin clasificación no pueden quedar sin pruebas. Las pruebas completas con scanners, toolchains y aislamiento quedan en un workflow manual. Windows deja de ser un requisito de CI ordinaria. Actualizar reglas de protección solo después de comprobar el nuevo check; no desactivar la protección de main.
- Incorporación local de múltiples proyectos: `tools/rsc_onboard.py` genera el contrato, registro, cola pausada, workflow fijado por SHA y propuesta de grant para un conjunto explícito de tareas. No publica la propuesta ni ejecuta modelos. Cada repo mantiene sus propios secretos, variables y rama `factory-state/ledger`.
- El motor alojado requiere proyecto y tarea explícitos; el registro de pilotos queda como compatibilidad de pruebas, no como dependencia de operación de los clientes nuevos.

## Incorporar otro repositorio

Usar Python 3 y el checkout de la versión del motor que se va a aprobar. No es necesario instalar el motor en un VPS. Preparar `profile.json` (ejemplo de configuración; cambiar los valores al repositorio real):

```json
{
  "repository": "miusuario/mi-app",
  "project_key": "mi-app",
  "toolchain": "typescript-vitest",
  "root": "apps/web",
  "checks": ["test", "typecheck", "lint", "build"],
  "base_branch": "main",
  "authorization_issue": 12,
  "grant_days": 7,
  "budget": {"max_runs_per_day": 10, "max_minutes_per_run": 60, "max_agent_invocations_per_task": 8}
}
```

`tasks.json` es un array con un objeto por tarea: `key`, `spec` (documento completo `factory.spec/v1` revisado, con repo/base/alcance/criterios), `binding` (por ahora `test_module`, `test_function` y opciones del adaptador), `priority` y `after` (claves de tareas de esta cola). El compilador asigna los roles comunes y comprueba la configuración con los validadores reales. No inventa módulos, casos ni autorizaciones. No se admite un spec de otro repo. La verificación de presencia de módulos y del SHA vivo sucede de nuevo en el workflow. Las claves de repositorio deben ser de cuentas propietarias personales: el caller actual no implementa una política de organizaciones.

```bash
python -B tools/rsc_onboard.py --profile profile.json --tasks tasks.json --engine-sha SHA_COMPLETO_REVISADO --out onboarding-nuevo
```

El resultado incluye `.factory/`, `.github/workflows/factory.yml`, `grant-proposal.txt` (no publicarlo todavía) y `variables-proposal.json`. Revisar el diff, instalar el caller en rama principal y `factory-control` mediante PR, instalar GitHub App con permisos mínimos solo en el repo elegido, configurar sus tres secretos y las variables App/Installation/Project. Revisar la propuesta de autorización, publicar como propietario y enlazar su ID a la cola/variables mediante el procedimiento ya existente. Solo entonces activar el scheduler. Nunca sustituir una cola activa, reusar un grant consumido o copiar secretos entre proyectos. El workflow queda fijado al mismo SHA de motor en todas sus llamadas.

## Límites deliberados de esta entrega

- No se cambia el contrato de autorización, la máquina de estados ni la procedencia de evidencias. No se obliga a repetir acreditaciones históricas en el flujo estándar; MiMo está desactivado por defecto en los perfiles nuevos. Los contratos antiguos siguen soportados para evitar migraciones destructivas.
- Sigue vigente el contrato de oráculo por función para admisión de tareas. Las tareas de UI TSX, cambios arbitrarios de configuración, proyectos con modos de fichero no admitidos por E9, y tareas sin un oracle representable requieren una evolución posterior o un PR humano. No se promete soporte universal ni ejecución multi-repo paralela acreditada. El compilador facilita los toolchains ya admitidos por E9; cada proyecto requiere comprobación de su perfil real.
- CEAC-0103 está congelada en E9 con candidato `965df8c15cce24ec1f03610556a98bef4ce893d5`. Esta rama no cancela, modifica ni traslada su ledger. No repinar un cliente con una tarea activa; el cierre de esa tarea requiere reconciliación explícita de sus evidencias originales. No se relanzan agentes.
- El paquete de entrega no certifica el workflow GitHub ni las cuotas de modelos. Los costes dependen del plan y de los minutos/cuota disponibles. Se conserva el merge humano.
