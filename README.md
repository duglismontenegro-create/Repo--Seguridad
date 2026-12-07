# RepoSeguridad

API de usuarios en Node.js + Express usada para demostrar la corrección del
manejo de errores y la mitigación de vulnerabilidades OWASP.

## Contenido

| Archivo | Descripción |
|---|---|
| `RepoSeguridad.js` | Versión **segura** (después) |
| `insecure/RepoSeguridad.insecure.js` | Versión **vulnerable** (antes, solo demo) |
| `tests/security.test.js` | Pruebas automatizadas antes/después |
| `scripts/evidencias.js` | Genera los logs de evidencia |
| `INFORME_MEJORAS.md` | Informe técnico de mejoras (OWASP) |
| `EVIDENCIAS/` | Logs de pruebas y respuestas HTTP reales |

## Requisitos

- Node.js 18+ (probado en Node 24)

## Instalación y uso

```bash
npm install
npm test                 # 10 pruebas (segura + vulnerable)
npm start                # API segura  -> http://localhost:3000
npm run start:insecure   # API vulnerable (demo) -> http://localhost:3001
node scripts/evidencias.js   # regenera EVIDENCIAS/respuestas-http.log
```

## Endpoints

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/api/users/:id` | Consulta un usuario (sin datos sensibles) |
| POST | `/api/register` | Registra usuario con rol `teacher` o `student` |

## Evidencias

- `EVIDENCIAS/resultados-pruebas.log`: salida de `npm test` (10/10 aprobadas).
- `EVIDENCIAS/respuestas-http.log`: respuestas HTTP reales antes y después,
  mostrando qué información se filtraba y qué se corrigió.

Ver `INFORME_MEJORAS.md` para el detalle del antes/después y el mapeo OWASP.
