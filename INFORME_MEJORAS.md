# Informe de Mejoras de Seguridad — RepoSeguridad

**Proyecto:** API de usuarios (Node.js + Express)
**Archivo principal:** `RepoSeguridad.js`
**Versión vulnerable (antes):** `insecure/RepoSeguridad.insecure.js`
**Pruebas:** `tests/security.test.js`
**Evidencias:** `EVIDENCIAS/resultados-pruebas.log` y `EVIDENCIAS/respuestas-http.log`

---

## 1. Objetivo

Documentar el **antes y el después** del manejo de errores y de la mitigación de
vulnerabilidades **OWASP** en la API, demostrando con pruebas automatizadas y logs
que las excepciones ya **no exponen información sensible** del sistema al usuario.

---

## 2. Resumen de cambios

| Aspecto | ANTES (vulnerable) | DESPUÉS (seguro) |
|---|---|---|
| Manejo de errores | Devuelve `err.message`, `err.stack` y hasta la `apiKey` al cliente | Registra el detalle **solo en el servidor** y responde un mensaje genérico |
| Datos del usuario | Devuelve el objeto completo con `passwordHash` | Devuelve solo `id`, `username`, `role` |
| Roles en registro | Acepta cualquier rol (incluido `administrator`) | Lista blanca: solo `teacher` y `student` |
| Validación de entrada | Ninguna (ID sin validar, body mezclado) | Valida ID numérico, longitud de `username` y rol permitido |
| Secretos en código | `API_KEY` hardcodeada y expuesta | No existen secretos en la respuesta |
| Cabeceras | `X-Powered-By` visible | `x-powered-by` deshabilitada |
| Tamaño del body | Sin límite | Límite de `10kb` |

---

## 3. Manejo de errores: antes y después

### 3.1 ANTES — fuga total de información

```js
// insecure/RepoSeguridad.insecure.js
app.use((err, req, res, next) => {
    res.status(500).json({
        success: false,
        error: err.message,
        stack: err.stack,   // <-- rutas internas, versiones, lógica
        apiKey: API_KEY     // <-- secreto hardcodeado
    });
});
```

**Respuesta real (ver `EVIDENCIAS/respuestas-http.log`):**

```
GET /api/boom -> 500
{"success":false,
 "error":"Fallo de conexion a postgres://admin:SuperSecreta@10.0.0.5:5432/produccion",
 "stack":"Error: ... at C:\\...\\insecure\\RepoSeguridad.insecure.js:66:11 ...",
 "apiKey":"DEMO_API_KEY_HARDCODEADA_123456789"}
```

El cliente obtiene: ruta del archivo, número de línea, dependencias internas,
credenciales de base de datos y una API key. Esto es un ataque directo a
**A05:2021 – Security Misconfiguration**.

### 3.2 DESPUÉS — error controlado y genérico

```js
// RepoSeguridad.js
app.use((err, req, res, next) => {
    const status = Number(err.status || err.statusCode) || 500;

    // El detalle se registra ÚNICAMENTE en el servidor
    console.error('[ERROR]', {
        method: req.method,
        path: req.path,
        status,
        message: err.message,
        stack: err.stack
    });

    if (res.headersSent) {
        return next(err);
    }

    // Al cliente solo le llega un mensaje genérico
    const message = status >= 500
        ? 'Ocurrio un error interno en el servidor'
        : 'La solicitud no es valida';

    res.status(status).json({ success: false, message });
});
```

**Respuesta real (ver `EVIDENCIAS/respuestas-http.log`):**

```
POST /api/register (JSON malformado) -> 400
{"success":false,"message":"La solicitud no es valida"}
```

El stack trace sigue disponible para el equipo de desarrollo (en la consola
del servidor), pero **nunca** viaja en la respuesta HTTP.

---

## 4. Vulnerabilidades OWASP mitigadas

### 4.1 A05:2021 – Security Misconfiguration (manejo de errores)

- **Antes:** stack traces, rutas del sistema, nombre de módulos y secretos en la respuesta.
- **Después:** mensaje genérico por código de estado; detalle solo en logs del servidor.
- **Pruebas:** `DESPUES - un JSON malformado no expone el stack trace del servidor`,
  `ANTES - /api/boom SI filtra stack trace, credenciales y API key`.

### 4.2 A01:2021 – Broken Access Control / Mass Assignment

- **Antes:** el registro aceptaba cualquier rol; un atacante podía enviar
  `{ "role": "administrator" }` y escalar privilegios.
- **Después:** lista blanca de roles (`teacher`, `student`) y construcción explícita
  del objeto, sin mezclar el `body` completo.
- **Pruebas:** `DESPUES - POST /api/register no permite escalar a rol administrator`,
  `ANTES - POST /api/register SI permite escalar a rol administrator`.

### 4.3 A02:2021 – Cryptographic Failures / Exposición de datos sensibles (extra)

- **Antes:** `GET /api/users/1` devolvía `passwordHash`.
- **Después:** solo se serializan `id`, `username` y `role`.
- **Pruebas:** `DESPUES - GET /api/users/1 no expone el hash de la contrasena`,
  `ANTES - GET /api/users/1 SI expone el hash de la contrasena`.

### 4.4 A03:2021 – Injection / validación de entrada (extra)

- **Antes:** ID sin validar y `...req.body` mezclado directamente en el objeto.
- **Después:** validación con expresión regular `^[1-9]\d*$`, longitud de `username`
  (3–30) y rechazo de tipos inválidos.
- **Pruebas:** `DESPUES - GET /api/users/abc rechaza un ID invalido sin filtrar detalles`.

---

## 5. Resultados de las pruebas

```
ℹ tests 10
ℹ pass 10
ℹ fail 0
```

Salida completa en `EVIDENCIAS/resultados-pruebas.log`.
Comparación de respuestas HTTP reales antes/después en `EVIDENCIAS/respuestas-http.log`.

Las pruebas cubren los dos frentes:

- **DESPUES:** confirman que la versión segura **no** filtra `passwordHash`,
  stack traces, rutas internas, credenciales ni secretos, y que bloquea la
  escalada de privilegios.
- **ANTES:** confirman (documentan) que la versión vulnerable **sí** presentaba
  cada una de esas fallas, sirviendo como línea base de comparación.

---

## 6. Cómo ejecutar

```bash
npm install
npm test              # ejecuta las 10 pruebas (antes/después)
npm start             # levanta la API segura en http://localhost:3000
npm run start:insecure# levanta la versión vulnerable (demo) en :3001
node scripts/evidencias.js   # regenera los logs de evidencia
```

---

## 7. Conclusiones

1. El manejo de errores pasó de **exponer todo** (stack, secretos, credenciales)
   a **ocultar el detalle** al usuario y registrarlo solo en el servidor.
2. Se mitigaron al menos **dos vulnerabilidades OWASP** (A05 y A01), y de forma
   adicional A02 y A03.
3. Las pruebas y los logs demuestran, de forma verificable, que las excepciones
   ya no exponen información sensible del sistema.
