/*
 * Pruebas de seguridad (antes / despues).
 *
 * - Bloque "DESPUES": valida la version segura (RepoSeguridad.js).
 * - Bloque "ANTES":   documenta y confirma las fugas de la version
 *                     vulnerable (insecure/RepoSeguridad.insecure.js).
 *
 * Se ejecuta con:  npm test   (node --test)
 */
const test = require('node:test');
const assert = require('node:assert');

const secureApp = require('../RepoSeguridad');
const insecureApp = require('../insecure/RepoSeguridad.insecure');

// Arranca una app en un puerto libre y devuelve la URL base
function startServer(app) {
    return new Promise((resolve) => {
        const server = app.listen(0, '127.0.0.1', () => {
            const { port } = server.address();
            resolve({ server, base: `http://127.0.0.1:${port}` });
        });
    });
}

async function request(base, path, options = {}) {
    const res = await fetch(`${base}${path}`, options);
    const text = await res.text();
    let body = text;
    try {
        body = JSON.parse(text);
    } catch (_) {
        /* respuesta no JSON */
    }
    return { status: res.status, body, text };
}

// Marcadores de informacion sensible que NUNCA deben aparecer
const SENSITIVE_MARKERS = [
    'passwordHash',
    'hashed_',
    'node_modules',
    'postgres://',
    'DEMO_API_KEY',
    'Error:',
    'at Object.',
    'at ServerResponse'
];

function assertNoSensitiveLeak(text) {
    for (const marker of SENSITIVE_MARKERS) {
        assert.ok(
            !text.includes(marker),
            `La respuesta filtro informacion sensible: "${marker}" -> ${text}`
        );
    }
    assert.ok(
        !/\.js:\d+:\d+/.test(text),
        `La respuesta expone rutas/lineas internas: ${text}`
    );
}

// ============================================================
//  DESPUES: version segura
// ============================================================
test('DESPUES - GET /api/users/1 no expone el hash de la contrasena', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, body, text } = await request(base, '/api/users/1');
        assert.strictEqual(status, 200);
        assert.strictEqual(body.success, true);
        assert.strictEqual(body.data.id, 1);
        assert.strictEqual(body.data.username, 'admin');
        assert.strictEqual(body.data.passwordHash, undefined);
        assertNoSensitiveLeak(text);
    } finally {
        server.close();
    }
});

test('DESPUES - GET /api/users/abc rechaza un ID invalido sin filtrar detalles', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, body, text } = await request(base, '/api/users/abc');
        assert.strictEqual(status, 400);
        assert.strictEqual(body.success, false);
        assertNoSensitiveLeak(text);
    } finally {
        server.close();
    }
});

test('DESPUES - GET /api/users/999 responde 404 controlado', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, body } = await request(base, '/api/users/999');
        assert.strictEqual(status, 404);
        assert.strictEqual(body.success, false);
    } finally {
        server.close();
    }
});

test('DESPUES - POST /api/register no permite escalar a rol administrator', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, body } = await request(base, '/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'hacker', role: 'administrator' })
        });
        assert.strictEqual(status, 400);
        assert.strictEqual(body.success, false);
    } finally {
        server.close();
    }
});

test('DESPUES - POST /api/register crea un usuario valido sin datos sensibles', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, body, text } = await request(base, '/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'nuevo.alumno', role: 'student' })
        });
        assert.strictEqual(status, 201);
        assert.strictEqual(body.success, true);
        assert.strictEqual(body.data.role, 'student');
        assert.strictEqual(body.data.passwordHash, undefined);
        assertNoSensitiveLeak(text);
    } finally {
        server.close();
    }
});

test('DESPUES - un JSON malformado no expone el stack trace del servidor', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, text } = await request(base, '/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{"username": "x",'
        });
        assert.ok(status >= 400 && status < 500, `Se esperaba 4xx, se obtuvo ${status}`);
        assertNoSensitiveLeak(text);
    } finally {
        server.close();
    }
});

test('DESPUES - una ruta inexistente responde 404 generico', async () => {
    const { server, base } = await startServer(secureApp);
    try {
        const { status, body, text } = await request(base, '/api/no-existe');
        assert.strictEqual(status, 404);
        assert.strictEqual(body.success, false);
        assertNoSensitiveLeak(text);
    } finally {
        server.close();
    }
});

// ============================================================
//  ANTES: version vulnerable (las pruebas confirman las fallas)
// ============================================================
test('ANTES - GET /api/users/1 SI expone el hash de la contrasena', async () => {
    const { server, base } = await startServer(insecureApp);
    try {
        const { status, text } = await request(base, '/api/users/1');
        assert.strictEqual(status, 200);
        assert.ok(
            text.includes('passwordHash') && text.includes('hashed_'),
            'Se esperaba que la version vulnerable filtrara el passwordHash'
        );
    } finally {
        server.close();
    }
});

test('ANTES - POST /api/register SI permite escalar a rol administrator', async () => {
    const { server, base } = await startServer(insecureApp);
    try {
        const { status, body } = await request(base, '/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'hacker', role: 'administrator' })
        });
        assert.strictEqual(status, 201);
        assert.strictEqual(body.role, 'administrator');
    } finally {
        server.close();
    }
});

test('ANTES - /api/boom SI filtra stack trace, credenciales y API key', async () => {
    const { server, base } = await startServer(insecureApp);
    try {
        const { status, text } = await request(base, '/api/boom');
        assert.strictEqual(status, 500);
        assert.ok(text.includes('stack'), 'Se esperaba un stack trace en la respuesta');
        assert.ok(
            text.includes('postgres://') || text.includes('DEMO_API_KEY'),
            'Se esperaba la exposicion de credenciales o secretos'
        );
    } finally {
        server.close();
    }
});
