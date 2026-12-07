/*
 * Genera evidencia (logs) de las respuestas HTTP reales de la version
 * vulnerable (ANTES) y de la version segura (DESPUES).
 *
 * Uso:  node scripts/evidencias.js
 */
const secureApp = require('../RepoSeguridad');
const insecureApp = require('../insecure/RepoSeguridad.insecure');

function startServer(app) {
    return new Promise((resolve) => {
        const server = app.listen(0, '127.0.0.1', () => {
            const { port } = server.address();
            resolve({ server, base: `http://127.0.0.1:${port}` });
        });
    });
}

async function call(base, method, path, body) {
    const options = { method, headers: {} };
    if (body !== undefined) {
        options.headers['Content-Type'] = 'application/json';
        options.body = typeof body === 'string' ? body : JSON.stringify(body);
    }
    const res = await fetch(`${base}${path}`, options);
    const text = await res.text();
    return { status: res.status, text };
}

async function main() {
    console.log('############################################################');
    console.log('#  EVIDENCIA DE FUNCIONAMIENTO - RepoSeguridad             #');
    console.log(`#  Fecha: ${new Date().toISOString()}                 #`);
    console.log('############################################################\n');

    // ---------- ANTES (vulnerable) ----------
    {
        const { server, base } = await startServer(insecureApp);
        console.log('==================== ANTES (vulnerable) ====================\n');

        let r = await call(base, 'GET', '/api/users/1');
        console.log(`GET /api/users/1 -> ${r.status}`);
        console.log(`${r.text}\n`);

        r = await call(base, 'POST', '/api/register', { username: 'hacker', role: 'administrator' });
        console.log('POST /api/register { "role": "administrator" } ->', r.status);
        console.log(`${r.text}\n`);

        r = await call(base, 'GET', '/api/boom');
        console.log(`GET /api/boom -> ${r.status}`);
        console.log(`${r.text}\n`);

        server.close();
    }

    // ---------- DESPUES (seguro) ----------
    {
        const { server, base } = await startServer(secureApp);
        console.log('==================== DESPUES (seguro) =====================\n');

        let r = await call(base, 'GET', '/api/users/1');
        console.log(`GET /api/users/1 -> ${r.status}`);
        console.log(`${r.text}\n`);

        r = await call(base, 'GET', '/api/users/abc');
        console.log(`GET /api/users/abc -> ${r.status}`);
        console.log(`${r.text}\n`);

        r = await call(base, 'POST', '/api/register', { username: 'hacker', role: 'administrator' });
        console.log('POST /api/register { "role": "administrator" } ->', r.status);
        console.log(`${r.text}\n`);

        r = await call(base, 'POST', '/api/register', '{"username": "x",');
        console.log('POST /api/register (JSON malformado) ->', r.status);
        console.log(`${r.text}\n`);

        server.close();
    }

    console.log('CONCLUSION:');
    console.log('- ANTES: se filtran passwordHash, stack trace, credenciales y se permite rol administrator.');
    console.log('- DESPUES: solo se devuelve informacion no sensible y mensajes de error genericos.');
}

main();
