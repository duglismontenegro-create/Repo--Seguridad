/*
 * ============================================================
 *  VERSION VULNERABLE (ANTES) - SOLO USO EDUCATIVO
 *  Este archivo reproduce los defectos originales para poder
 *  comparar el "antes" y el "despues" en el informe.
 *  NO usar en produccion.
 * ============================================================
 */
const express = require('express');

const app = express();

// Permite cuerpos de cualquier tamano (sin limite)
app.use(express.json());

// Secreto hardcodeado en el codigo fuente (A02/A05)
const API_KEY = 'DEMO_API_KEY_HARDCODEADA_123456789';

// Base de datos simulada
const db = {
    users: [
        { id: 1, username: 'admin', role: 'administrator', passwordHash: 'hashed_secret_999' },
        { id: 2, username: 'cristian.instructor', role: 'teacher', passwordHash: 'hashed_sena_123' }
    ]
};

// GET: Consultar usuario
// VULNERABLE: devuelve el objeto completo (incluye passwordHash) y
// no valida el ID (A01 IDOR + A02 Exposicion de datos sensibles).
app.get('/api/users/:id', (req, res, next) => {
    try {
        const user = db.users.find(u => u.id == req.params.id);

        if (!user) {
            return res.status(404).send('Usuario no encontrado');
        }

        // Exposicion total: se envia passwordHash y todos los campos
        res.json(user);
    } catch (error) {
        next(error);
    }
});

// POST: Registrar usuario
// VULNERABLE: Mass Assignment / Broken Access Control (A01).
// Se acepta cualquier rol enviado por el cliente (incluido "administrator")
// y se mezcla el body directamente en el objeto.
app.post('/api/register', (req, res, next) => {
    try {
        const newUser = {
            id: db.users.length + 1,
            ...req.body
        };

        db.users.push(newUser);

        res.status(201).json(newUser);
    } catch (error) {
        next(error);
    }
});

// Endpoint de depuracion que provoca un fallo interno
app.get('/api/boom', () => {
    throw new Error('Fallo de conexion a postgres://admin:SuperSecreta@10.0.0.5:5432/produccion');
});

// Manejador de errores INSEGURO (A05).
// Devuelve el stack trace, la ruta interna y hasta el secreto hardcodeado.
app.use((err, req, res, next) => {
    res.status(500).json({
        success: false,
        error: err.message,
        stack: err.stack,
        apiKey: API_KEY
    });
});

module.exports = app;

if (require.main === module) {
    const PORT = process.env.PORT || 3001;
    app.listen(PORT, () => {
        console.log(`Servidor VULNERABLE (solo demo) en http://localhost:${PORT}`);
    });
}
