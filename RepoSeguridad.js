const express = require('express');

const app = express();

// Ocultar la cabecera que revela el framework (A05 - Security Misconfiguration)
app.disable('x-powered-by');

// Limitar el tamano del cuerpo para reducir el riesgo de DoS (A05)
app.use(express.json({ limit: '10kb' }));

// Base de datos simulada
const db = {
    users: [
        { id: 1, username: 'admin', role: 'administrator', passwordHash: 'hashed_secret_999' },
        { id: 2, username: 'cristian.instructor', role: 'teacher', passwordHash: 'hashed_sena_123' }
    ]
};

// GET: Consultar usuario
app.get('/api/users/:id', (req, res, next) => {
    try {
        const userId = req.params.id;

        // Validar que el ID sea un numero entero positivo (A03 - Injection)
        if (!/^[1-9]\d*$/.test(userId)) {
            return res.status(400).json({
                success: false,
                message: 'El ID proporcionado no es valido'
            });
        }

        const user = db.users.find(u => u.id === Number(userId));

        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'Usuario no encontrado'
            });
        }

        // Nunca exponer informacion sensible (A01/A02)
        res.status(200).json({
            success: true,
            data: {
                id: user.id,
                username: user.username,
                role: user.role
            }
        });

    } catch (error) {
        next(error);
    }
});

// POST: Registrar usuario
app.post('/api/register', (req, res, next) => {
    try {
        const { username, role } = req.body || {};

        // Validar los datos recibidos (A03 - Injection)
        if (
            typeof username !== 'string' ||
            username.trim().length < 3 ||
            username.trim().length > 30
        ) {
            return res.status(400).json({
                success: false,
                message: 'El nombre de usuario debe tener entre 3 y 30 caracteres'
            });
        }

        // Permitir unicamente roles autorizados (A01 - Mass Assignment / Broken Access Control)
        const allowedRoles = ['teacher', 'student'];

        if (!allowedRoles.includes(role)) {
            return res.status(400).json({
                success: false,
                message: 'El rol proporcionado no es valido'
            });
        }

        const cleanUsername = username.trim();

        // Evitar usuarios duplicados
        const exists = db.users.some(
            user => user.username.toLowerCase() === cleanUsername.toLowerCase()
        );

        if (exists) {
            return res.status(409).json({
                success: false,
                message: 'El nombre de usuario ya esta registrado'
            });
        }

        const newUser = {
            id: Math.max(0, ...db.users.map(u => u.id)) + 1,
            username: cleanUsername,
            role,
            passwordHash: null
        };

        db.users.push(newUser);

        res.status(201).json({
            success: true,
            message: 'Usuario registrado correctamente',
            data: {
                id: newUser.id,
                username: newUser.username,
                role: newUser.role
            }
        });

    } catch (error) {
        next(error);
    }
});

// Ruta para endpoints inexistentes
app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: 'Ruta no encontrada'
    });
});

// Manejador global seguro de errores (A05 - Security Misconfiguration)
app.use((err, req, res, next) => {
    const status = Number(err.status || err.statusCode) || 500;

    // Registrar el error UNICAMENTE en el servidor (nunca en la respuesta)
    console.error('[ERROR]', {
        method: req.method,
        path: req.path,
        status,
        message: err.message,
        stack: err.stack
    });

    // Si la respuesta ya se envio, delegar en Express
    if (res.headersSent) {
        return next(err);
    }

    // No exponer stack traces, rutas internas ni detalles del sistema
    const message = status >= 500
        ? 'Ocurrio un error interno en el servidor'
        : 'La solicitud no es valida';

    res.status(status).json({
        success: false,
        message
    });
});

// Exportar la app para poder probarla sin levantar el servidor
module.exports = app;

// Levantar el servidor solo cuando se ejecuta directamente
if (require.main === module) {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`Servidor seguro corriendo en http://localhost:${PORT}`);
    });
}
