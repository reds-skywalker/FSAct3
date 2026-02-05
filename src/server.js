const express = require('express');
const bodyParser = require('body-parser');
const fs = require('fs').promises;
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
//traemos las librerias
const app = express();
const PORT = 3000;
const SECRET_KEY = 'mi_clave'; // En un programa mas elaborado, se hace un archivo .env para guardar esta variable

const ARCHIVO_TAREAS = path.join(__dirname, 'tareas.json');
const ARCHIVO_USUARIOS = path.join(__dirname, 'usuarios.json');

app.use(bodyParser.json());//middleware para iniciar la app

// Funciones para leer y escribir archivos

async function leerArchivo(ruta) {
    try {
        const datos = await fs.readFile(ruta, 'utf-8');
        return JSON.parse(datos);
    } catch (error) {
        return [];
    }
}

async function escribirArchivo(ruta, datos) {
    await fs.writeFile(ruta, JSON.stringify(datos, null, 2));
}

//Middleware para autenticar
// Esta función intercepta las peticiones para ver si traen el token
const autenticarUsuario = (req, res, next) => {
    const authHeader = req.headers['authorization']; //leemos el bearer token
    const token = authHeader && authHeader.split(' ')[1]; // Separamos bearer del token

    if (!token) {//en caso de que no se entregue un token
        return res.status(401).json({ mensaje: 'Acceso denegado. Token no proporcionado.' });
    }

    jwt.verify(token, SECRET_KEY, (err, usuario) => {
        if (err) {
            return res.status(403).json({ mensaje: 'Token inválido o expirado.' });
        }
        // Si el token es válido, guardamos los datos del usuario en la petición
        req.usuario = usuario;
        next(); // Dejamos pasar a la ruta protegida
    });
};

// Rutas de autenticacion

// 1. Registro de Usuario
app.post('/register', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ mensaje: 'Usuario y contraseña requeridos' });
        }

        const usuarios = await leerArchivo(ARCHIVO_USUARIOS);
        
        // Verificar si ya existe
        if (usuarios.find(u => u.username === username)) {
            return res.status(400).json({ mensaje: 'El usuario ya existe' });
        }

        // Encriptar contraseña (Hashing)
        const hashedPassword = await bcrypt.hash(password, 10);

        const nuevoUsuario = { username, password: hashedPassword };
        usuarios.push(nuevoUsuario);
        
        await escribirArchivo(ARCHIVO_USUARIOS, usuarios);
        res.status(201).json({ mensaje: 'Usuario registrado exitosamente' });
    } catch (error) {
        next(error);
    }
});

// 2. Login (Inicio de Sesión)
app.post('/login', async (req, res, next) => {
    try {
        const { username, password } = req.body;
        const usuarios = await leerArchivo(ARCHIVO_USUARIOS);
        
        const usuario = usuarios.find(u => u.username === username);

        // Verificamos usuario y contraseña comparando con la encriptada
        if (!usuario || !(await bcrypt.compare(password, usuario.password))) {
            return res.status(401).json({ mensaje: 'Credenciales incorrectas' });
        }

        // Generamos el Token (expira en 1 hora)
        const token = jwt.sign({ username: usuario.username }, SECRET_KEY, { expiresIn: '1h' });
        
        res.json({ token });
    } catch (error) {
        next(error);
    }
});

// --- RUTAS DE TAREAS (AHORA PROTEGIDAS) ---
// Notarás que agregamos 'autenticarUsuario' antes de la función de la ruta

app.get('/tareas', autenticarUsuario, async (req, res, next) => {
    try {
        const tareas = await leerArchivo(ARCHIVO_TAREAS);
        res.json(tareas);
    } catch (error) {
        next(error);
    }
});

app.post('/tareas', autenticarUsuario, async (req, res, next) => {
    try {
        const { titulo, descripcion } = req.body;
        if (!titulo || !descripcion) {
            return res.status(400).json({ mensaje: 'Faltan datos' });
        }
        const tareas = await leerArchivo(ARCHIVO_TAREAS);
        const nuevaTarea = {
            id: Date.now().toString(),
            titulo,
            descripcion,
            creadoPor: req.usuario.username // ¡Extra! Guardamos quién la creó
        };
        tareas.push(nuevaTarea);
        await escribirArchivo(ARCHIVO_TAREAS, tareas);
        res.status(201).json(nuevaTarea);
    } catch (error) {
        next(error);
    }
});

// Funcion para actualizar una tarea existente
app.put('/tareas/:id', autenticarUsuario, async (req, res, next) => {

    try {
        const id = req.params.id;
        const { titulo, descripcion } = req.body;
        const tareas = await leerArchivo(ARCHIVO_TAREAS);
        const index = tareas.findIndex(t => t.id === id);
        if (index === -1) return res.status(404).json({mensaje: "No encontrada"});
        
        tareas[index].titulo = titulo || tareas[index].titulo;
        tareas[index].descripcion = descripcion || tareas[index].descripcion;
        
        await escribirArchivo(ARCHIVO_TAREAS, tareas);
        res.json(tareas[index]);
    } catch(e) { next(e); }
});
//eliminar tareas
app.delete('/tareas/:id', autenticarUsuario, async (req, res, next) => {

    try {
        const id = req.params.id;
        const tareas = await leerArchivo(ARCHIVO_TAREAS);
        const filtradas = tareas.filter(t => t.id !== id);
        if (tareas.length === filtradas.length) return res.status(404).json({mensaje: "No encontrada"});
        
        await escribirArchivo(ARCHIVO_TAREAS, filtradas);
        res.json({mensaje: "Eliminada"});
    } catch(e) { next(e); }
});

// Exception en caso de tener un error de servidorD
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ mensaje: 'Error interno', error: err.message });
});

app.listen(PORT, () => {
    console.log(`Servidor seguro corriendo en http://localhost:${PORT}`);
});