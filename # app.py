# app.py
# Proyecto FloraGest - Sprint 1: Núcleo, Arquitectura y Seguridad
# CU-01: Iniciar Sesión Y CU-02: Registrar Floricultor (Adaptado a Registro de Personal)

from flask import Flask, request, jsonify, render_template_string
import bcrypt
import jwt
import datetime
import time

# --- SETUP INICIAL DE FLASK ---
app = Flask(__name__)

# --- CONFIGURACIÓN CRÍTICA ---
CLAVE_SECRETA_JWT = "clave_secreta_de_floragest_12345"
ALGORITMO_JWT = "HS256"

# =================================================================
# 1. MÓDULO DE SEGURIDAD Y DB SIMULADA
# =================================================================

def cifrar_contrasena(contrasena_plana: str) -> str:
    """ Cifra la contraseña usando Bcrypt. """
    salto = bcrypt.gensalt()
    contrasena_hash = bcrypt.hashpw(contrasena_plana.encode('utf-8'), salto)
    return contrasena_hash.decode('utf-8')

def verificar_contrasena(contrasena_plana: str, hash_almacenado: str) -> bool:
    """ Verifica la contraseña plana contra el hash. """
    try:
        return bcrypt.checkpw(
            contrasena_plana.encode('utf-8'), 
            hash_almacenado.encode('utf-8')
        )
    except Exception:
        return False

def generar_token_jwt(user_id: int, rol: str) -> str:
    """ Genera un JSON Web Token para la sesión. """
    tiempo_expiracion = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    payload = {'user_id': user_id, 'rol': rol, 'exp': tiempo_expiracion, 'iat': datetime.datetime.now(datetime.timezone.utc)}
    return jwt.encode(payload, CLAVE_SECRETA_JWT, algorithm=ALGORITMO_JWT)

# --- DB SIMULADA: Tarea 2: Esquema Usuarios ---
HASH_INICIAL = cifrar_contrasena("Admin123")
DB_USUARIOS = {
    "administrador": {"id": 1, "password_hash": HASH_INICIAL, "rol": "administrador"}
}
NEXT_USER_ID = 2
# -----------------------------------------------

# =================================================================
# 2. ENDPOINT PARA REGISTRO (NUEVA CU-02)
# =================================================================

@app.route('/api/register', methods=['POST'])
def api_register():
    global NEXT_USER_ID
    data = request.get_json()
    nombre_usuario = data.get('username')
    contrasena_plana = data.get('password')
    rol = data.get('rol', 'personal') # Por defecto, rol 'personal'

    if not nombre_usuario or not contrasena_plana:
        return jsonify({"mensaje": "Usuario y contraseña son requeridos"}), 400

    if nombre_usuario in DB_USUARIOS:
        return jsonify({"mensaje": "El nombre de usuario ya existe"}), 409

    # Cifrar contraseña y guardar en DB simulada
    nuevo_hash = cifrar_contrasena(contrasena_plana)
    
    DB_USUARIOS[nombre_usuario] = {
        "id": NEXT_USER_ID,
        "password_hash": nuevo_hash,
        "rol": rol
    }
    NEXT_USER_ID += 1

    print(f"DEBUG: Nuevo usuario registrado: {nombre_usuario} con ID {NEXT_USER_ID-1}")
    return jsonify({"mensaje": "Registro exitoso. Puede iniciar sesión."}), 201

# =================================================================
# 3. ENDPOINT API PARA LOGIN (CU-01)
# =================================================================

@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json()
    nombre_usuario = data.get('username')
    contrasena_plana = data.get('password')

    usuario = DB_USUARIOS.get(nombre_usuario)

    if not usuario or not verificar_contrasena(contrasena_plana, usuario["password_hash"]):
        return jsonify({"mensaje": "Credenciales inválidas"}), 401 

    token = generar_token_jwt(usuario["id"], usuario["rol"])
    
    return jsonify({
        "mensaje": "Login exitoso. Redirigiendo...",
        "token": token,
        "rol": usuario["rol"]
    }), 200

# =================================================================
# 4. RUTAS PARA SERVIR LA INTERFAZ WEB
# =================================================================

@app.route('/')
def main_page():
    """ Sirve la página principal con el botón y la ventana modal (RNF1 y RNF2). """
    return render_template_string(HTML_COMPLETO_MODAL)

@app.route('/dashboard.html')
def dashboard_page():
    """ Página de redirección. """
    return """
    <h1>Bienvenido al Panel de Gestión FloraGest!</h1>
    <p>El acceso fue exitoso. Su rol es: [Rol de usuario]</p>
    <p>La base de datos actual tiene {} usuarios registrados.</p>
    """.format(len(DB_USUARIOS))

# =================================================================
# 5. CÓDIGO HTML/CSS/JS EMBEBIDO
# =================================================================

HTML_COMPLETO_MODAL = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>FloraGest - Gestión Principal</title>
    <style>
        /* Estilos CSS Base */
        body { font-family: Arial, sans-serif; background-color: #f4f4f9; margin: 0; padding: 20px; text-align: center; }
        h1 { color: #4CAF50; }
        .main-content { margin-top: 50px; }
        
        /* Estilos del MODAL (Contenedor de Login y Registro) */
        .modal {
            position: fixed; z-index: 1000; left: 0; top: 0; width: 100%; height: 100%; overflow: auto;
            background-color: rgba(0,0,0,0.4); display: none; 
        }

        .modal-content {
            background-color: white; margin: 5% auto; padding: 30px; border-radius: 10px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.3); width: 90%; max-width: 400px; position: relative;
            text-align: left;
        }

        /* Tabs de Login/Registro */
        .tabs { display: flex; margin-bottom: 20px; }
        .tab-btn {
            flex-grow: 1; padding: 10px 0; cursor: pointer; border: none; background: #eee;
            border-bottom: 3px solid transparent; font-size: 16px; transition: all 0.3s;
        }
        .tab-btn.active {
            background: white; border-bottom: 3px solid #4CAF50; font-weight: bold; color: #4CAF50;
        }
        .tab-content { display: none; }
        .tab-content.active { display: block; }
        
        .close-btn { color: #aaa; float: right; font-size: 28px; font-weight: bold; cursor: pointer; }
        .close-btn:hover { color: black; }

        .input-group { margin-bottom: 15px; }

        input[type="text"], input[type="password"] {
            width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 5px; box-sizing: border-box;
        }

        button {
            width: 100%; padding: 10px; background-color: #4CAF50; color: white; border: none;
            border-radius: 5px; cursor: pointer; font-size: 16px; margin-top: 10px;
        }
        button:hover { background-color: #45a049; }
        .error { color: red; margin-top: 15px; font-weight: bold; text-align: center; }
        .success { color: green; margin-top: 15px; font-weight: bold; text-align: center; }
        .open-modal-btn {
            background-color: #007bff; width: auto; padding: 10px 20px; margin-top: 20px;
        }
    </style>
</head>
<body>

    <div class="main-content">
        <h1>Sistema de Gestión FloraGest</h1>
        <p>Haga clic abajo para iniciar sesión o registrar un nuevo usuario.</p>
        
        <button id="openModalBtn" class="open-modal-btn">Acceso al Sistema</button>
    </div>

    <div id="authModal" class="modal">
        <div class="modal-content">
            <span class="close-btn">&times;</span>
            
            <div class="tabs">
                <button class="tab-btn active" data-tab="login">Iniciar Sesión (CU-01)</button>
                <button class="tab-btn" data-tab="register">Registrar Usuario (CU-02)</button>
            </div>
            
            <div id="login" class="tab-content active">
                <form id="loginForm">
                    <div class="input-group">
                        <label for="login-username">Usuario:</label>
                        <input type="text" id="login-username" required>
                    </div>
                    <div class="input-group">
                        <label for="login-password">Contraseña:</label>
                        <input type="password" id="login-password" required>
                    </div>
                    <button type="submit">Acceder</button>
                    <p id="login-message" class="error"></p>
                </form>
            </div>

            <div id="register" class="tab-content">
                <form id="registerForm">
                    <div class="input-group">
                        <label for="reg-username">Nuevo Usuario:</label>
                        <input type="text" id="reg-username" required>
                    </div>
                    <div class="input-group">
                        <label for="reg-password">Contraseña:</label>
                        <input type="password" id="reg-password" required>
                    </div>
                    <p style="font-size: 0.9em; margin: 15px 0;">*El rol por defecto es 'personal'.</p>
                    <button type="submit">Crear Cuenta</button>
                    <p id="register-message" class="error success"></p>
                </form>
            </div>
            
            <p style="font-size: 0.8em; margin-top: 20px; text-align: center;">
                Usuario Inicial: <b>administrador</b> / <b>Admin123</b>
            </p>
        </div>
    </div>

    <script>
        // Lógica JavaScript para la Modal y los Tabs
        const modal = document.getElementById('authModal');
        const openBtn = document.getElementById('openModalBtn');
        const closeBtn = document.querySelector('.close-btn');
        const tabButtons = document.querySelectorAll('.tab-btn');
        const tabContents = document.querySelectorAll('.tab-content');

        // Función para abrir la modal
        openBtn.onclick = function() { modal.style.display = "block"; }
        // Función para cerrar la modal
        closeBtn.onclick = function() { modal.style.display = "none"; }
        window.onclick = function(event) {
            if (event.target == modal) { modal.style.display = "none"; }
        }

        // Lógica de cambio de Tabs
        tabButtons.forEach(button => {
            button.addEventListener('click', () => {
                // Desactivar todos
                tabButtons.forEach(btn => btn.classList.remove('active'));
                tabContents.forEach(content => content.classList.remove('active'));

                // Activar el seleccionado
                button.classList.add('active');
                document.getElementById(button.dataset.tab).classList.add('active');
            });
        });

        // --------------------------------------------------------------------
        // Lógica de Registro (CU-02)
        // --------------------------------------------------------------------
        document.getElementById('registerForm').addEventListener('submit', async function(event) {
            event.preventDefault(); 

            const username = document.getElementById('reg-username').value;
            const password = document.getElementById('reg-password').value;
            const messageElement = document.getElementById('register-message');
            
            messageElement.textContent = ''; 
            messageElement.classList.remove('success');
            messageElement.classList.add('error');

            try {
                const response = await fetch('/api/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });

                const data = await response.json();

                if (response.ok) {
                    messageElement.classList.remove('error');
                    messageElement.classList.add('success');
                    messageElement.textContent = data.mensaje; 
                    // Opcional: Cambiar a tab de Login después de 2 segundos
                    setTimeout(() => { tabButtons[0].click(); }, 2000); 

                } else {
                    messageElement.textContent = data.mensaje; 
                }
            } catch (error) {
                messageElement.textContent = "Error de conexión con el servidor.";
            }
        });


        // --------------------------------------------------------------------
        // Lógica de Login (CU-01)
        // --------------------------------------------------------------------
        document.getElementById('loginForm').addEventListener('submit', async function(event) {
            event.preventDefault(); 

            const username = document.getElementById('login-username').value;
            const password = document.getElementById('login-password').value;
            const messageElement = document.getElementById('login-message');
            
            messageElement.textContent = ''; 

            try {
                const response = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });

                const data = await response.json();

                if (response.ok) {
                    localStorage.setItem('jwt_token', data.token);
                    messageElement.style.color = 'green';
                    messageElement.textContent = data.mensaje;
                    
                    // Redirección
                    setTimeout(() => {
                        window.location.href = '/dashboard.html'; 
                    }, 500); 

                } else if (response.status === 401) {
                    messageElement.textContent = data.mensaje; 
                } else {
                    messageElement.textContent = "Error del servidor.";
                }
            } catch (error) {
                console.error('Error de conexión:', error);
                messageElement.textContent = "No se pudo conectar con el servidor.";
            }
        });
    </script>
</body>
</html>
"""

# =================================================================
# 6. EJECUCIÓN DEL SERVIDOR
# =================================================================

if __name__ == '__main__':
    print(f"--- FLORA GEST SPRINT 1 (Login y Registro) ---")
    print(f"Usuarios Iniciales en DB: {len(DB_USUARIOS)}")
    print("La aplicación se ejecutará en tu red local en el puerto 5000.")
    print("Accede desde tu navegador o móvil a la dirección IP de tu PC y el puerto 5000.")
    
    app.run(host='0.0.0.0', port=5000, debug=True)