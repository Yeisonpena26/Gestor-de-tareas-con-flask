import sqlite3
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Clave para usar sesiones (cámbiala por otra en un proyecto real)
app.secret_key = "cambia_esta_cadena_por_algo_mas_secreto"

# --- Funciones para la base de datos ---


def get_connection():
    """
    Crea y devuelve una conexión a la base de datos SQLite.
    """
    conn = sqlite3.connect("tasks.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Crea las tablas 'users' y 'tasks' si no existen.
    """
    conn = get_connection()
    cursor = conn.cursor()

    # Tabla de usuarios
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """
    )

    # Tabla de tareas
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT NOT NULL DEFAULT 'pendiente',
            due_date TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )

    conn.commit()
    conn.close()


# --- Helper ---


def require_login():
    """
    Si no hay usuario en sesión, redirige a /login.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))
    return None


# --- Rutas de autenticación ---


@app.route("/register", methods=["GET", "POST"])
def register():
    """
    Registro de nuevo usuario.
    """
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password")
        confirm = request.form.get("confirm")

        error = None

        if not email or not password or not confirm:
            error = "Todos los campos son obligatorios."
        elif password != confirm:
            error = "Las contraseñas no coinciden."

        if error:
            return render_template("register.html", error=error)

        conn = get_connection()
        cursor = conn.cursor()

        # ¿Ya existe ese correo?
        cursor.execute("SELECT * FROM users WHERE email = ?;", (email,))
        existing = cursor.fetchone()

        if existing:
            conn.close()
            return render_template(
                "register.html",
                error="Ya existe un usuario con ese correo.",
            )

        password_hash = generate_password_hash(password)

        cursor.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?);",
            (email, password_hash),
        )
        conn.commit()

        user_id = cursor.lastrowid
        conn.close()

        session["user_id"] = user_id
        session["user_email"] = email

        flash("Cuenta creada correctamente 🎉", "success")
        return redirect(url_for("home"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Inicio de sesión.
    """
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password")

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM users WHERE email = ?;", (email,))
        user = cursor.fetchone()
        conn.close()

        error = None

        if user is None:
            error = "Usuario no encontrado."
        elif not check_password_hash(user["password_hash"], password):
            error = "Contraseña incorrecta."

        if error:
            return render_template("login.html", error=error)

        session["user_id"] = user["id"]
        session["user_email"] = user["email"]

        flash("Sesión iniciada ✅", "success")
        return redirect(url_for("home"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    """
    Cerrar sesión.
    """
    session.clear()
    flash("Sesión cerrada correctamente ", "info")
    return redirect(url_for("login"))


# --- Rutas de tareas ---


@app.route("/")
def home():
    """
    Página principal: muestra la lista de tareas del usuario logueado.
    """
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    user_id = session["user_id"]

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC;",
        (user_id,),
    )
    tasks = cursor.fetchall()

    conn.close()

    return render_template("index.html", tasks=tasks)


@app.route("/tasks/new", methods=["GET", "POST"])
def new_task():
    """
    Crear nueva tarea.
    """
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    if request.method == "POST":
        title = request.form.get("title")
        description = request.form.get("description")
        due_date = request.form.get("due_date")
        user_id = session["user_id"]

        if not title:
            flash("El título es obligatorio.", "danger")
            return redirect(url_for("new_task"))

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO tasks (user_id, title, description, due_date)
            VALUES (?, ?, ?, ?);
            """,
            (user_id, title, description, due_date),
        )

        conn.commit()
        conn.close()

        flash("Tarea creada exitosamente ", "success")
        return redirect(url_for("home"))

    return render_template("new_task.html")


@app.route("/tasks/<int:task_id>/edit", methods=["GET", "POST"])
def edit_task(task_id):
    """
    Editar una tarea existente (solo del usuario actual).
    """
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    user_id = session["user_id"]

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM tasks WHERE id = ? AND user_id = ?;",
        (task_id, user_id),
    )
    task = cursor.fetchone()

    if task is None:
        conn.close()
        return "Tarea no encontrada", 404

    if request.method == "POST":
        title = request.form.get("title")
        description = request.form.get("description")
        due_date = request.form.get("due_date")
        status = request.form.get("status") or "pendiente"

        if not title:
            conn.close()
            flash("El título es obligatorio.", "danger")
            return redirect(url_for("edit_task", task_id=task_id))

        cursor.execute(
            """
            UPDATE tasks
            SET title = ?, description = ?, due_date = ?, status = ?
            WHERE id = ? AND user_id = ?;
            """,
            (title, description, due_date, status, task_id, user_id),
        )

        conn.commit()
        conn.close()

        flash("Tarea actualizada correctamente ", "info")
        return redirect(url_for("home"))

    conn.close()
    return render_template("edit_task.html", task=task)


@app.route("/tasks/<int:task_id>/delete", methods=["POST"])
def delete_task(task_id):
    """
    Eliminar una tarea del usuario actual.
    """
    redirect_response = require_login()
    if redirect_response:
        return redirect_response

    user_id = session["user_id"]

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM tasks WHERE id = ? AND user_id = ?;",
        (task_id, user_id),
    )
    conn.commit()
    conn.close()

    flash("Tarea eliminada ", "danger")
    return redirect(url_for("home"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
