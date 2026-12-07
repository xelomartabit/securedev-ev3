"""!
@file secure_sql_injection.py
@brief Version corregida de vulnerable_sql_injection.py (CWE-89 SQL Injection).

Mitigaciones aplicadas:
 - Consulta parametrizada (placeholder ?): el dato nunca se interpreta como SQL.
 - Validacion de entrada por lista blanca (regex) antes de tocar la BD.
 - Se seleccionan solo columnas necesarias (no se devuelve la password).
 - Manejo de errores sin filtrar detalles internos de la BD.
"""
import re
import sqlite3

## Formato permitido para un nombre de usuario (lista blanca).
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def is_valid_username(username):
    """!
    @brief Valida el nombre de usuario contra una lista blanca.
    @param username Texto ingresado por el usuario.
    @return True si cumple el patron permitido.
    """
    return isinstance(username, str) and bool(USERNAME_RE.fullmatch(username))


def get_user_info(username, db_path="users.db"):
    """!
    @brief Obtiene id, username y email de un usuario de forma segura.
    @param username Nombre de usuario a buscar.
    @param db_path Ruta de la base de datos SQLite.
    @return Lista de tuplas (id, username, email). Lista vacia si no existe.
    @exception ValueError si el username no es valido.
    """
    if not is_valid_username(username):
        raise ValueError("Nombre de usuario invalido")
    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.cursor()
        # CORRECCION: consulta parametrizada
        cursor.execute(
            "SELECT id, username, email FROM users WHERE username = ?", (username,)
        )
        return cursor.fetchall()
    finally:
        conn.close()


if __name__ == "__main__":
    name = input("Enter username: ").strip()
    try:
        print(get_user_info(name))
    except ValueError as err:
        print(f"Entrada rechazada: {err}")
    except sqlite3.Error:
        print("Error al consultar la base de datos")
