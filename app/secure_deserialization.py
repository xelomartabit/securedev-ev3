"""!
@file secure_deserialization.py
@brief Version corregida de vulnerable_deserialization.py (CWE-502 Deserializacion insegura).

Mitigaciones aplicadas:
 - Se reemplaza pickle por JSON: JSON solo representa datos, no puede ejecutar codigo.
 - Limite de tamano del archivo (evita DoS por archivos gigantes).
 - Restriccion de ruta a un directorio permitido (evita path traversal ../../).
 - Validacion del esquema esperado (tipos de datos).
"""
import json
import os

## Tamano maximo permitido para el archivo de datos (1 MB).
MAX_SIZE = 1024 * 1024
## Directorio desde el cual se permite cargar archivos.
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", "data"))


def parse_data(raw):
    """!
    @brief Deserializa bytes JSON y valida la estructura.
    @param raw Contenido en bytes.
    @return dict con los datos validados.
    @exception ValueError si el contenido no es JSON valido o no cumple el esquema.
    """
    if len(raw) > MAX_SIZE:
        raise ValueError("Archivo demasiado grande")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError("El archivo no es JSON valido") from err
    if not isinstance(data, dict):
        raise ValueError("Se esperaba un objeto JSON")
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, (str, int, float, bool, list, type(None))):
            raise ValueError("Tipo de dato no permitido")
    return data


def load_data(file_path):
    """!
    @brief Carga un archivo JSON solo desde DATA_DIR.
    @param file_path Ruta indicada por el usuario.
    @return dict con los datos.
    @exception ValueError si la ruta sale del directorio permitido o el contenido es invalido.
    """
    real_path = os.path.realpath(os.path.join(DATA_DIR, file_path))
    if os.path.commonpath([real_path, DATA_DIR]) != DATA_DIR:
        raise ValueError("Ruta fuera del directorio permitido")
    with open(real_path, "rb") as file:
        return parse_data(file.read(MAX_SIZE + 1))


if __name__ == "__main__":
    path = input("Enter the path to the data file: ").strip()
    try:
        print(load_data(path))
    except (ValueError, OSError) as err:
        print(f"No se pudo cargar: {err}")
