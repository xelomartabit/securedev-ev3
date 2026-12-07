"""!
@file secure_injection_command.py
@brief Version corregida de vulnerable_injection_command.py (CWE-78 OS Command Injection).

Mitigaciones aplicadas:
 - Se elimina os.system(): ya no se pasa texto libre a una shell.
 - Lista blanca de acciones permitidas, cada una mapeada a un comando fijo.
 - subprocess.run() con lista de argumentos y shell=False (sin metacaracteres ; | & $).
 - Timeout para evitar bloqueos y validacion estricta de host para ping.
"""
import ipaddress
import platform
import re
# uso controlado: lista blanca + shell=False
import subprocess  # nosec B404

## Hostname valido segun RFC 1123 (letras, numeros, guion y punto).
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

## Acciones permitidas -> comando fijo (sin entrada del usuario).
ALLOWED_COMMANDS = {
    "fecha": ["date"],
    "usuario": ["whoami"],
    "directorio": ["ls", "-l"] if platform.system() != "Windows" else ["cmd", "/c", "dir"],
}


def is_valid_host(host):
    """!
    @brief Valida que el host sea una IP o un hostname bien formado.
    @param host Texto ingresado por el usuario.
    @return True si es seguro usarlo como argumento de ping.
    """
    if not isinstance(host, str) or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOSTNAME_RE.fullmatch(host))


def run_command(action):
    """!
    @brief Ejecuta solo acciones de la lista blanca.
    @param action Nombre de la accion (ej: "fecha").
    @return Salida estandar del comando.
    @exception ValueError si la accion no esta permitida.
    """
    if action not in ALLOWED_COMMANDS:
        raise ValueError(f"Accion no permitida. Opciones: {', '.join(ALLOWED_COMMANDS)}")
    # comando fijo de lista blanca
    result = subprocess.run(  # nosec B603
        ALLOWED_COMMANDS[action], capture_output=True, text=True, timeout=5, shell=False
    )
    return result.stdout


def ping_host(host):
    """!
    @brief Hace un ping seguro a un host validado.
    @param host IP o hostname.
    @return Salida del ping.
    @exception ValueError si el host es invalido.
    """
    if not is_valid_host(host):
        raise ValueError("Host invalido")
    count_flag = "-n" if platform.system() == "Windows" else "-c"
    # argumentos validados, sin shell
    result = subprocess.run(  # nosec B603 B607
        ["ping", count_flag, "1", host], capture_output=True, text=True, timeout=5, shell=False
    )
    return result.stdout


if __name__ == "__main__":
    user_action = input(f"Accion ({'/'.join(ALLOWED_COMMANDS)}): ").strip()
    try:
        print(run_command(user_action))
    except ValueError as err:
        print(f"Entrada rechazada: {err}")
