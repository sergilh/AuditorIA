"""Concordancia de número en los textos de los informes («1 equipo», no «1 equipos»)."""


def cuantos(n: int, singular: str, plural: str) -> str:
    """«1 equipo» / «3 equipos». Si el texto lleva verbo, se pasa con él: cuantos(n, "cuenta lleva", "cuentas llevan")."""
    return f"{n} {singular if n == 1 else plural}"


def todos(n: int, singular: str, plural: str) -> str:
    """«El único usuario tiene…» / «Los 5 usuarios tienen…». `plural` lleva {n} donde va el número."""
    return singular if n == 1 else plural.format(n=n)
