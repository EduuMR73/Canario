#!/usr/bin/env python3
"""C4: los ajustes de GitHub del repositorio frente a literales.

Solo lectura: cada petición es `gh api --method GET`, nunca otro método (lo
comprueba ejecutar_get antes de lanzar nada). Se ejecuta en el PC, con el gh
de Eduardo, antes y después de cada cambio de ajustes (plan del CI, v3 §3 y
§5.7, v4 §3, v5 §3, v6 §8).

Uso (PowerShell, desde la raíz del clon):
    python tests\\security\\verificar_github.py inicial
    python tests\\security\\verificar_github.py final
    python tests\\security\\verificar_github.py final --sacrificio

inicial: antes del último push directo (solo el ruleset proteger-fix).
final: con el ruleset de main y su check requerido veredicto.
--sacrificio: además, los rulesets prueba-ruleset y prueba-lineal de C6,
mientras existan.

Los literales salen de los planes, no de lo que devuelve la API. Los campos
que la API pueda llamar de otra forma están sin verificar (S11 y S13 siguen
abiertos); un campo ausente es FALLA, nunca PASA.
"""

import json
import subprocess
import sys

REPO = "repos/EduuMR73/Canario"
APP_GITHUB_ACTIONS = 15368

ESPERADO_PERMISOS = {"allowed_actions": "selected", "sha_pinning_required": True}
ESPERADO_SELECCION = {"github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": []}
ESPERADO_WORKFLOW = {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}
ESPERADO_APROBACION = {"approval_policy": "all_external_contributors"}
ESPERADO_RETENCION = {"days": 30}
ESPERADO_REPO = {"allow_squash_merge": True, "allow_merge_commit": False, "allow_rebase_merge": False,
                 "delete_branch_on_merge": True, "allow_auto_merge": False}
# "0 secretos": endpoints con total_count 0 o lista vacía.
CERO_TOTAL = ("actions/secrets", "actions/variables", "environments", "dependabot/secrets", "actions/runners")
CERO_LISTA = ("keys", "hooks")

REGLAS_FIX = ["deletion", "non_fast_forward"]
REGLAS_MAIN = ["deletion", "non_fast_forward", "pull_request", "required_linear_history", "required_status_checks"]
CHECKS_MAIN = [{"context": "veredicto", "integration_id": APP_GITHUB_ACTIONS}]
RULESETS = {
    "proteger-fix": ("refs/heads/fix/login-argon2", REGLAS_FIX),
    "main": ("refs/heads/main", REGLAS_MAIN),
    "prueba-ruleset": ("refs/heads/prueba-ruleset", REGLAS_MAIN),
    "prueba-lineal": ("refs/heads/prueba-lineal", ["required_linear_history"]),
}


class Parada(Exception):
    pass


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)


def ejecutar_get(ruta):
    """GET y nada más: la orden se construye aquí con --method GET fijo."""
    if not ruta.startswith(REPO) or any(c in ruta for c in " \n"):
        raise Parada(f"ruta no permitida: {ruta!r}")
    r = subprocess.run(["gh", "api", "--method", "GET", ruta], capture_output=True, timeout=60, check=False)
    if r.returncode != 0:
        raise Parada(f"gh api GET {ruta} salio con {r.returncode}")
    return json.loads(r.stdout.decode("utf-8"))


def comparar(nombre, real, esperado):
    """Lista de diferencias de los campos esperados (un campo ausente cuenta)."""
    return [f"{nombre}.{campo}: {real.get(campo, '<ausente>')!r}, se esperaba {valor!r}"
            for campo, valor in esperado.items() if real.get(campo, object()) != valor]


def comparar_ruleset(nombre, real, rama, reglas):
    diferencias = []
    if real.get("enforcement") != "active":
        diferencias.append(f"{nombre}: enforcement {real.get('enforcement')!r}")
    if real.get("bypass_actors") != []:
        diferencias.append(f"{nombre}: bypass_actors no vacio")
    if real.get("target") != "branch":
        diferencias.append(f"{nombre}: target {real.get('target')!r}")
    incluye = ((real.get("conditions") or {}).get("ref_name") or {}).get("include")
    if incluye != [rama]:
        diferencias.append(f"{nombre}: ref_name.include {incluye!r}, se esperaba {[rama]!r}")
    tipos = sorted(r.get("type") for r in real.get("rules") or [])
    if tipos != sorted(reglas):
        diferencias.append(f"{nombre}: reglas {tipos}, se esperaban {sorted(reglas)}")
    for regla in real.get("rules") or []:
        parametros = regla.get("parameters") or {}
        if regla.get("type") == "pull_request" and parametros.get("required_approving_review_count") != 0:
            diferencias.append(f"{nombre}: pull_request con aprobaciones distintas de 0")
        if regla.get("type") == "required_status_checks":
            checks = parametros.get("required_status_checks")
            if checks != CHECKS_MAIN:
                diferencias.append(f"{nombre}: checks requeridos {checks!r}")
            if parametros.get("strict_required_status_checks_policy") is not True:
                diferencias.append(f"{nombre}: strict_required_status_checks_policy no es true")
    return diferencias


def comprobar(fase, sacrificio):
    diferencias = []
    diferencias += comparar("permisos", ejecutar_get(f"{REPO}/actions/permissions"), ESPERADO_PERMISOS)
    diferencias += comparar("seleccion", ejecutar_get(f"{REPO}/actions/permissions/selected-actions"),
                            ESPERADO_SELECCION)
    diferencias += comparar("workflow", ejecutar_get(f"{REPO}/actions/permissions/workflow"), ESPERADO_WORKFLOW)
    diferencias += comparar("aprobacion",
                            ejecutar_get(f"{REPO}/actions/permissions/fork-pr-contributor-approval"),
                            ESPERADO_APROBACION)
    diferencias += comparar("retencion", ejecutar_get(f"{REPO}/actions/permissions/artifact-and-log-retention"),
                            ESPERADO_RETENCION)
    diferencias += comparar("repo", ejecutar_get(REPO), ESPERADO_REPO)
    for ruta in CERO_TOTAL:
        total = ejecutar_get(f"{REPO}/{ruta}").get("total_count")
        if total != 0:
            diferencias.append(f"{ruta}: total_count {total!r}, se esperaba 0")
    for ruta in CERO_LISTA:
        lista = ejecutar_get(f"{REPO}/{ruta}")
        if lista != []:
            diferencias.append(f"{ruta}: no vacio")
    esperados = {"proteger-fix"}
    if fase == "final":
        esperados.add("main")
    if sacrificio:
        esperados |= {"prueba-ruleset", "prueba-lineal"}
    listado = ejecutar_get(f"{REPO}/rulesets")
    nombres = sorted(r.get("name") for r in listado)
    if nombres != sorted(esperados):
        diferencias.append(f"rulesets: {nombres}, se esperaban {sorted(esperados)}")
    # El listado puede no traer las reglas: se lee cada ruleset por su id.
    for resumen in listado:
        nombre = resumen.get("name")
        if nombre in esperados:
            rama, reglas = RULESETS[nombre]
            real = ejecutar_get(f"{REPO}/rulesets/{int(resumen['id'])}")
            diferencias += comparar_ruleset(nombre, real, rama, reglas)
    return diferencias


def autoprueba():
    """Mutante del comparador sin red (v3 §5.7): un bypass_actors de más da
    FALLA; control: el ruleset igual al literal no da ninguna diferencia."""
    igual = {"enforcement": "active", "bypass_actors": [], "target": "branch",
             "conditions": {"ref_name": {"include": ["refs/heads/fix/login-argon2"], "exclude": []}},
             "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}
    control = comparar_ruleset("proteger-fix", igual, *RULESETS["proteger-fix"]) == []
    mutado = dict(igual, bypass_actors=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])
    detecta = comparar_ruleset("proteger-fix", mutado, *RULESETS["proteger-fix"]) == [
        "proteger-fix: bypass_actors no vacio"]
    if not control:
        p("SIN CONCLUSION comparador: el control positivo fallo")
        return False
    p(("PASA  " if detecta else "FALLA ") + "comparador: un bypass_actors de mas da FALLA")
    return detecta


def main(argv):
    if argv == ["autoprueba"]:
        ok = autoprueba()
        p("RESULTADO GLOBAL: " + ("OK" if ok else "NO OK"))
        return 0 if ok else 1
    if not argv or argv[0] not in ("inicial", "final") or argv[1:] not in ([], ["--sacrificio"]):
        p("uso: verificar_github.py inicial|final [--sacrificio] | autoprueba")
        return 2
    try:
        diferencias = comprobar(argv[0], argv[1:] == ["--sacrificio"])
    except Parada as error:
        p(f"PARADA: {error}")
        p("RESULTADO GLOBAL: NO OK (PARADA)")
        return 1
    for diferencia in diferencias:
        p(f"FALLA {diferencia}")
    if not diferencias:
        p("PASA  C4: todos los ajustes coinciden con los literales")
    p("RESULTADO GLOBAL: " + ("OK" if not diferencias else "NO OK"))
    return 0 if not diferencias else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
