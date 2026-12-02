#!/usr/bin/env python3
"""
Utilidad del pipeline (solo librería estándar).

  python3 ci/seguridad.py contar bandit|pipaudit|zap|pytest
      Imprime la cantidad de hallazgos que activan el quality gate.
  python3 ci/seguridad.py resumen
      Genera reports/resumen-seguridad.md y reports/resumen-seguridad.json con la
      trazabilidad del build (commit, autor, rama, imagen) y los hallazgos de cada herramienta.
"""
import datetime
import json
import os
import sys
import xml.etree.ElementTree as ET  # nosec B405 - XML generado por pytest en el propio pipeline

R = "reports"


def cargar_json(nombre):
    ruta = os.path.join(R, nombre)
    if not os.path.isfile(ruta):
        return None
    try:
        with open(ruta, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def bandit():
    datos = cargar_json("bandit.json")
    if datos is None:
        return None
    hallazgos = [
        {
            "id": r.get("test_id"),
            "nombre": r.get("test_name"),
            "severidad": r.get("issue_severity"),
            "confianza": r.get("issue_confidence"),
            "linea": r.get("line_number"),
            "cwe": (r.get("issue_cwe") or {}).get("id"),
            "detalle": r.get("issue_text"),
        }
        for r in datos.get("results", [])
    ]
    por_sev = {s: sum(1 for h in hallazgos if h["severidad"] == s) for s in ("HIGH", "MEDIUM", "LOW")}
    return {"total": len(hallazgos), "por_severidad": por_sev, "gate": por_sev["HIGH"] + por_sev["MEDIUM"],
            "hallazgos": hallazgos}


def pipaudit():
    datos = cargar_json("pip-audit.json")
    if datos is None:
        return None
    deps = datos.get("dependencies", datos if isinstance(datos, list) else [])
    vulns, vistos = [], set()
    for d in deps:
        for v in d.get("vulns", []):
            if (d.get("name"), v.get("id")) in vistos:
                continue
            vistos.add((d.get("name"), v.get("id")))
            vulns.append({
                "paquete": d.get("name"), "version": d.get("version"), "id": v.get("id"),
                "alias": ", ".join(v.get("aliases", [])), "corregida_en": ", ".join(v.get("fix_versions", [])),
            })
    afectados = sorted({v["paquete"] for v in vulns})
    return {"total": len(vulns), "paquetes_afectados": afectados, "gate": len(vulns), "vulnerabilidades": vulns}


def zap():
    datos = cargar_json("zap_report.json")
    if datos is None:
        return None
    nombres = {"3": "Alto", "2": "Medio", "1": "Bajo", "0": "Informativo"}
    alertas = []
    for sitio in datos.get("site", []):
        for a in sitio.get("alerts", []):
            alertas.append({
                "alerta": a.get("alert") or a.get("name"), "riesgo": nombres.get(str(a.get("riskcode")), "?"),
                "riskcode": str(a.get("riskcode")), "cwe": a.get("cweid"), "instancias": int(a.get("count", 0) or 0),
                "solucion": (a.get("solution") or "").replace("<p>", "").replace("</p>", " ").strip()[:200],
            })
    alertas.sort(key=lambda x: x["riskcode"], reverse=True)
    por_riesgo = {n: sum(1 for a in alertas if a["riesgo"] == n) for n in nombres.values()}
    return {"total": len(alertas), "por_riesgo": por_riesgo, "gate": por_riesgo["Alto"], "alertas": alertas}


def pytest_res():
    ruta = os.path.join(R, "junit.xml")
    if not os.path.isfile(ruta):
        return None
    raiz = ET.parse(ruta).getroot()  # nosec B314 - archivo propio del pipeline
    suites = [raiz] if raiz.tag == "testsuite" else list(raiz)
    total = fallos = 0
    fallidos = []
    for s in suites:
        for caso in s.iter("testcase"):
            total += 1
            if caso.find("failure") is not None or caso.find("error") is not None:
                fallos += 1
                fallidos.append(caso.get("name"))
    return {"total": total, "fallidos": fallos, "aprobados": total - fallos, "gate": fallos, "tests_fallidos": fallidos}


HERRAMIENTAS = {"bandit": bandit, "pipaudit": pipaudit, "zap": zap, "pytest": pytest_res}


def contar(nombre):
    res = HERRAMIENTAS[nombre]()
    print(res["gate"] if res else 0)


def resumen():
    os.makedirs(R, exist_ok=True)
    e = os.environ.get
    imagen = ""
    if os.path.isfile(os.path.join(R, "imagen-id.txt")):
        with open(os.path.join(R, "imagen-id.txt"), encoding="utf-8") as f:
            imagen = f.read().strip()
    meta = {
        "fecha_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "job": e("JOB_NAME", "-"), "build": e("BUILD_NUMBER", "-"), "url": e("BUILD_URL", "-"),
        "rama": e("RAMA", e("BRANCH_NAME", "-")), "commit": e("GIT_SHORT", "-"),
        "autor_commit": e("COMMIT_AUTOR", "-"), "mensaje_commit": e("COMMIT_MSG", "-"),
        "imagen_docker": e("IMAGE_TAG", "-"), "imagen_id": imagen,
        "contenedor_desplegado": e("APP_CONTAINER", "-"),
        "zap_modo": e("ZAP_SCAN", "-"), "modo_auditoria": e("MODO_AUDITORIA", "-"),
    }
    res = {n: f() for n, f in HERRAMIENTAS.items()}
    with open(os.path.join(R, "resumen-seguridad.json"), "w", encoding="utf-8") as f:
        json.dump({"build": meta, "resultados": res}, f, ensure_ascii=False, indent=2)

    L = ["# Resumen de seguridad del build", "", "## Trazabilidad", "", "| Campo | Valor |", "|---|---|"]
    L += [f"| {k} | {str(v).replace('|', '/')} |" for k, v in meta.items()]
    L += ["", "## Quality gates", "", "| Etapa | Herramienta | Resultado | Criterio | Estado |", "|---|---|---|---|---|"]

    def fila(etapa, herr, r, texto, criterio):
        estado = "SIN DATOS" if r is None else ("OK" if r["gate"] == 0 else "HALLAZGOS")
        L.append(f"| {etapa} | {herr} | {texto if r else '-'} | {criterio} | {estado} |")

    b, p, z, t = res["bandit"], res["pipaudit"], res["zap"], res["pytest"]
    fila("SAST", "Bandit", b, b and f"{b['total']} hallazgos {b['por_severidad']}", "0 de severidad alta/media")
    fila("SCA", "pip-audit", p, p and f"{p['total']} vulnerabilidades en {len(p['paquetes_afectados'])} paquetes", "0 vulnerabilidades")
    fila("Pruebas", "pytest", t, t and f"{t['aprobados']}/{t['total']} aprobados", "0 tests fallidos")
    fila("DAST", "OWASP ZAP", z, z and f"{z['total']} alertas {z['por_riesgo']}", "0 alertas de riesgo alto")

    if b and b["hallazgos"]:
        L += ["", "## Bandit (SAST)", "", "| ID | Severidad | Línea | CWE | Detalle |", "|---|---|---|---|---|"]
        L += [f"| {h['id']} | {h['severidad']} | {h['linea']} | {h['cwe']} | {h['detalle']} |" for h in b["hallazgos"]]
    if p and p["vulnerabilidades"]:
        L += ["", "## pip-audit (dependencias)", "", "| Paquete | Versión | Vulnerabilidad | Alias | Corregida en |",
              "|---|---|---|---|---|"]
        L += [f"| {v['paquete']} | {v['version']} | {v['id']} | {v['alias']} | {v['corregida_en']} |"
              for v in p["vulnerabilidades"]]
    if t and t["tests_fallidos"]:
        L += ["", "## Pruebas fallidas", ""] + [f"- {n}" for n in t["tests_fallidos"]]
    if z and z["alertas"]:
        L += ["", "## OWASP ZAP (DAST)", "", "| Alerta | Riesgo | CWE | Instancias |", "|---|---|---|---|"]
        L += [f"| {a['alerta']} | {a['riesgo']} | {a['cwe']} | {a['instancias']} |" for a in z["alertas"]]
    with open(os.path.join(R, "resumen-seguridad.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "contar" and sys.argv[2] in HERRAMIENTAS:
        contar(sys.argv[2])
    elif len(sys.argv) >= 2 and sys.argv[1] == "resumen":
        resumen()
    else:
        print(__doc__)
        sys.exit(2)
