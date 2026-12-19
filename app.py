import os
import socket
import datetime
from flask import Flask, render_template, jsonify, request
from sdn_agent import (
    NODOS_RED,
    RESPALDOS,
    PABLO_TAILSCALE_IP,
    HOST_TAILSCALE_IP,
    EVE_TAILSCALE_IP,
    ANSIBLE_TAILSCALE_IP,
    ejecutar_ssh,
    verificar_paso_a_paso,
    ejecutar_remediacion_paso_a_paso,
    tool_recolectar_evidencias,
    tool_respaldar_previo,
    diagnosticar_con_ollama,
)

app = Flask(__name__)

PRUEBAS_RESULT = {}
DIAGNOSTICOS_ACTIVOS = {}
BITACORA = []
ULTIMO_RESUMEN_PASOS = {}
CICLO_CONSULTA = 0
NODOS_IOS = {n["id"] for n in NODOS_RED}

def log_msg(texto):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    BITACORA.insert(0, f"[{stamp}] {texto}")

def check_tcp(ip, puerto, timeout=0.4):
    try:
        with socket.create_connection((ip, int(puerto)), timeout=timeout):
            return True
    except Exception:
        return False

def buscar_nodo(nodo_id):
    return next((n for n in NODOS_RED if n["id"] == nodo_id), None)

def construir_estado(chequeo_cadena=False):
    global CICLO_CONSULTA
    CICLO_CONSULTA += 1
    hacer_cadena = chequeo_cadena or (CICLO_CONSULTA % 5 == 1)

    tarjetas = []
    alertas = []
    up_count = 0

    for n in NODOS_RED:
        tcp_up = check_tcp(n["ip"], n["puerto"])
        if tcp_up and hacer_cadena:
            cad = verificar_paso_a_paso(n, verificar_router_en_nodo=(n["id"] in NODOS_IOS))
            prev_res = ULTIMO_RESUMEN_PASOS.get(n["id"])
            curr_res = cad["resumen"]
            if prev_res != curr_res:
                ULTIMO_RESUMEN_PASOS[n["id"]] = curr_res
                if cad["ok"]:
                    log_msg(f"OK PASO A PASO [{n['apartado']}]: {curr_res}")
                else:
                    log_msg(f"FALLO PASO {cad['fallo_paso']} [{n['apartado']}]: {curr_res}")

        cad_actual = ULTIMO_RESUMEN_PASOS.get(n["id"])
        tiene_fallo_cadena = bool(
            cad_actual and (
                "FAIL" in cad_actual
                or "Fallo" in cad_actual
                or "problemas/timeout" in cad_actual
                or "fallo:" in cad_actual
                or "DOWN" in cad_actual
            )
        )
        nodo_ok = tcp_up and (not tiene_fallo_cadena)
        if nodo_ok:
            up_count += 1
        estado = "UP" if nodo_ok else ("DEGRADED" if tcp_up else "DOWN")

        tarjetas.append({
            "id": n["id"],
            "apartado": n["apartado"],
            "host": n["host"],
            "ip": n["ip"],
            "ip_lab": n["ip_lab"],
            "servicio": n["servicio"],
            "puerto": n["puerto"],
            "prueba_desc": n["prueba_desc"],
            "estado": estado,
            "tiene_respaldo": n["id"] in RESPALDOS,
            "prueba": PRUEBAS_RESULT.get(n["id"], {
                "hora": "-",
                "ok": None,
                "resumen": "Sin prueba ejecutada aun."
            })
        })

        if n["id"] in DIAGNOSTICOS_ACTIVOS:
            alertas.append(DIAGNOSTICOS_ACTIVOS[n["id"]])
        elif not tcp_up:
            alertas.append({
                "id": n["id"],
                "apartado": n["apartado"],
                "host": n["host"],
                "ip": n["ip"],
                "servicio": n["servicio"],
                "diagnostico": f"Fallo en Paso 2: sin acceso TCP/SSH a {n['ip']}:{n['puerto']}.",
                "solucion": "Verificar enlace Tailscale y servicio SSH en EVE-NG antes de continuar al Paso 3.",
                "comando": n["cmd_remediar_host"]
            })
        elif tiene_fallo_cadena:
            cmds_txt = "; ".join(n.get("cmds_remediar_router") or [n["cmd_remediar_host"]])
            alertas.append({
                "id": n["id"],
                "apartado": n["apartado"],
                "host": n["host"],
                "ip": n["ip"],
                "servicio": n["servicio"],
                "diagnostico": f"Router {n['host']} ({n['ip_lab']}) con problemas en Paso 3: {cad_actual}",
                "solucion": f"Procede aplicar en router {n['host']} ({n['ip_lab']}): conf t -> {cmds_txt}. Autoriza para respaldar y ejecutar.",
                "comando": cmds_txt
            })

    return {
        "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
        "host_ip": HOST_TAILSCALE_IP,
        "pablo_ip": PABLO_TAILSCALE_IP,
        "up_count": up_count,
        "total_count": len(NODOS_RED),
        "servidores": tarjetas,
        "alertas": alertas,
        "bitacora": BITACORA[:100]
    }

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/estado")
def api_estado():
    return jsonify(construir_estado(chequeo_cadena=False))

@app.route("/api/escanear", methods=["POST"])
def api_escanear():
    data = construir_estado(chequeo_cadena=True)
    log_msg(f"ESCANEO COMPLETO (5 ROUTERS): {data['up_count']}/{data['total_count']} nodos sin fallos en cadena.")
    return jsonify(data)

@app.route("/api/diagnosticar/<nodo_id>", methods=["POST"])
def api_diagnosticar(nodo_id):
    n = buscar_nodo(nodo_id)
    if not n:
        return jsonify({"ok": False, "error": "Nodo no encontrado"}), 404

    body = request.get_json(silent=True) or {}
    sintoma = (body.get("sintoma") or f"Verificacion paso a paso en {n['apartado']}").strip()
    log_msg(f"AGENTE IA: Diagnostico paso a paso sobre {n['apartado']} -> '{sintoma}'.")

    try:
        evidencias = tool_recolectar_evidencias(n)
        for p in evidencias.get("cadena_paso_a_paso", {}).get("pasos", []):
            log_msg(f"PASO {p['paso']} [{n['host']}]: {'OK' if p['ok'] else 'FALLO'} - {p['nombre']} ({p['detalle']})")
        analisis = diagnosticar_con_ollama(n, sintoma, evidencias)
        cmds_txt = "; ".join(n.get("cmds_remediar_router") or [n["cmd_remediar_host"]])
        DIAGNOSTICOS_ACTIVOS[nodo_id] = {
            "id": n["id"],
            "apartado": n["apartado"],
            "host": n["host"],
            "ip": n["ip"],
            "servicio": n["servicio"],
            "diagnostico": analisis,
            "solucion": f"Solucion propuesta para {n['host']} ({n['ip_lab']}): {cmds_txt}. Requiere tu autorizacion para ejecutar.",
            "comando": cmds_txt
        }
        return jsonify({"ok": True, "analisis": analisis})
    except Exception as e:
        log_msg(f"ERROR AGENTE IA [{n['apartado']}]: {e}")
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/api/remediar/<nodo_id>", methods=["POST"])
def api_remediar(nodo_id):
    n = buscar_nodo(nodo_id)
    if not n:
        return jsonify({"ok": False, "error": "Nodo no encontrado"}), 404

    log_msg(f"AUTORIZACION RECIBIDA [{n['apartado']}]: Respaldando y ejecutando correccion paso a paso.")
    try:
        resp = tool_respaldar_previo(n)
        log_msg(f"RESPALDO PREVIO [{n['apartado']}]: {resp['bytes']} bytes ({resp['timestamp']}).")
        res = ejecutar_remediacion_paso_a_paso(n)
        log_msg(f"PASO 3 ROUTER [{n['host']} {n['ip_lab']}]: {res['router_msg']}")
        log_msg(f"RESULTADO CADENA [{n['apartado']}]: {res['resumen']}")
        ULTIMO_RESUMEN_PASOS[nodo_id] = res["resumen"]
        if res["ok"]:
            DIAGNOSTICOS_ACTIVOS.pop(nodo_id, None)
            return jsonify({"ok": True, "estado": "UP"})
        return jsonify({"ok": False, "estado": "DEGRADED", "paso_fallido": res["paso_fallido"]})
    except Exception as e:
        log_msg(f"ERROR REMEDIAR [{n['apartado']}]: {e}")
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/api/revertir/<nodo_id>", methods=["POST"])
def api_revertir(nodo_id):
    n = buscar_nodo(nodo_id)
    if not n:
        return jsonify({"ok": False, "error": "Nodo no encontrado"}), 404

    log_msg(f"REVERSION [{n['apartado']}]: Ejecutando comando de reversion.")
    try:
        res = ejecutar_ssh(n["ip"], n["puerto"], n["cred_tipo"], n["cmd_revertir"], timeout=8)
        log_msg(f"SALIDA REVERSION [{n['apartado']}] (rc={res['rc']}): {(res['out'] or res['err'] or 'ok')[:200]}")
        up = check_tcp(n["ip"], n["puerto"])
        return jsonify({"ok": res["rc"] == 0, "estado": "UP" if up else "DOWN"})
    except Exception as e:
        log_msg(f"ERROR REVERTIR [{n['apartado']}]: {e}")
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/api/probar/<nodo_id>", methods=["POST"])
def api_probar(nodo_id):
    n = buscar_nodo(nodo_id)
    if not n:
        return jsonify({"ok": False, "error": "Nodo no encontrado"}), 404

    hora = datetime.datetime.now().strftime("%H:%M:%S")
    log_msg(f"PRUEBA PASO A PASO [{n['apartado']}]: {n['prueba_desc']}")
    try:
        cad = verificar_paso_a_paso(n, verificar_router_en_nodo=(n["id"] in NODOS_IOS))
        for p in cad["pasos"]:
            log_msg(f"  -> Paso {p['paso']}: {'OK' if p['ok'] else 'FALLO'} | {p['nombre']} | {p['detalle']}")
        resumen = cad["resumen"][:180]
        PRUEBAS_RESULT[nodo_id] = {"hora": hora, "ok": cad["ok"], "resumen": resumen}
        ULTIMO_RESUMEN_PASOS[nodo_id] = cad["resumen"]
        return jsonify({"ok": cad["ok"], "prueba": PRUEBAS_RESULT[nodo_id]})
    except Exception as e:
        PRUEBAS_RESULT[nodo_id] = {"hora": hora, "ok": False, "resumen": f"Error: {e}"}
        log_msg(f"ERROR PRUEBA [{n['apartado']}]: {e}")
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/api/limpiar", methods=["POST"])
def api_limpiar():
    BITACORA.clear()
    PRUEBAS_RESULT.clear()
    DIAGNOSTICOS_ACTIVOS.clear()
    ULTIMO_RESUMEN_PASOS.clear()
    log_msg("Bitacora y estados paso a paso limpiados.")
    return jsonify({"ok": True})

if __name__ == "__main__":
    log_msg(
        f"NetAgent SDN paso a paso iniciado (Host={HOST_TAILSCALE_IP}, Pablo={PABLO_TAILSCALE_IP}, "
        f"EVE-NG={EVE_TAILSCALE_IP}, Ansible={ANSIBLE_TAILSCALE_IP})."
    )
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)