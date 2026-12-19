import os
import re
import json
import base64
import socket
import datetime
import urllib.request
import paramiko

PABLO_TAILSCALE_IP = os.getenv("PABLO_IP", "100.84.5.57")
HOST_TAILSCALE_IP = os.getenv("HOST_TS_IP", "100.91.113.48")
EVE_TAILSCALE_IP = os.getenv("EVE_IP", "100.100.116.71")
ANSIBLE_TAILSCALE_IP = os.getenv("ANSIBLE_IP", "100.89.111.122")

EVE_SSH_USER = os.getenv("EVE_USER", "root")
EVE_SSH_PASS = os.getenv("EVE_PASS", "galileo")
ROUTER_SSH_USER = os.getenv("ROUTER_USER", "superadmin")
ROUTER_SSH_PASS = os.getenv("ROUTER_PASS", "galileo")
ROUTER_SSH_ENABLED = os.getenv("ROUTER_SSH_ENABLED", "1") == "1"

RESUMEN_TOPOLOGIA_IOS = (
    "Topologia Cisco IOS (DMVPN key 100000, IKEv2 AES-256/SHA256/DH14, OSPFv3 area 0 IPv4/IPv6): "
    "Guatemala-01, Guatemala-02, Escuintla, Solola, AltaVerapaz."
)

GOLDEN_CONFIGS = {
    "guatemala_01": {
        "interfaces_esperadas": {
            "Ethernet0/0": {"ip": "192.168.0.101", "prefix": "24", "ipv6": None, "check_ipv6": False},
            "Loopback0": {"ip": "1.1.1.1", "prefix": "32", "ipv6": "1:1:1:1:1:1:1:1", "check_ipv6": True},
            "Tunnel1": {"ip": "10.58.212.1", "prefix": "24", "ipv6": "2001:58:212::1", "check_ipv6": True},
        },
        "interfaces_deben_estar_down": ["Ethernet0/1", "Ethernet0/2", "Ethernet0/3"],
        "ospfv3_peers_esperados": ["2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"],
        "min_ospfv3_full": 1,
        "min_ikev2_ready": 1,
        "lineas_criticas_run": [
            "crypto ikev2 proposal PROPOSAL_IKV2",
            "encryption aes-cbc-256",
            "integrity sha256",
            "group 14",
            "crypto ipsec transform-set ESP-AES256-SHA256 esp-aes 256 esp-sha256-hmac",
            "crypto ipsec profile IPSEC_PROFILE_IKV2",
            "ip address 10.58.212.1 255.255.255.0",
            "ip nhrp network-id 100000",
            "tunnel source Ethernet0/0",
            "tunnel mode gre multipoint",
            "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2",
            "router-id 1.1.1.1",
            "ip ssh version 2",
        ],
        "cmds_remediacion": [
            "interface Ethernet0/1", "shutdown", "no ip address",
            "interface Ethernet0/2", "shutdown", "no ip address",
            "interface Ethernet0/3", "shutdown", "no ip address",
            "interface Loopback0", "ip address 1.1.1.1 255.255.255.255", "ipv6 address 1:1:1:1:1:1:1:1/128",
            "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0", "no shutdown",
            "interface Tunnel1", "bandwidth 1000", "ip address 10.58.212.1 255.255.255.0",
            "no ip redirects", "ip mtu 1400", "ip nhrp network-id 100000", "ip nhrp holdtime 300",
            "ip nhrp redirect", "ip tcp adjust-mss 1360", "delay 1000",
            "ipv6 address FE80::1 link-local", "ipv6 address 2001:58:212::1/64", "ipv6 mtu 1400",
            "ipv6 nhrp network-id 100000", "ipv6 nhrp holdtime 300", "ipv6 nhrp redirect",
            "ospfv3 network broadcast", "ospfv3 hello-interval 3", "ospfv3 dead-interval 12",
            "ospfv3 priority 255", "ospfv3 1 ipv4 area 0", "ospfv3 1 ipv6 area 0",
            "tunnel source Ethernet0/0", "tunnel mode gre multipoint", "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2", "no shutdown",
            "interface Ethernet0/0", "ip address 192.168.0.101 255.255.255.0", "no shutdown",
            "router ospfv3 1", "router-id 1.1.1.1", "ip ssh version 2",
            "line vty 0 4", "login local", "transport input ssh",
            "end", "write memory",
        ],
    },
    "guatemala_02": {
        "interfaces_esperadas": {
            "Ethernet0/0": {"ip": "192.168.0.102", "prefix": "24", "ipv6": None, "check_ipv6": False},
            "Loopback0": {"ip": "2.2.2.2", "prefix": "32", "ipv6": "2:2:2:2:2:2:2:2", "check_ipv6": True},
            "Tunnel1": {"ip": "10.58.212.2", "prefix": "24", "ipv6": "2001:58:212::2", "check_ipv6": True},
        },
        "interfaces_deben_estar_down": ["Ethernet0/1", "Ethernet0/2", "Ethernet0/3"],
        "ospfv3_peers_esperados": ["1.1.1.1", "3.3.3.3", "4.4.4.4", "5.5.5.5"],
        "min_ospfv3_full": 1,
        "min_ikev2_ready": 1,
        "lineas_criticas_run": [
            "crypto ikev2 proposal PROPOSAL_IKV2",
            "crypto ipsec profile IPSEC_PROFILE_IKV2",
            "ip address 10.58.212.2 255.255.255.0",
            "ip nhrp map 10.58.212.1 192.168.0.101",
            "ip nhrp nhs 10.58.212.1",
            "tunnel source Ethernet0/0",
            "tunnel mode gre multipoint",
            "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2",
            "router-id 2.2.2.2",
            "ip ssh version 2",
        ],
        "cmds_remediacion": [
            "no service config",
            "interface Ethernet0/1", "shutdown", "no ip address",
            "interface Ethernet0/2", "shutdown", "no ip address",
            "interface Ethernet0/3", "shutdown", "no ip address",
            "interface Loopback0", "ip address 2.2.2.2 255.255.255.255", "ipv6 address 2:2:2:2:2:2:2:2/128",
            "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0", "no shutdown",
            "interface Tunnel1", "bandwidth 1000", "ip address 10.58.212.2 255.255.255.0",
            "no ip redirects", "ip mtu 1400", "ip nhrp map 10.58.212.1 192.168.0.101",
            "ip nhrp map multicast 192.168.0.101", "ip nhrp network-id 100000", "ip nhrp holdtime 300",
            "ip nhrp nhs 10.58.212.1", "ip nhrp redirect", "ip tcp adjust-mss 1360", "delay 1000",
            "ipv6 address FE80::2 link-local", "ipv6 address 2001:58:212::2/64", "ipv6 mtu 1400",
            "ipv6 nhrp map 2001:58:212::1/128 192.168.0.101", "ipv6 nhrp map FE80::1/128 192.168.0.101",
            "ipv6 nhrp map multicast 192.168.0.101", "ipv6 nhrp network-id 100000", "ipv6 nhrp holdtime 300",
            "ipv6 nhrp nhs 2001:58:212::1", "ipv6 nhrp redirect",
            "ospfv3 network broadcast", "ospfv3 hello-interval 3", "ospfv3 dead-interval 12",
            "ospfv3 priority 254", "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0",
            "tunnel source Ethernet0/0", "tunnel mode gre multipoint", "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2", "no shutdown",
            "interface Ethernet0/0", "ip address 192.168.0.102 255.255.255.0", "no shutdown",
            "router ospfv3 1", "router-id 2.2.2.2", "ip ssh version 2",
            "line vty 0 4", "login local", "transport input ssh",
            "end", "write memory",
        ],
    },
    "escuintla": {
        "interfaces_esperadas": {
            "Ethernet0/0": {"ip": "192.168.0.103", "prefix": "24", "ipv6": None, "check_ipv6": False},
            "Ethernet0/1": {"ip": "172.16.3.1", "prefix": "24", "ipv6": "2001:58:212:3::1", "check_ipv6": False},
            "Loopback0": {"ip": "3.3.3.3", "prefix": "32", "ipv6": None, "check_ipv6": False},
            "Tunnel1": {"ip": "10.58.212.3", "prefix": "24", "ipv6": "2001:58:212::3", "check_ipv6": False},
        },
        "interfaces_deben_estar_down": ["Ethernet0/2", "Ethernet0/3"],
        "ospfv3_peers_esperados": ["1.1.1.1", "2.2.2.2"],
        "min_ospfv3_full": 1,
        "min_ikev2_ready": 1,
        "lineas_criticas_run": [
            "ip address 10.58.212.3 255.255.255.0",
            "tunnel source Ethernet0/0",
            "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2",
            "ip ssh version 2",
        ],
        "cmds_remediacion": [
            "interface Ethernet0/2", "shutdown", "no ip address",
            "interface Ethernet0/3", "shutdown", "no ip address",
            "interface Loopback0", "ip address 3.3.3.3 255.255.255.255", "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0", "no shutdown",
            "interface Tunnel1", "ip address 10.58.212.3 255.255.255.0", "tunnel source Ethernet0/0",
            "tunnel mode gre multipoint", "tunnel key 100000", "tunnel protection ipsec profile IPSEC_PROFILE_IKV2", "no shutdown",
            "interface Ethernet0/0", "ip address 192.168.0.103 255.255.255.0", "no shutdown",
            "interface Ethernet0/1", "ip address 172.16.3.1 255.255.255.0", "no shutdown",
            "ip ssh version 2", "line vty 0 4", "login local", "transport input ssh",
            "end", "write memory",
        ],
    },
    "solola": {
        "interfaces_esperadas": {
            "Ethernet0/0": {"ip": "192.168.0.104", "prefix": "24", "ipv6": None, "check_ipv6": False},
            "Ethernet0/1": {"ip": "172.16.4.1", "prefix": "24", "ipv6": "2001:58:212:4::1", "check_ipv6": False},
            "Loopback0": {"ip": "4.4.4.4", "prefix": "32", "ipv6": None, "check_ipv6": False},
            "Tunnel1": {"ip": "10.58.212.4", "prefix": "24", "ipv6": "2001:58:212::4", "check_ipv6": False},
        },
        "interfaces_deben_estar_down": ["Ethernet0/2", "Ethernet0/3"],
        "ospfv3_peers_esperados": ["1.1.1.1", "2.2.2.2"],
        "min_ospfv3_full": 1,
        "min_ikev2_ready": 1,
        "lineas_criticas_run": [
            "ip address 10.58.212.4 255.255.255.0",
            "tunnel source Ethernet0/0",
            "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2",
            "ip ssh version 2",
        ],
        "cmds_remediacion": [
            "interface Ethernet0/2", "shutdown", "no ip address",
            "interface Ethernet0/3", "shutdown", "no ip address",
            "interface Loopback0", "ip address 4.4.4.4 255.255.255.255", "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0", "no shutdown",
            "interface Tunnel1", "ip address 10.58.212.4 255.255.255.0", "tunnel source Ethernet0/0",
            "tunnel mode gre multipoint", "tunnel key 100000", "tunnel protection ipsec profile IPSEC_PROFILE_IKV2", "no shutdown",
            "interface Ethernet0/0", "ip address 192.168.0.104 255.255.255.0", "no shutdown",
            "interface Ethernet0/1", "ip address 172.16.4.1 255.255.255.0", "no shutdown",
            "ip ssh version 2", "line vty 0 4", "login local", "transport input ssh",
            "end", "write memory",
        ],
    },
    "altaverapaz": {
        "interfaces_esperadas": {
            "Ethernet0/0": {"ip": "192.168.0.105", "prefix": "24", "ipv6": None, "check_ipv6": False},
            "Ethernet0/1": {"ip": "172.16.5.1", "prefix": "24", "ipv6": "2001:58:212:5::1", "check_ipv6": True},
            "Loopback0": {"ip": "5.5.5.5", "prefix": "32", "ipv6": "5:5:5:5:5:5:5:5", "check_ipv6": True},
            "Tunnel1": {"ip": "10.58.212.5", "prefix": "24", "ipv6": "2001:58:212::5", "check_ipv6": True},
        },
        "interfaces_deben_estar_down": ["Ethernet0/2", "Ethernet0/3"],
        "ospfv3_peers_esperados": ["1.1.1.1", "2.2.2.2"],
        "min_ospfv3_full": 1,
        "min_ikev2_ready": 1,
        "lineas_criticas_run": [
            "ip address 10.58.212.5 255.255.255.0",
            "ip nhrp map 10.58.212.1 192.168.0.101",
            "ip nhrp map 10.58.212.2 192.168.0.102",
            "tunnel source Ethernet0/0",
            "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2",
            "router-id 5.5.5.5",
            "ip ssh version 2",
        ],
        "cmds_remediacion": [
            "interface Ethernet0/2", "shutdown", "no ip address",
            "interface Ethernet0/3", "shutdown", "no ip address",
            "interface Loopback0", "ip address 5.5.5.5 255.255.255.255", "ipv6 address 5:5:5:5:5:5:5:5/128",
            "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0", "no shutdown",
            "interface Tunnel1", "bandwidth 1000", "ip address 10.58.212.5 255.255.255.0",
            "no ip redirects", "ip mtu 1400", "ip nhrp map 10.58.212.1 192.168.0.101",
            "ip nhrp map multicast 192.168.0.101", "ip nhrp map 10.58.212.2 192.168.0.102",
            "ip nhrp map multicast 192.168.0.102", "ip nhrp network-id 100000", "ip nhrp holdtime 300",
            "ip nhrp nhs 10.58.212.1", "ip nhrp nhs 10.58.212.2", "ip tcp adjust-mss 1360", "delay 1000",
            "ipv6 address FE80::5 link-local", "ipv6 address 2001:58:212::5/64", "ipv6 mtu 1400",
            "ipv6 nhrp map 2001:58:212::1/128 192.168.0.101", "ipv6 nhrp map FE80::1/128 192.168.0.101",
            "ipv6 nhrp map multicast 192.168.0.101", "ipv6 nhrp map 2001:58:212::2/128 192.168.0.102",
            "ipv6 nhrp map FE80::2/128 192.168.0.102", "ipv6 nhrp map multicast 192.168.0.102",
            "ipv6 nhrp network-id 100000", "ipv6 nhrp holdtime 300",
            "ipv6 nhrp nhs 2001:58:212::1", "ipv6 nhrp nhs 2001:58:212::2",
            "ospfv3 network broadcast", "ospfv3 hello-interval 3", "ospfv3 dead-interval 12",
            "ospfv3 priority 0", "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0",
            "tunnel source Ethernet0/0", "tunnel mode gre multipoint", "tunnel key 100000",
            "tunnel protection ipsec profile IPSEC_PROFILE_IKV2", "no shutdown",
            "interface Ethernet0/0", "ip address 192.168.0.105 255.255.255.0", "no shutdown",
            "interface Ethernet0/1", "ip address 172.16.5.1 255.255.255.0",
            "ipv6 address 2001:58:212:5::1/64", "ospfv3 1 ipv6 area 0", "ospfv3 1 ipv4 area 0", "no shutdown",
            "router ospfv3 1", "router-id 5.5.5.5", "ip ssh version 2",
            "line vty 0 4", "login local", "transport input ssh",
            "end", "write memory",
        ],
    },
}

def _construir_nodos():
    specs = [
        ("guatemala_01", "GUATEMALA-01 (LO 1.1.1.1)", "Guatemala-01", "GT01_IP", "192.168.0.101", "192.168.0.101", "Core / Tunnel1 IPsec (10.58.212.1)"),
        ("guatemala_02", "GUATEMALA-02 (LO 2.2.2.2)", "Guatemala-02", "GT02_IP", "192.168.0.102", "192.168.0.102", "Core / Tunnel1 IPsec (10.58.212.2)"),
        ("escuintla", "ESCUINTLA (LO 3.3.3.3)", "Escuintla", "ESC_IP", "192.168.0.103", "192.168.0.103", "Sucursal Escuintla / LAN 172.16.3.0/24"),
        ("solola", "SOLOLA (LO 4.4.4.4)", "Solola", "SOL_IP", "192.168.0.104", "172.16.4.10", "Sucursal Solola / LAN 172.16.4.0/24 (PC_Solola 172.16.4.10)"),
        ("altaverapaz", "ALTAVERAPAZ (LO 5.5.5.5)", "AltaVerapaz", "AV_IP", "192.168.0.105", "192.168.0.105", "Sucursal AltaVerapaz / LAN 172.16.5.0/24"),
    ]
    nodos = []
    for nid, apartado, host, env_ip, ip_lab, ip_obj, srv in specs:
        ping_obj_cmd = f"ping -c 2 -W 2 {ip_obj}" if ip_obj == ip_lab else f"ping -c 2 -W 2 {ip_lab} && ping -c 2 -W 2 {ip_obj}"
        nodos.append({
            "id": nid, "apartado": apartado, "host": host, "ip": os.getenv(env_ip, EVE_TAILSCALE_IP),
            "ip_lab": ip_lab, "ip_objetivo": ip_obj, "servicio": srv, "puerto": 22, "cred_tipo": "eve",
            "cmd_telemetria": (
                f"echo '===PING_LAB==='; (ping -c 1 -W 1 {ip_lab} >/dev/null 2>&1 && echo OK || echo FAIL); "
                f"echo '===PING_OBJ==='; (ping -c 1 -W 1 {ip_obj} >/dev/null 2>&1 && echo OK || echo FAIL)"
            ),
            "cmd_interfaz": "ip -br addr", "cmd_rutas": "ip route", "cmd_filtrado": "iptables -S 2>/dev/null || true",
            "cmd_respaldo": "ip addr show; echo '---ROUTES---'; ip route",
            "cmd_remediar_host": "ip -br link",
            "cmds_remediar_router": GOLDEN_CONFIGS[nid]["cmds_remediacion"],
            "cmd_revertir": "revertir_desde_respaldo",
            "prueba_desc": f"Auditoria total (peers OSPFv3, run-cfg, interfaces extra, IPv6) en {host}",
            "cmd_prueba": f"hostname && ip -br addr && {ping_obj_cmd}",
        })
    return nodos

NODOS_RED = _construir_nodos()
RESPALDOS = {}

def check_tcp_salto(ip, puerto, timeout=0.6):
    try:
        with socket.create_connection((ip, int(puerto)), timeout=timeout):
            return True
    except Exception:
        return False

def obtener_credenciales(cred_tipo):
    if cred_tipo == "eve":
        user, passwd = EVE_SSH_USER, EVE_SSH_PASS
    elif cred_tipo == "ansible":
        user, passwd = os.getenv("ANSIBLE_USER", "peet"), os.getenv("ANSIBLE_PASS", EVE_SSH_PASS)
    else:
        user, passwd = ROUTER_SSH_USER, ROUTER_SSH_PASS
    if not passwd:
        raise ValueError(f"Credencial faltante para '{cred_tipo}'.")
    return user, passwd

def ejecutar_ssh(ip, puerto, cred_tipo, comando, timeout=12):
    user, passwd = obtener_credenciales(cred_tipo)
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(ip, port=int(puerto), username=user, password=passwd, timeout=timeout, look_for_keys=False, allow_agent=False)
    _, stdout, stderr = ssh.exec_command(comando)
    rc = stdout.channel.recv_exit_status()
    out = stdout.read().decode(errors="replace").strip()
    err = stderr.read().decode(errors="replace").strip()
    ssh.close()
    return {"rc": rc, "out": out, "err": err}

def _extraer_peers_ospfv3_full(salida):
    peers = set()
    for linea in (salida or "").splitlines():
        if "FULL" in linea:
            m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+FULL", linea)
            if m:
                peers.add(m.group(1))
    return peers

def _analizar_desviaciones_ios(nodo_id, salida):
    hallazgos = []
    golden = GOLDEN_CONFIGS.get(nodo_id, {})
    esperadas = golden.get("interfaces_esperadas", {})

    brief = {}
    for linea in (salida or "").splitlines():
        partes = linea.split()
        if len(partes) >= 6:
            intf = partes[0]
            brief[intf] = {
                "ip": partes[1],
                "estado": " ".join(partes[4:-1]).lower(),
                "proto": partes[-1].lower(),
            }

    for intf, cfg in esperadas.items():
        if intf not in brief:
            hallazgos.append(f"{intf} ausente")
            continue
        info = brief[intf]
        if info["ip"] != cfg["ip"]:
            hallazgos.append(f"{intf} IP {info['ip']} != {cfg['ip']}")
        if "down" in info["estado"] or "down" in info["proto"]:
            hallazgos.append(f"{intf} DOWN ({info['estado']}/{info['proto']})")
        if cfg.get("check_ipv6") and cfg.get("ipv6") and cfg["ipv6"].lower() not in (salida or "").lower():
            hallazgos.append(f"{intf} falta IPv6 {cfg['ipv6']}")

    for intf_proh in golden.get("interfaces_deben_estar_down", []):
        info = brief.get(intf_proh)
        if info and (info["ip"] != "unassigned" or "up" in info["estado"].split() or info["proto"] == "up"):
            hallazgos.append(f"{intf_proh} activa/asignada ({info['ip']}, {info['estado']}/{info['proto']})")

    m_pref = re.search(r"Internet address is [0-9.]+/(\d+)", salida or "")
    if m_pref and esperadas.get("Tunnel1", {}).get("prefix") and m_pref.group(1) != esperadas["Tunnel1"]["prefix"]:
        hallazgos.append(f"Tunnel1 mascara /{m_pref.group(1)} != /{esperadas['Tunnel1']['prefix']}")

    peers_full = _extraer_peers_ospfv3_full(salida)
    peers_esp = set(golden.get("ospfv3_peers_esperados", []))
    faltantes = sorted(peers_esp - peers_full)
    if len(peers_full) < golden.get("min_ospfv3_full", 0):
        hallazgos.append(f"OSPFv3 FULL={len(peers_full)} < {golden.get('min_ospfv3_full', 0)}")
    if faltantes:
        hallazgos.append(f"OSPFv3 peers faltantes: {', '.join(faltantes)}")

    ready_count = len(re.findall(r"\bREADY\b", salida or ""))
    if ready_count < golden.get("min_ikev2_ready", 0):
        hallazgos.append(f"IKEv2 READY={ready_count} < {golden.get('min_ikev2_ready', 0)}")

    salida_norm = re.sub(r"\s+", " ", salida or "")
    for linea_crit in golden.get("lineas_criticas_run", []):
        if linea_crit not in salida_norm:
            hallazgos.append(f"Run-cfg sin '{linea_crit}'")

    return hallazgos

def _construir_script_ios_b64(r_user, ip_router, r_pass, comandos_cfg):
    cfg_lines = ["terminal length 0"]
    if comandos_cfg:
        cfg_lines.extend(["configure terminal"] + list(comandos_cfg))
    cfg_lines.extend([
        "show ip interface brief",
        "show ipv6 interface brief",
        "show interfaces Tunnel1 | include Internet address|Tunnel source",
        "show ospfv3 neighbor",
        "show crypto ikev2 sa",
        "show ip nhrp",
        "show ip route | include ^S|^O",
        "show running-config | section interface Loopback0|interface Ethernet0/1|interface Tunnel1|crypto ikev2|crypto ipsec|router ospfv3 1|ip access-list|ip ssh|line vty",
        "exit",
    ])
    codigo = (
        "import fcntl, os, pty, select, subprocess, termios, time\n"
        f"r_pass = {repr(r_pass)}\n"
        f"cfg_lines = {repr(cfg_lines)}\n"
        f"cmd = ['ssh', '-tt', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', "
        f"'-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=5', "
        f"'-o', 'PreferredAuthentications=password,keyboard-interactive', "
        f"'-o', 'KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1', "
        f"'-o', 'HostKeyAlgorithms=+ssh-rsa', '{r_user}@{ip_router}']\n"
        "m, s = pty.openpty()\n"
        "def _set_ctty(): os.setsid(); fcntl.ioctl(s, termios.TIOCSCTTY, 0)\n"
        "p = subprocess.Popen(cmd, stdin=s, stdout=s, stderr=s, preexec_fn=_set_ctty, close_fds=True)\n"
        "os.close(s)\n"
        "buf = out = ''\n"
        "pw_sent = 0\n"
        "estado = 'wait_login_pw'\n"
        "deadline = time.time() + 50.0\n"
        "while time.time() < deadline:\n"
        "    r, _, _ = select.select([m], [], [], 0.25)\n"
        "    if m in r:\n"
        "        try:\n"
        "            data = os.read(m, 4096)\n"
        "            if not data: break\n"
        "            chunk = data.decode('utf-8', 'replace')\n"
        "            out += chunk; buf = (buf + chunk)[-800:]\n"
        "        except OSError: break\n"
        "    low = buf.lower()\n"
        "    if '[confirm]' in low or 'destination filename' in low:\n"
        "        os.write(m, b'\\n'); buf = ''; continue\n"
        "    if 'permission denied' in low: break\n"
        "    if estado == 'wait_login_pw' and 'password:' in low and pw_sent == 0:\n"
        "        os.write(m, (r_pass + '\\n').encode()); pw_sent = 1; buf = ''; estado = 'wait_prompt'\n"
        "    elif estado == 'wait_prompt' and 'password:' in low: break\n"
        "    elif estado == 'wait_prompt' and buf.rstrip().endswith('>'):\n"
        "        os.write(m, b'enable\\n'); buf = ''; estado = 'wait_enable_pw'\n"
        "    elif estado == 'wait_enable_pw' and 'password:' in low:\n"
        "        os.write(m, (r_pass + '\\n').encode()); buf = ''; estado = 'wait_priv'\n"
        "    elif estado in ('wait_prompt', 'wait_priv') and buf.rstrip().endswith('#'):\n"
        "        for linea in cfg_lines:\n"
        "            os.write(m, (linea + '\\n').encode())\n"
        "            time.sleep(1.5 if linea == 'write memory' else 0.35)\n"
        "        estado = 'wait_done'\n"
        "    elif estado == 'wait_done' and 'show running-config' in low and buf.rstrip().endswith('#'):\n"
        "        time.sleep(1.0); break\n"
        "os.close(m)\n"
        "try: p.terminate()\n"
        "except Exception: pass\n"
        "print(out)\n"
    )
    return base64.b64encode(codigo.encode("utf-8")).decode("ascii")

def ejecutar_ssh_router_ios(nodo, comandos_cfg, timeout=60):
    ip_router = nodo["ip_lab"]
    r_user, r_pass = obtener_credenciales("router")
    b64_payload = _construir_script_ios_b64(r_user, ip_router, r_pass, comandos_cfg)
    cmd_remoto = f"echo '{b64_payload}' | base64 -d > /tmp/ios_exec.py && python3 /tmp/ios_exec.py; rm -f /tmp/ios_exec.py"
    res_eve = ejecutar_ssh(nodo["ip"], nodo["puerto"], nodo["cred_tipo"], cmd_remoto, timeout=timeout)
    salida_eve = (res_eve["out"] or res_eve["err"] or "").strip()
    if any(m in salida_eve for m in ("Ethernet0/0", "Tunnel1", "Interface", "Loopback", "YES NVRAM", "READY", "FULL")):
        return {"rc": 0, "out": salida_eve, "err": "", "caidas": _analizar_desviaciones_ios(nodo["id"], salida_eve), "via": "eve_pty_ios"}
    if "Permission denied" in salida_eve or salida_eve.lower().count("password:") >= 2:
        raise RuntimeError(f"Auth SSH rechazada en {r_user}@{ip_router}.")
    raise RuntimeError(f"Salto EVE PTY sin respuesta IOS: {salida_eve[-180:].replace(chr(10), ' ') or 'sin salida'}")

def verificar_paso_a_paso(nodo, verificar_router_en_nodo=True):
    pasos = []
    pablo_tcp = check_tcp_salto(PABLO_TAILSCALE_IP, 22, timeout=0.6) or check_tcp_salto(PABLO_TAILSCALE_IP, 80, timeout=0.6)
    pasos.append({"paso": 1, "nombre": f"Equipo -> Pablo ({PABLO_TAILSCALE_IP})", "ok": pablo_tcp, "detalle": "Alcanzable" if pablo_tcp else "Sin respuesta"})
    eve_tcp = check_tcp_salto(nodo["ip"], nodo["puerto"], timeout=0.6)
    pasos.append({"paso": 2, "nombre": f"EVE-NG ({nodo['ip']}:{nodo['puerto']})", "ok": eve_tcp, "detalle": "Puerto 22 abierto" if eve_tcp else "Sin acceso"})
    if not eve_tcp:
        return {"ok": False, "pasos": pasos, "fallo_paso": 2, "resumen": "Fallo en Paso 2"}
    try:
        res = ejecutar_ssh(nodo["ip"], nodo["puerto"], nodo["cred_tipo"], nodo["cmd_telemetria"], timeout=6)
        out = (res["out"] or "").replace("\r\n", "\n")
        ping_lab_ok = "===PING_LAB===\nOK" in out
        ping_obj_ok = "===PING_OBJ===\nOK" in out
        paso3_ok = ping_lab_ok and ping_obj_ok
        detalle3 = f"PingLab={'OK' if ping_lab_ok else 'FAIL'} | PingObj={'OK' if ping_obj_ok else 'FAIL'}"
        router_caidas = []
        if verificar_router_en_nodo and ROUTER_SSH_ENABLED and nodo.get("ip_lab"):
            try:
                r_chk = ejecutar_ssh_router_ios(nodo, [], timeout=60)
                router_caidas = r_chk.get("caidas", [])
                if router_caidas:
                    paso3_ok = False
                    detalle3 += f" | DESVIACIONES: {', '.join(router_caidas)}"
                else:
                    detalle3 += " | Golden Config OK"
            except Exception as e:
                paso3_ok = False
                detalle3 += f" | SSH Router fallo: {str(e)[:120]}"
        pasos.append({"paso": 3, "nombre": f"Auditoria {nodo['host']}", "ok": paso3_ok, "detalle": detalle3})
        return {"ok": paso3_ok, "pasos": pasos, "fallo_paso": None if paso3_ok else 3, "router_caidas": router_caidas, "resumen": detalle3}
    except Exception as e:
        pasos.append({"paso": 3, "nombre": f"Auditoria {nodo['host']}", "ok": False, "detalle": str(e)})
        return {"ok": False, "pasos": pasos, "fallo_paso": 3, "resumen": str(e)}

def ejecutar_remediacion_paso_a_paso(nodo):
    cmds = GOLDEN_CONFIGS.get(nodo["id"], {}).get("cmds_remediacion", nodo.get("cmds_remediar_router") or [])
    router_ok, router_msg = False, ""
    if ROUTER_SSH_ENABLED and nodo.get("ip_lab"):
        try:
            r_res = ejecutar_ssh_router_ios(nodo, cmds, timeout=65)
            router_ok = True
            router_msg = f"Remediado; desviaciones={r_res.get('caidas', [])}"
        except Exception as e:
            router_msg = f"Error remediando: {e}"
    estado_post = verificar_paso_a_paso(nodo, verificar_router_en_nodo=True)
    return {"ok": estado_post["ok"], "paso_fallido": estado_post["fallo_paso"], "router_ok": router_ok, "router_msg": router_msg, "resumen": estado_post["resumen"]}

def revertir_desde_respaldo(nodo):
    respaldo = RESPALDOS.get(nodo["id"])
    cmds = GOLDEN_CONFIGS.get(nodo["id"], {}).get("cmds_remediacion", [])
    r_res = ejecutar_ssh_router_ios(nodo, cmds, timeout=65)
    return {"ok": len(r_res.get("caidas", [])) == 0, "respaldo_usado": respaldo.get("timestamp") if respaldo else "golden_config", "desviaciones_post": r_res.get("caidas", [])}

def revertir_nodo(nodo_id):
    nodo = next((n for n in NODOS_RED if n["id"] == nodo_id), None)
    if not nodo:
        return {"ok": False, "error": f"Nodo {nodo_id} no encontrado"}
    return revertir_desde_respaldo(nodo)

def tool_recolectar_evidencias(nodo):
    return {"ip_utilizada": nodo["ip"], "cadena_paso_a_paso": verificar_paso_a_paso(nodo, verificar_router_en_nodo=True)}

def tool_respaldar_previo(nodo):
    res = ejecutar_ssh(nodo["ip"], nodo["puerto"], nodo["cred_tipo"], nodo["cmd_respaldo"], timeout=8)
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    contenido = res["out"] or res["err"] or ""
    RESPALDOS[nodo["id"]] = {"timestamp": stamp, "ip": nodo["ip"], "contenido": contenido}
    return {"timestamp": stamp, "bytes": len(contenido)}

def diagnosticar_con_ollama(nodo, sintoma, evidencias):
    url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/") + "/api/chat"
    model = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    payload = {"model": model, "stream": False, "messages": [{"role": "system", "content": "Diagnostica la desviacion y su correccion."}, {"role": "user", "content": f"{nodo['apartado']} | {sintoma} | {json.dumps(evidencias, ensure_ascii=False)}"}]}
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8")).get("message", {}).get("content", "Sin respuesta.")