"""
Pruebas para StormX - Simulador DDoS.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from stormx.vectores import (
    SYNFlood, UDPFlood, ICMPFlood, HTTPFlood,
    Slowloris, DNSAmplificacion, NTPAmplificacion, VECTORES
)
from stormx.victima import ServidorVictima, EstadoVictima
from stormx.mitigacion import Mitigacion, MitigacionConfig
from stormx.motor import SimuladorDDoS

PASO = 0
FALLO = 0


def probar(nombre, condicion):
    global PASO, FALLO
    if condicion:
        PASO += 1
        print(f"  [OK] {nombre}")
    else:
        FALLO += 1
        print(f"  [FALLO] {nombre}")


# ---------- Vectores ----------

def test_vectores_disponibles():
    print("\n--- Vectores Disponibles ---")
    probar("7 vectores", len(VECTORES) == 7)
    probar("SYN presente", "syn" in VECTORES)
    probar("UDP presente", "udp" in VECTORES)
    probar("HTTP presente", "http" in VECTORES)
    probar("DNS amp presente", "dns_amp" in VECTORES)
    probar("NTP amp presente", "ntp_amp" in VECTORES)
    probar("Slowloris presente", "slowloris" in VECTORES)


def test_vector_syn():
    print("\n--- SYN Flood ---")
    v = SYNFlood()
    probar("nombre SYN Flood", v.nombre == "SYN Flood")
    probar("categoria protocolo", v.categoria == "protocolo")
    probar("capa L4", v.capa == "L4")

    victima = {"ancho_bw_mbps": 1000, "max_conn": 100000, "cpu_cores": 4, "pps_max": 500000}
    mit = {"tipo": "ninguna"}
    r = v.simular(100_000, 5.0, victima, mit)
    probar("simular retorna resultado", r is not None)
    probar("nombre en resultado", r.nombre == "SYN Flood")
    probar("paquetes > 0", r.paquetes_totales > 0)
    probar("efectividad > 0", r.efectividad_pct > 0)

    # Con SYN cookies
    mit_cookies = {"tipo": "syn_cookies"}
    r2 = v.simular(100_000, 5.0, victima, mit_cookies)
    probar("SYN cookies reduce efectividad", r2.efectividad_pct < r.efectividad_pct)


def test_vector_http():
    print("\n--- HTTP Flood ---")
    v = HTTPFlood()
    victima = {"ancho_bw_mbps": 500, "max_conn": 30000, "cpu_cores": 2, "pps_max": 100000}
    mit = {"tipo": "ninguna"}
    r = v.simular(200_000, 5.0, victima, mit)
    probar("HTTP efectividad > 0", r.efectividad_pct > 0)

    mit_waf = {"tipo": "waf"}
    r2 = v.simular(200_000, 5.0, victima, mit_waf)
    probar("WAF reduce efectividad", r2.efectividad_pct < r.efectividad_pct)


def test_vector_amplificacion():
    print("\n--- Vectores amplificacion ---")
    victima = {"ancho_bw_mbps": 1000, "max_conn": 100000, "cpu_cores": 4, "pps_max": 500000}
    mit = {"tipo": "ninguna"}

    dns = DNSAmplificacion()
    r = dns.simular(10_000, 5.0, victima, mit)
    probar("DNS amp > 30x", r.efectividad_pct > 30)

    ntp = NTPAmplificacion()
    r2 = ntp.simular(1_000, 5.0, victima, mit)
    probar("NTP amp > 50x", r2.efectividad_pct > 50)


# ---------- Victima ----------

def test_victima():
    print("\n--- Servidor Victima ---")
    v = ServidorVictima("test", ancho_bw_mbps=100, max_conn=1000, cpu_cores=2, pps_max=50000)
    probar("victima nombre", v.nombre == "test")
    probar("victima BW", v.ancho_bw_mbps == 100)
    probar("victima conn", v.max_conn == 1000)

    # Procesar trafico normal
    e = v.procesar_segundo(1000, 100_000, 1.0)
    probar("trafico normal no colapsa", not e.colapsado)
    probar("nivel normal", e.nivel_alerta == "normal")

    # Procesar ataque
    e2 = v.procesar_segundo(500_000, 100_000_000, 5.0)
    probar("ataque colapsa", e2.colapsado or e2.nivel_alerta in ("critical", "down"))
    probar("historial registra", len(v.historial) == 2)

    resumen = v.resumen()
    probar("resumen tiene cpu", "cpu" in resumen)
    probar("resumen tiene bw", "bw" in resumen)


def test_estado_victima():
    print("\n--- Estado Victima ---")
    e = EstadoVictima(
        timestamp_s=5.0, bw_utilizado_mbps=800, bw_total_mbps=1000,
        cpu_usage_pct=95, colapsado=True, nivel_alerta="down"
    )
    probar("estado colapsado", e.colapsado)
    probar("estado nivel down", e.nivel_alerta == "down")
    probar("estado cpu 95%", e.cpu_usage_pct == 95)


# ---------- Mitigacion ----------

def test_mitigacion():
    print("\n--- Mitigacion ---")
    todas = Mitigacion.todas()
    probar("8 mitigaciones", len(todas) == 8)
    probar("ninguna presente", "ninguna" in todas)
    probar("completa presente", "completa" in todas)

    m = Mitigacion.obtener("syn_cookies")
    probar("syn_cookies nombre", m.nombre == "SYN Cookies")
    probar("syn_cookies efectividad > 80%", m.efectividad_pct > 80)

    m2 = Mitigacion.obtener("inexistente")
    probar("default a ninguna", m2.tipo == "ninguna")

    comp = Mitigacion.comparar_efectividad()
    probar("comparativa 8 elementos", len(comp) == 8)


# ---------- Simulador ----------

def test_simulador_basico():
    print("\n--- Simulador Basico ---")
    victima = ServidorVictima("test-srv", ancho_bw_mbps=500)
    sim = SimuladorDDoS(victima)

    r = sim.ejecutar_ataque("syn", pps=50_000, duracion_s=3,
                            mitigacion_tipo="ninguna", verbose=False)
    probar("simulador ejecuta SYN", r.nombre == "SYN Flood")
    probar("simulador resultado paquetes", r.paquetes_totales > 0)
    probar("simulador resultados guardados", len(sim.resultados) == 1)
    probar("historial estados", len(sim.historial_estados) == 3)


def test_simulador_comparativa():
    print("\n--- Simulador Comparativa ---")
    victima = ServidorVictima("cmp-srv", ancho_bw_mbps=500)
    sim = SimuladorDDoS(victima)

    resultados = sim.comparar_vectores(pps=100_000, duracion_s=2, verbose=False)
    probar("7 vectores comparados", len(resultados) == 7)

    grafico = sim.grafico_comparativo(resultados)
    probar("grafico no vacio", len(grafico) > 0)
    probar("grafico tiene SYN", "SYN" in grafico)
    probar("grafico tiene NTP", "NTP" in grafico)


def test_simulador_mitigaciones():
    print("\n--- Simulador Mitigaciones ---")
    victima = ServidorVictima("mit-srv", ancho_bw_mbps=500)
    sim = SimuladorDDoS(victima)

    resultados = sim.comparar_mitigaciones(
        vector_nombre="http", pps=100_000, duracion_s=2
    )
    probar("8 mitigaciones probadas", len(resultados) == 8)

    grafico = sim.grafico_mitigaciones(resultados)
    probar("grafico mit no vacio", len(grafico) > 0)
    probar("grafico tiene WAF", "WAF" in grafico)

    # La mitigacion completa es la mejor
    r_ninguna = resultados["ninguna"]
    r_completa = resultados["completa"]
    probar("completa mejor que ninguna",
           r_completa.efectividad_pct < r_ninguna.efectividad_pct)


def test_simulador_informe():
    print("\n--- Simulador Informe ---")
    victima = ServidorVictima("rpt-srv")
    sim = SimuladorDDoS(victima)
    sim.ejecutar_ataque("udp", pps=50_000, duracion_s=2,
                        mitigacion_tipo="rate_limit", verbose=False)

    informe = sim.informe_completo()
    probar("informe no vacio", len(informe) > 0)
    probar("informe tiene servidor", "rpt-srv" in informe)
    probar("informe tiene STORMX", "STORMX" in informe)


def test_vector_error():
    print("\n--- Vector Invalido ---")
    victima = ServidorVictima("err-srv")
    sim = SimuladorDDoS(victima)
    try:
        sim.ejecutar_ataque("ataque_falso", verbose=False)
        probar("vector invalido lanza error", False)
    except ValueError as e:
        probar("vector invalido lanza error", True)


if __name__ == "__main__":
    print("=" * 55)
    print("  PRUEBAS - STORMX DDoS SIMULATOR")
    print("=" * 55)

    test_vectores_disponibles()
    test_vector_syn()
    test_vector_http()
    test_vector_amplificacion()
    test_victima()
    test_estado_victima()
    test_mitigacion()
    test_simulador_basico()
    test_simulador_comparativa()
    test_simulador_mitigaciones()
    test_simulador_informe()
    test_vector_error()

    print(f"\n{'=' * 55}")
    print(f"  Resultado: {PASO} pasaron, {FALLO} fallaron de {PASO + FALLO}")
    print(f"{'=' * 55}")

    if FALLO > 0:
        sys.exit(1)
