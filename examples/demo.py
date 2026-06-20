"""
Demo de StormX - Simulador de Ataques DDoS Educativo.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from stormx import SimuladorDDoS, ServidorVictima, Mitigacion


def comparar_vectores():
    print("""
+=================================================================+
|     STORMX - Simulador Educativo de Ataques DDoS                |
|     Comparativa: 7 vectores contra servidor sin proteccion      |
+=================================================================+
""")

    victima = ServidorVictima(
        nombre="nginx-prod-01",
        ancho_bw_mbps=1000,  # 1 Gbps
        max_conn=50_000,
        cpu_cores=4,
        pps_max=300_000,
    )

    sim = SimuladorDDoS(victima)

    # Comparar todos los vectores sin mitigacion
    print("  Ejecutando 7 vectores de ataque...")
    resultados = sim.comparar_vectores(
        pps=200_000, duracion_s=10, mitigacion="ninguna", verbose=False
    )

    print(sim.grafico_comparativo(resultados))
    print()

    # Detalle de los peores
    print("  --- TOP 3: VECTORES MAS EFECTIVOS ---")
    for r in sorted(resultados, key=lambda x: -x.efectividad_pct)[:3]:
        icono = "[CAIDA]" if r.victima_caida else "[RESISTE]"
        print(f"  {icono} {r.nombre}: {r.efectividad_pct:.1f}% efectividad")
        print(f"     Paquetes: {r.paquetes_totales:,} | Bloqueados: {r.paquetes_bloqueados:,}")
        print(f"     BW: {'SATURADO' if r.ancho_banda_saturado else 'OK'} | "
              f"CPU: {'COLAPSADA' if r.cpu_colapsada else 'OK'}")


def comparar_mitigaciones():
    print("""
+=================================================================+
|     COMPARATIVA DE MITIGACIONES                                 |
|     Ataque HTTP Flood vs 8 tecnicas de defensa                  |
+=================================================================+
""")

    victima = ServidorVictima(
        nombre="web-app-01",
        ancho_bw_mbps=500,
        max_conn=30_000,
        cpu_cores=2,
        pps_max=100_000,
    )

    sim = SimuladorDDoS(victima)

    print("  Probando HTTP Flood (300K req/s) contra cada mitigacion...")
    resultados = sim.comparar_mitigaciones(
        vector_nombre="http", pps=300_000, duracion_s=10
    )

    print(sim.grafico_mitigaciones(resultados))
    print()

    # Recomendacion
    mejor = min(resultados.items(), key=lambda x: x[1].efectividad_pct)
    print(f"  --- RECOMENDACION ---")
    print(f"  Mejor defensa: {Mitigacion.obtener(mejor[0]).nombre}")
    print(f"  Reduccion del ataque: {100 - mejor[1].efectividad_pct:.1f}%")
    print(f"  Costo: {Mitigacion.obtener(mejor[0]).costo}")


def ataque_detallado():
    print("""
+=================================================================+
|     ATAQUE DETALLADO: SYN Flood con SYN Cookies                 |
+=================================================================+
""")

    victima = ServidorVictima(
        nombre="api-server-01",
        ancho_bw_mbps=1000,
        max_conn=100_000,
        cpu_cores=8,
        pps_max=500_000,
    )

    sim = SimuladorDDoS(victima)

    # Sin mitigacion
    print("  [FASE 1] Sin proteccion...")
    sim.ejecutar_ataque("syn", pps=250_000, duracion_s=10,
                        mitigacion_tipo="ninguna")

    # Con SYN cookies
    print("\n  [FASE 2] Con SYN Cookies activados...")
    sim.ejecutar_ataque("syn", pps=250_000, duracion_s=10,
                        mitigacion_tipo="syn_cookies")

    print(sim.informe_completo())


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="StormX - Simulador educativo de ataques DDoS"
    )
    parser.add_argument("--vectores", action="store_true",
                        help="Comparar todos los vectores de ataque")
    parser.add_argument("--mitigaciones", action="store_true",
                        help="Comparar tecnicas de mitigacion")
    parser.add_argument("--detallado", action="store_true",
                        help="Simulacion detallada SYN Flood")
    args = parser.parse_args()

    if args.mitigaciones:
        comparar_mitigaciones()
    elif args.detallado:
        ataque_detallado()
    else:
        comparar_vectores()


if __name__ == "__main__":
    main()
