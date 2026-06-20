"""
Motor principal StormX - Simulador de ataques DDoS educativo.

Orquesta ataque, victima y mitigacion.
Genera visualizaciones ASCII del ataque en tiempo simulado.
"""

import math
import time
from typing import Dict, List, Optional, Tuple

from .vectores import VECTORES, VectorAtaque, ResultadoAtaque
from .victima import ServidorVictima, EstadoVictima
from .mitigacion import Mitigacion, MitigacionConfig


class SimuladorDDoS:
    """
    Simulador educativo de ataques DDoS.

    Demuestra el impacto de diferentes vectores contra un servidor
    y compara la efectividad de tecnicas de mitigacion.

    USO EXCLUSIVAMENTE EDUCATIVO.
    """

    def __init__(self, victima: ServidorVictima = None):
        self.victima = victima or ServidorVictima()
        self.resultados: List[ResultadoAtaque] = []
        self.historial_estados: List[EstadoVictima] = []

    def ejecutar_ataque(self, vector_nombre: str,
                        pps: int = 100_000,
                        duracion_s: float = 10.0,
                        mitigacion_tipo: str = "ninguna",
                        verbose: bool = True) -> ResultadoAtaque:
        """
        Ejecuta un ataque simulado.

        Args:
            vector_nombre: 'syn', 'udp', 'icmp', 'http', 'slowloris',
                          'dns_amp', 'ntp_amp'
            pps: Paquetes/requests por segundo.
            duracion_s: Duracion en segundos.
            mitigacion_tipo: 'ninguna', 'rate_limit', 'syn_cookies',
                            'blackhole', 'waf', 'captcha', 'anycast', 'completa'
            verbose: Imprimir progreso.

        Returns:
            ResultadoAtaque con metricas.
        """
        if vector_nombre not in VECTORES:
            raise ValueError(f"Vector desconocido: {vector_nombre}. "
                           f"Disponibles: {list(VECTORES.keys())}")

        vector = VECTORES[vector_nombre]
        mit_config = Mitigacion.obtener(mitigacion_tipo)
        victima_dict = self.victima.to_dict()
        mit_dict = {"tipo": mitigacion_tipo,
                    "efectividad": mit_config.efectividad_pct}

        # Resetear victima para este ataque
        self.victima = ServidorVictima(
            nombre=self.victima.nombre,
            ancho_bw_mbps=self.victima.ancho_bw_mbps,
            max_conn=self.victima.max_conn,
            cpu_cores=self.victima.cpu_cores,
            pps_max=self.victima.pps_max,
            tiene_waf=mitigacion_tipo in ("waf", "completa"),
        )
        self.historial_estados = []

        if verbose:
            print(f"\n  {'='*55}")
            print(f"  ATAQUE: {vector.nombre}")
            print(f"  Categoria: {vector.categoria} | Capa: {vector.capa}")
            print(f"  {vector.descripcion}")
            print(f"  PPS: {pps:,} | Duracion: {duracion_s}s")
            print(f"  Mitigacion: {mit_config.nombre}")
            print(f"  {'='*55}")

        # Simular segundo por segundo
        paso = 1.0
        for t in range(int(duracion_s)):
            # Acumular ataque (crece en rampa)
            factor_rampa = min(1.0, (t + 1) / 3.0)  # 3s de rampa
            pps_actual = int(pps * factor_rampa)

            # Aplicar mitigacion
            mitigacion_factor = 1.0 - (mit_config.efectividad_pct / 100.0)
            pps_efectivo = int(pps_actual * mitigacion_factor)

            # Procesar en la victima
            bytes_por_paq = victima_dict.get("bytes_por_paquete", 512)
            bytes_totales = pps_efectivo * bytes_por_paq

            estado = self.victima.procesar_segundo(
                pps_efectivo, bytes_totales, t + 1
            )
            self.historial_estados.append(estado)

            if verbose:
                barra_bw = _barra(estado.bw_utilizado_mbps / estado.bw_total_mbps, 20)
                barra_cpu = _barra(estado.cpu_usage_pct / 100, 20)
                icono = _icono_estado(estado.nivel_alerta)
                print(f"  t={t+1:3.0f}s {icono} BW:[{barra_bw}] {estado.bw_utilizado_mbps:6.0f}Mbps "
                      f"CPU:[{barra_cpu}] {estado.cpu_usage_pct:3.0f}%")

        # Calcular resultado final
        resultado = vector.simular(pps, duracion_s, victima_dict, mit_dict)
        self.resultados.append(resultado)

        if verbose:
            self._mostrar_resultado(resultado)

        return resultado

    def _mostrar_resultado(self, r: ResultadoAtaque):
        icono = "[CRITICO]" if r.victima_caida else "[MITIGADO]"
        paquetes = r.paquetes_totales
        if paquetes >= 1_000_000:
            paquetes_str = f"{paquetes/1_000_000:.1f}M"
        else:
            paquetes_str = f"{paquetes:,}"

        print(f"\n  --- RESULTADO FINAL ---")
        print(f"  {icono} Paquetes: {paquetes_str}")
        print(f"  BW saturado: {'SI' if r.ancho_banda_saturado else 'No'}")
        print(f"  CPU colapsada: {'SI' if r.cpu_colapsada else 'No'}")
        print(f"  Conexiones agotadas: {'SI' if r.conexiones_agotadas else 'No'}")
        print(f"  Servidor CAIDO: {'SI (!)' if r.victima_caida else 'No'}")
        print(f"  Efectividad real: {r.efectividad_pct:.1f}%")
        alertas = self.victima.alertas
        if alertas:
            for a in alertas[:3]:
                print(f"  {a}")

    def comparar_vectores(self, pps: int = 100_000,
                          duracion_s: float = 10.0,
                          mitigacion: str = "ninguna",
                          verbose: bool = False) -> List[ResultadoAtaque]:
        """Compara todos los vectores contra la misma configuracion."""
        resultados = []
        for nombre in VECTORES:
            if verbose:
                print(f"\n  Probando {nombre}...")
            r = self.ejecutar_ataque(
                nombre, pps, duracion_s, mitigacion, verbose=verbose
            )
            resultados.append(r)
        return resultados

    def comparar_mitigaciones(self, vector_nombre: str = "http",
                              pps: int = 100_000,
                              duracion_s: float = 10.0,
                              verbose: bool = False) -> Dict[str, ResultadoAtaque]:
        """Compara todas las mitigaciones contra un mismo vector."""
        resultados = {}
        for tipo in Mitigacion.CONFIGURACIONES:
            r = self.ejecutar_ataque(
                vector_nombre, pps, duracion_s, tipo, verbose=verbose
            )
            resultados[tipo] = r
        return resultados

    def grafico_comparativo(self, resultados: List[ResultadoAtaque]) -> str:
        """Grafico ASCII comparando efectividad de ataques."""
        lineas = [
            "",
            "  COMPARATIVA DE VECTORES DE ATAQUE",
            f"  {'Vector':<20} {'Efectividad':>12} {'BW Sat':>8} {'CPU Col':>8} {'Caida':>6}",
            f"  {'-'*55}",
        ]
        for r in sorted(resultados, key=lambda x: -x.efectividad_pct):
            bw = "SI" if r.ancho_banda_saturado else "No"
            cpu = "SI" if r.cpu_colapsada else "No"
            caida = "SI (!)" if r.victima_caida else "No"
            barra = _barra(r.efectividad_pct / 100, 12)
            lineas.append(
                f"  {r.nombre:<20} [{barra}] {r.efectividad_pct:>5.1f}% "
                f"{bw:>8} {cpu:>8} {caida:>6}"
            )
        return "\n".join(lineas)

    def grafico_mitigaciones(self, resultados: Dict[str, ResultadoAtaque]) -> str:
        """Grafico ASCII comparando tecnicas de mitigacion."""
        lineas = [
            "",
            "  COMPARATIVA DE MITIGACIONES",
            f"  {'Mitigacion':<18} {'Efectividad':>12} {'Reduccion':>10} {'Caida':>6}",
            f"  {'-'*48}",
        ]
        r_base = resultados.get("ninguna")
        efectividad_base = r_base.efectividad_pct if r_base else 100.0

        for tipo, r in sorted(resultados.items(), key=lambda x: -x[1].efectividad_pct):
            reduccion = efectividad_base - r.efectividad_pct
            caida = "SI" if r.victima_caida else "No"
            mit = Mitigacion.obtener(tipo)
            barra = _barra((100 - r.efectividad_pct) / 100, 12)
            lineas.append(
                f"  {mit.nombre:<18} [{barra}] {r.efectividad_pct:>5.1f}% "
                f"{reduccion:>8.1f}% {'(!)' if r.victima_caida else 'OK':>6}"
            )
        return "\n".join(lineas)

    def informe_completo(self) -> str:
        """Genera un informe completo de todos los resultados."""
        lineas = [
            "=" * 65,
            "  STORMX - INFORME DE SIMULACION DDoS",
            "=" * 65,
            f"  Servidor: {self.victima.nombre}",
            f"  BW: {self.victima.ancho_bw_mbps:.0f} Mbps | CPU: {self.victima.cpu_cores} cores",
            f"  Max conexiones: {self.victima.max_conn:,} | PPS max: {self.victima.pps_max:,}",
            f"  Ataques simulados: {len(self.resultados)}",
        ]

        # Tabla resumen
        if self.resultados:
            lineas.extend([
                "",
                f"  {'Ataque':<20} {'PPS':>8} {'Dur':>5} {'Efectividad':>11} {'Mitigacion':>14} {'Caida':>6}",
                f"  {'-'*65}",
            ])
            for r in self.resultados:
                pps_str = f"{r.paquetes_totales // int(r.duracion_s):,}"
                caida = "SI (!)" if r.victima_caida else "OK"
                lineas.append(
                    f"  {r.nombre:<20} {pps_str:>8} {r.duracion_s:>4.0f}s "
                    f"{r.efectividad_pct:>8.1f}% {r.mitigacion_aplicada:>14} {caida:>6}"
                )

            # Alertas de la victima
            alertas = self.victima.alertas
            if alertas:
                lineas.extend([
                    "",
                    "  --- LINEA DE TIEMPO ---",
                ])
                for a in alertas[:20]:
                    lineas.append(f"  {a}")

        lineas.extend([
            "",
            "=" * 65,
            "  FIN DEL INFORME",
            "=" * 65,
        ])
        return "\n".join(lineas)


def _barra(porcentaje: float, ancho: int) -> str:
    """Barra ASCII proporcional."""
    lleno = int(porcentaje * ancho)
    if porcentaje > 0.8:
        c = "#"
    elif porcentaje > 0.5:
        c = "="
    else:
        c = "-"
    return c * lleno + " " * (ancho - lleno)


def _icono_estado(nivel: str) -> str:
    return {"normal": "[*]", "warning": "[!]", "critical": "[!!]",
            "down": "[X]"}.get(nivel, "[?]")
