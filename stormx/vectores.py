"""
Vectores de ataque DDoS simulados.

Cada vector modela matematicamente el comportamiento del ataque:
- Tasa de paquetes/requests por segundo
- Factor de amplificacion (para ataques de reflexion)
- Consumo de recursos en la victima
- Efectividad contra diferentes mitigaciones

NO GENERA TRAFICO REAL - solo simulacion estadistica.
"""

import math
import random
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


@dataclass
class ResultadoAtaque:
    """Metricas de un ataque simulado."""
    nombre: str = ""
    duracion_s: float = 0
    paquetes_totales: int = 0
    paquetes_bloqueados: int = 0
    conexiones_agotadas: bool = False
    ancho_banda_saturado: bool = False
    cpu_colapsada: bool = False
    victima_caida: bool = False
    efectividad_pct: float = 0.0
    mitigacion_aplicada: str = "ninguna"
    datos_extra: dict = field(default_factory=dict)


class VectorAtaque(ABC):
    """Clase base para vectores de ataque DDoS."""

    def __init__(self, nombre: str, categoria: str, capa: str):
        self.nombre = nombre
        self.categoria = categoria  # volumetrico, protocolo, aplicacion
        self.capa = capa            # L3, L4, L7
        self.descripcion = ""

    @abstractmethod
    def simular(self, pps: int, duracion_s: float,
                victima: dict, mitigacion: dict) -> ResultadoAtaque:
        """
        Simula el ataque contra la victima.

        Args:
            pps: Paquetes por segundo del ataque.
            duracion_s: Duracion en segundos.
            victima: Estado de la victima {ancho_bw_mbps, max_conn, cpu_cores}.
            mitigacion: Config de mitigacion {tipo, parametros}.
        """
        ...

    def _calcular_impacto(self, pps: int, duracion_s: float,
                          paquetes_efectivos: int,
                          victima: dict, mitigacion: dict) -> ResultadoAtaque:
        """Calcula el impacto en la victima basado en paquetes efectivos."""
        bw_victima = victima.get("ancho_bw_mbps", 1000)
        max_conn = victima.get("max_conn", 100000)
        cpu = victima.get("cpu_cores", 4)
        pps_victima = victima.get("pps_max", 1_000_000)

        # Calcular saturacion
        total_bytes = paquetes_efectivos * victima.get("bytes_por_paquete", 512)
        bw_utilizado_mbps = (total_bytes * 8) / (duracion_s * 1_000_000)
        bw_saturado = bw_utilizado_mbps > bw_victima * 0.85

        pps_efectivo = paquetes_efectivos / duracion_s
        cpu_usage = min(100, (pps_efectivo / pps_victima) * 100 * (4.0 / cpu))
        cpu_colapsada = cpu_usage > 90

        conn_agotadas = paquetes_efectivos > max_conn * 0.95

        victima_caida = bw_saturado and (cpu_colapsada or conn_agotadas)

        # Efectividad
        mit_tipo = mitigacion.get("tipo", "ninguna")
        factores_mit = {
            "ninguna": 1.0,
            "rate_limit": 0.6,
            "syn_cookies": 0.3,
            "blackhole": 0.15,
            "captcha": 0.1,
            "waf": 0.2,
            "anycast": 0.4,
            "completa": 0.05,
        }
        factor = factores_mit.get(mit_tipo, 1.0)
        efectividad = min(100, bw_utilizado_mbps / bw_victima * 100 * factor)

        return ResultadoAtaque(
            nombre=self.nombre,
            duracion_s=duracion_s,
            paquetes_totales=int(pps * duracion_s),
            paquetes_bloqueados=int(pps * duracion_s * (1 - factor)),
            conexiones_agotadas=conn_agotadas,
            ancho_banda_saturado=bw_saturado,
            cpu_colapsada=cpu_colapsada,
            victima_caida=victima_caida,
            efectividad_pct=efectividad,
            mitigacion_aplicada=mit_tipo,
            datos_extra={
                "bw_utilizado_mbps": bw_utilizado_mbps,
                "cpu_usage_pct": cpu_usage,
                "pps_efectivo": int(pps_efectivo),
            }
        )


class SYNFlood(VectorAtaque):
    """SYN Flood - Inunda con paquetes TCP SYN."""
    def __init__(self):
        super().__init__("SYN Flood", "protocolo", "L4")
        self.descripcion = "Inunda con paquetes TCP SYN agotando la tabla de conexiones"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        factor = 1.0
        if mit_tipo == "syn_cookies":
            factor = 0.08
        elif mit_tipo == "rate_limit":
            factor = 0.4
        elif mit_tipo == "blackhole":
            factor = 0.1

        efectivos = int(pps * duracion_s * factor)
        victima["bytes_por_paquete"] = 64
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


class UDPFlood(VectorAtaque):
    """UDP Flood - Inunda con datagramas UDP."""
    def __init__(self):
        super().__init__("UDP Flood", "volumetrico", "L4")
        self.descripcion = "Satura el ancho de banda con datagramas UDP masivos"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        factor = 1.0
        if mit_tipo == "rate_limit":
            factor = 0.5
        elif mit_tipo == "blackhole":
            factor = 0.05
        elif mit_tipo == "anycast":
            factor = 0.3

        efectivos = int(pps * duracion_s * factor)
        victima["bytes_por_paquete"] = 1024  # UDP suele ser mas grande
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


class ICMPFlood(VectorAtaque):
    """ICMP Flood - Inunda con pings."""
    def __init__(self):
        super().__init__("ICMP Flood", "volumetrico", "L3")
        self.descripcion = "Satura con paquetes ICMP Echo Request (ping flood)"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        factor = 1.0
        if mit_tipo == "rate_limit":
            factor = 0.3
        elif mit_tipo == "blackhole":
            factor = 0.01

        efectivos = int(pps * duracion_s * factor)
        victima["bytes_por_paquete"] = 84
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


class HTTPFlood(VectorAtaque):
    """HTTP Flood - Capa 7."""
    def __init__(self):
        super().__init__("HTTP Flood", "aplicacion", "L7")
        self.descripcion = "Inunda con peticiones HTTP GET/POST legítimas"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        factor = 1.0
        if mit_tipo == "rate_limit":
            factor = 0.5
        elif mit_tipo == "waf":
            factor = 0.15
        elif mit_tipo == "captcha":
            factor = 0.05
        elif mit_tipo == "completa":
            factor = 0.02

        efectivos = int(pps * duracion_s * factor)
        victima["bytes_por_paquete"] = 512
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


class Slowloris(VectorAtaque):
    """Slowloris - Mantiene conexiones abiertas."""
    def __init__(self):
        super().__init__("Slowloris", "aplicacion", "L7")
        self.descripcion = "Abre conexiones HTTP y las mantiene enviando headers incompletos"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        factor = 1.0
        # Slowloris es devastador sin mitigacion adecuada
        if mit_tipo == "rate_limit":
            factor = 0.4
        elif mit_tipo == "waf":
            factor = 0.1
        elif mit_tipo == "completa":
            factor = 0.02

        efectivos = int(pps * duracion_s * factor)
        # Slowloris: pocos bytes pero consume conexiones
        victima["bytes_por_paquete"] = 10
        # Agota conexiones mas facilmente
        victima["max_conn"] = victima.get("max_conn", 100000) // 2
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


class DNSAmplificacion(VectorAtaque):
    """DNS Amplification - Reflexion con factor amplificador."""
    def __init__(self):
        super().__init__("DNS Amplification", "volumetrico", "L4")
        self.descripcion = "Refleja consultas DNS con factor de amplificacion 54x"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        amplificacion = random.uniform(30, 54)  # Factor real de DNS amp
        factor = amplificacion

        if mit_tipo == "rate_limit":
            factor *= 0.3
        elif mit_tipo == "blackhole":
            factor *= 0.05
        elif mit_tipo == "anycast":
            factor *= 0.2

        efectivos = int(pps * duracion_s * factor)
        victima["bytes_por_paquete"] = 1500  # Respuesta DNS grande
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


class NTPAmplificacion(VectorAtaque):
    """NTP Amplification - monlist amplification."""
    def __init__(self):
        super().__init__("NTP Amplification", "volumetrico", "L4")
        self.descripcion = "Refleja consultas NTP monlist con factor 556x"

    def simular(self, pps, duracion_s, victima, mitigacion):
        mit_tipo = mitigacion.get("tipo", "ninguna")
        amplificacion = random.uniform(200, 556)
        factor = amplificacion

        if mit_tipo == "rate_limit":
            factor *= 0.2
        elif mit_tipo == "blackhole":
            factor *= 0.02
        elif mit_tipo == "anycast":
            factor *= 0.15

        efectivos = int(pps * duracion_s * factor)
        victima["bytes_por_paquete"] = 480  # UDP NTP
        return self._calcular_impacto(pps, duracion_s, efectivos, victima, mitigacion)


# Lista de vectores disponibles
VECTORES = {
    "syn": SYNFlood(),
    "udp": UDPFlood(),
    "icmp": ICMPFlood(),
    "http": HTTPFlood(),
    "slowloris": Slowloris(),
    "dns_amp": DNSAmplificacion(),
    "ntp_amp": NTPAmplificacion(),
}
