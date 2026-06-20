"""
Simulador de Servidor Victima.

Modela un servidor bajo ataque: ancho de banda, tabla de conexiones,
uso de CPU, cola de peticiones, y umbrales de colapso.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class EstadoVictima:
    """Estado del servidor en un punto en el tiempo."""
    timestamp_s: float = 0.0
    bw_utilizado_mbps: float = 0.0
    bw_total_mbps: float = 1000.0
    pps_recibidos: int = 0
    pps_procesados: int = 0
    cpu_usage_pct: float = 0.0
    conexiones_activas: int = 0
    conexiones_max: int = 100_000
    paquetes_descartados: int = 0
    colapsado: bool = False
    nivel_alerta: str = "normal"  # normal, warning, critical, down


class ServidorVictima:
    """
    Simula un servidor que recibe un ataque DDoS.

    Parametros configurables:
        ancho_bw_mbps: Ancho de banda total (Mbps).
        max_conn: Maximo de conexiones concurrentes.
        cpu_cores: Nucleos de CPU.
        pps_max: Maximo de paquetes por segundo que puede procesar.
        tiene_waf: Si tiene WAF/IPS.
    """

    def __init__(self, nombre: str = "web-server-01",
                 ancho_bw_mbps: float = 1000.0,  # 1 Gbps
                 max_conn: int = 100_000,
                 cpu_cores: int = 4,
                 pps_max: int = 500_000,
                 tiene_waf: bool = False):
        self.nombre = nombre
        self.ancho_bw_mbps = ancho_bw_mbps
        self.max_conn = max_conn
        self.cpu_cores = cpu_cores
        self.pps_max = pps_max
        self.tiene_waf = tiene_waf

        # Estado actual
        self.estado = EstadoVictima(
            bw_total_mbps=ancho_bw_mbps,
            conexiones_max=max_conn,
        )
        self.historial: List[EstadoVictima] = []
        self.alertas: List[str] = []
        self.tiempo_colapso: Optional[float] = None

    def procesar_segundo(self, pps_entrada: int, bytes_entrada: int,
                        timestamp: float) -> EstadoVictima:
        """Procesa un segundo de trafico entrante."""
        # BW
        bw_entrada_mbps = (bytes_entrada * 8) / 1_000_000
        bw_pct = bw_entrada_mbps / self.ancho_bw_mbps * 100

        # PPS
        pps_procesados = min(pps_entrada, self.pps_max)
        pps_descartados = max(0, pps_entrada - self.pps_max)

        # CPU
        cpu_pct = min(100, (pps_entrada / self.pps_max) * 100 * (4.0 / self.cpu_cores))

        # Conexiones
        conn_activas = min(self.max_conn, int(pps_entrada * 0.3))

        # Determinar estado
        colapsado = False
        nivel = "normal"
        if cpu_pct > 95 and bw_pct > 90:
            colapsado = True
            nivel = "down"
            if self.tiempo_colapso is None:
                self.tiempo_colapso = timestamp
                self.alertas.append(f"[{timestamp:.1f}s] SERVIDOR COLAPSADO - CPU:{cpu_pct:.0f}% BW:{bw_pct:.0f}%")
        elif cpu_pct > 75 or bw_pct > 80:
            nivel = "critical"
            if self.estado.nivel_alerta != "critical":
                self.alertas.append(f"[{timestamp:.1f}s] ALERTA CRITICA - CPU:{cpu_pct:.0f}% BW:{bw_pct:.0f}%")
        elif cpu_pct > 50 or bw_pct > 60:
            nivel = "warning"

        estado = EstadoVictima(
            timestamp_s=timestamp,
            bw_utilizado_mbps=bw_entrada_mbps,
            bw_total_mbps=self.ancho_bw_mbps,
            pps_recibidos=pps_entrada,
            pps_procesados=pps_procesados,
            cpu_usage_pct=cpu_pct,
            conexiones_activas=conn_activas,
            conexiones_max=self.max_conn,
            paquetes_descartados=pps_descartados,
            colapsado=colapsado,
            nivel_alerta=nivel,
        )
        self.estado = estado
        self.historial.append(estado)
        return estado

    def resumen(self) -> dict:
        """Resumen del estado actual."""
        return {
            "nombre": self.nombre,
            "cpu": f"{self.estado.cpu_usage_pct:.0f}%",
            "bw": f"{self.estado.bw_utilizado_mbps:.0f}/{self.ancho_bw_mbps:.0f} Mbps",
            "pps": f"{self.estado.pps_recibidos}/{self.pps_max}",
            "conn": f"{self.estado.conexiones_activas}/{self.max_conn}",
            "estado": self.estado.nivel_alerta.upper(),
            "colapsado": self.estado.colapsado,
        }

    def to_dict(self) -> dict:
        return {
            "ancho_bw_mbps": self.ancho_bw_mbps,
            "max_conn": self.max_conn,
            "cpu_cores": self.cpu_cores,
            "pps_max": self.pps_max,
        }
