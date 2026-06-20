"""
Tecnicas de mitigacion DDoS.

Simula el efecto de diferentes estrategias defensivas:
  - Rate Limiting
  - SYN Cookies
  - Blackhole / RTBH
  - Anycast
  - WAF (Web Application Firewall)
  - CAPTCHA / JS Challenge
  - Mitigacion completa (todas combinadas)
"""

from dataclasses import dataclass
from typing import Dict, List


@dataclass
class MitigacionConfig:
    """Configuracion de una tecnica de mitigacion."""
    tipo: str
    nombre: str
    descripcion: str = ""
    efectividad_pct: float = 0.0  # % de reduccion del ataque
    costo: str = "bajo"  # bajo, medio, alto
    latencia_extra_ms: int = 0
    falsos_positivos: bool = False

    def to_dict(self) -> dict:
        return {
            "tipo": self.tipo,
            "efectividad": f"{self.efectividad_pct:.0f}%",
            "costo": self.costo,
            "latencia": f"+{self.latencia_extra_ms}ms",
        }


class Mitigacion:
    """Fabrica de configuraciones de mitigacion."""

    CONFIGURACIONES = {
        "ninguna": MitigacionConfig(
            "ninguna", "Sin mitigacion",
            "El servidor recibe todo el trafico sin filtrar",
            efectividad_pct=0, costo="sin costo"
        ),
        "rate_limit": MitigacionConfig(
            "rate_limit", "Rate Limiting",
            "Limita paquetes/segundo por IP origen. Efectivo contra floods simples.",
            efectividad_pct=55, costo="bajo", latencia_extra_ms=0,
        ),
        "syn_cookies": MitigacionConfig(
            "syn_cookies", "SYN Cookies",
            "No asigna recursos hasta completar el 3-way handshake TCP.",
            efectividad_pct=85, costo="bajo", latencia_extra_ms=1,
        ),
        "blackhole": MitigacionConfig(
            "blackhole", "Blackhole / RTBH",
            "Descarta trafico hacia la victima en el borde de la red.",
            efectividad_pct=90, costo="medio", latencia_extra_ms=0,
            falsos_positivos=True,
        ),
        "waf": MitigacionConfig(
            "waf", "WAF / Web Application Firewall",
            "Filtra peticiones HTTP maliciosas a nivel aplicacion.",
            efectividad_pct=80, costo="medio", latencia_extra_ms=5,
        ),
        "captcha": MitigacionConfig(
            "captcha", "CAPTCHA / JS Challenge",
            "Desafia al cliente con un reto computacional (Cloudflare style).",
            efectividad_pct=92, costo="bajo", latencia_extra_ms=200,
        ),
        "anycast": MitigacionConfig(
            "anycast", "Anycast Distribution",
            "Distribuye el trafico entre multiples puntos de presencia.",
            efectividad_pct=70, costo="alto", latencia_extra_ms=0,
        ),
        "completa": MitigacionConfig(
            "completa", "Defensa en Profundidad",
            "Combina WAF + Rate Limiting + SYN Cookies + Anycast.",
            efectividad_pct=97, costo="alto", latencia_extra_ms=30,
        ),
    }

    @classmethod
    def obtener(cls, tipo: str) -> MitigacionConfig:
        return cls.CONFIGURACIONES.get(tipo, cls.CONFIGURACIONES["ninguna"])

    @classmethod
    def todas(cls) -> Dict[str, MitigacionConfig]:
        return cls.CONFIGURACIONES.copy()

    @classmethod
    def comparar_efectividad(cls) -> List[dict]:
        """Retorna comparativa de todas las mitigaciones."""
        return [
            {
                "tecnica": c.nombre,
                "efectividad": f"{c.efectividad_pct:.0f}%",
                "costo": c.costo,
                "falsos_positivos": "Si" if c.falsos_positivos else "No",
            }
            for c in cls.CONFIGURACIONES.values()
        ]
