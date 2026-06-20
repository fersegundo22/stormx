"""
stormx - Simulador educativo de ataques DDoS.

Demuestra vectores de ataque volumetricos y de capa 7,
simula el impacto en la victima, y prueba tecnicas de mitigacion.
USO EXCLUSIVAMENTE EDUCATIVO - No envia trafico real.
"""
from .motor import SimuladorDDoS
from .vectores import (
    SYNFlood, UDPFlood, ICMPFlood, HTTPFlood,
    Slowloris, DNSAmplificacion, NTPAmplificacion
)
from .victima import ServidorVictima
from .mitigacion import Mitigacion
__version__ = "1.0.0"
__educativo__ = True
