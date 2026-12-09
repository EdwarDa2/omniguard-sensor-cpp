# omniguard-sensor-cpp

Sensor de red nativo del proyecto **OmniGuard SOC** (plataforma de ciberseguridad Blue Team). Captura tráfico IPv4 con **Npcap / libpcap**, identifica el protocolo y el tipo de tráfico, asigna un nivel de riesgo, audita los puertos TCP IPv4 locales en escucha (`open_ports` y `open_ports_list`) y envía los eventos y métricas directamente por HTTP/HTTPS hacia el backend desplegado en **DigitalOcean** (`http://165.227.121.157/api/v1/internal/telemetry`).

---

## Cómo funciona (Arquitectura Cloud + Ejecutable Windows)

```
Interfaz del equipo ─Npcap─▶ parse_ethernet_ipv4 ─▶ classify ─▶ HttpPublisher (WinHTTP) ─▶ DigitalOcean (165.227.121.157)
                                                          └─▶ cada 5s + puertos TCP IPv4 ─▶ /api/v1/internal/telemetry/metrics
```

En Windows, el ejecutable `omniguard-sensor.exe` es iniciado automáticamente en segundo plano por el lanzador de escritorio `OmniGuard-SOC.exe` (distribuido en `OmniGuard-SOC-Setup.exe`), transmitiendo la telemetría de cada equipo identificado por su `sensor_id` (`%COMPUTERNAME%`) hacia el servidor en DigitalOcean.

| Componente | Archivo | Responsabilidad |
|---|---|---|
| `PacketInfo` + parser | `include/capture.h`, `src/capture.cpp` | Interpreta la trama (Ethernet/VLAN → IPv4 → TCP/UDP/ICMP) con comprobación de límites |
| `NetworkCapture` | `src/capture.cpp` | Captura y aplica filtros BPF sobre la interfaz activa |
| `classify()` | `src/classifier.cpp` | Protocolo de aplicación, categoría y riesgo |
| `HttpPublisher` | `include/http_publisher.h`, `src/http_publisher.cpp` | Envía lotes de eventos y métricas (incluyendo `open_ports_list`) vía WinHTTP al backend en DigitalOcean |
| Métricas | `src/traffic_metrics.cpp` | Calcula paquetes/s, Mbps y tasas entrantes/salientes en ventanas de 5 segundos |
| `main` | `src/main.cpp` | Audita puertos TCP IPv4 (`GetExtendedTcpTable`), captura paquetes y publica hacia la nube |

---

## Identificación del tráfico

### Protocolo (ya no existe `OTHER`)

El sensor lee el número de protocolo IP y lo nombra: `TCP`, `UDP`, `ICMP`, `IGMP`, `GRE`, `ESP`, `AH`, `OSPF`, `VRRP`, `SCTP`, `IPIP`, `IPV6`; cualquier otro se publica como `IP-<n>` (por ejemplo `IP-200`).

### Protocolo de aplicación y categoría

Se deducen por el puerto (el destino primero, y si no, el origen para identificar respuestas) y se distinguen TCP de UDP (443/TCP es HTTPS; 443/UDP es QUIC). Ejemplos:

| Tráfico | `app_protocol` | `category` |
|---|---|---|
| TCP 443 | HTTPS | web |
| UDP 53 | DNS | resolucion_dns |
| UDP 123 | NTP | sincronizacion_hora |
| UDP 1900 / 5353 | SSDP/UPnP / mDNS | descubrimiento |
| TCP 22 | SSH | acceso_remoto |
| TCP 445 | SMB | compartir_archivos |
| TCP 3306 | MySQL | base_de_datos |
| ICMP tipo 8 | Echo Request (ping) | diagnostico_red |
| IP 47 | Túnel GRE | tunel |

El catálogo completo está en `src/classifier.cpp` (más de 60 servicios).

### Nivel de riesgo (`LOW` / `MEDIUM` / `HIGH`)

| Nivel | Significado | Ejemplos |
|---|---|---|
| `LOW` | Tráfico esperado | HTTPS, DNS, NTP, mDNS, ping normal |
| `MEDIUM` | A vigilar: servicios sin cifrar, administración remota o servicios expuestos | SSH, RDP, SMB, FTP, bases de datos, LLMNR, túneles GRE, FIN sin ACK |
| `HIGH` | Indicador de amenaza | Telnet, puertos de backdoors (4444, 31337, 12345), API de Docker sin TLS, flags TCP inválidos (NULL, XMAS, SYN+FIN, SYN+RST) |

Cada paquete incluye además `risk_reason` con el motivo en lenguaje claro.

> **Alcance:** la clasificación es **por paquete**, basada en puertos, protocolo IP y flags TCP; no inspecciona el contenido. Un paquete a SSH no es un ataque en sí mismo: es un indicador a vigilar. Las decisiones que requieren memoria (escaneo de puertos, fuerza bruta, ráfagas) se toman en el servicio de análisis, que consume estos eventos.

---

## Formato del evento publicado

```json
{
  "src_ip": "10.0.0.5",
  "dst_ip": "10.0.0.9",
  "src_port": 50000,
  "dst_port": 22,
  "protocol": "TCP",
  "length": 74,
  "timestamp": 1793759054,
  "app_protocol": "SSH",
  "category": "acceso_remoto",
  "risk": "MEDIUM",
  "risk_reason": "Administración remota: objetivo habitual de fuerza bruta",
  "tcp_flags": "SYN",
  "product_version": "9.2",
  "cpe_name": "cpe:2.3:a:openbsd:openssh:9.2:*:*:*:*:*:*:*"
}
```

Los campos base siguen siendo el contrato mínimo. `tcp_flags` aparece solo en TCP,
`icmp_type` solo en ICMP y `product_version`/`cpe_name` solo cuando existe evidencia.

### Descubrimiento pasivo de versiones

Cuando una respuesta TCP contiene un banner SSH verificable, el sensor puede extraer
`OpenSSH_<versión>` y publicar su CPE para NVD.

Ejemplo:

```text
SSH-2.0-OpenSSH_9.2p1
```

Resultado publicado:

- `product_version`: `9.2`
- `cpe_name`: `cpe:2.3:a:openbsd:openssh:9.2:*:*:*:*:*:*:*`

No se inventan versiones ni CPE para servicios desconocidos.

---

## Requisitos y Compilación (Windows / Ejecutable Nativo)

- Windows 10 / Windows 11 (64-bit) con **Npcap** instalado.
- Compilador `g++` (C++17, incluido en `tools/w64devkit`) y SDK de Npcap (`sdk/npcap`).

```powershell
# Compilar omniguard-sensor.exe con Makefile.win
mingw32-make.exe -f Makefile.win
```

### Ejecución hacia DigitalOcean

Al ejecutarse desde `OmniGuard-SOC.exe` o por consola, el sensor apunta por defecto al backend en producción (`http://165.227.121.157/api/v1/internal/telemetry`) autenticado con el token M2M (`X-Internal-Token`):

```powershell
.\omniguard-sensor.exe --url http://165.227.121.157/api/v1/internal/telemetry --token <INTERNAL_TOKEN> --sensor-id <NOMBRE_EQUIPO>
```

---

## Variables de entorno (opcionales)

| Variable | Por defecto | Descripción |
|---|---|---|
| `INGEST_URL` | `http://165.227.121.157/api/v1/internal/telemetry` | URL del endpoint de ingesta en DigitalOcean |
| `INTERNAL_API_TOKEN` | *(configurado en build)* | Token M2M para el encabezado `X-Internal-Token` |
| `INTERFACE` | automática | Interfaz de red a capturar |
| `BPF_FILTER` | `ip` | Filtro BPF aplicado sobre la captura |

---

## Solución de problemas

| Síntoma | Causa | Solución |
|---|---|---|
| `configure_file: Operation not permitted` | Proyecto en `/mnt/c` u OneDrive | Mover el proyecto a `~/` |
| `Could not find PCAP_LIB` | Búsqueda de libpcap | Instalar `libpcap-dev` y `pkg-config`; el CMake usa `pkg_check_modules` |
| `sudo: not found` / `apt: command not found` | Terminal incorrecta (Git Bash o WSL de Docker) | Usar la terminal de Ubuntu |
| `command not found: ./build/omniguard-sensor` | No se compiló en esa carpeta | Compilar en `~/` y ejecutar desde allí |
| `No se pudo conectar a Redis` | Contenedor detenido | `docker start redis-temp` |
| `No se pudo abrir '<iface>'` | Faltan privilegios o la interfaz no existe | Usar `sudo` y comprobar con `ip -br link` |
| No se ve el tráfico del `curl` | Ejecutado en Windows/Git Bash | Ejecutarlo en la terminal de Ubuntu |

---

## Limitaciones conocidas

- **En WSL2 solo se captura la interfaz virtual de Linux**, no la tarjeta Wi-Fi/Ethernet de Windows. Para vigilar una red real, el sensor debe correr en un host Linux nativo, idealmente como gateway o punto de acceso.
- El filtro BPF limita el sensor a paquetes cuyo origen o destino sea una IPv4 asignada a la interfaz; no captura tráfico de tránsito de otros equipos.
- Solo **IPv4** y enlaces **Ethernet** (otros tipos de enlace se rechazan con un mensaje claro).
- El servicio se deduce por el **puerto**: un servicio en un puerto no estándar aparecerá como `Desconocido`, y un puerto conocido no garantiza el protocolo real.
- Captura solo cabeceras (`snaplen` de 128 bytes), por lo que no se guarda el contenido de los usuarios.
- Capturar tráfico de terceros requiere **autorización expresa**: usa el sensor solo en redes propias o con permiso.

---

## Hoja de ruta

- [x] Captura de paquetes IPv4 con libpcap y publicación JSON en Redis
- [x] Captura restringida al host y telemetría real en Redis con TTL
- [x] Identificación de protocolo (sin `OTHER`), categoría y nivel de riesgo
- [x] Detección de flags TCP inválidos (NULL, XMAS, SYN+FIN, SYN+RST)
- [x] Interfaz, Redis y filtro BPF configurables
- [x] Pruebas unitarias del parser y del clasificador
- [x] Dockerfile para `network_mode: host` y permisos de red
- [x] Integración con el `docker-compose.yml` de `omniguard-infra`
- [x] Descubrimiento básico de CPE mediante banner OpenSSH

---

## Autor

_Tu nombre_ — Proyecto OmniGuard SOC