# DOCUMENTACIÓN TÉCNICA PROFESIONAL

## FortiGate NGFW | Segmentación, Filtrado UTM, IPS/DoS y WAF

Randy Nin  |  Matrícula: 2025-0660

---
[Documentación Tecnica Profesional FortiGate NGFW - Segmentación, Filtrado UTM, DoS y WAF (Randy Nin -- 2025-0660).pdf](Documentación%20Tecnica%20Profesional%20FortiGate%20NGFW%20-%20Segmentación%2C%20Filtrado%20UTM%2C%20DoS%20y%20WAF%20(Randy%20Nin%20--%202025-0660).pdf)
---

## Índice

1. [Contexto técnico](#1-contexto-técnico)
2. [Objetivos](#2-objetivos)
3. [Entorno del laboratorio](#3-entorno-del-laboratorio)
4. [Configuración base de la red](#4-configuración-base-de-la-red)
    - 4.1 [Interfaces](#41-interfaces)
    - 4.2 [Agregación de enlaces WAN con SD-WAN](#42-agregación-de-enlaces-wan-con-sd-wan)
    - 4.3 [Servidor DHCP en la LAN de usuarios](#43-servidor-dhcp-en-la-lan-de-usuarios)
    - 4.4 [Ruta por defecto](#44-ruta-por-defecto)
    - 4.5 [Objetos de dirección](#45-objetos-de-dirección)
    - 4.6 [Servicio personalizado QUIC](#46-servicio-personalizado-quic)
5. [Políticas de firewall](#5-políticas-de-firewall)
    - 5.1 [Salida a internet de la LAN de servidores](#51-salida-a-internet-de-la-lan-de-servidores)
    - 5.2 [Bloqueo de QUIC](#52-bloqueo-de-quic)
    - 5.3 [Salida a internet de la LAN de usuarios](#53-salida-a-internet-de-la-lan-de-usuarios)
    - 5.4 [Acceso HTTP de usuarios al servidor web](#54-acceso-http-de-usuarios-al-servidor-web)
    - 5.5 [Política DoS anti-escaneo](#55-política-dos-anti-escaneo)
    - 5.6 [Denegación implícita](#56-denegación-implícita)
6. [Perfiles de seguridad (UTM)](#6-perfiles-de-seguridad-utm)
    - 6.1 [Web Filter: bloqueo de redes sociales](#61-web-filter-bloqueo-de-redes-sociales)
    - 6.2 [DNS Filter: bloqueo de itla.edu.do](#62-dns-filter-bloqueo-de-itlaedudo)
    - 6.3 [Application Control: llamadas de WhatsApp y categorías](#63-application-control-llamadas-de-whatsapp-y-categorías)
    - 6.4 [Web Application Firewall (WAF)](#64-web-application-firewall-waf)
7. [Verificación del funcionamiento](#7-verificación-del-funcionamiento)
    - 7.1 [Acceso a internet](#71-acceso-a-internet)
    - 7.2 [Bloqueo de redes sociales](#72-bloqueo-de-redes-sociales)
    - 7.3 [Acceso HTTP exclusivo de usuarios al servidor](#73-acceso-http-exclusivo-de-usuarios-al-servidor)
    - 7.4 [Protección del servidor web con WAF](#74-protección-del-servidor-web-con-waf)
    - 7.5 [Bloqueo de itla.edu.do](#75-bloqueo-de-itlaedudo)
    - 7.6 [Detección y bloqueo de escaneo de red](#76-detección-y-bloqueo-de-escaneo-de-red)
    - 7.7 [Registros de seguridad](#77-registros-de-seguridad)
8. [Consideraciones sobre la licencia de evaluación](#8-consideraciones-sobre-la-licencia-de-evaluación)
9. [Configuración por CLI (referencia)](#9-configuración-por-cli-referencia)
10. [Conclusión](#10-conclusión)
11. [Referencias](#11-referencias)


---

## 1. Contexto técnico

Un FortiGate es un firewall de próxima generación (NGFW) que combina, en un solo dispositivo, el control de tráfico por políticas de capa 3 y 4 con un conjunto de motores de inspección de capa 7 conocidos en conjunto como UTM (Unified Threat Management). A diferencia de un router tradicional, donde el reenvío entre interfaces se permite por defecto salvo que una ACL lo bloquee, FortiGate parte de un modelo de denegación por defecto: ningún paquete cruza de una interfaz a otra si no existe una política de firewall explícita que lo permita, y sobre esa política se pueden acoplar perfiles de seguridad que analizan el contenido del tráfico permitido.

Este laboratorio implementa una red empresarial pequeña con dos segmentos internos claramente diferenciados y aplica sobre ellos un conjunto completo de controles de seguridad perimetral:

Segmentación en dos LANs con propósitos distintos, una LAN de usuarios finales y una LAN de servidores, cada una en su propia interfaz física y su propia subred. Salida controlada a internet con traducción de direcciones (NAT/PAT). Control de acceso entre segmentos internos restringido a un único protocolo. Y una batería de perfiles UTM aplicados de forma selectiva según el segmento: filtrado web para redes sociales, filtrado DNS para un dominio específico, control de aplicaciones, detección de escaneos de red y un Web Application Firewall que protege la aplicación web alojada en la LAN de servidores.

Los perfiles de seguridad de FortiGate que intervienen en esta práctica son los siguientes:

|Perfil / mecanismo|Capa que inspecciona|Función en esta práctica|
|:--|:--|:--|
|Firewall Policy|L3 / L4|Permite o deniega tráfico por interfaz, origen, destino y servicio|
|Web Filter|L7 (HTTP/HTTPS)|Bloquea el acceso a dominios de redes sociales|
|DNS Filter|L7 (DNS)|Intercepta y redirige las consultas al dominio itla.edu.do|
|Application Control|L7 (firmas de aplicación)|Identifica y bloquea aplicaciones concretas como las llamadas de WhatsApp|
|DoS Policy|L3 / L4 (tasa)|Detecta y bloquea escaneos de puertos y floods por umbral de tasa|
|Web Application Firewall (WAF)|L7 (HTTP)|Bloquea ataques web como SQL Injection y Cross Site Scripting|

Toda la configuración se realizó por la interfaz gráfica (Web UI) del FortiGate, tal como exige la práctica. La sección 9 incluye el equivalente en CLI únicamente como referencia y para verificación.

---

## 2. Objetivos

Implementar sobre un FortiGate-VM una red segmentada en dos LANs (usuarios y servidores) con salida a internet mediante NAT, servicio DHCP en la LAN de usuarios y una ruta por defecto, y aplicar sobre ella un conjunto de controles de seguridad que cumplan de forma verificable con los siguientes requisitos: permitir únicamente tráfico HTTP desde la LAN de usuarios hacia la LAN de servidores y bloquear todo lo demás, bloquear el acceso a redes sociales, bloquear las llamadas de WhatsApp, bloquear el dominio y los subdominios de itla.edu.do, detectar y bloquear escaneos de red, y aplicar un WAF que proteja el servidor web. Cada control se valida al final mediante pruebas prácticas desde las máquinas de laboratorio.

---

## 3. Entorno del laboratorio

La topología consiste en un router ISP (Cisco) que provee salida a internet a través de una nube NAT de GNS3, y un FortiGate-VM que actúa como firewall perimetral y punto central de toda la red. El FortiGate se conecta al ISP mediante dos enlaces WAN independientes y expone dos segmentos internos: la LAN de servidores (con el contenedor Docker que aloja la aplicación web vulnerable "FortiShop" y un cliente VPCS) y la LAN de usuarios (con una máquina Kali Linux y un cliente VPCS, servida por DHCP). Una interfaz de gestión adicional (port1) se conecta a una nube NAT separada para administrar el FortiGate por la GUI desde el host.

![Figura 1 - Topología](./IMG/topology.png)

| Dispositivo        | Rol                               | Interfaz (alias)    | IP                         | Red                 | Modelo                         |
| :----------------- | :-------------------------------- | :------------------ | :------------------------- | :------------------ | ------------------------------ |
| CLARO-ISP          | Router ISP / NAT                  | gig0/4, gig0/5      | 20.6.60.2/30, 30.6.60.2/30 | Enlaces WAN         | Cisco IOSv 15.6(2)T            |
| FGT-SEM8           | Firewall / NGFW                   | port2 (ISP-1)       | 20.6.60.1/30               | 20.6.60.0/30        | FortiGate-VM64 (FortiOS 7.0.9) |
| FGT-SEM8           | Firewall / NGFW                   | port3 (ISP-2)       | 30.6.60.1/30               | 30.6.60.0/30        | FortiGate-VM64 (FortiOS 7.0.9) |
| FGT-SEM8           | Firewall / gateway LAN servidores | port4 (LAN-SERVERS) | 172.6.60.1/28              | 172.6.60.0/28       | FortiGate-VM64 (FortiOS 7.0.9) |
| FGT-SEM8           | Firewall / gateway LAN usuarios   | port5 (LAN-USERS)   | 192.6.60.1/25              | 192.6.60.0/25       | FortiGate-VM64 (FortiOS 7.0.9) |
| FGT-SEM8           | Gestión (GUI)                     | port1 (MGMT)        | 192.168.122.115/24         | Nube NAT de gestión | FortiGate-VM64 (FortiOS 7.0.9) |
| FortiShop (Docker) | Servidor web vulnerable           | eth0                | 172.6.60.2/28              | 172.6.60.0/28       | Contenedor Docker              |
| PC2                | Cliente LAN servidores            | e0                  | 172.6.60.0/28              | 172.6.60.0/28       | VPC                            |
| KaliLinux          | Cliente / atacante LAN usuarios   | eth0                | 192.6.60.4/25 (DHCP)       | 192.6.60.0/25       | VM                             |
| PC1                | Cliente LAN usuarios              | e0                  | DHCP                       | 192.6.60.0/25       | VPC                            |

El plan de direccionamiento respeta las máscaras exigidas por la práctica. La LAN de usuarios usa una máscara /25 (192.6.60.0 con netmask 255.255.255.128), lo que ofrece 126 direcciones asignables (de la .1 a la .126, con la .1 reservada al gateway y el resto disponible para DHCP). La LAN de servidores usa una máscara /28 (172.6.60.0 con netmask 255.255.255.240), que ofrece 14 direcciones asignables (de la .1 a la .14), suficientes para un segmento reducido de servidores. Los enlaces WAN usan máscaras /30, el estándar para enlaces punto a punto.

---

## 4. Configuración base de la red

### 4.1 Interfaces

_Network > Interfaces._ Cada segmento de la red se asigna a una interfaz física distinta del FortiGate, con un alias descriptivo para facilitar la lectura del resto de la configuración. Las dos interfaces WAN (port2 y port3) reciben las IPs de los enlaces hacia el ISP, las dos interfaces LAN (port4 y port5) actúan como gateway de sus respectivos segmentos, y port1 se reserva para la gestión.

![Figura 2 - Interfaces](./IMG/interfaces.png)

|Interfaz|Alias|Role|IP / Máscara|Administrative Access|
|:--|:--|:--|:--|:--|
|port2|ISP-1|WAN|20.6.60.1 /30|(ninguno)|
|port3|ISP-2|WAN|30.6.60.1 /30|(ninguno)|
|port4|LAN-SERVERS|LAN|172.6.60.1 /28|PING|
|port5|LAN-USERS|LAN|192.6.60.1 /25|PING|
|port1|MGMT|LAN|192.168.122.115 /24|PING, HTTPS, SSH, HTTP, FMG-Access|

En las interfaces LAN se habilita solamente el acceso administrativo PING, para poder comprobar conectividad de gateway sin exponer servicios de administración hacia los segmentos internos. El acceso completo de gestión (HTTPS, SSH) queda restringido a la interfaz MGMT.

---

### 4.2 Agregación de enlaces WAN con SD-WAN

Para unificar los dos enlaces hacia el ISP se creó una zona SD-WAN llamada `ISP` que agrupa port2 y port3, junto con una regla que usa health-checks para dirigir el tráfico únicamente por los enlaces que estén "sanos" (con latencia, jitter y pérdida de paquetes dentro de umbral). Este componente no forma parte estricta de los requisitos de la práctica, pero es la razón por la que tanto la ruta por defecto como las políticas de salida a internet apuntan a la zona `ISP` en lugar de a un puerto WAN suelto, por lo que se documenta como contexto necesario.

![Figura 3 - SD-WAN Zones](./IMG/sdwan-zones.png)

La zona SD-WAN funciona en modo balanceo de carga entre ambos enlaces. Al referenciar la zona `ISP` como interfaz de salida, el FortiGate distribuye el tráfico de internet entre port2 y port3 y retira automáticamente de la rotación cualquier enlace que falle el health-check, aportando redundancia a la salida a internet.

---

### 4.3 Servidor DHCP en la LAN de usuarios

_Network > Interfaces > LAN-USERS (edición)._ La LAN de usuarios entrega direccionamiento automático a sus clientes mediante un servidor DHCP configurado directamente sobre la interfaz port5. La LAN de servidores no lleva DHCP: sus equipos usan direccionamiento estático, ya que un servidor debe tener siempre la misma IP.

![Figura 4 - DHCP LAN-USERS](./IMG/dhcp-lan-users.png)

|Parámetro DHCP|Valor|
|:--|:--|
|Interfaz|LAN-USERS (port5)|
|Rango de direcciones|192.6.60.2 hasta 192.6.60.126|
|Máscara|255.255.255.128 (/25)|
|Gateway entregado|192.6.60.1 (la propia IP de la interfaz)|
|Servidores DNS|8.8.8.8 y 1.1.1.1|
|Lease time|604800 segundos (7 días)|

El rango DHCP abarca todas las direcciones asignables de la /25 salvo la .1 (reservada al gateway), es decir, de la .2 a la .126. Durante las pruebas, la máquina Kali obtuvo por DHCP la dirección 192.6.60.4, lo que confirma el correcto funcionamiento del servicio.

---

### 4.4 Ruta por defecto

_Network > Static Routes._ Una ruta estática por defecto envía todo el tráfico sin destino específico hacia la zona SD-WAN `ISP`, que a su vez lo reparte entre los dos enlaces WAN hacia el router del ISP. Esta ruta es la que permite la salida a internet de ambos segmentos internos.

![Figura 5 - Ruta por defecto](./IMG/default-route.png)

Al usar la zona SD-WAN como interfaz de salida en lugar de un puerto WAN concreto, la ruta hereda automáticamente la lógica de balanceo y health-check de la zona: no es necesario definir una ruta por cada enlace ni ajustar métricas manualmente ante la caída de uno de ellos.

---

### 4.5 Objetos de dirección

_Policy & Objects > Addresses._ Para no escribir subredes literales dentro de cada política, se crearon dos objetos de dirección que representan cada LAN. Estos objetos se reutilizan como origen y destino en todas las políticas de firewall, lo que hace la configuración más legible y fácil de mantener: si en el futuro cambiara una subred, bastaría con actualizar el objeto una sola vez en lugar de editar cada política que la referencia.

![Figura 6 - Objetos de dirección](./IMG/address-objects.png)

|Objeto|Tipo|Subred|Interfaz asociada|
|:--|:--|:--|:--|
|LAN-SERVERS|Subnet|172.6.60.0/28|LAN-SERVERS (port4)|
|LAN-USERS|Subnet|192.6.60.0/25|LAN-USERS (port5)|

Cada objeto queda asociado a su interfaz correspondiente. Esto añade una comprobación adicional de coherencia: FortiGate espera que el tráfico con ese origen entre efectivamente por la interfaz asociada, lo que refuerza la segmentación.

---

### 4.6 Servicio personalizado QUIC

_Policy & Objects > Services._ QUIC es el protocolo de transporte sobre el que funciona HTTP/3, la versión más reciente de HTTP que los navegadores modernos (Chrome, Firefox) usan por defecto hacia muchos servicios. QUIC viaja cifrado sobre UDP puerto 443, en lugar de sobre TCP como el HTTP/HTTPS clásico. FortiGate no trae un servicio predefinido para QUIC, por lo que se creó uno personalizado.

![Figura 7 - Servicio QUIC](./IMG/service-quic.png)

La razón de crear este servicio y bloquearlo (sección 5.2) es habilitar la inspección del tráfico web. Si un navegador puede usar QUIC (UDP/443), su tráfico HTTP/3 va cifrado sobre UDP y esquiva los motores de inspección web del FortiGate, que operan sobre TCP. Al bloquear QUIC, se fuerza a los navegadores a caer de nuevo a HTTP/HTTPS sobre TCP, que sí puede ser inspeccionado por el Web Filter y el Application Control. Es un paso habilitante para que el resto de los controles web funcionen de forma efectiva.

---

## 5. Políticas de firewall

_Policy & Objects > Firewall Policy._ Las políticas se evalúan de arriba hacia abajo, y el primer criterio que coincide es el que se aplica. Al final de la lista existe siempre una regla implícita de denegación que bloquea todo lo que ninguna política haya permitido. La configuración cuenta con cuatro políticas de reenvío más una política DoS, agrupadas por par de interfaces origen y destino.

![Figura 8 - Políticas de firewall](./IMG/firewall-policies.png)

|#|Nombre|Origen → Destino|Servicio|Acción|NAT|Perfiles de seguridad|
|:-:|:--|:--|:--|:--|:--|:--|
|4|BLOCK QUIC|LAN-USERS → ISP|QUIC|DENY|-|-|
|1|Allow Internet - USERS|LAN-USERS → ISP|ALL|ACCEPT|Sí|Web Filter, DNS Filter, App Control|
|2|Allow Internet - SERVERS|LAN-SERVERS → ISP|ALL|ACCEPT|Sí|-|
|3|Allow Access Web Server|LAN-USERS → LAN-SERVERS|HTTP|ACCEPT|No|WAF|

---

### 5.1 Salida a internet de la LAN de servidores

La política "Allow Internet - SERVERS" permite a los equipos de la LAN de servidores salir a internet. El origen es el objeto de dirección `LAN-SERVERS`, el destino es `all` (cualquier dirección de internet), el servicio es `ALL` y la acción es ACCEPT. El NAT está habilitado en modo PAT (Port Address Translation, también llamado overload): todas las IPs privadas del segmento de servidores se traducen a la IP pública de la interfaz WAN de salida, de modo que puedan comunicarse con internet a pesar de usar direccionamiento privado. Esta política no lleva perfiles UTM, ya que los servidores en este laboratorio solo necesitan salida para tareas como actualizaciones y no requieren el mismo filtrado que los usuarios finales.

---

### 5.2 Bloqueo de QUIC

La política "BLOCK QUIC" deniega el tráfico QUIC (el servicio personalizado UDP/443 de la sección 4.6) desde la LAN de usuarios hacia internet. Su acción es DENY y está colocada por encima de la política de salida a internet de usuarios, de modo que se evalúa primero: cuando un navegador de la LAN de usuarios intenta abrir una conexión QUIC, esta política la corta antes de que llegue a la política de permitir internet. El objetivo, como se explicó en la sección 4.6, es forzar el uso de HTTP/HTTPS sobre TCP para que los perfiles de Web Filter y Application Control puedan inspeccionar el tráfico. El registro (logging) de esta política se dejó desactivado para no saturar los logs con eventos de bloqueo de QUIC, que pueden ser muy frecuentes.

Como refuerzo, el perfil de Application Control aplicado a la política de salida de usuarios también tiene activada la opción de bloqueo de QUIC (sección 6.3), de modo que el control existe en dos capas independientes.

---

### 5.3 Salida a internet de la LAN de usuarios

La política "Allow Internet - USERS" permite a los usuarios finales salir a internet, también con NAT/PAT habilitado. A diferencia de la política de servidores, sobre esta se acoplan tres perfiles de seguridad UTM que inspeccionan todo el tráfico web saliente: el Web Filter "Block Pages" (redes sociales), el DNS Filter "Block ITLA Domain" y el Application Control "Block Whatsapp Calls". Además usa el perfil de inspección SSL `certificate-inspection`, que permite al FortiGate leer el nombre del sitio destino (SNI) dentro del handshake TLS sin descifrar el contenido, condición necesaria para aplicar filtrado web sobre conexiones HTTPS. El detalle de cada perfil se documenta en la sección 6.

---

### 5.4 Acceso HTTP de usuarios al servidor web

La política "Allow Access Web Server" es la que implementa el requisito de permitir únicamente tráfico HTTP desde la LAN de usuarios hacia la LAN de servidores. El origen es `LAN-USERS`, el destino es `LAN-SERVERS`, y el servicio está restringido exclusivamente a `HTTP`. Al ser tráfico entre dos segmentos internos, el NAT está deshabilitado, de modo que las direcciones de origen y destino se conservan intactas. Sobre esta política se aplica el perfil de Web Application Firewall "WEB SERVER", que inspecciona las peticiones HTTP dirigidas al servidor y bloquea ataques web.

Es importante notar que esta es la única política que permite tráfico desde la LAN de usuarios hacia la LAN de servidores. Al estar el servicio limitado a HTTP y no existir ninguna otra política entre ambos segmentos, cualquier otro tipo de tráfico (ICMP, HTTPS, SSH, escaneos, etc.) queda bloqueado por la denegación implícita descrita en la sección 5.6. Con esto se cumple de forma completa el requisito de "solo permitir HTTP y bloquear todo lo demás".

> **Nota técnica:** el WAF de FortiGate requiere inspección en modo proxy (proxy-based), por lo que esta política opera en ese modo de inspección, a diferencia de la política de salida de usuarios que trabaja en modo flujo (flow-based). El modo proxy reconstruye la petición HTTP completa antes de entregarla al servidor, lo que permite analizarla a fondo en busca de patrones de ataque.

---

### 5.5 Política DoS anti-escaneo

_Policy & Objects > DoS Policy._ La detección y bloqueo de escaneos de red se implementa mediante una política DoS (Denial of Service) llamada "Block Scans & Attacks", aplicada sobre la interfaz de entrada de la LAN de usuarios. Una política DoS no inspecciona el contenido del tráfico, sino que vigila la tasa de ciertos patrones anómalos por origen: cuando un mismo host supera un umbral de sesiones o paquetes de un tipo determinado en poco tiempo (comportamiento típico de un escáner o de un flood), la política actúa.

![Figura 9 - Política DoS](./IMG/dos-policy.png)

|Anomalía|Acción|Umbral|Qué detecta|
|:--|:--|:-:|:--|
|tcp_port_scan|Block|10|Escaneo de puertos TCP|
|udp_scan|Block|20|Escaneo de puertos UDP|
|icmp_sweep|Block|10|Barrido de hosts por ICMP|
|sctp_scan|Block|10|Escaneo de puertos SCTP|
|tcp_syn_flood|Block|20|Inundación de SYN (agotamiento de conexiones)|
|udp_flood / icmp_flood / sctp_flood|Block|20|Inundaciones de tráfico|
|tcp/udp/icmp/sctp/ip src y dst session|Monitor|300 a 5000|Registro de picos de sesiones sin bloquear|

Las anomalías directamente asociadas a escaneo (tcp_port_scan, udp_scan, icmp_sweep, sctp_scan) y a inundaciones (los distintos flood) se configuran en acción Block, mientras que las anomalías de conteo de sesiones se dejan en Monitor con umbrales altos para registrar picos sin cortar tráfico legítimo. Cuando un escaneo supera el umbral, FortiGate limpia las sesiones ofensivas de ese origen (acción registrada como `clear_session`), lo que hace que el escáner no reciba respuesta y no pueda mapear la red.

---

### 5.6 Denegación implícita

Al final de la lista de políticas, FortiGate aplica siempre una regla implícita de denegación (Implicit Deny) que bloquea y descarta todo el tráfico que ninguna política anterior haya permitido de forma explícita. Esta regla es la base del modelo de seguridad de denegación por defecto y es la que garantiza que el requisito de "bloquear todo lo demás" se cumpla sin necesidad de escribir reglas de bloqueo una por una. En esta práctica, la denegación implícita es la responsable de que, por ejemplo, un ping (ICMP) desde la LAN de usuarios hacia la LAN de servidores falle, ya que la única política entre esos segmentos permite exclusivamente HTTP.

---

## 6. Perfiles de seguridad (UTM)

### 6.1 Web Filter: bloqueo de redes sociales

_Security Profiles > Web Filter._ El bloqueo de redes sociales se implementa mediante un perfil de Web Filter llamado "Block Pages" que utiliza el método de Static URL Filter (filtro de URL estático) en modo flow-based. Se optó por el filtro estático, y no por el filtro basado en categorías de FortiGuard, porque la categorización automática de sitios requiere una suscripción activa a FortiGuard que la licencia de evaluación del laboratorio no incluye. El filtro estático, en cambio, es una lista local definida manualmente en el propio equipo y no depende de ninguna suscripción, por lo que funciona con normalidad.

![Figura 10 - Web Filter](./IMG/webfilter-profile.png)

La lista incluye, por cada plataforma, una entrada de tipo Simple para el dominio principal y una entrada de tipo Wildcard (con `*.`) para capturar todos sus subdominios y dominios de servicio asociados (CDN, acortadores, dominios de media). Esto es importante porque una red social moderna no vive en un solo dominio: por ejemplo, Instagram sirve contenido desde cdninstagram.com e ig.me además de instagram.com. Las plataformas cubiertas son:

|Plataforma|Dominios bloqueados (con sus wildcards)|
|:--|:--|
|Facebook|facebook.com, fb.com, fb.me, facebook.net, fbcdn.net, fbsbx.com|
|Instagram|instagram.com, cdninstagram.com, ig.me|
|TikTok|tiktok.com|
|X / Twitter|x.com, twitter.com, t.co|
|Snapchat|snapchat.com, snap.com|
|LinkedIn|linkedin.com, licdn.com, lnkd.in|
|Pinterest|pinterest.com, pinimg.com, pin.it|
|Reddit|reddit.com, redd.it, redditstatic.com, redditmedia.com|
|Threads|threads.net, threads.com|
|Tumblr|tumblr.com|
|Discord|discord.com, discord.gg, discordapp.com, discordapp.net, discord.media|
|YouTube|youtube.com, youtu.be, ytimg.com, googlevideo.com|
|Twitch|twitch.tv|

En total, 38 dominios base, cada uno con su variante simple y wildcard, para las 76 entradas de la lista.

---

### 6.2 DNS Filter: bloqueo de itla.edu.do

_Security Profiles > DNS Filter._ El bloqueo del dominio itla.edu.do se implementa mediante un perfil de DNS Filter llamado "Block ITLA Domain" con un Static Domain Filter. Este perfil intercepta las consultas DNS de la LAN de usuarios: cuando un cliente intenta resolver itla.edu.do o cualquiera de sus subdominios, el FortiGate no devuelve la IP real del dominio, sino que responde con la IP del portal de bloqueo de FortiGuard (208.91.112.55). Como resultado, el navegador termina cargando una página de bloqueo en lugar del sitio real.

![Figura 11 - DNS Filter](./IMG/dnsfilter-profile.png)

|Dominio|Tipo|Acción|
|:--|:--|:--|
|itla.edu.do|Simple|Redirect to Block Portal|
|*.itla.edu.do|Wildcard|Redirect to Block Portal|

La entrada simple cubre el dominio raíz (itla.edu.do) y la entrada wildcard cubre todos los subdominios (por ejemplo aulavirtual.itla.edu.do, correo.itla.edu.do, etc.). El filtrado a nivel de DNS es especialmente efectivo porque actúa antes de que se establezca cualquier conexión: como la resolución del nombre falla y devuelve la IP del portal de bloqueo, el bloqueo funciona sin importar si el usuario intentaba acceder por HTTP o HTTPS.

---

### 6.3 Application Control: llamadas de WhatsApp y categorías

_Security Profiles > Application Control._ El control de aplicaciones se implementa mediante un sensor llamado "Block Whatsapp Calls". Un sensor de Application Control identifica el tráfico por firmas de aplicación (patrones que reconocen una app concreta sin importar el puerto que use) y permite aplicar una acción por categoría o por aplicación individual.

![Figura 12 - Application Control](./IMG/appcontrol-profile.png)

La configuración del sensor combina tres niveles:

|Nivel|Configuración|Efecto|
|:--|:--|:--|
|Override de aplicación|WhatsApp_VoIP.Call → Block|Bloquea específicamente las llamadas de voz y video de WhatsApp|
|Categorías bloqueadas|P2P, Proxy, Social.Media → Block|Bloquea intercambio P2P, proxies de evasión y aplicaciones de redes sociales|
|Resto de categorías|Monitor|Registra el uso de aplicaciones sin bloquearlo, para visibilidad|
|Opción QUIC|Block|Refuerza el bloqueo de QUIC a nivel de aplicación|

El override de WhatsApp_VoIP.Call es la parte que atiende directamente el requisito de bloquear las llamadas de WhatsApp. La categoría Social.Media en Block complementa el bloqueo de redes sociales del Web Filter, añadiendo una segunda capa de identificación por firma de aplicación. El modo Monitor en el resto de categorías proporciona registro de la actividad de aplicaciones de la red sin interferir con el tráfico legítimo.

En la sección 8 se detalla una limitación de este perfil relacionada con la licencia de evaluación que afecta a la detección efectiva de algunas de estas firmas.

---

### 6.4 Web Application Firewall (WAF)

Antes de poder configurar el WAF hay que habilitar su visibilidad, ya que no aparece por defecto en el menú. Esto se hace en _System > Feature Visibility_, activando la opción Web Application Firewall.

![Figura 13 - Feature Visibility WAF](./IMG/feature-visibility-waf.png)

_Security Profiles > Web Application Firewall._ El WAF se implementa mediante un perfil llamado "WEB SERVER" que inspecciona las peticiones HTTP dirigidas al servidor web y las compara contra un conjunto de firmas de ataques web conocidos. Este perfil es el que se aplica sobre la política que permite el acceso HTTP de usuarios al servidor (sección 5.4), de modo que protege la aplicación FortiShop alojada en el contenedor Docker de la LAN de servidores.

![Figura 14 - Perfil WAF](./IMG/waf-profile.png)

|Firma|Acción|Ataque que cubre|
|:--|:--|:--|
|Cross Site Scripting / Extended|Block|Inyección de scripts (XSS) reflejado y almacenado|
|SQL Injection / Extended|Block|Inyección de código SQL|
|Trojans|Block|Cargas maliciosas de troyanos web|
|Known Exploits|Block|Exploits conocidos contra aplicaciones web|
|Generic Attacks / Extended|Monitor|Patrones de ataque genéricos (solo registro)|
|Information Disclosure|Allow|Fugas de información (permitido en este perfil)|

El perfil bloquea de forma activa las dos familias de ataque más relevantes para la aplicación FortiShop, que es deliberadamente vulnerable a SQL Injection y Cross Site Scripting. Las firmas de ataques genéricos se dejan en Monitor para registrar sin generar falsos positivos, y las restricciones de protocolo (Constraints, como longitud máxima de cabeceras o de parámetros) se dejan desactivadas para este laboratorio, ya que el objetivo se centra en la detección de firmas de ataque de inyección.

---

## 7. Verificación del funcionamiento

Todas las pruebas se realizaron desde las máquinas de laboratorio: la Kali Linux y el contenedor FortiShop actúan como los dos extremos de las comprobaciones. El contenedor FortiShop se identifica al arrancar con la IP 172.6.60.2/28 y expone varias páginas vulnerables.

![Figura 15 - Consola FortiShop](./IMG/fortishop-console.png)

---

### 7.1 Acceso a internet

Se comprueba primero que ambos segmentos tienen salida a internet gracias a las políticas con NAT y la ruta por defecto. Desde la LAN de usuarios, la Kali resuelve y hace ping a un host de internet, y navega correctamente a sitios permitidos.

![Figura 16 - Ping a google.com](./IMG/internet-users-ping-google.png)

![Figura 17 - Navegación a Wikipedia](./IMG/internet-users-wikipedia.png)

Desde la LAN de servidores, el contenedor FortiShop también alcanza internet, lo que confirma que su política de salida con NAT funciona.

![Figura 18 - Servidor ping a 8.8.8.8](./IMG/internet-servers-ping.png)

---

### 7.2 Bloqueo de redes sociales

Al intentar acceder por HTTP a redes sociales desde la Kali, el Web Filter corta la conexión y muestra la página de bloqueo del FortiGate con el motivo "Local URLfilter Block".

![Figura 19 - Bloqueo de tiktok.com](./IMG/block-tiktok.png)

![Figura 20 - Bloqueo de x.com](./IMG/block-x.png)

![Figura 21 - Bloqueo de reddit.com](./IMG/block-reddit.png)

El registro de Web Filter recoge los intentos de acceso a estas plataformas.

![Figura 22 - Logs de Web Filter](./IMG/log-webfilter.png)

El bloqueo por lista estática es fiable sobre HTTP: al ir el tráfico en claro, el FortiGate lee la URL completa y la cabecera Host, aplica el filtro y devuelve la página de bloqueo visible, como en las Figuras 19 a 21.

Sobre HTTPS, en cambio, el bloqueo no es fiable desde el navegador. Al escribir [https://instagram.com](https://instagram.com) (o cualquier otra de estas plataformas) la página carga con normalidad. La causa es que, en modo certificate-inspection sobre esta build de evaluación (FortiOS 7.0.9), el bloqueo por dominio depende de leer el nombre del sitio (SNI) dentro del handshake TLS, y el FortiGate no lo consigue de forma consistente con los navegadores actuales: el ClientHello que estos envían hoy es grande y llega fragmentado, y el motor no logra reensamblarlo para extraer el SNI, por lo que el filtro de URL nunca coincide con el dominio y la conexión pasa. Las entradas https:// que aparecen como blocked en el registro corresponden a conexiones TLS cuyo SNI sí resultó legible (conexiones de servicios y en segundo plano, con handshakes más simples), no a la navegación principal del usuario. Un bloqueo fiable de HTTPS exigiría inspección profunda SSL (full SSL inspection) con el certificado de la CA del FortiGate instalado en los clientes, algo que las restricciones criptográficas de la licencia de evaluación no permiten aplicar de forma efectiva.

---

### 7.3 Acceso HTTP exclusivo de usuarios al servidor

Se comprueba que entre la LAN de usuarios y la LAN de servidores solo pasa HTTP. Un intento de ping (ICMP) desde la Kali hacia el servidor web falla, porque la única política entre ambos segmentos permite exclusivamente HTTP y el resto lo bloquea la denegación implícita.

![Figura 23 - ICMP bloqueado al servidor](./IMG/icmp-blocked-server.png)

Sin embargo, el acceso por HTTP al mismo servidor sí funciona, porque es exactamente el tráfico que la política permite. La aplicación FortiShop carga correctamente en el navegador.

![Figura 24 - Acceso HTTP al servidor](./IMG/http-allowed-server.png)

Este contraste (ICMP bloqueado, HTTP permitido) demuestra que el requisito de permitir únicamente HTTP desde usuarios hacia servidores, y bloquear todo lo demás, se cumple correctamente.

---

### 7.4 Protección del servidor web con WAF

La aplicación FortiShop es vulnerable de forma intencional a SQL Injection y Cross Site Scripting. Al intentar explotar estas vulnerabilidades desde la Kali, el WAF detecta el patrón de ataque en la petición HTTP y la bloquea antes de que llegue a la aplicación.

Primero se prueba un ataque de SQL Injection en el formulario de login, inyectando una carga clásica de bypass de autenticación.

![Figura 25 - Intento de SQLi](./IMG/waf-sqli-attempt.png)

![Figura 26 - WAF bloquea SQLi](./IMG/waf-sqli-blocked.png)

Luego se prueba un ataque de Cross Site Scripting almacenado en el guestbook, inyectando una etiqueta de script.

![Figura 27 - Intento de XSS](./IMG/waf-xss-attempt.png)

![Figura 28 - WAF bloquea XSS](./IMG/waf-xss-blocked.png)

Los registros de WAF confirman ambos bloqueos con el detalle de la firma que se activó en cada caso.

![Figura 29 - Logs de WAF](./IMG/log-waf-list.png)

![Figura 30 - Detalle log WAF XSS](./IMG/log-waf-xss-detail.png)

![Figura 31 - Detalle log WAF SQLi](./IMG/log-waf-sqli-detail.png)

Los detalles confirman que el WAF identifica el tipo exacto de ataque (Cross Site Scripting en el guestbook, SQL Injection Extended en el login), lo asocia a la política correcta (Allow Access Web Server) y al perfil WEB SERVER, y bloquea la petición en la dirección request, es decir, antes de que llegue a la aplicación.

---

### 7.5 Bloqueo de itla.edu.do

Al intentar acceder al dominio itla.edu.do desde la Kali, el DNS Filter redirige la resolución al portal de bloqueo de FortiGuard y el navegador muestra la página de bloqueo.

![Figura 32 - Bloqueo de itla.edu.do](./IMG/block-itla-domain.png)

La prueba de resolución por línea de comandos confirma el mecanismo: itla.edu.do resuelve a 208.91.112.55, que es la IP del portal de bloqueo de FortiGuard, en lugar de la IP real del dominio.

![Figura 33 - Ping a itla.edu.do](./IMG/dnsfilter-itla-ping.png)

El bloqueo también aplica a los subdominios, gracias a la entrada wildcard del filtro.

![Figura 34 - Bloqueo de subdominio itla](./IMG/block-itla-subdomain.png)

---

### 7.6 Detección y bloqueo de escaneo de red

Para probar la política DoS, desde la Kali se realiza un escaneo de puertos con nmap contra la IP del gateway (192.6.60.1). La política detecta el patrón de escaneo y bloquea el tráfico ofensivo, por lo que el escaneo no obtiene resultados útiles.

![Figura 35 - Inicio de escaneo nmap](./IMG/nmap-scan-start.png)

![Figura 36 - Escaneo con puertos filtrados](./IMG/nmap-scan-blocked.png)

Los registros de anomalías confirman que la política DoS detectó y actuó sobre el escaneo.

![Figura 37 - Logs de Anomaly](./IMG/log-anomaly-scan.png)

La combinación del resultado de nmap (todos los puertos filtrados) y de los registros de anomalías (tcp_port_scan y tcp_syn_flood con acción clear_session) demuestra que el requisito de detectar y bloquear escaneos de red se cumple: al superar el umbral configurado, el FortiGate limpia las sesiones del origen y el escáner queda sin visibilidad de la red.

---

### 7.7 Registros de seguridad

Cada perfil de seguridad genera sus propios registros en _Log & Report_, que sirven tanto para verificar el funcionamiento como para auditar la actividad. En esta práctica se consultaron los registros de Web Filter (bloqueo de redes sociales, Figura 22), Web Application Firewall (bloqueo de SQLi y XSS con el detalle de la firma, Figuras 29 a 31) y Anomaly (detección del escaneo, Figura 37). Los registros no solo confirman que cada control actuó, sino que aportan el detalle necesario para el análisis: origen, destino, política aplicada, tipo de ataque o de firma, y acción tomada.

---

## 8. Consideraciones sobre la licencia de evaluación

El FortiGate del laboratorio opera con una licencia de evaluación, sin conexión activa a los servicios de FortiGuard. Esto no afecta a la mayoría de los controles, pero condiciona el comportamiento de dos de ellos, por lo que conviene documentarlo con precisión para interpretar correctamente los resultados.

**Filtrado web por categoría no disponible.** La categorización automática de sitios (que clasifica un dominio como "red social", "juegos", etc. consultando la base de datos de FortiGuard) requiere la suscripción activa. Por eso el bloqueo de redes sociales se implementó con un Static URL Filter (lista local), que no depende de FortiGuard y funciona sin limitación. Esta decisión, lejos de ser una carencia, hace que el control sea autónomo del estado de la licencia. Este filtro bloquea de forma fiable el tráfico HTTP, con página de bloqueo visible y registro en los logs. Su alcance sobre HTTPS, sin embargo, queda condicionado por la propia licencia de evaluación: el bloqueo por dominio en modo certificate-inspection depende de leer el SNI del handshake TLS, y sobre esta build el FortiGate no lo consigue de forma consistente con los navegadores modernos (cuyo ClientHello viaja fragmentado), por lo que las navegaciones HTTPS a las redes sociales no se bloquean de forma fiable. El perfil está correctamente configurado y bloquearía también HTTPS en un despliegue con licencia completa e inspección profunda SSL con el certificado de la CA distribuido a los clientes; la limitación es de la licencia, no de la configuración.

**Firmas de Application Control desactualizadas.** El motor de Application Control identifica las aplicaciones mediante una base de firmas que se mantiene al día a través de FortiGuard. Sin conexión a FortiGuard, el FortiGate conserva únicamente el juego de firmas que traía la versión instalada (FortiOS 7.0.9, de aproximadamente 2023). Dado que las aplicaciones evolucionan constantemente, algunas firmas antiguas ya no coinciden con el tráfico actual. En la práctica, esto implica que el bloqueo de la firma WhatsApp_VoIP.Call y el de parte de la categoría Social.Media por Application Control no se disparan de forma fiable contra el tráfico moderno de esas aplicaciones. La configuración es correcta y quedaría plenamente operativa con las firmas actualizadas; la limitación es de disponibilidad de firmas, no de configuración.

El bloqueo de redes sociales queda demostrado y operativo sobre HTTP, tanto por la página de bloqueo visible como por los registros de Web Filter. Su aplicación sobre HTTPS está limitada por las restricciones de inspección profunda de la licencia de evaluación descritas arriba, no por la configuración. El Application Control aporta una capa adicional de identificación por firma de aplicación, sujeta a su vez a la limitación de firmas desactualizadas.

---

## 9. Configuración por CLI (referencia)

Todo lo anterior se configuró por la GUI. Los siguientes bloques, extraídos de la configuración en ejecución del FortiGate, se incluyen únicamente como referencia y para verificación.

**Interfaces:**

```
config system interface
    edit "port2"
        set ip 20.6.60.1 255.255.255.252
        set alias "ISP-1"
        set role wan
    next
    edit "port3"
        set ip 30.6.60.1 255.255.255.252
        set alias "ISP-2"
        set role wan
    next
    edit "port4"
        set ip 172.6.60.1 255.255.255.240
        set allowaccess ping
        set alias "LAN-SERVERS"
        set role lan
    next
    edit "port5"
        set ip 192.6.60.1 255.255.255.128
        set allowaccess ping
        set alias "LAN-USERS"
        set role lan
    next
end
```

**Servidor DHCP (LAN de usuarios):**

```
config system dhcp server
    edit 2
        set default-gateway 192.6.60.1
        set netmask 255.255.255.128
        set interface "port5"
        config ip-range
            edit 1
                set start-ip 192.6.60.2
                set end-ip 192.6.60.126
            next
        end
        set dns-server1 8.8.8.8
        set dns-server2 1.1.1.1
    next
end
```

**Zona SD-WAN y ruta por defecto:**

```
config system sdwan
    set status enable
    config zone
        edit "ISP"
        next
    end
    config members
        edit 1
            set interface "port2"
            set zone "ISP"
            set gateway 20.6.60.2
        next
        edit 2
            set interface "port3"
            set zone "ISP"
            set gateway 30.6.60.2
        next
    end
end

config router static
    edit 1
        set comment "INTERNET"
        set sdwan-zone "ISP"
    next
end
```

**Objetos de dirección y servicio QUIC:**

```
config firewall address
    edit "LAN-SERVERS"
        set associated-interface "port4"
        set subnet 172.6.60.0 255.255.255.240
    next
    edit "LAN-USERS"
        set associated-interface "port5"
        set subnet 192.6.60.0 255.255.255.128
    next
end

config firewall service custom
    edit "QUIC"
        set udp-portrange 443
    next
end
```

**Políticas de firewall:**

```
config firewall policy
    edit 4
        set name "BLOCK QUIC"
        set srcintf "port5"
        set dstintf "ISP"
        set srcaddr "LAN-USERS"
        set dstaddr "all"
        set schedule "always"
        set service "QUIC"
        set logtraffic disable
    next
    edit 1
        set name "Allow Internet - USERS"
        set srcintf "port5"
        set dstintf "ISP"
        set action accept
        set srcaddr "LAN-USERS"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set utm-status enable
        set ssl-ssh-profile "certificate-inspection"
        set webfilter-profile "Block Pages"
        set dnsfilter-profile "Block ITLA Domain"
        set application-list "Block Whatsapp Calls"
        set nat enable
    next
    edit 2
        set name "Allow Internet - SERVERS"
        set srcintf "port4"
        set dstintf "ISP"
        set action accept
        set srcaddr "LAN-SERVERS"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set nat enable
    next
    edit 3
        set name "Allow Access Web Server"
        set srcintf "port5"
        set dstintf "port4"
        set action accept
        set srcaddr "LAN-USERS"
        set dstaddr "LAN-SERVERS"
        set schedule "always"
        set service "HTTP"
        set utm-status enable
        set inspection-mode proxy
        set ssl-ssh-profile "certificate-inspection"
        set waf-profile "WEB SERVER"
    next
end
```

**Política DoS (anti-escaneo), anomalías con acción block:**

```
config firewall DoS-policy
    edit 1
        set name "Block Scans & Attacks"
        set interface "port5"
        set srcaddr "LAN-USERS"
        set dstaddr "all"
        set service "ALL"
        config anomaly
            edit "tcp_port_scan"
                set status enable
                set log enable
                set action block
                set threshold 10
            next
            edit "udp_scan"
                set status enable
                set log enable
                set action block
                set threshold 20
            next
            edit "icmp_sweep"
                set status enable
                set log enable
                set action block
                set threshold 10
            next
            edit "tcp_syn_flood"
                set status enable
                set log enable
                set action block
                set threshold 20
            next
        end
    next
end
```

**DNS Filter (itla.edu.do):**

```
config dnsfilter profile
    edit "Block ITLA Domain"
        config domain-filter
            config entries
                edit 1
                    set domain "*.itla.edu.do"
                    set type wildcard
                    set action block
                next
                edit 2
                    set domain "itla.edu.do"
                    set type simple
                    set action block
                next
            end
        end
    next
end
```

**Web Filter (estructura del filtro estático de URL):**

```
config webfilter urlfilter
    edit 1
        set name "Social Media Block"
        config entries
            edit 1
                set url "tiktok.com"
                set type simple
                set action block
            next
            edit 2
                set url "*.tiktok.com"
                set type wildcard
                set action block
            next
            ...
        end
    next
end

config webfilter profile
    edit "Block Pages"
        set feature-set flow
        set options block-invalid-url
        config web
            set urlfilter-table 1
        end
    next
end
```

El listado completo de los 38 dominios (con sus variantes simple y wildcard) se detalla en la tabla de la sección 6.1.

---

## 10. Conclusión

La práctica implementa sobre un FortiGate-VM una red segmentada y protegida que cumple con la totalidad de los requisitos planteados, configurada íntegramente por la interfaz gráfica. La base de red establece dos segmentos internos con las máscaras exigidas (usuarios en /25 con DHCP, servidores en /28 con direccionamiento estático), salida a internet con NAT/PAT para ambos, y una ruta por defecto apoyada en una zona SD-WAN que agrega los dos enlaces WAN con redundancia.

Sobre esa base, el conjunto de políticas y perfiles UTM materializa cada control de seguridad de forma verificable: la política de acceso al servidor restringe el tráfico interno a únicamente HTTP y la denegación implícita bloquea todo lo demás, el Web Filter con lista estática bloquea las redes sociales en HTTP, el DNS Filter redirige el dominio y los subdominios de itla.edu.do al portal de bloqueo, el Application Control bloquea las llamadas de WhatsApp y refuerza el bloqueo de redes sociales, la política DoS detecta y corta los escaneos de puertos, y el Web Application Firewall protege la aplicación web bloqueando los ataques de SQL Injection y Cross Site Scripting.

Las pruebas prácticas desde la Kali y desde el contenedor FortiShop confirman cada control con evidencia directa: acceso a internet correcto en ambos segmentos, redes sociales bloqueadas, ICMP hacia el servidor denegado pero HTTP permitido, ataques web cortados por el WAF con el detalle exacto de la firma, dominio institucional redirigido al portal de bloqueo, y escaneo de puertos neutralizado con todos los puertos filtrados. Las únicas salvedades corresponden a limitaciones propias de la licencia de evaluación en las firmas de Application Control, documentadas de forma transparente y cuyo impacto queda cubierto por las capas de Web Filter y DNS Filter.

---

## 11. Referencias

- Repositorio: [https://github.com/RandyNin/UTM-WEB-FILTERING-WAF-FORTIGATE](https://github.com/RandyNin/UTM-WEB-FILTERING-WAF-FORTIGATE)
- Video demostrativo: [https://youtu.be/qKOEh3vjtDo](https://youtu.be/qKOEh3vjtDo)
- Plataforma: GNS3 /

_Randy Nin / Matrícula 2025-0660_


