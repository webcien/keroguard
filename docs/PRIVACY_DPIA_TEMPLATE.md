# Plantilla de Aviso de Privacidad y DPIA — **KeroGuard v1.0**

> **Ámbito normativo:** Reglamento General de Protección de Datos (**RGPD — UE**), **Directiva ePrivacy (Art. 5.3)** y **Ley Federal de Protección de Datos Personales en Posesión de los Particulares (LFPDPPP — México)** / legislación equivalente en LATAM.  
> **Nota legal:** Esta plantilla es operativa y técnica; cada responsable del tratamiento debe adaptarla con su asesor legal según el sector y jurisdicción aplicable.

---

## 1. Texto Sugerido para el Aviso de Privacidad del Sitio Protegido

> **Protección contra envíos automatizados y abusos (KeroGuard):**  
> Este sitio utiliza **KeroGuard**, un sistema **100% autoalojado** sin transferencia de datos a terceros ni cookies de rastreo publicitario, con la única finalidad de proteger nuestros formularios frente a tráfico automatizado malicioso y spam (*interés legítimo en la seguridad de la red y de la información — Art. 6.1.f RGPD / medida de seguridad técnica estrictamente necesaria — Art. 5.3 ePrivacy*).  
> Durante el llenado del formulario, tu navegador ejecuta una prueba computacional breve (*Proof-of-Work*) y envía una **traza técnica cuantizada** (deltas relativos de tiempo/movimiento y tipo de evento, **sin registrar teclas pulsadas, texto escrito, coordenadas absolutas de pantalla ni huellas de navegador**). Esta traza se evalúa instantáneamente en memoria en nuestro servidor y se **descarta inmediatamente** sin almacenarse en disco ni utilizarse para identificar a ninguna persona.  
> Para la prevención de saturación, los prefijos de red (IPv4 `/32` y `/24`; IPv6 `/64`, `/56` y `/48`) se **seudonimizan** con una sal criptográfica que rota cada 24 horas y se eliminan automáticamente al expirar la ventana de control.

---

## 2. Evaluación de Impacto Relativa a la Protección de Datos (DPIA — Art. 35 RGPD)

### 2.1 Inventario cerrado de datos técnicos tratados (Minimización — Art. 5.1.c RGPD)

| Dato técnico | Finalidad estricta | Almacenamiento / Retención | Garantía de privacidad |
| :--- | :--- | :--- | :--- |
| **Prefijos de subred IP** (`/32`, `/24`, `/64`, `/56`, `/48`) | Control de tasa multigranular compatible con CGNAT (solo eleva dificultad PoW) | **Seudonimizados** (`BLAKE2b(prefijo \|\| sal_diaria)`) en ventana de 60–120 s | Sal diaria rotativa (`KeyRing::deriveDailyRateSalt`); jamás se guarda la IP en texto claro. |
| **Traza cuantizada de eventos** (`1–3 KB` delta+varint) | Coherencia temporal/frecuencia en servidor PHP 8.6 | **0 segundos en disco** (solo RAM durante `/kg/verify`, descartada al responder) | Sin `event.key`, `event.code`, texto, valores de formulario ni coordenadas absolutas. **No constituye almacenamiento biométrico (Art. 9 RGPD)**. |
| **Identificadores `cid` / `jti` consumidos** | Anti-replay atómico de un solo uso | SQLite por tenant (`spent_challenges` / `spent_tokens`), TTL 120–300 s, GC automático | Identificadores aleatorios de 16 bytes sin vinculación con cuentas ni sesiones entre sitios. |
| **`form_hash` / `form_schema_hash`** | Mitigación de *token relay* | Transitorio en token PASETO v4 (TTL 120 s) | Hash criptográfico SHA-256 unidireccional; nunca viaja texto claro al Hub. |
| **Agregados de panel (`shadow_stats.sqlite`)** | Calibración de falsos positivos por subgrupo y `reason_code` | Agregados anónimos diarios, **retención máxima 30 días** con purga automática | Solo contadores agregados; cero trazas, cero IPs y cero identificadores de usuario. |

### 2.2 Lista cerrada de sondas de entorno (Art. 5.3 ePrivacy)
KeroGuard lee **exclusivamente** tres propiedades técnicas estrictamente necesarias para accesibilidad y funcionamiento del servicio:
1. `matchMedia('(prefers-reduced-motion: reduce)')` (respeto WCAG 2.3.1).
2. `navigator.maxTouchPoints > 0` (distinción de subgrupo táctil para evitar falsos positivos en móvil).
3. Metadato `InputEvent.inputType` (detección no invasiva de autocompletado/gestores de contraseñas sin leer el valor).

**Prohibiciones técnicas verificadas en código:**
- **0** cookies de rastreo de terceros o entre sitios.
- **0** llamadas a APIs externas de terceros en tiempo de ejecución.
- **0** *browser fingerprinting* (sin Canvas, WebGL, AudioContext, enumeración de fuentes ni huellas de hardware).

### 2.3 Separación de Responsables en Modo Hub Multi-Tenant (Defensa Colectiva `opt-in`)
Cuando una agencia opera un único Hub KeroGuard para múltiples clientes (responsables del tratamiento distintos):
- Cada tenant posee su **propio archivo SQLite** (`kg_<site_id>.sqlite`) y sus **propias claves derivadas por KDF**.
- La defensa colectiva entre dominios está **desactivada por defecto (`optInCollective: false`)** y solo se activa explícitamente (`opt-in`) cuando los dominios pertenecen al mismo responsable del tratamiento o existe base jurídica documentada.

### 2.4 Accesibilidad y No Discriminación (WCAG 2.2 Nivel AA)
- Ninguna señal compartida con tecnologías de apoyo (teclado puro, NVDA, JAWS, VoiceOver, Voice Control, TalkBack, Switch Access, gestores de contraseñas) bloquea por sí sola.
- Todo usuario en zona gris dispone del **Camino de Costo Accesible** sin límites temporales y de una ruta visible de recuperación ante falsos positivos.
