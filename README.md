# Auditoria anti-trampas para torneos de Dead by Daylight

Herramienta de **solo lectura** para revisar el PC de un jugador antes de una partida de torneo o cuando hay una denuncia. Busca rastros de cheats externos (loaders tipo Exidor, drivers BYOVD), unlockers por intercepcion SSL, mods de `.pak`, `.ini` alterados, macros y lag switch.

- **No borra, mueve, instala ni cambia nada.** Solo lee.
- **No envia datos a ningun lado.** El reporte se guarda en el Escritorio del jugador y el lo entrega al organizador.
- **Codigo abierto (licencia MIT):** el `.exe` es un programa C# nativo ([`src/`](src)) y [`dbd-torneo-auditoria.ps1`](dbd-torneo-auditoria.ps1) es el mismo analisis en forma de script. Los dos dan los mismos hallazgos.
- **Compilado por GitHub:** cada `.exe` de [Releases](../../releases/latest) lo compila GitHub Actions a partir de este codigo ([workflow](.github/workflows/build.yml)).

## Uso para jugadores

1. Descarga `DBD-Auditoria.exe` desde [Releases](../../releases/latest).
2. *(Opcional, recomendado)* Verifica que el archivo no fue alterado. En PowerShell:
   ```powershell
   Get-FileHash .\DBD-Auditoria.exe -Algorithm SHA256
   ```
   El resultado debe coincidir con `SHA256SUMS.txt` de la misma release.
3. Haz doble clic y acepta el aviso de Administrador (UAC).
4. Al terminar, muestra en pantalla el **SHA-256 del reporte** y envia el archivo `DBD_Auditoria_<NOMBRE-DEL-PC>_<fecha>.txt` que queda en tu Escritorio.

> **Aviso de Windows:** el `.exe` todavia no tiene firma digital (ver [FIRMA.md](FIRMA.md)), asi que Windows puede mostrar *"Windows protegio su PC"*. Pulsa **Mas informacion -> Ejecutar de todas formas**. Si un antivirus lo bloquea, verifica el SHA-256 contra la Release y avisa al organizador. Si prefieres no ejecutar un `.exe`, usa el script directamente (abajo).

### Sin el .exe (script)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\dbd-torneo-auditoria.ps1
```

El script pide permisos de Administrador por si solo.

### Parametros

| Parametro | Uso |
| --- | --- |
| `-GamePath "D:\...\Dead by Daylight"` | Si el juego esta en una carpeta que no se detecta sola (varias rutas separadas por `;`). |
| `-HoursBack 48` | Amplia la ventana de historial reciente (por defecto 24 horas). |
| `-OutputPath "C:\ruta\reporte.txt"` | Cambia donde se guarda el reporte. |
| `-NoPause` | No espera ENTER al final. |

Funcionan igual con el `.exe`: `DBD-Auditoria.exe -GamePath "D:\Juegos\Dead by Daylight"`.

## Que revisa

1. **Anti-manipulacion:** reinicio reciente, borrado de registros de eventos (104/1102), TestSigning / NoIntegrityChecks / depuracion de kernel, Secure Boot, HVCI, lista de bloqueo de drivers vulnerables, Prefetch/SysMain y Defender (tiempo real, exclusiones agregadas, detecciones de HackTool / VulnerableDriver).
2. **Procesos:** cheats, proxies, lag switch y macros por nombre, ruta e informacion de version (detecta AutoHotkey compilado o renombrado), software de perifericos con macros, procesos desde Temp/Descargas/USB, archivos de macros y arranque automatico.
3. **Drivers:** evento 7045 (30 dias), drivers cargados y registrados (BYOVD, WinDivert, Interception, Cheat Engine), filtros de teclado/raton y drivers bloqueados por Code Integrity.
4. **Historial de ejecucion:** BAM/DAM (incluye ejecutables borrados), UserAssist, Prefetch, MuiCache, artefactos en Temp/AppData/Descargas, Papelera y memorias USB.
5. **Instalacion de DBD** (Steam, Epic, Xbox/Game Pass): carpeta `~mods`, paks `_P`, `.pak` sin `.sig`, archivos modificados despues de la ultima actualizacion, DLL proxy / ReShade / ASI en `Binaries` y opciones de lanzamiento (`-ini:`, `ExecCmds`).
6. **Archivos .ini:** CVars graficos y de FOV prohibidos (niebla, sombras, etc.), consola habilitada y archivos en solo lectura.
7. **Red:** certificados raiz de intercepcion (Fiddler, mitmproxy, Charles, Titanium...), proxies, archivo `hosts` y reglas de Firewall.
8. **Easy Anti-Cheat:** servicios y errores recientes en sus logs.

## Como leer el reporte

| Nivel | Significado |
| --- | --- |
| `CRITICO` | Rastro directo de trampa (cheat activo, mod de pak, `.ini` con CVars prohibidos, proxy local, driver de cheat...). |
| `ADVERTENCIA` | Requiere revision manual: puede ser legitimo (por ejemplo, software de RGB, el driver de HWiNFO/CPU-Z/FanControl o un programa en Descargas). El reporte indica que comprobar en pantalla. |
| `INFO` | Contexto, sin indicio de trampa. |

Veredicto final: **ROJO** (hay criticos), **AMARILLO** (solo advertencias), **VERDE** (sin hallazgos) o **INCOMPLETO** (se ejecuto sin Administrador; repetir).

## Limites

Ningun programa de usuario detecta todo. Esta herramienta **no** detecta:

- cheats de kernel cargados en memoria sin rastro en disco,
- hardware DMA,
- macros guardadas en la memoria del raton o teclado,
- lag switch fisico en el router,
- equipos limpiados y reiniciados antes de la revision.

Un veredicto **VERDE no prueba inocencia**. La decision debe combinar el reporte con la grabacion de la partida (VOD/POV) y la regla del torneo.

## Compilar el .exe

El `.exe` oficial lo compila GitHub Actions al subir una etiqueta `vX.Y.Z`, que tambien publica la Release con su SHA-256. Para compilarlo en tu PC (Windows 10/11; usa `csc.exe` de .NET Framework 4, incluido en Windows; no instala nada):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build-exe.ps1
```

Genera `dist\DBD-Auditoria.exe`: un programa .NET nativo con un manifiesto que pide Administrador. No abre PowerShell ni ejecuta scripts. La version sale de `$ScriptVersion` en el `.ps1`. Si cambias una revision, cambiala en `src/` y en el `.ps1` para que sigan dando lo mismo.

## Licencia

[MIT](LICENSE).
