# Firma digital del .exe

Sin firma digital, Windows SmartScreen, los navegadores y los antivirus desconfian de cada version nueva de `DBD-Auditoria.exe`. Desde agosto de 2024 ni siquiera un certificado EV da confianza inmediata: la reputacion se gana por archivo con descargas, pero la firma es el primer requisito.

El repositorio ya esta preparado:

- Licencia MIT (aprobada por OSI).
- El `.exe` es C# nativo (no lanza PowerShell ni ejecuta scripts en memoria).
- GitHub Actions compila el `.exe` desde el codigo publico ([`.github/workflows/build.yml`](.github/workflows/build.yml)) y publica la Release al subir una etiqueta `vX.Y.Z`.
- El paso de firma con SignPath ya esta en el workflow y se activa solo cuando se configuren las variables de abajo.

## Opcion 1: SignPath Foundation (gratis para codigo abierto)

> **Riesgo:** entre sus condiciones dice *"No hacking or security-diagnosis tools"*. Una auditoria anti-trampas podria considerarse herramienta de diagnostico de seguridad, asi que pueden rechazar la solicitud. Conviene explicar en la solicitud que es una herramienta de solo lectura para organizadores de torneos, que no modifica el sistema ni envia datos.

Requisitos que tiene que cumplir el dueno del repositorio:

1. Activar la verificacion en dos pasos (MFA) en GitHub y en SignPath.
2. Solicitar el ingreso en <https://signpath.org/apply> con el enlace del repositorio.
3. Si aprueban, en SignPath:
   - Crear el proyecto (por ejemplo `dbd-auditoria-torneo`) vinculado al sistema de compilacion de confianza **GitHub.com**.
   - Crear la politica de firma (por ejemplo `release-signing`) con aprobacion manual.
   - Crear la configuracion de artefacto: el artefacto llega como `.zip` con `DBD-Auditoria.exe` en la raiz. Fijar los metadatos: nombre de producto `dbd-auditoria-torneo` y version igual a la del archivo.
   - Crear un token de API para un usuario con permiso de *submitter*.
4. En GitHub > Settings > Secrets and variables > Actions:
   - **Variables:** `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_SIGNING_POLICY_SLUG`.
   - **Secreto:** `SIGNPATH_API_TOKEN`.
5. Agregar al README la politica de firma exigida (texto abajo).
6. Subir una etiqueta nueva (`git tag v2.1.1 && git push origin v2.1.1`). El workflow compila, pide la firma, alguien la aprueba en SignPath y se publica la Release firmada.

Texto para el README cuando aprueben (redaccion exigida por SignPath):

```markdown
## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)

- Committers and reviewers: [RodolfoXiloj](https://github.com/RodolfoXiloj)
- Approvers: [RodolfoXiloj](https://github.com/RodolfoXiloj)

Privacy policy: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.
```

El editor que veran los jugadores sera **SignPath Foundation**.

## Opcion 2: certificado propio (si SignPath rechaza)

Un certificado de firma de codigo a tu nombre, por ejemplo *Certum Open Source Code Signing* (para personas, en la nube SimplySign, 1 ano) o un certificado OV comercial (unos US$300-510 al ano). Con el certificado instalado en Windows se firma sin instalar herramientas:

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
Set-AuthenticodeSignature -FilePath .\dist\DBD-Auditoria.exe -Certificate $cert -HashAlgorithm SHA256 -TimestampServer 'http://time.certum.pl'
```

Despues se publica el `.exe` firmado y su nuevo SHA-256.

## Mientras tanto: reportar el falso positivo a Microsoft

Cuando Defender marca una version, el dueno del repositorio puede enviarla como falso positivo en <https://www.microsoft.com/en-us/wdsi/filesubmission>:

1. Elegir **Software developer** e iniciar sesion con una cuenta Microsoft.
2. Producto: *Microsoft Defender Antivirus*. Subir `DBD-Auditoria.exe`.
3. Marcar **Incorrectly detected as malware/malicious** y poner el nombre de la deteccion que mostro Windows.
4. En comentarios: *"Open-source, read-only anti-cheat audit tool for Dead by Daylight tournaments. Source and GitHub Actions build: https://github.com/RodolfoXiloj/dbd-auditoria-torneo"*.

Microsoft suele responder en horas o pocos dias y quita la deteccion para ese archivo. Hay que repetirlo con cada version nueva hasta tener firma y reputacion.
