# Bootstrap Pós-Instalação Windows LTSC (v1.0)

Pipeline modular em **Windows PowerShell 5.1 (64-bit, `FullLanguage`)** para reconstruir a camada de provisionamento UWP, runtimes legados, ecossistema Xbox/PC Game Pass e codecs em imagens Windows LTSC 2021 (`19044`), LTSC 2024 (`26100`/`26200`) e reparo de edições consumer (`19045`/`22631+`).

- **Fora de escopo**: Windows 10 LTSC 2019 (`17763` — aborta com `exit 2`), ativação/licenciamento do Windows, exclusões em antivírus/Defender, drivers e Windows Update.
- **Idioma**: código, comentários, help, logs e documentação em pt-BR.

## Estrutura do Repositório

```text
├── Executar-Bootstrap.cmd          # Launcher UAC + validação SHA-256 pré-MOTW + PS 5.1 RemoteSigned
├── Bootstrap-LTSC.ps1              # Orquestrador CLI e máquina de estados
├── manifest/
│   ├── manifest.json               # Manifesto congelado v1.0 (2026-12-30) com emendas C1-C4 e A1-A3
│   └── module-hashes.json          # SHA-256 dos módulos validado no -Resume (emenda C1)
├── src/
│   ├── Core/
│   │   ├── CodigosSaida.ps1        # Códigos 0..10 (C4) e mapeamento Softhe/Store-LTSC v1.1.3 (7.1)
│   │   ├── ProvedorSistema.ps1     # Abstração injetável de APIs Windows (testes multiplataforma)
│   │   ├── Logging.ps1             # JSONL estruturado + transcript + coleta AppXDeployment-Server
│   │   ├── ContratoEtapa.ps1       # detectar -> agir -> verificar -> registrar + parser HRESULT
│   │   ├── DeteccaoSistema.ps1     # Detecção via Registro (build, EditionID, edição N, ramo UWP)
│   │   ├── MaquinaEstados.ps1      # state.json atômico, ACL C1, tarefa/RunOnce (C2), anti-loop
│   │   ├── DownloadVerificacao.ps1 # Host pinado, SHA-256, signaturePolicy, MOTW pós-hash, offline
│   │   ├── ElevacaoSystem.ps1      # Elevação efêmera NT AUTHORITY\SYSTEM (reparo GamingServices 7.3)
│   │   ├── ClienteStoreCdn.ps1     # DisplayCatalog v7 / FE3 CDN, licença winget, C3, HRESULTs 7.9
│   │   └── AdaptadorStoreLtsc.ps1  # Adaptador verificado SHA-256 para Softhe/Store-LTSC v1.1.3
│   └── Phases/
│       ├── F0-Preflight.ps1        # Sistema, privilégio, 10 serviços (C2), políticas, relógio, A1
│       ├── F1-UwpBase.ps1          # Store, Purchase App, App Installer + licença XML, XboxIdentity
│       ├── F2-Runtimes.ps1         # VC++ AIO, NetFx3, .NET 4.8 (verify), .NET 10 (A3), DX, MFP (N)
│       ├── F3-Xbox.ps1             # Inbox _cw5n1h2txyewy, wlidsvc/TokenBroker, GamingServices, Xbox
│       ├── F4-Codecs.ps1           # HEVC OEM (sem compra), AV1/VP9/WebMedia/WebP/HEIF/Raw, fallback
│       └── F5-Validacao.ps1        # Matriz, serviços Xbox, log 24h, relatório JSON (A2, Resp. #3)
├── tools/
│   └── Sign-Modulos.ps1            # Assinatura Authenticode dos módulos .ps1/.psm1
└── tests/
    └── Run-Tests.ps1               # Suíte isolada cobrindo AST, PS 5.1, guardrails e matriz Seção 10
```

## Códigos de Saída (Tabela Canônica 0–10)

| Código | Significado |
|---|---|
| `0` | Concluído |
| `1` | Nada a fazer (estado já satisfeito) |
| `2` | Build ou edição não suportada (inclui `17763` / LTSC 2019) |
| `3` | Sem privilégio administrativo |
| `4` | Falha de rede ou download |
| `5` | Hash ou assinatura divergente |
| `6` | Serviço ou política bloqueando |
| `7` | Falha de instalação/registro AppX ou erro fatal com contexto *(emenda C4)* |
| `8` | Falha DISM |
| `9` | Reinício necessário, retomada armada |
| `10` | Concluído parcialmente, reparo pendente |

O mapeamento dos exit codes `0–9` de `Softhe/Store-LTSC v1.1.3` está implementado em `src/Core/CodigosSaida.ps1` (`ConvertFrom-StoreLtscExitCode`) e preserva `UpstreamExitCode` no JSONL.

## Emendas e Políticas Operacionais

- **C1 — ACL e vínculo da retomada (anti-LPE)**: `%ProgramData%\WindowsPostInstaller\` recebe ACL protegida (`SYSTEM` e `BUILTIN\Administrators` = FullControl; `BUILTIN\Users` = ReadAndExecute). A tarefa agendada `WindowsPostInstaller_Resume` (`AtLogOn`, `RunLevel Highest`, sem senha armazenada) aponta **somente** para `%ProgramData%\WindowsPostInstaller\runtime\Bootstrap-LTSC.ps1`, nunca para `%TEMP%` ou perfil de usuário. O fingerprint SHA-256 do XML da tarefa fica em `state.json`, todos os módulos são validados contra `manifest/module-hashes.json` no `-Resume`, e a tarefa é auto-removida no `finally` ao concluir definitivamente. **Importante**: a retomada aguarda o logon da conta administradora iniciadora; logon de outra conta não dispara nem falha o resume.
- **C2 — Serviço `Schedule`**: inventariado em F0. Se o Task Scheduler estiver desativado e `-FixServices` não for informado, o bootstrap degrada automaticamente para `RunOnce` com `WARN` sobre token filtrado/prompt UAC e registra a degradação no relatório F5.
- **C3 — Exceção de versão (`allowForceUpdateFromAnyVersion`)**: habilitada **somente** para `Microsoft.XboxIdentityProvider`, acionando `-ForceUpdateFromAnyVersion` exclusivamente na transição de esquema legado (`2017.*`) para atual (`12.*`), com `WARN` registrado. Demais pacotes mantêm a invariante estrita "sem downgrade".
- **A1 — Ponto de restauração**: se Proteção do Sistema estiver desativada, registra `WARN` e prossegue sem habilitar System Restore.
- **A2 — Limites do deploy offline (reportados em F5)**:
  - `winget`: funcional offline via XML de licença provisionado.
  - `Microsoft Store` e `Store Purchase App`: adquirem licença no primeiro acesso online.
  - Login Xbox e biblioteca Game Pass: exigem conectividade de rede e interação manual do usuário.
- **A3 — Pino `.NET Desktop Runtime 10`**: atualizado apenas por bump de versão/SHA-256 no `manifest/manifest.json` (`10.0.16`); proibida resolução dinâmica em runtime.
- **Exceção `sha256-only`**: restrita aos repacks `VisualCppRedist_AIO_x86_x64.exe` e `VisualCppRedist_AIO-arm64.exe` `v0.107.0` (e fallbacks/script autorizados explicitamente no manifesto), com host, tag e arquivo pinados e destaque automático no relatório F5. O slot `-SignedOnly` está reservado no manifesto para redistribuíveis VC++ individuais assinados pela Microsoft (roadmap).
- **MOTW**: a marca `Zone.Identifier` (`Unblock-File`) só é removida **após** conferência positiva de SHA-256 contra o manifesto, com registro individual no JSONL e relatório F5.

## Exemplos de Uso

### Via launcher CMD (recomendado — solicita elevação UAC e valida SHA-256 antes de desbloquear MOTW)

```cmd
REM Duplo clique ou execucao sem argumentos (pausa ao final)
Executar-Bootstrap.cmd

REM Simulacao sem efeito colateral
Executar-Bootstrap.cmd -DryRun

REM Repassando flags diretamente ao Bootstrap-LTSC.ps1
Executar-Bootstrap.cmd -FixServices -IncludeOptional
```

> O launcher usa Windows PowerShell 5.1 64-bit com `-ExecutionPolicy RemoteSigned` (sem `Bypass`). Se uma GPO (`AllSigned`) bloquear scripts não assinados, assine os módulos com `tools\Sign-Modulos.ps1`.

### Diretamente via PowerShell

```powershell
# Simulação sem efeito colateral em disco, registro ou serviços
.\Bootstrap-LTSC.ps1 -DryRun

# Execução padrão online (VC++ usa /aiV /gm2; Tarefa Agendada C1 para retomada)
.\Bootstrap-LTSC.ps1

# Reabilitar serviços desativados (AppXSvc, wlidsvc, Schedule etc.) e incluir opcionais
.\Bootstrap-LTSC.ps1 -FixServices -IncludeOptional

# Incluir runtimes legados (VC++ /ai /gm2), .NET Desktop 10 pinado e fallbacks LAV/Icaros
.\Bootstrap-LTSC.ps1 -IncludeLegacyRuntimes -InstallDotNetDesktop -EnableCodecFallback

# Usar backend alternativo Softhe/Store-LTSC v1.1.3 em F1
.\Bootstrap-LTSC.ps1 -F1Backend StoreLtsc

# Exportar bundle offline validado em máquina conectada
.\Bootstrap-LTSC.ps1 -DownloadOnly -ExportOffline D:\LTSC-Offline

# Executar em máquina isolada a partir do pacote offline
.\Bootstrap-LTSC.ps1 -Offline -Source D:\LTSC-Offline

# Gate de reinício manual (não reinicia automaticamente) e retomada posterior
.\Bootstrap-LTSC.ps1 -NoReboot
.\Bootstrap-LTSC.ps1 -Resume

# Opt-in para RunOnce (com WARN sobre UAC) ou override temporário de políticas
.\Bootstrap-LTSC.ps1 -ResumeMode RunOnce
.\Bootstrap-LTSC.ps1 -AllowPolicyOverride
.\Bootstrap-LTSC.ps1 -RevertPolicies
```

## Layout do Diretório Offline (`-Offline -Source <DIR>`)

```text
<OfflineRoot>\
├── manifest.json
├── store\
│   ├── store-packages.json
│   ├── Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml
│   └── *.msixbundle / *.appxbundle / *.appx
├── runtimes\
│   ├── VisualCppRedist_AIO_x86_x64.exe (ou -arm64.exe)
│   ├── directx_Jun2010_redist.exe
│   └── windowsdesktop-runtime-10.0.16-win-<arch>.exe (opcional)
├── sxs\        # Conteúdo de <ISO>:\sources\sxs para NetFx3
└── fod\        # Obrigatório somente em edição N (ISO Languages and Optional Features)
```

## Assinatura dos Módulos (Sem `-ExecutionPolicy Bypass`)

```powershell
# Certificado corporativo
.\tools\Sign-Modulos.ps1 -Thumbprint <THUMBPRINT>

# Laboratório (self-signed)
.\tools\Sign-Modulos.ps1 -GerarCertificadoLaboratorio
```

## Testes Automatizados e Matriz de Validação em VM

```powershell
pwsh -NoProfile -NonInteractive -File .\tests\Run-Tests.ps1
```

Checklist manual obrigatório em VM após execução (Seção 10):
1. Login com conta Microsoft no app Xbox e na Microsoft Store.
2. Biblioteca do PC Game Pass visível.
3. Captura do Game Bar utilizando codificador de hardware (não software).
4. Em edição N (`EnterpriseSN`), validar cenário de logon com conta distinta do operador após gate de reinício (o resume deve aguardar sem falhar e sem remover `state.json`/tarefa).
5. No primeiro smoke test Windows do `VisualCppRedist_AIO_*.exe`, registrar no JSONL os switches observados e o comportamento real do SFX.
