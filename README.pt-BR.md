# Bootstrap pós-instalação para Windows LTSC (v1.0)

**Idioma:** [English (US)](README.md) | Português (BR)

Este repositório reúne um conjunto modular de scripts em **Windows PowerShell 5.1 (64 bits, `FullLanguage`)** que prepara instalações limpas do Windows LTSC 2021 (`19044`) e do Windows LTSC 2024 (`26100` e `26200`). O processo reconstrói a camada de provisionamento UWP, instala runtimes legados, configura o ecossistema Xbox e PC Game Pass e adiciona codecs de vídeo e imagem. Em edições domésticas ou corporativas comuns (`19045` e `22631+`), o mesmo fluxo atua em modo de reparo quando a Microsoft Store está ausente ou corrompida.

Para iniciar com um duplo clique ou pela linha de comando, execute [`Run-Bootstrap.cmd`](Run-Bootstrap.cmd). O arquivo solicita elevação de administrador (UAC), valida a integridade SHA-256 dos módulos antes de desbloquear a marca de download e inicia o [`Bootstrap-LTSC.ps1`](Bootstrap-LTSC.ps1) sem exigir alteração permanente na política de execução do Windows.

## Escopo e limites

- **Suportado:** Windows 10 LTSC 2021 (`19044`), Windows 11 LTSC 2024 (`26100` e `26200`) e reparo de edições domésticas e comerciais (`19045` e `22631+`).
- **Fora de escopo:** Windows 10 LTSC 2019 (`17763`, que encerra com código `2`), ativação ou licenciamento do Windows, criação de exclusões no Microsoft Defender ou em outros antivírus, instalação de drivers e execução do Windows Update.
- **Padrão de idioma:** código, nomes de arquivo, comentários e logs padrão seguem **`en-US`**. Na inicialização interativa sem `-Language`, o script pergunta ao operador se deseja `[1] en-US (English)` ou `[2] pt-BR (Português)` (padrão `1`). A escolha fica gravada em `state.json` para preservação automática no `-Resume`. A documentação principal em inglês está em [`README.md`](README.md).

## Início rápido

### Instalação em linha única via `iex` (PowerShell elevado)

Abra o PowerShell como Administrador e execute:

```powershell
irm https://raw.githubusercontent.com/opydigital/windows-post-installer/main/install.ps1 | iex
```

Para informar parâmetros (por exemplo, simulação ou idioma pré-selecionado):

```powershell
$global:WpiInstallArgs = @{ DryRun = $true; Language = 'pt-BR' }
irm https://raw.githubusercontent.com/opydigital/windows-post-installer/main/install.ps1 | iex
```

O script `install.ps1` baixa o pacote da release mais recente e o arquivo `SHA256SUMS.txt` de hosts HTTPS fixados do GitHub, confere o SHA-256 do arquivo compactado, valida cada módulo extraído contra `manifest\module-hashes.json` antes de remover a marca MOTW (`Zone.Identifier`) e inicia o `Bootstrap-LTSC.ps1` com `-ExecutionPolicy RemoteSigned`.

### Execução direta no Windows (pacote baixado)

1. Baixe e extraia o pacote da release em uma pasta local.
2. Execute `Run-Bootstrap.cmd` com duplo clique ou pelo prompt de comando.
3. Confirme o pedido de permissão de administrador (UAC) quando o Windows exibi-lo.
4. Escolha `[1] en-US` ou `[2] pt-BR` no menu inicial (pressione Enter para `en-US`).
5. Aguarde a conclusão. Se o computador for uma edição `N`, o processo instalará o Media Feature Pack, pedirá reinicialização e retomará automaticamente no próximo logon **da mesma conta administradora**.

Os logs, o relatório JSON final e o arquivo de estado (`state.json`) ficam em `%ProgramData%\WindowsPostInstaller\`.

Para simular as etapas sem alterar arquivos, registro ou serviços:

```cmd
Run-Bootstrap.cmd -DryRun
```

Para repassar opções diretamente ao script principal:

```cmd
Run-Bootstrap.cmd -FixServices -IncludeOptional
```

O inicializador abre o Windows PowerShell 5.1 de 64 bits com `-ExecutionPolicy RemoteSigned`, sem adotar políticas de contorno irrestrito. Quando uma diretiva de grupo (`AllSigned`) impedir scripts sem assinatura, assine os módulos com `tools\Sign-Modules.ps1`.

### Execução direta via PowerShell

```powershell
# Simulação sem efeito colateral em disco, registro ou serviços
.\Bootstrap-LTSC.ps1 -DryRun

# Execução padrão online (VC++ usa /aiV /gm2; tarefa agendada C1 controla a retomada)
.\Bootstrap-LTSC.ps1

# Reabilitar serviços desativados (AppXSvc, wlidsvc, Schedule e afins) e incluir opcionais
.\Bootstrap-LTSC.ps1 -FixServices -IncludeOptional

# Incluir runtimes legados (VC++ /ai /gm2), .NET Desktop 10 fixado e alternativas LAV/Icaros
.\Bootstrap-LTSC.ps1 -IncludeLegacyRuntimes -InstallDotNetDesktop -EnableCodecFallback

# Selecionar o mecanismo alternativo Softhe/Store-LTSC v1.1.3 na fase F1
.\Bootstrap-LTSC.ps1 -F1Backend StoreLtsc

# Baixar e exportar um pacote offline validado em uma máquina conectada
.\Bootstrap-LTSC.ps1 -DownloadOnly -ExportOffline D:\LTSC-Offline

# Executar em máquina isolada a partir do pacote offline
.\Bootstrap-LTSC.ps1 -Offline -Source D:\LTSC-Offline

# Controlar o reinício manualmente e retomar depois
.\Bootstrap-LTSC.ps1 -NoReboot
.\Bootstrap-LTSC.ps1 -Resume

# Optar por RunOnce (emite aviso sobre UAC) ou contornar políticas temporariamente
.\Bootstrap-LTSC.ps1 -ResumeMode RunOnce
.\Bootstrap-LTSC.ps1 -AllowPolicyOverride
.\Bootstrap-LTSC.ps1 -RevertPolicies
```

## Estrutura do repositório

```text
├── Run-Bootstrap.cmd          # Inicializador UAC com validação SHA-256 pré-MOTW e PS 5.1 RemoteSigned
├── Bootstrap-LTSC.ps1              # Orquestrador CLI e máquina de estados
├── manifest/
│   ├── manifest.json               # Manifesto congelado v1.0 (2026-12-30) com emendas C1-C4 e A1-A3
│   └── module-hashes.json          # Hashes SHA-256 verificados na retomada (emenda C1)
├── src/
│   ├── Core/
│   │   ├── ExitCodes.ps1        # Códigos 0..10 (C4) e conversão de Softhe/Store-LTSC v1.1.3 (7.1)
│   │   ├── SystemProvider.ps1     # Abstração injetável de APIs Windows para testes multiplataforma
│   │   ├── Logging.ps1             # Log JSONL estruturado, transcrição e coleta AppXDeployment-Server
│   │   ├── StepContract.ps1       # Fluxo detectar -> agir -> verificar -> registrar e leitura de HRESULT
│   │   ├── SystemDetection.ps1     # Leitura do Registro (build, EditionID, edição N e ramo UWP)
│   │   ├── StateMachine.ps1      # state.json atômico, ACL C1, tarefa ou RunOnce (C2) e antiloop
│   │   ├── DownloadVerification.ps1 # Host fixado, SHA-256, signaturePolicy, MOTW pós-hash e modo offline
│   │   ├── SystemElevation.ps1      # Elevação efêmera NT AUTHORITY\SYSTEM para reparo do Gaming Services (7.3)
│   │   ├── StoreCdnClient.ps1     # DisplayCatalog v7, CDN FE3, licença winget, C3 e HRESULTs 7.9
│   │   └── StoreLtscAdapter.ps1  # Adaptador com SHA-256 verificado para Softhe/Store-LTSC v1.1.3
│   └── Phases/
│       ├── F0-Preflight.ps1        # Sistema, privilégio, 10 serviços (C2), políticas, relógio e A1
│       ├── F1-UwpBase.ps1          # Store, Purchase App, App Installer com licença XML e XboxIdentity
│       ├── F2-Runtimes.ps1         # VC++ AIO, NetFx3, .NET 4.8, .NET 10 (A3), DirectX e MFP (N)
│       ├── F3-Xbox.ps1             # Apps internos _cw5n1h2txyewy, wlidsvc, TokenBroker, Gaming Services e Xbox
│       ├── F4-Codecs.ps1           # HEVC OEM sem compra, AV1, VP9, WebMedia, WebP, HEIF, Raw e alternativas
│       └── F5-Validation.ps1        # Matriz final, serviços Xbox, eventos de 24 h e relatório JSON (A2)
├── tools/
│   └── Sign-Modules.ps1            # Assinatura Authenticode dos módulos .ps1 e .psm1
└── tests/
    └── Run-Tests.ps1               # Suíte isolada de AST, PS 5.1, guardrails e matriz da seção 10
```

## Códigos de saída (tabela canônica 0–10)

| Código | Significado |
|---|---|
| `0` | Concluído |
| `1` | Nada a fazer (estado já satisfeito) |
| `2` | Build ou edição sem suporte (inclui `17763` / LTSC 2019) |
| `3` | Sem privilégio administrativo |
| `4` | Falha de rede ou download |
| `5` | Hash ou assinatura divergente |
| `6` | Serviço ou política bloqueando a execução |
| `7` | Falha de instalação ou registro AppX, ou erro fatal com contexto *(emenda C4)* |
| `8` | Falha no DISM |
| `9` | Reinício necessário com retomada armada |
| `10` | Concluído parcialmente, com reparo pendente |

A função `ConvertFrom-StoreLtscExitCode`, em `src/Core/ExitCodes.ps1`, converte os códigos `0–9` do projeto `Softhe/Store-LTSC v1.1.3` para a tabela acima e preserva `UpstreamExitCode` no log JSONL.

## Emendas e políticas operacionais

- **C1 (ACL e vínculo da retomada contra escalação local):** o diretório `%ProgramData%\WindowsPostInstaller\` recebe ACL protegida, com controle total para `SYSTEM` e `BUILTIN\Administrators` e leitura e execução para `BUILTIN\Users`. A tarefa agendada `WindowsPostInstaller_Resume` (`AtLogOn`, `RunLevel Highest`, sem senha armazenada) aponta exclusivamente para `%ProgramData%\WindowsPostInstaller\runtime\Bootstrap-LTSC.ps1`, nunca para `%TEMP%` ou perfis de usuário. O hash SHA-256 do XML da tarefa fica salvo em `state.json`, os módulos passam por conferência em `manifest/module-hashes.json` durante o `-Resume` e a tarefa é removida no bloco `finally` ao término definitivo. A retomada aguarda o logon da conta administradora que iniciou o processo; o logon de outra conta deixa o estado pendente sem falhar.
- **C2 (serviço `Schedule`):** o pré-voo F0 inventaria o Agendador de Tarefas. Quando `Schedule` estiver desativado e `-FixServices` estiver ausente, o processo recorre a `RunOnce`, emite aviso sobre token filtrado e UAC e registra essa degradação no relatório F5.
- **C3 (exceção de versão via `allowForceUpdateFromAnyVersion`):** habilitada exclusivamente para `Microsoft.XboxIdentityProvider`, a flag `-ForceUpdateFromAnyVersion` entra em uso quando o pacote muda do esquema legado (`2017.*`) para o atual (`12.*`), com registro de aviso. Todos os demais pacotes preservam a regra estrita contra downgrade.
- **A1 (ponto de restauração):** se a Proteção do Sistema estiver desativada, o script registra um aviso e continua sem ativar o recurso.
- **A2 (limites do modo offline relatados em F5):**
  - `winget` funciona offline com o XML de licença provisionado.
  - `Microsoft Store` e `Store Purchase App` adquirem licença no primeiro acesso online.
  - O login Xbox e a biblioteca Game Pass exigem rede e interação manual.
- **A3 (versão fixada do `.NET Desktop Runtime 10`):** a atualização ocorre exclusivamente por alteração de versão e SHA-256 no arquivo `manifest/manifest.json` (`10.0.16`). A resolução dinâmica em tempo de execução permanece proibida.
- **Exceção `sha256-only`:** restrita aos pacotes `VisualCppRedist_AIO_x86_x64.exe` e `VisualCppRedist_AIO-arm64.exe` `v0.107.0` e aos scripts ou alternativas explicitamente listados no manifesto, sempre com host, tag e nome de arquivo fixados e destaque no relatório F5. A flag `-SignedOnly` permanece reservada no manifesto para implementação futura com redistribuíveis individuais assinados pela Microsoft.
- **MOTW (`Zone.Identifier`):** o desbloqueio via `Unblock-File` ocorre exclusivamente depois da conferência positiva de SHA-256 contra o manifesto, com registro individual no JSONL e no relatório F5.

## Estrutura do diretório offline (`-Offline -Source <DIR>`)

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

## Assinatura dos módulos

Para ambientes sujeitos a diretivas que exigem scripts assinados:

```powershell
# Certificado corporativo
.\tools\Sign-Modules.ps1 -Thumbprint <THUMBPRINT>

# Certificado autoassinado de laboratório
.\tools\Sign-Modules.ps1 -NewLabCertificate
```

## Testes automatizados e validação manual em VM

Execute a suíte isolada de testes com:

```powershell
pwsh -NoProfile -NonInteractive -File .\tests\Run-Tests.ps1
```

No Windows PowerShell 5.1 nativo, substitua `pwsh` por `powershell.exe`.

Depois de rodar o bootstrap em uma máquina virtual Windows (Seção 10 do brief), confirme manualmente cinco itens:

1. Login com conta Microsoft no aplicativo Xbox e na Microsoft Store.
2. Biblioteca do PC Game Pass visível.
3. Captura do Game Bar com codificador de hardware.
4. Em edição `N` (`EnterpriseSN`), logon com outra conta após o reinício obrigatório, verificando que a retomada aguarda sem falhar e preserva `state.json` e a tarefa agendada.
5. No primeiro teste real do `VisualCppRedist_AIO_*.exe` no Windows, registro no JSONL dos parâmetros observados e do comportamento do instalador autoextraível.
