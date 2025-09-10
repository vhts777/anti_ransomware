# Hidden Hydra - Sistema Anti-Ransomware

## Configuração em Ambiente Windows Virtual

### 🖥️ Pré-requisitos da Máquina Virtual

#### Especificações Mínimas da VM:
- **SO**: Windows 10/11 ou Windows Server 2019/2022
- **RAM**: 8GB (mínimo 4GB)
- **Armazenamento**: 50GB disponíveis
- **Processador**: 2 cores virtuais (4 recomendado)
- **Rede**: Conexão com internet ativa

### 📦 Instalação Automática

```powershell
# Execute como Administrador
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
.\backend\windows_installer.ps1
```

### 🔧 Configuração Manual Passo a Passo

#### Etapa 1: Preparação do Sistema
```powershell
# Abrir PowerShell como Administrador
systeminfo | findstr /B /C:"OS Name" /C:"OS Version"
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine
```

#### Etapa 2: Instalação do Python
```powershell
# Instalar Python 3.11+ via Microsoft Store ou python.org
# IMPORTANTE: Marcar "Add Python to PATH"
python --version
pip --version
```

#### Etapa 3: Configuração de Diretórios
```powershell
New-Item -ItemType Directory -Path "C:\HiddenHydra" -Force
New-Item -ItemType Directory -Path "C:\HiddenHydra\logs" -Force
New-Item -ItemType Directory -Path "C:\honeypots\finance" -Force
New-Item -ItemType Directory -Path "C:\honeypots\database" -Force
New-Item -ItemType Directory -Path "C:\honeypots\personal" -Force
New-Item -ItemType Directory -Path "C:\honeypots\backup" -Force
```

#### Etapa 4: Instalação das Dependências
```powershell
cd C:\HiddenHydra
# Copiar arquivos .py do backend para C:\HiddenHydra
pip install --upgrade pip
pip install -r requirements.txt
```

#### Etapa 5: Configuração de Segurança
```powershell
# Exclusões do Windows Defender
Add-MpPreference -ExclusionPath "C:\HiddenHydra"
Add-MpPreference -ExclusionPath "C:\honeypots"

# Regras de firewall
New-NetFirewallRule -DisplayName "Hidden Hydra" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
```

#### Etapa 6: Criação dos Honeypots
```powershell
python create_honeypots.py
Get-ChildItem C:\honeypots -Recurse
```

#### Etapa 7: Configuração como Serviço
```powershell
pip install pywin32
python hidden_hydra_service.py install
sc config HiddenHydra start= auto
net start HiddenHydra
```

### 🔍 Verificação da Instalação
```powershell
sc query HiddenHydra
Get-Content C:\HiddenHydra\logs\hidden_hydra.log -Tail 10
Test-NetConnection api.virustotal.com -Port 443
```

### 🛠️ Troubleshooting
- Execute sempre como Administrador
- Verifique se Python está no PATH
- Reinstale dependências se necessário: `pip install -r requirements.txt --force-reinstall`

### 📞 Suporte
- **Logs**: `C:\HiddenHydra\logs\`
- **Config**: `C:\HiddenHydra\config.json`
- **Database**: `C:\HiddenHydra\enhanced_threats.db`