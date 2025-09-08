# Hidden Hydra - Guia de Configuração Windows

## Pré-requisitos

### 1. Sistema Operacional
- Windows 10/11 ou Windows Server 2019/2022
- 8GB RAM (mínimo 4GB)
- 50GB espaço livre em disco
- Permissões de Administrador

### 2. Dependências do Sistema
```powershell
# Executar como Administrador no PowerShell

# Instalar Python 3.8+
# Baixar de: https://www.python.org/downloads/
# Durante instalação, marcar "Add Python to PATH"

# Verificar instalação
python --version
pip --version

# Instalar Visual C++ Build Tools (necessário para algumas bibliotecas)
# Baixar de: https://visualstudio.microsoft.com/visual-cpp-build-tools/
```

## Instalação Passo a Passo

### Etapa 1: Download e Configuração Inicial

```powershell
# 1. Criar diretório do sistema
mkdir C:\HiddenHydra
cd C:\HiddenHydra

# 2. Baixar arquivos do projeto (ou copiar manualmente)
# Colocar todos os arquivos Python na pasta C:\HiddenHydra

# 3. Instalar dependências Python
pip install -r requirements.txt

# 4. Verificar instalação das dependências
python -c "import psutil, watchdog, requests, yara, sklearn; print('Todas dependências instaladas com sucesso')"
```

### Etapa 2: Configuração de Diretórios

```powershell
# Criar diretórios para honeypots
mkdir C:\honeypots\finance
mkdir C:\honeypots\database  
mkdir C:\honeypots\personal
mkdir C:\honeypots\backup

# Criar diretório de logs
mkdir C:\logs\hidden-hydra

# Criar diretório para regras YARA
mkdir C:\HiddenHydra\yara_rules

# Definir permissões adequadas
icacls C:\honeypots /grant:r "Todos":(OI)(CI)F
icacls C:\logs\hidden-hydra /grant:r "Administradores":(OI)(CI)F
```

### Etapa 3: Configuração do Windows Defender

```powershell
# Executar como Administrador

# Adicionar exclusões para honeypots (para permitir monitoramento)
Add-MpPreference -ExclusionPath "C:\honeypots"

# Adicionar exclusão para logs
Add-MpPreference -ExclusionPath "C:\logs\hidden-hydra"

# Adicionar exclusão para executável do Hidden Hydra
Add-MpPreference -ExclusionPath "C:\HiddenHydra"

# IMPORTANTE: Não desabilitar Windows Defender completamente
# Hidden Hydra trabalha em conjunto com outras soluções
```

### Etapa 4: Configuração de Firewall

```powershell
# Criar regras de firewall para comunicação
New-NetFirewallRule -DisplayName "Hidden Hydra Dashboard" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow

# Permitir comunicação com APIs de threat intelligence
New-NetFirewallRule -DisplayName "Hidden Hydra Threat Intel" -Direction Outbound -Protocol TCP -RemotePort 443 -Action Allow
```

### Etapa 5: Configuração como Serviço Windows

```powershell
# Instalar dependências para serviço
pip install pywin32

# Criar arquivo de serviço (hidden_hydra_service.py)
```

Criar arquivo `C:\HiddenHydra\hidden_hydra_service.py`:

```python
import win32serviceutil
import win32service
import win32event
import subprocess
import os
import sys

class HiddenHydraService(win32serviceutil.ServiceFramework):
    _svc_name_ = "HiddenHydra"
    _svc_display_name_ = "Hidden Hydra Anti-Ransomware"
    _svc_description_ = "Sistema de proteção avançada contra ransomware"

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.process = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.hWaitStop)
        if self.process:
            self.process.terminate()

    def SvcDoRun(self):
        os.chdir(r'C:\HiddenHydra')
        self.process = subprocess.Popen([
            sys.executable, 'enhanced_detection_engine.py'
        ])
        win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)

if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(HiddenHydraService)
```

### Etapa 6: Instalação e Inicialização do Serviço

```powershell
# Instalar serviço
cd C:\HiddenHydra
python hidden_hydra_service.py install

# Configurar para inicialização automática
sc config HiddenHydra start= auto

# Iniciar serviço
net start HiddenHydra

# Verificar status
sc query HiddenHydra
```

## Configuração de Honeypots

### Criar Arquivos Isca

```powershell
# Script para criar honeypots atrativos
```

Criar `C:\HiddenHydra\create_honeypots.py`:

```python
import os
import random
import string

honeypot_dirs = [
    r'C:\honeypots\finance',
    r'C:\honeypots\database', 
    r'C:\honeypots\personal',
    r'C:\honeypots\backup'
]

# Nomes de arquivos atrativos para ransomware
file_templates = [
    'Passwords.txt', 'Banking_Info.xlsx', 'Credit_Cards.csv',
    'Employee_Data.xlsx', 'Financial_Report_2024.pdf',
    'Database_Backup.sql', 'Private_Keys.txt', 'Wallet.dat',
    'Confidential_Documents.zip', 'Personal_Photos.zip'
]

def create_decoy_content(size_kb=10):
    """Gera conteúdo falso para arquivos isca"""
    content = ''.join(random.choices(string.ascii_letters + string.digits, k=size_kb * 1024))
    return content.encode()

# Criar honeypots
for directory in honeypot_dirs:
    os.makedirs(directory, exist_ok=True)
    
    for template in file_templates[:5]:  # 5 arquivos por diretório
        file_path = os.path.join(directory, template)
        with open(file_path, 'wb') as f:
            f.write(create_decoy_content())
        print(f"Criado: {file_path}")

print("Honeypots criados com sucesso!")
```

```powershell
# Executar criação de honeypots
python create_honeypots.py
```

## Teste e Verificação

### Teste de Funcionamento

```powershell
# 1. Verificar se serviço está rodando
sc query HiddenHydra

# 2. Verificar logs
Get-Content C:\logs\hidden-hydra\*.log -Tail 20

# 3. Teste de honeypot (CUIDADO: apenas em ambiente de teste)
# Renomear um arquivo na pasta de honeypot
ren "C:\honeypots\finance\Passwords.txt" "C:\honeypots\finance\Passwords.txt.test"
```

### Monitoramento

```powershell
# Verificar uso de CPU/memória
Get-Process | Where-Object {$_.ProcessName -like "*python*"}

# Monitorar logs em tempo real
Get-Content C:\logs\hidden-hydra\threats.log -Wait

# Verificar conectividade com threat intelligence
Test-NetConnection api.virustotal.com -Port 443
```

## Configuração Avançada

### Configurar Threshold de Detecção

Editar `C:\HiddenHydra\config.json`:

```json
{
  "ml_threshold": 0.7,
  "behavioral_weight": 0.4,
  "signature_weight": 0.3,
  "ml_weight": 0.3,
  "threat_intel_enabled": true,
  "yara_enabled": true,
  "update_interval": 3600,
  "honeypot_paths": [
    "C:\\honeypots\\finance",
    "C:\\honeypots\\database", 
    "C:\\honeypots\\personal",
    "C:\\honeypots\\backup"
  ],
  "monitored_extensions": [
    ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".jpg", ".png", 
    ".txt", ".csv", ".sql", ".zip", ".rar"
  ],
  "excluded_processes": [
    "explorer.exe", "svchost.exe", "system", "winlogon.exe"
  ]
}
```

### Integração com SIEM

Para integração com sistemas SIEM:

```powershell
# Configurar Windows Event Log forwarding
wecutil qc

# Criar custom event source
New-EventLog -LogName Application -Source "HiddenHydra"
```

## Troubleshooting

### Problemas Comuns

1. **Erro de Permissões**
   ```powershell
   # Executar PowerShell como Administrador
   # Verificar UAC settings
   ```

2. **Dependências não instaladas**
   ```powershell
   pip install --upgrade pip
   pip install -r requirements.txt --force-reinstall
   ```

3. **Serviço não inicia**
   ```powershell
   # Verificar logs do Windows
   Get-EventLog -LogName System -Source "Service Control Manager" -Newest 10
   ```

4. **Performance Issues**
   ```powershell
   # Ajustar prioridade do processo
   Get-Process python | Set-ProcessPriority -Priority Normal
   ```

## Atualizações e Manutenção

### Atualização Manual

```powershell
# Parar serviço
net stop HiddenHydra

# Backup configuração
copy C:\HiddenHydra\config.json C:\HiddenHydra\config.json.bak

# Atualizar arquivos
# (substituir arquivos .py atualizados)

# Reiniciar serviço
net start HiddenHydra
```

### Limpeza de Logs

```powershell
# Script de limpeza automática (agendar no Task Scheduler)
forfiles /p "C:\logs\hidden-hydra" /s /m *.log /d -30 /c "cmd /c del @path"
```

## Suporte e Logs

- **Logs principais**: `C:\logs\hidden-hydra\`
- **Configuração**: `C:\HiddenHydra\config.json`
- **Database**: `C:\HiddenHydra\enhanced_threats.db`
- **Status do serviço**: `sc query HiddenHydra`

Para suporte técnico, incluir sempre:
1. Versão do Windows
2. Logs dos últimos 24h
3. Configuração atual (config.json)
4. Descrição detalhada do problema