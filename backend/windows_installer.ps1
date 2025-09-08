# Hidden Hydra - Windows Installer Script
# Execute como Administrador no PowerShell

param(
    [switch]$SkipPython = $false,
    [switch]$SkipDependencies = $false,
    [string]$InstallPath = "C:\HiddenHydra"
)

Write-Host "=== Hidden Hydra Anti-Ransomware Installation ===" -ForegroundColor Cyan
Write-Host "Instalando sistema de proteção avançada contra ransomware..." -ForegroundColor Yellow

# Verificar se está rodando como Administrador
if (-NOT ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Error "Este script deve ser executado como Administrador!"
    Write-Host "Clique com botão direito no PowerShell e selecione 'Executar como administrador'"
    exit 1
}

# Função para verificar se comando existe
function Test-Command($cmdname) {
    return [bool](Get-Command -Name $cmdname -ErrorAction SilentlyContinue)
}

# Função para criar diretórios com permissões
function New-SecureDirectory($path) {
    if (!(Test-Path $path)) {
        New-Item -ItemType Directory -Path $path -Force | Out-Null
        Write-Host "✓ Criado: $path" -ForegroundColor Green
    }
}

try {
    Write-Host "`n[1/8] Verificando pré-requisitos..." -ForegroundColor Blue
    
    # Verificar Python
    if (!$SkipPython) {
        if (!(Test-Command python)) {
            Write-Host "Python não encontrado. Instalando..." -ForegroundColor Yellow
            
            # Download e install Python
            $pythonUrl = "https://www.python.org/ftp/python/3.11.5/python-3.11.5-amd64.exe"
            $pythonInstaller = "$env:TEMP\python-installer.exe"
            
            Write-Host "Baixando Python 3.11.5..." -ForegroundColor Yellow
            Invoke-WebRequest -Uri $pythonUrl -OutFile $pythonInstaller
            
            Write-Host "Instalando Python (aguarde...)..." -ForegroundColor Yellow
            Start-Process -FilePath $pythonInstaller -ArgumentList "/quiet", "InstallAllUsers=1", "PrependPath=1", "Include_test=0" -Wait
            
            # Refresh PATH
            $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
            
            Remove-Item $pythonInstaller -Force
            Write-Host "✓ Python instalado com sucesso!" -ForegroundColor Green
        } else {
            Write-Host "✓ Python já instalado" -ForegroundColor Green
        }
    }

    Write-Host "`n[2/8] Criando estrutura de diretórios..." -ForegroundColor Blue
    
    # Criar diretórios principais
    New-SecureDirectory $InstallPath
    New-SecureDirectory "$InstallPath\logs"
    New-SecureDirectory "$InstallPath\yara_rules"
    New-SecureDirectory "$InstallPath\config"
    
    # Criar honeypots
    New-SecureDirectory "C:\honeypots"
    New-SecureDirectory "C:\honeypots\finance"
    New-SecureDirectory "C:\honeypots\database"
    New-SecureDirectory "C:\honeypots\personal"
    New-SecureDirectory "C:\honeypots\backup"
    
    # Configurar permissões para honeypots
    icacls "C:\honeypots" /grant "Todos:(OI)(CI)F" /T | Out-Null
    Write-Host "✓ Permissões configuradas para honeypots" -ForegroundColor Green

    Write-Host "`n[3/8] Instalando dependências Python..." -ForegroundColor Blue
    
    if (!$SkipDependencies) {
        # Atualizar pip
        python -m pip install --upgrade pip
        
        # Instalar dependências principais
        $dependencies = @(
            "psutil>=5.9.0",
            "watchdog>=3.0.0", 
            "requests>=2.28.0",
            "scikit-learn>=1.3.0",
            "numpy>=1.24.0",
            "cryptography>=41.0.0",
            "yara-python>=4.3.1",
            "pywin32>=306"
        )
        
        foreach ($dep in $dependencies) {
            Write-Host "Instalando $dep..." -ForegroundColor Yellow
            python -m pip install $dep --quiet
        }
        Write-Host "✓ Dependências instaladas" -ForegroundColor Green
    }

    Write-Host "`n[4/8] Criando arquivos de configuração..." -ForegroundColor Blue
    
    # Configuração principal
    $configContent = @{
        "ml_threshold" = 0.7
        "behavioral_weight" = 0.4
        "signature_weight" = 0.3
        "ml_weight" = 0.3
        "threat_intel_enabled" = $true
        "yara_enabled" = $true
        "update_interval" = 3600
        "honeypot_paths" = @(
            "C:\honeypots\finance",
            "C:\honeypots\database",
            "C:\honeypots\personal", 
            "C:\honeypots\backup"
        )
        "monitored_extensions" = @(
            ".doc", ".docx", ".xls", ".xlsx", ".pdf", 
            ".jpg", ".png", ".txt", ".csv", ".sql", 
            ".zip", ".rar", ".mp4", ".mp3"
        )
        "excluded_processes" = @(
            "explorer.exe", "svchost.exe", "system", 
            "winlogon.exe", "csrss.exe", "lsass.exe"
        )
        "log_level" = "INFO"
        "max_log_size_mb" = 100
        "dashboard_port" = 8080
    } | ConvertTo-Json -Depth 3
    
    $configContent | Out-File "$InstallPath\config.json" -Encoding UTF8
    Write-Host "✓ Arquivo de configuração criado" -ForegroundColor Green

    Write-Host "`n[5/8] Configurando Windows Defender..." -ForegroundColor Blue
    
    # Adicionar exclusões do Windows Defender
    try {
        Add-MpPreference -ExclusionPath "C:\honeypots" -ErrorAction SilentlyContinue
        Add-MpPreference -ExclusionPath $InstallPath -ErrorAction SilentlyContinue
        Write-Host "✓ Exclusões do Windows Defender configuradas" -ForegroundColor Green
    } catch {
        Write-Warning "Não foi possível configurar exclusões do Windows Defender (pode precisar de permissões especiais)"
    }

    Write-Host "`n[6/8] Configurando Firewall..." -ForegroundColor Blue
    
    try {
        # Remover regras existentes se houver
        Remove-NetFirewallRule -DisplayName "Hidden Hydra*" -ErrorAction SilentlyContinue
        
        # Criar novas regras
        New-NetFirewallRule -DisplayName "Hidden Hydra Dashboard" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow | Out-Null
        New-NetFirewallRule -DisplayName "Hidden Hydra Outbound" -Direction Outbound -Protocol TCP -RemotePort 443 -Action Allow | Out-Null
        Write-Host "✓ Regras de firewall configuradas" -ForegroundColor Green
    } catch {
        Write-Warning "Não foi possível configurar firewall automaticamente"
    }

    Write-Host "`n[7/8] Criando honeypots..." -ForegroundColor Blue
    
    # Criar script de honeypots
    $honeypotScript = @'
import os
import random
import string
from datetime import datetime

def create_decoy_content(size_kb=10):
    """Gera conteúdo falso realista"""
    templates = [
        "Usuario: admin\nSenha: 123456789\nBanco: Itau\n",
        "Nome,CPF,Senha\nJoao Silva,12345678901,minhasenha123\n",
        "SELECT * FROM usuarios WHERE senha = 'admin123';\n",
        "API_KEY=sk-1234567890abcdef\nSECRET=super_secret_key_2024\n"
    ]
    
    base_content = random.choice(templates)
    padding = ''.join(random.choices(string.ascii_letters + string.digits + ' \n', k=size_kb * 1024 - len(base_content)))
    return (base_content + padding).encode()

honeypot_dirs = [
    r'C:\honeypots\finance',
    r'C:\honeypots\database', 
    r'C:\honeypots\personal',
    r'C:\honeypots\backup'
]

file_templates = {
    'finance': ['Senhas_Bancarias.txt', 'Cartoes_Credito.xlsx', 'Dados_PIX.csv'],
    'database': ['backup_usuarios.sql', 'dados_clientes.db', 'senhas_sistema.txt'],
    'personal': ['Fotos_Pessoais.zip', 'Documentos_Importantes.pdf', 'Chaves_Privadas.txt'],
    'backup': ['Sistema_Completo.bak', 'Configuracoes.ini', 'Licencas_Software.txt']
}

print(f"[{datetime.now()}] Criando honeypots...")

for directory in honeypot_dirs:
    dir_name = os.path.basename(directory)
    templates = file_templates.get(dir_name, ['arquivo_importante.txt'])
    
    for template in templates:
        file_path = os.path.join(directory, template)
        try:
            with open(file_path, 'wb') as f:
                f.write(create_decoy_content(random.randint(5, 20)))
            print(f"✓ Criado: {file_path}")
        except Exception as e:
            print(f"✗ Erro ao criar {file_path}: {e}")

print("Honeypots criados com sucesso!")
'@
    
    $honeypotScript | Out-File "$InstallPath\create_honeypots.py" -Encoding UTF8
    
    # Executar criação de honeypots
    Set-Location $InstallPath
    python create_honeypots.py
    Write-Host "✓ Honeypots criados" -ForegroundColor Green

    Write-Host "`n[8/8] Configurando como serviço Windows..." -ForegroundColor Blue
    
    # Criar arquivo do serviço
    $serviceScript = @"
import win32serviceutil
import win32service
import win32event
import subprocess
import os
import sys
import logging

class HiddenHydraService(win32serviceutil.ServiceFramework):
    _svc_name_ = "HiddenHydra"
    _svc_display_name_ = "Hidden Hydra Anti-Ransomware"
    _svc_description_ = "Sistema avançado de proteção contra ransomware com IA"

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.process = None
        
        # Configurar logging
        logging.basicConfig(
            filename=r'$InstallPath\logs\service.log',
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s'
        )

    def SvcStop(self):
        logging.info("Parando serviço Hidden Hydra...")
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.hWaitStop)
        if self.process:
            self.process.terminate()
            logging.info("Processo terminado")

    def SvcDoRun(self):
        logging.info("Iniciando serviço Hidden Hydra...")
        try:
            os.chdir(r'$InstallPath')
            
            # Verificar se arquivo principal existe
            main_script = os.path.join(r'$InstallPath', 'enhanced_detection_engine.py')
            if not os.path.exists(main_script):
                main_script = os.path.join(r'$InstallPath', 'anti_ransomware.py')
            
            self.process = subprocess.Popen([
                sys.executable, main_script
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            logging.info("Processo iniciado com sucesso")
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)
            
        except Exception as e:
            logging.error(f"Erro ao iniciar serviço: {e}")

if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(HiddenHydraService)
"@
    
    $serviceScript | Out-File "$InstallPath\hidden_hydra_service.py" -Encoding UTF8
    
    try {
        # Instalar serviço
        Set-Location $InstallPath
        python hidden_hydra_service.py install
        
        # Configurar para inicialização automática
        sc.exe config HiddenHydra start= auto | Out-Null
        
        Write-Host "✓ Serviço instalado e configurado" -ForegroundColor Green
        
        # Tentar iniciar o serviço
        Write-Host "Iniciando serviço..." -ForegroundColor Yellow
        Start-Service -Name "HiddenHydra" -ErrorAction SilentlyContinue
        
        $serviceStatus = Get-Service -Name "HiddenHydra" -ErrorAction SilentlyContinue
        if ($serviceStatus -and $serviceStatus.Status -eq "Running") {
            Write-Host "✓ Serviço iniciado com sucesso!" -ForegroundColor Green
        } else {
            Write-Warning "Serviço instalado mas não iniciado automaticamente. Inicie manualmente: net start HiddenHydra"
        }
        
    } catch {
        Write-Warning "Não foi possível instalar como serviço: $($_.Exception.Message)"
        Write-Host "Você pode executar manualmente: python enhanced_detection_engine.py" -ForegroundColor Yellow
    }

    Write-Host "`n=== INSTALAÇÃO CONCLUÍDA COM SUCESSO! ===" -ForegroundColor Green
    Write-Host "`nInformações importantes:" -ForegroundColor Cyan
    Write-Host "• Diretório de instalação: $InstallPath" -ForegroundColor White
    Write-Host "• Honeypots localizados em: C:\honeypots\" -ForegroundColor White
    Write-Host "• Logs em: $InstallPath\logs\" -ForegroundColor White
    Write-Host "• Configuração: $InstallPath\config.json" -ForegroundColor White
    Write-Host "`nComandos úteis:" -ForegroundColor Cyan
    Write-Host "• Verificar status: sc query HiddenHydra" -ForegroundColor White
    Write-Host "• Parar serviço: net stop HiddenHydra" -ForegroundColor White  
    Write-Host "• Iniciar serviço: net start HiddenHydra" -ForegroundColor White
    Write-Host "• Ver logs: Get-Content '$InstallPath\logs\*.log' -Tail 20" -ForegroundColor White
    
    Write-Host "`n⚠️  ATENÇÃO: Configure seu antivírus para trabalhar em conjunto com o Hidden Hydra!" -ForegroundColor Yellow
    Write-Host "📊 Dashboard disponível em: http://localhost:8080 (quando implementado)" -ForegroundColor Cyan

} catch {
    Write-Error "Erro durante a instalação: $($_.Exception.Message)"
    Write-Host "`nPara suporte, inclua as informações:" -ForegroundColor Red
    Write-Host "• Versão do Windows: $((Get-WmiObject Win32_OperatingSystem).Caption)" -ForegroundColor White
    Write-Host "• PowerShell versão: $($PSVersionTable.PSVersion)" -ForegroundColor White
    Write-Host "• Erro detalhado: $($_.Exception.Message)" -ForegroundColor White
    exit 1
}

Write-Host "`nPressione qualquer tecla para continuar..." -ForegroundColor Gray
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")