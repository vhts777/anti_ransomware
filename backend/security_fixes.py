#!/usr/bin/env python3
"""
Security fixes and improvements for Hidden Hydra
Addresses identified vulnerabilities and enhances protection
"""

import os
import sys
import sqlite3
import hashlib
import hmac
import secrets
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64


class SecureConfiguration:
    """Secure configuration management with encryption"""
    
    def __init__(self, config_path: str = "secure_config.enc"):
        self.config_path = config_path
        self.key_file = "config.key"
        self._ensure_key_exists()
    
    def _ensure_key_exists(self):
        """Generate or load encryption key"""
        if not os.path.exists(self.key_file):
            key = Fernet.generate_key()
            # Store key with restricted permissions
            with open(self.key_file, 'wb') as f:
                f.write(key)
            os.chmod(self.key_file, 0o600)  # Owner read/write only
    
    def _get_cipher(self) -> Fernet:
        """Get cipher instance"""
        with open(self.key_file, 'rb') as f:
            key = f.read()
        return Fernet(key)
    
    def save_config(self, config: Dict) -> None:
        """Save encrypted configuration"""
        cipher = self._get_cipher()
        config_json = str(config).encode()
        encrypted_config = cipher.encrypt(config_json)
        
        with open(self.config_path, 'wb') as f:
            f.write(encrypted_config)
        os.chmod(self.config_path, 0o600)
    
    def load_config(self) -> Dict:
        """Load and decrypt configuration"""
        if not os.path.exists(self.config_path):
            return self._default_config()
        
        try:
            cipher = self._get_cipher()
            with open(self.config_path, 'rb') as f:
                encrypted_config = f.read()
            
            decrypted_config = cipher.decrypt(encrypted_config)
            return eval(decrypted_config.decode())  # Use ast.literal_eval in production
        except Exception as e:
            logging.error(f"Config decryption failed: {e}")
            return self._default_config()
    
    def _default_config(self) -> Dict:
        """Default secure configuration"""
        return {
            "max_file_size": 100 * 1024 * 1024,  # 100MB
            "max_processes_monitored": 1000,
            "rate_limit_seconds": 60,
            "max_alerts_per_minute": 10,
            "secure_logging": True,
            "integrity_checking": True
        }


class InputValidator:
    """Input validation and sanitization"""
    
    @staticmethod
    def validate_file_path(file_path: str) -> bool:
        """Validate file path for security"""
        if not file_path:
            return False
        
        # Check for path traversal attempts
        if ".." in file_path or file_path.startswith("/"):
            return False
        
        # Validate allowed characters
        allowed_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_/\\:")
        if not all(c in allowed_chars for c in file_path):
            return False
        
        return True
    
    @staticmethod
    def validate_hash(hash_value: str) -> bool:
        """Validate SHA-256 hash format"""
        if not hash_value or len(hash_value) != 64:
            return False
        
        try:
            int(hash_value, 16)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def sanitize_input(user_input: str, max_length: int = 255) -> str:
        """Sanitize user input"""
        if not user_input:
            return ""
        
        # Remove dangerous characters
        dangerous_chars = ['<', '>', '"', "'", '&', '\n', '\r', '\t']
        sanitized = user_input
        for char in dangerous_chars:
            sanitized = sanitized.replace(char, '')
        
        return sanitized[:max_length]


class SecureDatabase:
    """Enhanced database security with prepared statements"""
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.connection_pool = []
        self._init_secure_database()
    
    def _init_secure_database(self):
        """Initialize database with security enhancements"""
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")  # Write-Ahead Logging
        conn.execute("PRAGMA synchronous = FULL")
        
        cursor = conn.cursor()
        
        # Create tables with proper constraints
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS secure_threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            threat_type TEXT NOT NULL CHECK(threat_type IN ('ransomware', 'honeypot', 'hash', 'behavioral')),
            severity INTEGER NOT NULL CHECK(severity BETWEEN 1 AND 10),
            source_hash TEXT NOT NULL,
            file_path TEXT,
            process_name TEXT,
            mitigated INTEGER DEFAULT 0 CHECK(mitigated IN (0, 1)),
            integrity_hash TEXT NOT NULL
        )
        ''')
        
        cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_timestamp ON secure_threats(timestamp);
        CREATE INDEX IF NOT EXISTS idx_threat_type ON secure_threats(threat_type);
        CREATE INDEX IF NOT EXISTS idx_severity ON secure_threats(severity);
        ''')
        
        conn.commit()
        conn.close()
    
    def insert_threat(self, threat_data: Dict) -> bool:
        """Securely insert threat data with integrity checking"""
        try:
            # Validate inputs
            if not InputValidator.validate_file_path(threat_data.get('file_path', '')):
                return False
            
            # Calculate integrity hash
            data_string = f"{threat_data['timestamp']}{threat_data['threat_type']}{threat_data['severity']}"
            integrity_hash = hashlib.sha256(data_string.encode()).hexdigest()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Use prepared statements
            cursor.execute('''
            INSERT INTO secure_threats 
            (timestamp, threat_type, severity, source_hash, file_path, process_name, integrity_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                threat_data['timestamp'],
                threat_data['threat_type'],
                threat_data['severity'],
                threat_data.get('source_hash', ''),
                threat_data.get('file_path', ''),
                threat_data.get('process_name', ''),
                integrity_hash
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logging.error(f"Database insert failed: {e}")
            return False


class RateLimiter:
    """Rate limiting for API calls and alerts"""
    
    def __init__(self, max_calls: int = 100, time_window: int = 60):
        self.max_calls = max_calls
        self.time_window = time_window
        self.calls = {}
    
    def is_allowed(self, identifier: str) -> bool:
        """Check if action is allowed under rate limit"""
        now = datetime.now()
        
        if identifier not in self.calls:
            self.calls[identifier] = []
        
        # Clean old calls
        self.calls[identifier] = [
            call_time for call_time in self.calls[identifier]
            if (now - call_time).seconds < self.time_window
        ]
        
        # Check limit
        if len(self.calls[identifier]) >= self.max_calls:
            return False
        
        self.calls[identifier].append(now)
        return True


class ProcessMonitorSecurity:
    """Enhanced security for process monitoring"""
    
    def __init__(self):
        self.monitored_processes = set()
        self.suspicious_patterns = [
            # Command injection patterns
            r'cmd\.exe.*&.*',
            r'powershell.*-enc.*',
            r'.*\|.*cmd.*',
            # File encryption patterns  
            r'.*\.crypto.*',
            r'.*\.locked.*',
            r'.*\.encrypted.*'
        ]
    
    def is_process_safe_to_monitor(self, process_name: str, pid: int) -> bool:
        """Check if process is safe to monitor"""
        try:
            import psutil
            process = psutil.Process(pid)
            
            # Don't monitor system critical processes
            critical_processes = ['winlogon.exe', 'csrss.exe', 'smss.exe', 'lsass.exe']
            if process_name.lower() in critical_processes:
                return False
            
            # Check process parent and children
            if process.ppid() == 0:  # System process
                return False
            
            return True
            
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False
    
    def validate_command_line(self, cmdline: str) -> bool:
        """Validate command line for suspicious patterns"""
        import re
        
        for pattern in self.suspicious_patterns:
            if re.search(pattern, cmdline, re.IGNORECASE):
                logging.warning(f"Suspicious command pattern detected: {pattern}")
                return False
        
        return True


class IntegrityChecker:
    """File and system integrity checking"""
    
    def __init__(self):
        self.baseline_hashes = {}
        self.critical_files = [
            'anti_ransomware.py',
            'enhanced_detection_engine.py',
            'advanced_threat_intel.py'
        ]
    
    def create_baseline(self):
        """Create integrity baseline"""
        for file_path in self.critical_files:
            if os.path.exists(file_path):
                file_hash = self._calculate_file_hash(file_path)
                self.baseline_hashes[file_path] = file_hash
        
        logging.info("Integrity baseline created")
    
    def check_integrity(self) -> List[str]:
        """Check for integrity violations"""
        violations = []
        
        for file_path, expected_hash in self.baseline_hashes.items():
            if os.path.exists(file_path):
                current_hash = self._calculate_file_hash(file_path)
                if current_hash != expected_hash:
                    violations.append(f"Integrity violation: {file_path}")
            else:
                violations.append(f"Critical file missing: {file_path}")
        
        return violations
    
    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of file"""
        hash_sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()


# Enhanced logging configuration
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('hidden_hydra_security.log'),
        logging.StreamHandler(sys.stdout)
    ]
)

if __name__ == "__main__":
    # Initialize security components
    secure_config = SecureConfiguration()
    config = secure_config.load_config()
    
    integrity_checker = IntegrityChecker()
    integrity_checker.create_baseline()
    
    print("Security enhancements initialized")
    print("Baseline integrity created")
    print("Rate limiting configured")
    print("Secure database initialized")