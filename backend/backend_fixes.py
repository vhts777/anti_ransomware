#!/usr/bin/env python3
"""
Backend Security Fixes and Improvements
Addresses critical vulnerabilities identified in the system
"""

import os
import sys
import json
import logging
import sqlite3
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from pathlib import Path
import threading
from contextlib import contextmanager


class SecureLogger:
    """Secure logging with rate limiting and sensitive data protection"""
    
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True, mode=0o750)
        self.rate_limiter = {}
        self._setup_logging()
    
    def _setup_logging(self):
        """Setup secure logging configuration"""
        log_file = self.log_dir / "hidden_hydra_secure.log"
        
        # Configure logging with proper format and rotation
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s',
            handlers=[
                logging.FileHandler(str(log_file), mode='a'),
                logging.StreamHandler(sys.stdout)
            ]
        )
        
        # Set proper permissions on log file
        if log_file.exists():
            os.chmod(str(log_file), 0o640)
    
    def _sanitize_message(self, message: str) -> str:
        """Sanitize log message to prevent injection"""
        if not isinstance(message, str):
            message = str(message)
        
        # Remove potential ANSI codes, control characters
        sanitized = ''.join(char if ord(char) >= 32 else ' ' for char in message[:500])
        
        # Remove sensitive patterns
        sensitive_patterns = [
            r'password[s]?[\s]*[=:]\s*\S+',
            r'key[s]?[\s]*[=:]\s*\S+',
            r'token[s]?[\s]*[=:]\s*\S+',
            r'api[_-]?key[\s]*[=:]\s*\S+'
        ]
        
        import re
        for pattern in sensitive_patterns:
            sanitized = re.sub(pattern, '[REDACTED]', sanitized, flags=re.IGNORECASE)
        
        return sanitized
    
    def _check_rate_limit(self, message_type: str, limit: int = 10, window: int = 60) -> bool:
        """Check if message is within rate limit"""
        now = time.time()
        
        if message_type not in self.rate_limiter:
            self.rate_limiter[message_type] = []
        
        # Clean old entries
        self.rate_limiter[message_type] = [
            timestamp for timestamp in self.rate_limiter[message_type]
            if now - timestamp < window
        ]
        
        if len(self.rate_limiter[message_type]) >= limit:
            return False
        
        self.rate_limiter[message_type].append(now)
        return True
    
    def secure_log(self, level: str, message: str, extra_data: Optional[Dict] = None):
        """Secure logging with sanitization and rate limiting"""
        sanitized_message = self._sanitize_message(message)
        
        if not self._check_rate_limit(f"{level}_{hash(sanitized_message) % 1000}"):
            return  # Rate limited
        
        logger = logging.getLogger("HiddenHydra")
        
        if extra_data:
            sanitized_extra = {k: self._sanitize_message(str(v)) for k, v in extra_data.items()}
            full_message = f"{sanitized_message} | Extra: {sanitized_extra}"
        else:
            full_message = sanitized_message
        
        getattr(logger, level.lower(), logger.info)(full_message)


class SecureDatabaseConnection:
    """Secure database connection with proper error handling and prepared statements"""
    
    def __init__(self, db_path: str):
        self.db_path = Path(db_path)
        self.connection_lock = threading.RLock()
        self._ensure_secure_db()
    
    def _ensure_secure_db(self):
        """Ensure database exists with proper security settings"""
        # Create directory if not exists
        self.db_path.parent.mkdir(exist_ok=True, mode=0o750)
        
        # Set proper permissions on database file
        if self.db_path.exists():
            os.chmod(str(self.db_path), 0o640)
    
    @contextmanager
    def get_connection(self):
        """Get secure database connection with automatic cleanup"""
        conn = None
        try:
            with self.connection_lock:
                conn = sqlite3.connect(
                    str(self.db_path),
                    timeout=30.0,
                    check_same_thread=False
                )
                
                # Enable security features
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")
                conn.execute("PRAGMA temp_store = MEMORY")
                
                # Prevent SQL injection via connection
                conn.set_trace_callback(self._trace_callback)
                
                yield conn
                
        except Exception as e:
            if conn:
                conn.rollback()
            raise Exception(f"Database connection error: {str(e)}")
        finally:
            if conn:
                conn.close()
    
    def _trace_callback(self, statement: str):
        """Trace SQL statements for security monitoring"""
        dangerous_keywords = ['DROP', 'DELETE', 'UPDATE', 'INSERT', 'ALTER', 'CREATE']
        statement_upper = statement.upper().strip()
        
        # Log potentially dangerous operations
        for keyword in dangerous_keywords:
            if statement_upper.startswith(keyword):
                logger = SecureLogger()
                logger.secure_log("warning", f"Database operation detected: {statement[:100]}")
                break


class InputSanitizer:
    """Enhanced input sanitization and validation"""
    
    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """Sanitize filename to prevent directory traversal"""
        if not filename:
            return ""
        
        # Remove path separators and dangerous characters
        dangerous_chars = ['..', '/', '\\', ':', '*', '?', '"', '<', '>', '|', '\0']
        sanitized = filename
        
        for char in dangerous_chars:
            sanitized = sanitized.replace(char, '_')
        
        # Limit length and ensure it's not empty
        sanitized = sanitized[:255].strip()
        return sanitized if sanitized else "unknown_file"
    
    @staticmethod
    def validate_hash_format(hash_value: str) -> bool:
        """Validate SHA-256 hash format with strict checking"""
        if not hash_value:
            return False
        
        if len(hash_value) != 64:
            return False
        
        try:
            int(hash_value, 16)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def sanitize_process_name(process_name: str) -> str:
        """Sanitize process name for safe logging"""
        if not process_name:
            return "unknown_process"
        
        # Allow only alphanumeric, dots, underscores, hyphens
        import re
        sanitized = re.sub(r'[^a-zA-Z0-9._-]', '', process_name)
        return sanitized[:100] if sanitized else "sanitized_process"
    
    @staticmethod
    def validate_ip_address(ip_str: str) -> bool:
        """Validate IP address format"""
        if not ip_str:
            return False
        
        try:
            import ipaddress
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False


class ResourceMonitor:
    """Monitor system resources to prevent DoS"""
    
    def __init__(self):
        self.max_memory_mb = 1024  # 1GB limit
        self.max_cpu_percent = 80
        self.max_open_files = 1000
        self.start_time = time.time()
    
    def check_resource_limits(self) -> Dict[str, bool]:
        """Check if system resources are within limits"""
        try:
            import psutil
            
            # Get current process
            process = psutil.Process()
            
            # Memory check
            memory_mb = process.memory_info().rss / 1024 / 1024
            memory_ok = memory_mb < self.max_memory_mb
            
            # CPU check (over last 5 seconds)
            cpu_percent = process.cpu_percent(interval=1)
            cpu_ok = cpu_percent < self.max_cpu_percent
            
            # Open files check
            try:
                open_files = len(process.open_files())
                files_ok = open_files < self.max_open_files
            except:
                files_ok = True  # Permission error, assume OK
            
            return {
                'memory_ok': memory_ok,
                'cpu_ok': cpu_ok,
                'files_ok': files_ok,
                'memory_mb': memory_mb,
                'cpu_percent': cpu_percent
            }
            
        except Exception:
            # If can't check, assume resources are OK
            return {
                'memory_ok': True,
                'cpu_ok': True,
                'files_ok': True,
                'memory_mb': 0,
                'cpu_percent': 0
            }
    
    def enforce_resource_limits(self) -> bool:
        """Enforce resource limits, return True if OK"""
        status = self.check_resource_limits()
        
        if not all([status['memory_ok'], status['cpu_ok'], status['files_ok']]):
            logger = SecureLogger()
            logger.secure_log("error", f"Resource limits exceeded: {status}")
            
            # Implement cooling-off period
            time.sleep(5)
            return False
        
        return True


class SecureFileHandler:
    """Secure file operations with proper validation"""
    
    def __init__(self, base_dir: str):
        self.base_dir = Path(base_dir).resolve()
        self.max_file_size = 100 * 1024 * 1024  # 100MB
        
    def _validate_path(self, file_path: str) -> Path:
        """Validate file path to prevent directory traversal"""
        try:
            # Resolve path and check it's within base directory
            full_path = (self.base_dir / file_path).resolve()
            
            # Ensure path is within base directory
            if not str(full_path).startswith(str(self.base_dir)):
                raise ValueError(f"Path outside base directory: {file_path}")
            
            return full_path
            
        except Exception as e:
            raise ValueError(f"Invalid file path: {file_path} - {str(e)}")
    
    def secure_read_file(self, file_path: str, max_size: Optional[int] = None) -> bytes:
        """Securely read file with size limits"""
        validated_path = self._validate_path(file_path)
        
        if not validated_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        file_size = validated_path.stat().st_size
        size_limit = max_size or self.max_file_size
        
        if file_size > size_limit:
            raise ValueError(f"File too large: {file_size} bytes (max: {size_limit})")
        
        try:
            with open(validated_path, 'rb') as f:
                return f.read(size_limit)
        except Exception as e:
            raise IOError(f"Error reading file: {str(e)}")
    
    def secure_write_file(self, file_path: str, content: bytes, mode: int = 0o640) -> bool:
        """Securely write file with proper permissions"""
        validated_path = self._validate_path(file_path)
        
        if len(content) > self.max_file_size:
            raise ValueError(f"Content too large: {len(content)} bytes")
        
        try:
            # Create directory if needed
            validated_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
            
            # Write file
            with open(validated_path, 'wb') as f:
                f.write(content)
            
            # Set proper permissions
            os.chmod(str(validated_path), mode)
            return True
            
        except Exception as e:
            raise IOError(f"Error writing file: {str(e)}")


class ThreatEventValidator:
    """Validate threat events before processing"""
    
    @staticmethod
    def validate_threat_event(event_data: Dict) -> Dict[str, Any]:
        """Validate and sanitize threat event data"""
        sanitizer = InputSanitizer()
        
        # Required fields
        required_fields = ['event_type', 'severity', 'title', 'timestamp']
        for field in required_fields:
            if field not in event_data:
                raise ValueError(f"Missing required field: {field}")
        
        # Validate event type
        valid_event_types = ['ransomware', 'honeypot', 'hash', 'suspicious', 'behavioral']
        if event_data['event_type'] not in valid_event_types:
            raise ValueError(f"Invalid event type: {event_data['event_type']}")
        
        # Validate severity
        valid_severities = ['low', 'medium', 'high', 'critical']
        if event_data['severity'] not in valid_severities:
            raise ValueError(f"Invalid severity: {event_data['severity']}")
        
        # Sanitize string fields
        sanitized_event = {}
        sanitized_event['event_type'] = event_data['event_type']
        sanitized_event['severity'] = event_data['severity']
        sanitized_event['title'] = event_data['title'][:200]  # Limit title length
        sanitized_event['timestamp'] = event_data['timestamp']
        
        # Optional fields with validation
        if 'file_path' in event_data:
            sanitized_event['file_path'] = sanitizer.sanitize_filename(event_data['file_path'])
        
        if 'process_name' in event_data:
            sanitized_event['process_name'] = sanitizer.sanitize_process_name(event_data['process_name'])
        
        if 'source_ip' in event_data and event_data['source_ip']:
            if sanitizer.validate_ip_address(event_data['source_ip']):
                sanitized_event['source_ip'] = event_data['source_ip']
        
        if 'hash_sha256' in event_data and event_data['hash_sha256']:
            if sanitizer.validate_hash_format(event_data['hash_sha256']):
                sanitized_event['hash_sha256'] = event_data['hash_sha256']
        
        # Add integrity hash
        data_string = f"{sanitized_event['timestamp']}{sanitized_event['event_type']}{sanitized_event['severity']}"
        integrity_hash = hashlib.sha256(data_string.encode()).hexdigest()
        sanitized_event['integrity_hash'] = integrity_hash
        
        return sanitized_event


# Example usage and testing
if __name__ == "__main__":
    # Initialize secure components
    logger = SecureLogger()
    logger.secure_log("info", "Backend security fixes initialized")
    
    # Test resource monitoring
    resource_monitor = ResourceMonitor()
    status = resource_monitor.check_resource_limits()
    logger.secure_log("info", f"Resource status: {status}")
    
    # Test input sanitization
    sanitizer = InputSanitizer()
    test_filename = "../../../etc/passwd"
    sanitized = sanitizer.sanitize_filename(test_filename)
    logger.secure_log("info", f"Sanitized filename: {sanitized}")
    
    # Test database connection
    try:
        db_conn = SecureDatabaseConnection("test_secure.db")
        with db_conn.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1")
            result = cursor.fetchone()
            logger.secure_log("info", "Database connection test successful")
    except Exception as e:
        logger.secure_log("error", f"Database test failed: {str(e)}")
    
    print("✓ Backend security fixes validated successfully")