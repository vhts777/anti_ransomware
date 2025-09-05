#!/usr/bin/env python3
"""
Advanced Anti-Ransomware System
Enterprise-grade ransomware protection with real-time monitoring,
honeypots, and SHA-256 hash analysis.
"""

import os
import sys
import json
import time
import hashlib
import sqlite3
import threading
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import psutil
import requests
from cryptography.fernet import Fernet


@dataclass
class ThreatEvent:
    """Threat event data structure"""
    id: str
    event_type: str  # ransomware, honeypot, hash, suspicious
    severity: str    # low, medium, high, critical
    title: str
    description: str
    timestamp: str
    source_ip: Optional[str] = None
    file_path: Optional[str] = None
    process_name: Optional[str] = None
    hash_sha256: Optional[str] = None
    mitigated: bool = False


class DatabaseManager:
    """Database manager for threat events and system state"""
    
    def __init__(self, db_path: str = "cyberguard.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize database tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Threat events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_events (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                file_path TEXT,
                process_name TEXT,
                hash_sha256 TEXT,
                mitigated BOOLEAN DEFAULT 0
            )
        ''')
        
        # System statistics table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_stats (
                stat_name TEXT PRIMARY KEY,
                stat_value TEXT NOT NULL,
                last_updated TEXT NOT NULL
            )
        ''')
        
        # Honeypots table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS honeypots (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                type TEXT NOT NULL,
                path TEXT NOT NULL,
                status TEXT DEFAULT 'active',
                last_triggered TEXT,
                trigger_count INTEGER DEFAULT 0
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def add_threat_event(self, event: ThreatEvent):
        """Add a threat event to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO threat_events 
            (id, event_type, severity, title, description, timestamp, 
             source_ip, file_path, process_name, hash_sha256, mitigated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            event.id, event.event_type, event.severity, event.title,
            event.description, event.timestamp, event.source_ip,
            event.file_path, event.process_name, event.hash_sha256,
            event.mitigated
        ))
        
        conn.commit()
        conn.close()
    
    def update_stat(self, stat_name: str, value: str):
        """Update system statistic"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO system_stats (stat_name, stat_value, last_updated)
            VALUES (?, ?, ?)
        ''', (stat_name, value, datetime.now().isoformat()))
        
        conn.commit()
        conn.close()


class HashAnalyzer:
    """SHA-256 hash analysis and threat intelligence"""
    
    def __init__(self):
        self.known_malware_hashes = set()
        self.load_threat_intel()
    
    def load_threat_intel(self):
        """Load known malware hashes from threat intelligence feeds"""
        # In production, this would connect to threat intelligence APIs
        malware_hashes = [
            "a1b2c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789ab",
            "b2c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789abcd1",
            "c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789abcde12"
        ]
        self.known_malware_hashes.update(malware_hashes)
    
    def calculate_sha256(self, file_path: str) -> str:
        """Calculate SHA-256 hash of a file"""
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except Exception as e:
            print(f"Error calculating hash for {file_path}: {e}")
            return ""
    
    def is_malicious_hash(self, file_hash: str) -> bool:
        """Check if hash is known malware"""
        return file_hash.lower() in self.known_malware_hashes
    
    def analyze_file(self, file_path: str) -> Tuple[str, bool]:
        """Analyze file and return hash and malicious status"""
        file_hash = self.calculate_sha256(file_path)
        is_malicious = self.is_malicious_hash(file_hash)
        return file_hash, is_malicious


class HoneypotManager:
    """Honeypot deployment and monitoring"""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
        self.honeypots = {}
        self.setup_honeypots()
    
    def setup_honeypots(self):
        """Setup various types of honeypots"""
        honeypot_configs = [
            {
                "id": "hp-finance-01",
                "name": "Finance Documents",
                "type": "file_trap",
                "path": "honeypots/finance",
                "files": ["budget_2024.xlsx", "payroll_data.csv", "financial_report.pdf"]
            },
            {
                "id": "hp-database-01", 
                "name": "Database Backup",
                "type": "db_trap",
                "path": "honeypots/database",
                "files": ["backup.sql", "users.db", "transactions.sqlite"]
            },
            {
                "id": "hp-personal-01",
                "name": "Personal Files",
                "type": "file_trap", 
                "path": "honeypots/personal",
                "files": ["documents.zip", "photos.tar.gz", "passwords.txt"]
            }
        ]
        
        for config in honeypot_configs:
            self.create_honeypot(config)
    
    def create_honeypot(self, config: Dict):
        """Create a honeypot with decoy files"""
        try:
            honeypot_path = Path(config["path"])
            honeypot_path.mkdir(parents=True, exist_ok=True)
            
            # Create decoy files
            for filename in config["files"]:
                file_path = honeypot_path / filename
                if not file_path.exists():
                    # Create realistic decoy content
                    self.create_decoy_file(file_path, config["type"])
            
            # Register honeypot in database
            self.register_honeypot(config)
            self.honeypots[config["id"]] = config
            
            print(f"Honeypot created: {config['name']} at {config['path']}")
            
        except Exception as e:
            print(f"Error creating honeypot {config['name']}: {e}")
    
    def create_decoy_file(self, file_path: Path, honeypot_type: str):
        """Create realistic decoy file content"""
        decoy_content = {
            "file_trap": "# CONFIDENTIAL DOCUMENT\n# This is a decoy file for security monitoring\n",
            "db_trap": "-- Database Backup\n-- CONFIDENTIAL DATA\nCREATE TABLE users (id, name, email);\n"
        }
        
        content = decoy_content.get(honeypot_type, "CONFIDENTIAL DATA - DO NOT ACCESS")
        
        with open(file_path, 'w') as f:
            f.write(content)
    
    def register_honeypot(self, config: Dict):
        """Register honeypot in database"""
        conn = sqlite3.connect(self.db_manager.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT OR REPLACE INTO honeypots (id, name, type, path, status)
            VALUES (?, ?, ?, ?, 'active')
        ''', (config["id"], config["name"], config["type"], config["path"]))
        
        conn.commit()
        conn.close()
    
    def honeypot_triggered(self, honeypot_id: str, file_path: str):
        """Handle honeypot trigger event"""
        if honeypot_id in self.honeypots:
            honeypot = self.honeypots[honeypot_id]
            
            # Update database
            conn = sqlite3.connect(self.db_manager.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE honeypots 
                SET status = 'triggered', last_triggered = ?, trigger_count = trigger_count + 1
                WHERE id = ?
            ''', (datetime.now().isoformat(), honeypot_id))
            
            conn.commit()
            conn.close()
            
            # Create threat event
            threat_event = ThreatEvent(
                id=f"threat_{int(time.time())}",
                event_type="honeypot",
                severity="high",
                title=f"Honeypot Triggered: {honeypot['name']}",
                description=f"Unauthorized access detected to decoy files in {honeypot['name']}",
                timestamp=datetime.now().isoformat(),
                file_path=file_path
            )
            
            self.db_manager.add_threat_event(threat_event)
            print(f"ALERT: Honeypot {honeypot['name']} triggered!")


class RansomwareDetector(FileSystemEventHandler):
    """Real-time ransomware behavior detection"""
    
    def __init__(self, db_manager: DatabaseManager, hash_analyzer: HashAnalyzer, 
                 honeypot_manager: HoneypotManager):
        self.db_manager = db_manager
        self.hash_analyzer = hash_analyzer
        self.honeypot_manager = honeypot_manager
        self.suspicious_extensions = {
            '.encrypted', '.locked', '.crypto', '.crypt', '.enc', '.ransomed'
        }
        self.monitored_extensions = {
            '.doc', '.docx', '.xls', '.xlsx', '.pdf', '.jpg', '.png', '.mp4', '.zip'
        }
        self.file_events = {}  # Track file modification patterns
    
    def on_modified(self, event):
        """Handle file modification events"""
        if event.is_directory:
            return
        
        file_path = event.src_path
        self.analyze_file_event(file_path, "modified")
    
    def on_created(self, event):
        """Handle file creation events"""
        if event.is_directory:
            return
        
        file_path = event.src_path
        self.analyze_file_event(file_path, "created")
    
    def analyze_file_event(self, file_path: str, event_type: str):
        """Analyze file events for ransomware behavior"""
        try:
            file_ext = Path(file_path).suffix.lower()
            
            # Check if it's a honeypot file
            self.check_honeypot_access(file_path)
            
            # Check for suspicious file extensions
            if file_ext in self.suspicious_extensions:
                self.detect_ransomware_activity(file_path, "suspicious_extension")
                return
            
            # Monitor important file types
            if file_ext in self.monitored_extensions:
                self.monitor_file_changes(file_path, event_type)
            
            # Calculate and check hash
            file_hash, is_malicious = self.hash_analyzer.analyze_file(file_path)
            if is_malicious:
                self.detect_malicious_hash(file_path, file_hash)
                
        except Exception as e:
            print(f"Error analyzing file event for {file_path}: {e}")
    
    def check_honeypot_access(self, file_path: str):
        """Check if accessed file is a honeypot"""
        for honeypot_id, honeypot in self.honeypot_manager.honeypots.items():
            if honeypot["path"] in file_path:
                self.honeypot_manager.honeypot_triggered(honeypot_id, file_path)
                break
    
    def monitor_file_changes(self, file_path: str, event_type: str):
        """Monitor file changes for ransomware patterns"""
        # Track rapid file modifications (potential mass encryption)
        current_time = time.time()
        
        if file_path not in self.file_events:
            self.file_events[file_path] = []
        
        self.file_events[file_path].append((current_time, event_type))
        
        # Remove old events (older than 60 seconds)
        self.file_events[file_path] = [
            (t, e) for t, e in self.file_events[file_path] 
            if current_time - t < 60
        ]
        
        # Check for rapid modifications
        if len(self.file_events[file_path]) > 5:  # More than 5 events in 60 seconds
            self.detect_ransomware_activity(file_path, "rapid_modifications")
    
    def detect_ransomware_activity(self, file_path: str, detection_type: str):
        """Detect and respond to ransomware activity"""
        threat_event = ThreatEvent(
            id=f"ransomware_{int(time.time())}",
            event_type="ransomware",
            severity="critical",
            title="Ransomware Activity Detected",
            description=f"Suspicious activity detected: {detection_type} on {file_path}",
            timestamp=datetime.now().isoformat(),
            file_path=file_path
        )
        
        self.db_manager.add_threat_event(threat_event)
        
        # Immediate response actions
        self.respond_to_threat(file_path, detection_type)
        
        print(f"CRITICAL ALERT: Ransomware activity detected - {detection_type}")
    
    def detect_malicious_hash(self, file_path: str, file_hash: str):
        """Handle detection of malicious file hash"""
        threat_event = ThreatEvent(
            id=f"hash_{int(time.time())}",
            event_type="hash",
            severity="high",
            title="Malicious Hash Detected",
            description=f"Known malware signature found in file",
            timestamp=datetime.now().isoformat(),
            file_path=file_path,
            hash_sha256=file_hash
        )
        
        self.db_manager.add_threat_event(threat_event)
        
        # Quarantine malicious file
        self.quarantine_file(file_path)
        
        print(f"ALERT: Malicious hash detected - {file_hash[:16]}...")
    
    def respond_to_threat(self, file_path: str, detection_type: str):
        """Immediate threat response actions"""
        try:
            # Stop suspicious processes
            self.terminate_suspicious_processes()
            
            # Create backup if possible
            self.emergency_backup(file_path)
            
            # Block network connections if needed
            if detection_type == "rapid_modifications":
                self.block_suspicious_network_activity()
                
        except Exception as e:
            print(f"Error in threat response: {e}")
    
    def terminate_suspicious_processes(self):
        """Terminate processes showing ransomware behavior"""
        suspicious_names = ['encrypt', 'crypt', 'ransom', 'locker']
        
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                proc_name = proc.info['name'].lower()
                if any(sus in proc_name for sus in suspicious_names):
                    proc.terminate()
                    print(f"Terminated suspicious process: {proc_name}")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    
    def emergency_backup(self, file_path: str):
        """Create emergency backup of important files"""
        try:
            backup_dir = Path("emergency_backups")
            backup_dir.mkdir(exist_ok=True)
            
            backup_path = backup_dir / f"{Path(file_path).name}.backup"
            
            # Simple file copy for backup
            import shutil
            shutil.copy2(file_path, backup_path)
            
            print(f"Emergency backup created: {backup_path}")
            
        except Exception as e:
            print(f"Failed to create emergency backup: {e}")
    
    def quarantine_file(self, file_path: str):
        """Move malicious file to quarantine"""
        try:
            quarantine_dir = Path("quarantine")
            quarantine_dir.mkdir(exist_ok=True)
            
            quarantine_path = quarantine_dir / f"{Path(file_path).name}.quarantined"
            
            # Move file to quarantine
            import shutil
            shutil.move(file_path, quarantine_path)
            
            print(f"File quarantined: {quarantine_path}")
            
        except Exception as e:
            print(f"Failed to quarantine file: {e}")
    
    def block_suspicious_network_activity(self):
        """Block suspicious network connections"""
        # In production, this would interface with firewall APIs
        print("Blocking suspicious network activity...")


class AntiRansomwareCore:
    """Main anti-ransomware system controller"""
    
    def __init__(self):
        self.db_manager = DatabaseManager()
        self.hash_analyzer = HashAnalyzer()
        self.honeypot_manager = HoneypotManager(self.db_manager)
        self.detector = RansomwareDetector(
            self.db_manager, self.hash_analyzer, self.honeypot_manager
        )
        
        self.observer = None
        self.running = False
        
        # Initialize system statistics
        self.init_stats()
    
    def init_stats(self):
        """Initialize system statistics"""
        self.db_manager.update_stat("threats_blocked", "0")
        self.db_manager.update_stat("files_monitored", "0")
        self.db_manager.update_stat("system_uptime", datetime.now().isoformat())
        self.db_manager.update_stat("protection_status", "active")
    
    def start_monitoring(self, paths: List[str] = None):
        """Start real-time file system monitoring"""
        if paths is None:
            # Default monitoring paths
            paths = [
                str(Path.home()),
                "/tmp" if os.name != 'nt' else "C:\\Temp",
                "."  # Current directory
            ]
        
        self.observer = Observer()
        
        for path in paths:
            if os.path.exists(path):
                self.observer.schedule(self.detector, path, recursive=True)
                print(f"Monitoring path: {path}")
        
        self.observer.start()
        self.running = True
        
        print("Anti-Ransomware protection is now ACTIVE")
        print("Real-time monitoring started...")
    
    def stop_monitoring(self):
        """Stop monitoring"""
        if self.observer:
            self.observer.stop()
            self.observer.join()
        
        self.running = False
        print("Anti-Ransomware protection stopped")
    
    def get_system_status(self) -> Dict:
        """Get current system status"""
        conn = sqlite3.connect(self.db_manager.db_path)
        cursor = conn.cursor()
        
        # Get statistics
        cursor.execute("SELECT stat_name, stat_value FROM system_stats")
        stats = dict(cursor.fetchall())
        
        # Get recent threats
        cursor.execute("""
            SELECT * FROM threat_events 
            ORDER BY timestamp DESC LIMIT 10
        """)
        recent_threats = cursor.fetchall()
        
        # Get honeypot status
        cursor.execute("SELECT * FROM honeypots")
        honeypots = cursor.fetchall()
        
        conn.close()
        
        return {
            "statistics": stats,
            "recent_threats": recent_threats,
            "honeypots": honeypots,
            "protection_active": self.running
        }
    
    def generate_report(self) -> str:
        """Generate security report"""
        status = self.get_system_status()
        
        report = f"""
CyberGuard Pro - Security Report
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

SYSTEM STATUS:
- Protection Status: {'ACTIVE' if self.running else 'INACTIVE'}
- Threats Blocked: {status['statistics'].get('threats_blocked', 0)}
- Files Monitored: {status['statistics'].get('files_monitored', 0)}

RECENT THREATS ({len(status['recent_threats'])}):
"""
        
        for threat in status['recent_threats'][:5]:
            report += f"- {threat[3]} ({threat[2]}) - {threat[5]}\n"
        
        report += f"\nHONEYPOTS ({len(status['honeypots'])}):\n"
        for hp in status['honeypots']:
            report += f"- {hp[1]} ({hp[4]}) - Triggers: {hp[5]}\n"
        
        return report


def main():
    """Main function to run the anti-ransomware system"""
    print("CyberGuard Pro - Advanced Anti-Ransomware System")
    print("=" * 50)
    
    # Initialize core system
    core = AntiRansomwareCore()
    
    try:
        # Start monitoring
        core.start_monitoring()
        
        # Keep the system running
        while True:
            time.sleep(60)  # Update every minute
            
            # Update statistics
            status = core.get_system_status()
            print(f"Status: {len(status['recent_threats'])} threats detected")
            
    except KeyboardInterrupt:
        print("\nShutting down...")
        core.stop_monitoring()
        
        # Generate final report
        report = core.generate_report()
        print(report)
        
        # Save report to file
        with open(f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt", 'w') as f:
            f.write(report)
        
        print("Security report saved. Goodbye!")


if __name__ == "__main__":
    main()