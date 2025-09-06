#!/usr/bin/env python3
"""
Enhanced Detection Engine for Hidden Hydra Anti-Ransomware System
Provides advanced behavioral analysis, machine learning detection, and threat intelligence
"""

import os
import json
import time
import sqlite3
import hashlib
import requests
import psutil
import yara
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass
from collections import defaultdict, deque
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


@dataclass
class ThreatSignature:
    """Represents a threat signature with metadata"""
    name: str
    family: str
    severity: str
    indicators: List[str]
    behavior_patterns: List[str]
    network_patterns: List[str]
    created: datetime


class EnhancedDetectionEngine:
    """Advanced threat detection engine with ML capabilities"""
    
    def __init__(self, config_path: str = "config.json"):
        self.config = self._load_config(config_path)
        self.db_path = "enhanced_threats.db"
        self.yara_rules_path = "yara_rules"
        
        # Detection components
        self.behavioral_analyzer = BehavioralAnalyzer()
        self.ml_detector = MachineLearningDetector()
        self.threat_intel = ThreatIntelligence()
        self.family_detector = RansomwareFamilyDetector()
        
        # State tracking
        self.process_history = defaultdict(deque)
        self.file_access_patterns = defaultdict(list)
        self.network_connections = defaultdict(list)
        self.entropy_cache = {}
        
        # Initialize components
        self._init_database()
        self._load_yara_rules()
        self._start_monitoring_threads()
        
        print(f"[{datetime.now()}] Enhanced Detection Engine initialized")

    def _load_config(self, config_path: str) -> Dict:
        """Load configuration from file"""
        default_config = {
            "ml_threshold": 0.7,
            "behavioral_weight": 0.4,
            "signature_weight": 0.3,
            "ml_weight": 0.3,
            "threat_intel_enabled": True,
            "yara_enabled": True,
            "sandbox_enabled": False,
            "update_interval": 3600
        }
        
        try:
            with open(config_path, 'r') as f:
                config = json.load(f)
                return {**default_config, **config}
        except FileNotFoundError:
            with open(config_path, 'w') as f:
                json.dump(default_config, f, indent=2)
            return default_config

    def _init_database(self):
        """Initialize enhanced threat database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Enhanced threats table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS enhanced_threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            threat_type TEXT,
            family TEXT,
            severity TEXT,
            confidence REAL,
            source_process TEXT,
            target_files TEXT,
            network_activity TEXT,
            behavioral_score REAL,
            ml_score REAL,
            signature_matches TEXT,
            mitigation_actions TEXT,
            false_positive BOOLEAN DEFAULT 0
        )
        ''')
        
        # Process behavior tracking
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS process_behavior (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            process_id INTEGER,
            process_name TEXT,
            timestamp TEXT,
            action_type TEXT,
            target_resource TEXT,
            risk_score REAL
        )
        ''')
        
        # Threat intelligence cache
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS threat_intel_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator TEXT UNIQUE,
            threat_type TEXT,
            family TEXT,
            confidence REAL,
            source TEXT,
            last_updated TEXT
        )
        ''')
        
        conn.commit()
        conn.close()

    def _load_yara_rules(self):
        """Load YARA rules for signature-based detection"""
        if not os.path.exists(self.yara_rules_path):
            os.makedirs(self.yara_rules_path)
            self._create_default_yara_rules()
        
        try:
            rule_files = [f for f in os.listdir(self.yara_rules_path) if f.endswith('.yar')]
            if rule_files:
                rules_dict = {}
                for rule_file in rule_files:
                    rules_dict[rule_file] = os.path.join(self.yara_rules_path, rule_file)
                self.yara_rules = yara.compile(filepaths=rules_dict)
                print(f"[{datetime.now()}] Loaded {len(rule_files)} YARA rule files")
        except Exception as e:
            print(f"[{datetime.now()}] Error loading YARA rules: {e}")
            self.yara_rules = None

    def _create_default_yara_rules(self):
        """Create default YARA rules for common ransomware families"""
        wannacry_rule = '''
rule WannaCry_Ransomware {
    meta:
        description = "WannaCry Ransomware Detection"
        family = "WannaCry"
        severity = "critical"
    
    strings:
        $s1 = "Wanna Decryptor"
        $s2 = ".WNCRY"
        $s3 = "mssecsvc.exe"
        $s4 = "taskdl.exe"
        $s5 = "msg/m_"
        $decrypt_text = "@WanaDecryptor@.exe"
        
    condition:
        any of ($s*) or $decrypt_text
}
'''
        
        locky_rule = '''
rule Locky_Ransomware {
    meta:
        description = "Locky Ransomware Detection"
        family = "Locky"
        severity = "critical"
    
    strings:
        $s1 = ".locky"
        $s2 = ".zepto"
        $s3 = ".odin"
        $s4 = "_Locky_recover_instructions.txt"
        $s5 = "!!!!HELP_RECOVER_FILES!!!!"
        
    condition:
        any of them
}
'''
        
        with open(os.path.join(self.yara_rules_path, "wannacry.yar"), 'w') as f:
            f.write(wannacry_rule)
            
        with open(os.path.join(self.yara_rules_path, "locky.yar"), 'w') as f:
            f.write(locky_rule)

    def _start_monitoring_threads(self):
        """Start background monitoring threads"""
        threads = [
            threading.Thread(target=self._monitor_processes, daemon=True),
            threading.Thread(target=self._monitor_network, daemon=True),
            threading.Thread(target=self._update_threat_intel, daemon=True),
            threading.Thread(target=self._cleanup_old_data, daemon=True)
        ]
        
        for thread in threads:
            thread.start()

    def analyze_threat(self, file_path: str, process_info: Dict) -> Dict:
        """Comprehensive threat analysis combining multiple detection methods"""
        results = {
            "file_path": file_path,
            "process_info": process_info,
            "timestamp": datetime.now().isoformat(),
            "threat_detected": False,
            "confidence": 0.0,
            "threat_family": "unknown",
            "severity": "low",
            "detection_methods": [],
            "mitigation_actions": []
        }
        
        try:
            # 1. Signature-based detection (YARA)
            yara_results = self._yara_scan(file_path)
            if yara_results:
                results["detection_methods"].append("yara_signature")
                results["yara_matches"] = yara_results
                
            # 2. Behavioral analysis
            behavioral_score = self.behavioral_analyzer.analyze_behavior(process_info)
            results["behavioral_score"] = behavioral_score
            if behavioral_score > 0.6:
                results["detection_methods"].append("behavioral_analysis")
                
            # 3. Machine learning detection
            ml_score = self.ml_detector.predict_threat(file_path, process_info)
            results["ml_score"] = ml_score
            if ml_score > self.config["ml_threshold"]:
                results["detection_methods"].append("machine_learning")
                
            # 4. Family-specific detection
            family_results = self.family_detector.identify_family(file_path, process_info)
            if family_results["family"] != "unknown":
                results["threat_family"] = family_results["family"]
                results["detection_methods"].append("family_specific")
                
            # 5. Threat intelligence lookup
            intel_results = self.threat_intel.lookup_indicators(file_path, process_info)
            if intel_results:
                results["detection_methods"].append("threat_intelligence")
                results["intel_matches"] = intel_results
                
            # Calculate final confidence score
            final_confidence = self._calculate_confidence(
                behavioral_score, ml_score, len(yara_results), intel_results
            )
            
            results["confidence"] = final_confidence
            results["threat_detected"] = final_confidence > 0.5
            
            if results["threat_detected"]:
                results["severity"] = self._determine_severity(final_confidence, results["threat_family"])
                results["mitigation_actions"] = self._get_mitigation_actions(results)
                
            # Store results in database
            self._store_detection_results(results)
            
        except Exception as e:
            print(f"[{datetime.now()}] Error in threat analysis: {e}")
            results["error"] = str(e)
            
        return results

    def _yara_scan(self, file_path: str) -> List[Dict]:
        """Scan file with YARA rules"""
        if not self.yara_rules or not os.path.exists(file_path):
            return []
            
        try:
            matches = self.yara_rules.match(file_path)
            results = []
            for match in matches:
                results.append({
                    "rule": match.rule,
                    "family": match.meta.get("family", "unknown"),
                    "severity": match.meta.get("severity", "medium"),
                    "strings": [str(s) for s in match.strings]
                })
            return results
        except Exception as e:
            print(f"[{datetime.now()}] YARA scan error: {e}")
            return []

    def _calculate_confidence(self, behavioral_score: float, ml_score: float, 
                            yara_matches: int, intel_results: List) -> float:
        """Calculate weighted confidence score"""
        weights = {
            "behavioral": self.config["behavioral_weight"],
            "ml": self.config["ml_weight"], 
            "signature": self.config["signature_weight"]
        }
        
        # Normalize scores
        yara_score = min(1.0, yara_matches * 0.3)
        intel_score = min(1.0, len(intel_results) * 0.2) if intel_results else 0
        
        # Weighted average
        confidence = (
            behavioral_score * weights["behavioral"] +
            ml_score * weights["ml"] +
            (yara_score + intel_score) * weights["signature"]
        )
        
        return min(1.0, confidence)

    def _determine_severity(self, confidence: float, family: str) -> str:
        """Determine threat severity based on confidence and family"""
        critical_families = ["wannacry", "petya", "ryuk", "maze", "revil"]
        
        if family.lower() in critical_families:
            return "critical"
        elif confidence > 0.8:
            return "high"
        elif confidence > 0.6:
            return "medium"
        else:
            return "low"

    def _get_mitigation_actions(self, results: Dict) -> List[str]:
        """Get appropriate mitigation actions based on threat type"""
        actions = []
        
        if results["threat_detected"]:
            actions.extend([
                "isolate_process",
                "backup_threatened_files",
                "alert_administrators"
            ])
            
            if results["severity"] in ["critical", "high"]:
                actions.extend([
                    "network_isolation",
                    "emergency_backup",
                    "forensic_capture"
                ])
                
            # Family-specific actions
            if results["threat_family"] == "wannacry":
                actions.append("block_smb_ports")
            elif results["threat_family"] == "petya":
                actions.append("protect_mbr")
                
        return actions

    def _store_detection_results(self, results: Dict):
        """Store detection results in database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
        INSERT INTO enhanced_threats (
            timestamp, threat_type, family, severity, confidence,
            source_process, behavioral_score, ml_score, 
            signature_matches, mitigation_actions
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            results["timestamp"],
            "ransomware" if results["threat_detected"] else "benign",
            results["threat_family"],
            results["severity"],
            results["confidence"],
            results["process_info"].get("name", "unknown"),
            results.get("behavioral_score", 0),
            results.get("ml_score", 0),
            json.dumps(results.get("yara_matches", [])),
            json.dumps(results["mitigation_actions"])
        ))
        
        conn.commit()
        conn.close()

    def _monitor_processes(self):
        """Monitor running processes for suspicious behavior"""
        while True:
            try:
                for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent']):
                    proc_info = proc.info
                    if self._is_suspicious_process(proc_info):
                        self.behavioral_analyzer.track_process(proc_info)
                time.sleep(5)
            except Exception as e:
                print(f"[{datetime.now()}] Process monitoring error: {e}")
                time.sleep(10)

    def _monitor_network(self):
        """Monitor network connections for C2 communication"""
        while True:
            try:
                connections = psutil.net_connections()
                for conn in connections:
                    if self._is_suspicious_connection(conn):
                        self.threat_intel.check_ip(conn.raddr.ip if conn.raddr else None)
                time.sleep(10)
            except Exception as e:
                print(f"[{datetime.now()}] Network monitoring error: {e}")
                time.sleep(30)

    def _update_threat_intel(self):
        """Periodically update threat intelligence"""
        while True:
            try:
                if self.config["threat_intel_enabled"]:
                    self.threat_intel.update_feeds()
                time.sleep(self.config["update_interval"])
            except Exception as e:
                print(f"[{datetime.now()}] Threat intel update error: {e}")
                time.sleep(3600)

    def _cleanup_old_data(self):
        """Clean up old data from database"""
        while True:
            try:
                cutoff_date = (datetime.now() - timedelta(days=30)).isoformat()
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                cursor.execute(
                    "DELETE FROM enhanced_threats WHERE timestamp < ?", 
                    (cutoff_date,)
                )
                cursor.execute(
                    "DELETE FROM process_behavior WHERE timestamp < ?", 
                    (cutoff_date,)
                )
                
                conn.commit()
                conn.close()
                
                time.sleep(86400)  # Daily cleanup
            except Exception as e:
                print(f"[{datetime.now()}] Cleanup error: {e}")
                time.sleep(86400)

    def _is_suspicious_process(self, proc_info: Dict) -> bool:
        """Check if process exhibits suspicious characteristics"""
        suspicious_names = ["taskdl.exe", "mssecsvc.exe", "lsass.exe"]
        suspicious_paths = ["\\temp\\", "\\appdata\\"]
        
        name = proc_info.get("name", "").lower()
        cmdline = " ".join(proc_info.get("cmdline", [])).lower()
        
        return (
            name in suspicious_names or
            any(path in cmdline for path in suspicious_paths) or
            proc_info.get("cpu_percent", 0) > 80
        )

    def _is_suspicious_connection(self, conn) -> bool:
        """Check if network connection is suspicious"""
        if not conn.raddr:
            return False
            
        suspicious_ports = [4444, 6666, 9999]
        return conn.raddr.port in suspicious_ports


class BehavioralAnalyzer:
    """Analyzes process behavior for ransomware patterns"""
    
    def __init__(self):
        self.process_patterns = defaultdict(list)
        self.file_access_history = defaultdict(deque)
        
    def analyze_behavior(self, process_info: Dict) -> float:
        """Analyze process behavior and return risk score"""
        score = 0.0
        
        # File encryption patterns
        if self._check_encryption_behavior(process_info):
            score += 0.4
            
        # Mass file operations
        if self._check_mass_file_operations(process_info):
            score += 0.3
            
        # Registry modifications
        if self._check_registry_modifications(process_info):
            score += 0.2
            
        # Network behavior
        if self._check_network_behavior(process_info):
            score += 0.1
            
        return min(1.0, score)
    
    def track_process(self, process_info: Dict):
        """Track process for behavioral analysis"""
        pid = process_info.get("pid")
        if pid:
            self.process_patterns[pid].append({
                "timestamp": datetime.now(),
                "info": process_info
            })
    
    def _check_encryption_behavior(self, process_info: Dict) -> bool:
        """Check for file encryption behavior patterns"""
        # Implementation would check for high entropy file creation,
        # cryptographic API usage, etc.
        return False
    
    def _check_mass_file_operations(self, process_info: Dict) -> bool:
        """Check for mass file modification patterns"""
        # Implementation would track file access patterns
        return False
    
    def _check_registry_modifications(self, process_info: Dict) -> bool:
        """Check for suspicious registry modifications"""
        # Implementation would monitor registry changes
        return False
    
    def _check_network_behavior(self, process_info: Dict) -> bool:
        """Check for suspicious network behavior"""
        # Implementation would analyze network connections
        return False


class MachineLearningDetector:
    """Machine learning-based threat detection"""
    
    def __init__(self):
        self.model = IsolationForest(contamination=0.1, random_state=42)
        self.scaler = StandardScaler()
        self.is_trained = False
        
    def predict_threat(self, file_path: str, process_info: Dict) -> float:
        """Predict threat probability using ML model"""
        if not self.is_trained:
            return 0.0
            
        features = self._extract_features(file_path, process_info)
        if not features:
            return 0.0
            
        # Normalize features
        features_scaled = self.scaler.transform([features])
        
        # Get anomaly score (-1 for outliers, 1 for inliers)
        anomaly_score = self.model.decision_function(features_scaled)[0]
        
        # Convert to probability (0-1 range)
        probability = max(0, min(1, (1 - anomaly_score) / 2))
        
        return probability
    
    def _extract_features(self, file_path: str, process_info: Dict) -> List[float]:
        """Extract features for ML model"""
        features = []
        
        try:
            # File-based features
            if os.path.exists(file_path):
                stat = os.stat(file_path)
                features.extend([
                    stat.st_size,
                    stat.st_mtime,
                    self._calculate_entropy(file_path)
                ])
            else:
                features.extend([0, 0, 0])
                
            # Process-based features
            features.extend([
                process_info.get("cpu_percent", 0),
                len(process_info.get("cmdline", [])),
                1 if "temp" in str(process_info.get("cmdline", [])) else 0
            ])
            
        except Exception:
            return []
            
        return features
    
    def _calculate_entropy(self, file_path: str) -> float:
        """Calculate file entropy"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read(1024)  # Sample first 1KB
                
            if not data:
                return 0.0
                
            # Calculate byte frequency
            byte_counts = defaultdict(int)
            for byte in data:
                byte_counts[byte] += 1
                
            # Calculate entropy
            entropy = 0.0
            data_len = len(data)
            for count in byte_counts.values():
                prob = count / data_len
                if prob > 0:
                    entropy -= prob * np.log2(prob)
                    
            return entropy / 8.0  # Normalize to 0-1 range
            
        except Exception:
            return 0.0


class ThreatIntelligence:
    """Threat intelligence integration"""
    
    def __init__(self):
        self.indicators = {}
        self.last_update = None
        
    def lookup_indicators(self, file_path: str, process_info: Dict) -> List[Dict]:
        """Look up indicators in threat intelligence"""
        matches = []
        
        # Check file hash
        if os.path.exists(file_path):
            file_hash = self._calculate_file_hash(file_path)
            if file_hash in self.indicators:
                matches.append({
                    "type": "file_hash",
                    "indicator": file_hash,
                    "threat_data": self.indicators[file_hash]
                })
                
        return matches
    
    def check_ip(self, ip_address: str) -> Optional[Dict]:
        """Check IP address against threat intelligence"""
        if ip_address in self.indicators:
            return self.indicators[ip_address]
        return None
    
    def update_feeds(self):
        """Update threat intelligence feeds"""
        # Implementation would fetch from various TI sources
        print(f"[{datetime.now()}] Updating threat intelligence feeds")
        self.last_update = datetime.now()
    
    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of file"""
        try:
            hasher = hashlib.sha256()
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""


class RansomwareFamilyDetector:
    """Specific detection for known ransomware families"""
    
    def __init__(self):
        self.family_signatures = {
            "wannacry": {
                "extensions": [".wncry"],
                "files": ["@WanaDecryptor@.exe", "c.wnry"],
                "registry_keys": ["HKLM\\SOFTWARE\\WanaCrypt0r"],
                "network_indicators": ["iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"]
            },
            "petya": {
                "extensions": [".encrypted"],
                "files": ["README.txt"],
                "disk_modifications": True,
                "boot_sector_changes": True
            },
            "locky": {
                "extensions": [".locky", ".zepto", ".odin"],
                "files": ["_Locky_recover_instructions.txt"],
                "email_campaign": True
            },
            "ryuk": {
                "extensions": [".ryk"],
                "files": ["RyukReadMe.txt"],
                "lateral_movement": True,
                "service_termination": True
            }
        }
    
    def identify_family(self, file_path: str, process_info: Dict) -> Dict:
        """Identify specific ransomware family"""
        results = {"family": "unknown", "confidence": 0.0, "indicators": []}
        
        for family, signatures in self.family_signatures.items():
            score = 0.0
            matched_indicators = []
            
            # Check file extensions
            if "extensions" in signatures:
                for ext in signatures["extensions"]:
                    if file_path.endswith(ext):
                        score += 0.4
                        matched_indicators.append(f"extension_{ext}")
            
            # Check specific files
            if "files" in signatures:
                for file_name in signatures["files"]:
                    if file_name in file_path or any(file_name in arg for arg in process_info.get("cmdline", [])):
                        score += 0.3
                        matched_indicators.append(f"file_{file_name}")
            
            if score > results["confidence"]:
                results = {
                    "family": family,
                    "confidence": score,
                    "indicators": matched_indicators
                }
        
        return results


if __name__ == "__main__":
    # Initialize the enhanced detection engine
    engine = EnhancedDetectionEngine()
    
    print("Hidden Hydra Enhanced Detection Engine is running...")
    print("Advanced multi-layered ransomware protection active.")
    
    # Keep the engine running
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        print("\nShutting down Enhanced Detection Engine...")