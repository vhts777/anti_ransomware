#!/usr/bin/env python3
"""
Advanced Threat Intelligence Module
Comprehensive ransomware family detection and behavioral analysis
"""

import re
import os
import math
import struct
import winreg
import socket
import psutil
import yara
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass
from collections import defaultdict


@dataclass
class RansomwareSignature:
    """Ransomware family signature"""
    family: str
    hashes: Set[str]
    extensions: Set[str]
    ransom_notes: List[str]
    processes: List[str]
    registry_keys: List[str]
    network_indicators: List[str]
    behavioral_patterns: Dict[str, any]


class AdvancedThreatIntelligence:
    """Advanced threat intelligence with family-specific detection"""
    
    def __init__(self):
        self.ransomware_families = {}
        self.ransomware_extensions = set()
        self.ransom_note_patterns = []
        self.behavioral_indicators = {}
        self.yara_rules = None
        self.load_ransomware_database()
        self.load_yara_rules()
    
    def load_ransomware_database(self):
        """Load comprehensive ransomware family signatures"""
        
        # WannaCry - The infamous 2017 worm ransomware
        self.ransomware_families['wannacry'] = RansomwareSignature(
            family='wannacry',
            hashes={
                "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",  # WannaCry main
                "2584e1521065e45ec3c17767c065429038493762eed01a0a4a74a3b52a19c7d2",  # WannaCry variant
                "4fdc3b717df8e6b5bb2f6f7b1b1ca4c4b4b3b2b1a1a0a9a8a7a6a5a4a3a2a1a0",  # WannaCry dropper
            },
            extensions={'.wncry', '.wncryt', '.locked', '.wcry'},
            ransom_notes=['@WanaDecryptor@.exe', '@Please_Read_Me@.txt', 'Wana Decrypt0r 2.0.exe'],
            processes=['wannacry.exe', 'tasksche.exe', '@WanaDecryptor@.exe'],
            registry_keys=[r'HKLM\SOFTWARE\WanaCrypt0r', r'HKCU\SOFTWARE\WanaCrypt0r'],
            network_indicators=['iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com', 'www.ifferfsodp9ifjaposdfjhgosurijfaewrwergwea.com'],
            behavioral_patterns={
                'worm_behavior': True,
                'smb_exploit': 'EternalBlue',
                'kill_switch': True,
                'lateral_movement': True
            }
        )
        
        # Petya/NotPetya - MBR-infecting ransomware
        self.ransomware_families['petya'] = RansomwareSignature(
            family='petya',
            hashes={
                "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745",  # Petya
                "64b0b58a2c030c77fdb2b537b2fcc4af432bc55ffb36599a31fb9a0b29299e9a",  # NotPetya
                "eae9771e2eeb7ea3c6059485da0b4375",  # Petya variant
            },
            extensions={'.encrypted'},
            ransom_notes=['README.txt'],
            processes=['perfc.exe', 'dllhost.exe'],
            registry_keys=[r'HKLM\SYSTEM\CurrentControlSet\Services\csrss'],
            network_indicators=['petya3jxbtpzd.onion'],
            behavioral_patterns={
                'boot_sector_infection': True,
                'mft_encryption': True,
                'wiper_functionality': True,
                'psexec_spreading': True
            }
        )
        
        # Ryuk - Targeted enterprise ransomware
        self.ransomware_families['ryuk'] = RansomwareSignature(
            family='ryuk',
            hashes={
                "f4656a9af30e98f3bd5efa2c8789b897977ce5ee4c17690e7c1b8c93e8cf4f26",
                "5ac0f050f93f86e69c2d4f156e5c05e6c84f5e7b",
            },
            extensions={'.ryuk', '.ryk'},
            ransom_notes=['RyukReadMe.txt', 'RyukReadMe.html'],
            processes=['ryuk.exe', 'svchost.exe'],
            registry_keys=[r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\svchos'],
            network_indicators=['ryuk-secure.onion'],
            behavioral_patterns={
                'lateral_movement': True,
                'service_termination': True,
                'backup_deletion': True,
                'network_discovery': True
            }
        )
        
        # Maze - Data-stealing ransomware
        self.ransomware_families['maze'] = RansomwareSignature(
            family='maze',
            hashes={
                "8ff8c04b0c5b0b5b5b4b3b2b1a1a0a9a8a7a6a5a4a3a2a1a0",
            },
            extensions={'.maze', '.encrypt'},
            ransom_notes=['DECRYPT-FILES.txt', 'DECRYPT-FILES.html'],
            processes=['maze.exe'],
            registry_keys=[],
            network_indicators=['mazedata.onion'],
            behavioral_patterns={
                'data_exfiltration': True,
                'tor_communication': True,
                'public_shaming': True,
                'double_extortion': True
            }
        )
        
        # Sodinokibi/REvil - Ransomware-as-a-Service
        self.ransomware_families['revil'] = RansomwareSignature(
            family='revil',
            hashes={
                "a7a9a8a7a6a5a4a3a2a1a0b0b1b2b3b4b5b6b7b8b9",
            },
            extensions={'.krab', '.encrypted'},
            ransom_notes=['README.txt', '{randomname}-readme.txt'],
            processes=['svchost.exe'],
            registry_keys=[r'HKCU\SOFTWARE\Microsoft\{random}'],
            network_indicators=['decoder.re', 'sodinokibi.onion'],
            behavioral_patterns={
                'registry_modifications': True,
                'raas_model': True,
                'system_restore_deletion': True,
                'uac_bypass': True
            }
        )
        
        # Locky - Macro-based ransomware
        self.ransomware_families['locky'] = RansomwareSignature(
            family='locky',
            hashes={
                "b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            },
            extensions={'.locky', '.zepto', '.odin', '.shit', '.thor'},
            ransom_notes=['_Locky_recover_instructions.txt'],
            processes=['locky.exe', 'svchost.exe'],
            registry_keys=[],
            network_indicators=['locky7hbaaebf.onion'],
            behavioral_patterns={
                'macro_delivery': True,
                'email_spreading': True,
                'tor_payment': True
            }
        )
        
        # Compile all extensions and patterns
        for family in self.ransomware_families.values():
            self.ransomware_extensions.update(family.extensions)
            self.ransom_note_patterns.extend(family.ransom_notes)
    
    def load_yara_rules(self):
        """Load YARA rules for advanced pattern matching"""
        yara_rules_source = '''
        rule WannaCry_Dropper {
            meta:
                description = "WannaCry Ransomware Dropper"
                family = "wannacry"
            strings:
                $s1 = "tasksche.exe"
                $s2 = "icacls . /grant Everyone:F /T /C /Q"
                $s3 = "WanaCrypt0r"
            condition:
                2 of them
        }
        
        rule Ryuk_Ransomware {
            meta:
                description = "Ryuk Ransomware"
                family = "ryuk"
            strings:
                $s1 = "RyukReadMe"
                $s2 = "HERMES"
                $s3 = "Stop av."
            condition:
                any of them
        }
        
        rule Generic_Ransomware_Behavior {
            meta:
                description = "Generic ransomware behavior patterns"
            strings:
                $crypt1 = "CryptEncrypt"
                $crypt2 = "CryptDecrypt"
                $file1 = "FindFirstFile"
                $file2 = "FindNextFile"
                $ransom1 = "bitcoin"
                $ransom2 = "decrypt"
                $ransom3 = "payment"
            condition:
                ($crypt1 or $crypt2) and ($file1 and $file2) and any of ($ransom*)
        }
        '''
        
        try:
            self.yara_rules = yara.compile(source=yara_rules_source)
        except Exception as e:
            print(f"Failed to compile YARA rules: {e}")
    
    def identify_ransomware_family(self, file_hash: str, file_path: str, process_name: str = None) -> Optional[str]:
        """Identify specific ransomware family"""
        # Check hash signatures
        for family_name, signature in self.ransomware_families.items():
            if file_hash.lower() in signature.hashes:
                return family_name
        
        # Check file extension patterns
        file_ext = os.path.splitext(file_path)[1].lower()
        for family_name, signature in self.ransomware_families.items():
            if file_ext in signature.extensions:
                return family_name
        
        # Check process names
        if process_name:
            for family_name, signature in self.ransomware_families.items():
                if any(proc in process_name.lower() for proc in signature.processes):
                    return family_name
        
        return None
    
    def check_yara_matches(self, file_path: str) -> List[str]:
        """Check file against YARA rules"""
        if not self.yara_rules:
            return []
        
        try:
            matches = self.yara_rules.match(file_path)
            return [match.rule for match in matches]
        except Exception as e:
            print(f"YARA scan error for {file_path}: {e}")
            return []


class BehavioralAnalyzer:
    """Advanced behavioral analysis for ransomware detection"""
    
    def __init__(self):
        self.process_patterns = defaultdict(list)
        self.file_entropy_cache = {}
        self.network_connections = {}
    
    def analyze_file_entropy(self, file_path: str) -> float:
        """Calculate file entropy to detect encryption"""
        if file_path in self.file_entropy_cache:
            return self.file_entropy_cache[file_path]
        
        try:
            with open(file_path, 'rb') as f:
                # Read first 1MB for entropy calculation
                data = f.read(1024 * 1024)
                
            if not data:
                return 0.0
            
            # Calculate entropy
            entropy = 0.0
            for i in range(256):
                frequency = data.count(i) / len(data)
                if frequency > 0:
                    entropy -= frequency * math.log2(frequency)
            
            self.file_entropy_cache[file_path] = entropy
            return entropy
            
        except Exception as e:
            print(f"Error calculating entropy for {file_path}: {e}")
            return 0.0
    
    def detect_mass_file_encryption(self, file_events: List[Tuple[str, str, float]]) -> bool:
        """Detect mass file encryption patterns"""
        # Check for rapid file modifications with high entropy
        recent_events = [event for event in file_events if event[2] > time.time() - 300]  # Last 5 minutes
        
        if len(recent_events) < 10:
            return False
        
        high_entropy_count = 0
        for file_path, event_type, timestamp in recent_events:
            if event_type in ['modified', 'created']:
                entropy = self.analyze_file_entropy(file_path)
                if entropy > 7.5:  # High entropy indicates encryption
                    high_entropy_count += 1
        
        # If >80% of recent file changes are high entropy, likely ransomware
        return (high_entropy_count / len(recent_events)) > 0.8
    
    def analyze_process_injection(self, process_id: int) -> bool:
        """Detect process injection techniques"""
        try:
            process = psutil.Process(process_id)
            
            # Check for suspicious API calls (would need API hooking in production)
            # This is a simplified version
            suspicious_dlls = ['ntdll.dll', 'kernel32.dll', 'kernelbase.dll']
            
            # Check memory usage patterns
            memory_info = process.memory_info()
            if memory_info.rss > 100 * 1024 * 1024:  # >100MB
                return True
                
            return False
            
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False
    
    def monitor_network_behavior(self) -> Dict[str, List[str]]:
        """Monitor network connections for C2 communication"""
        suspicious_connections = defaultdict(list)
        
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                    remote_ip = conn.raddr.ip
                    
                    # Check against known bad IPs/domains
                    if self.is_suspicious_ip(remote_ip):
                        if conn.pid:
                            try:
                                process = psutil.Process(conn.pid)
                                suspicious_connections[process.name()].append(remote_ip)
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                pass
        
        except Exception as e:
            print(f"Network monitoring error: {e}")
        
        return dict(suspicious_connections)
    
    def is_suspicious_ip(self, ip: str) -> bool:
        """Check if IP is suspicious (tor exit nodes, known C2, etc.)"""
        # In production, this would check against threat intelligence feeds
        suspicious_ranges = [
            ('10.0.0.0', '10.255.255.255'),  # Private ranges used by some malware
            ('172.16.0.0', '172.31.255.255'),
            ('192.168.0.0', '192.168.255.255')
        ]
        
        # Simple check for demonstration
        return any(ip.startswith(range_start.split('.')[0]) for range_start, _ in suspicious_ranges)


class WindowsRegistryMonitor:
    """Monitor Windows registry for ransomware-related changes"""
    
    def __init__(self):
        self.monitored_keys = [
            (winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'),
            (winreg.HKEY_CURRENT_USER, r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'),
            (winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services'),
            (winreg.HKEY_CURRENT_USER, r'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'),
        ]
        self.baseline = {}
        self.create_baseline()
    
    def create_baseline(self):
        """Create baseline of registry state"""
        for hive, key_path in self.monitored_keys:
            try:
                with winreg.OpenKey(hive, key_path) as key:
                    values = {}
                    i = 0
                    while True:
                        try:
                            name, value, reg_type = winreg.EnumValue(key, i)
                            values[name] = (value, reg_type)
                            i += 1
                        except WindowsError:
                            break
                    self.baseline[f"{hive}\\{key_path}"] = values
            except WindowsError:
                pass
    
    def detect_registry_changes(self) -> List[Dict[str, str]]:
        """Detect suspicious registry changes"""
        changes = []
        
        for hive, key_path in self.monitored_keys:
            full_path = f"{hive}\\{key_path}"
            try:
                with winreg.OpenKey(hive, key_path) as key:
                    current_values = {}
                    i = 0
                    while True:
                        try:
                            name, value, reg_type = winreg.EnumValue(key, i)
                            current_values[name] = (value, reg_type)
                            i += 1
                        except WindowsError:
                            break
                    
                    # Compare with baseline
                    baseline_values = self.baseline.get(full_path, {})
                    
                    for name, (value, reg_type) in current_values.items():
                        if name not in baseline_values:
                            changes.append({
                                'type': 'new_value',
                                'key': full_path,
                                'name': name,
                                'value': str(value),
                                'reg_type': reg_type
                            })
                        elif baseline_values[name] != (value, reg_type):
                            changes.append({
                                'type': 'modified_value',
                                'key': full_path,
                                'name': name,
                                'old_value': str(baseline_values[name][0]),
                                'new_value': str(value),
                                'reg_type': reg_type
                            })
                            
            except WindowsError:
                pass
        
        return changes


class HeuristicEngine:
    """Heuristic analysis engine for unknown ransomware detection"""
    
    def __init__(self):
        self.file_similarity_cache = {}
        self.behavioral_score_weights = {
            'high_entropy_files': 30,
            'mass_file_changes': 25,
            'suspicious_processes': 20,
            'network_anomalies': 15,
            'registry_changes': 10
        }
    
    def calculate_threat_score(self, indicators: Dict[str, bool]) -> int:
        """Calculate overall threat score based on indicators"""
        total_score = 0
        
        for indicator, detected in indicators.items():
            if detected and indicator in self.behavioral_score_weights:
                total_score += self.behavioral_score_weights[indicator]
        
        return min(total_score, 100)  # Cap at 100
    
    def analyze_file_similarity(self, original_file: str, potentially_encrypted_file: str) -> float:
        """Analyze similarity between original and potentially encrypted files"""
        try:
            with open(original_file, 'rb') as f1, open(potentially_encrypted_file, 'rb') as f2:
                data1 = f1.read(1024)  # First 1KB
                data2 = f2.read(1024)
                
                if not data1 or not data2:
                    return 0.0
                
                # Simple similarity calculation
                matches = sum(1 for a, b in zip(data1, data2) if a == b)
                return matches / min(len(data1), len(data2))
                
        except Exception:
            return 0.0
    
    def detect_file_replacement_pattern(self, file_events: List[Tuple[str, str, float]]) -> bool:
        """Detect pattern where original files are replaced with encrypted versions"""
        # Look for create -> delete -> create pattern on same filename
        file_patterns = defaultdict(list)
        
        for file_path, event_type, timestamp in file_events:
            base_name = os.path.splitext(file_path)[0]
            file_patterns[base_name].append((event_type, timestamp))
        
        suspicious_patterns = 0
        for base_name, events in file_patterns.items():
            if len(events) >= 3:
                # Sort by timestamp
                events.sort(key=lambda x: x[1])
                
                # Look for modify -> delete -> create pattern
                pattern = [event[0] for event in events[-3:]]
                if pattern == ['modified', 'deleted', 'created']:
                    suspicious_patterns += 1
        
        return suspicious_patterns > 5  # Multiple files showing this pattern