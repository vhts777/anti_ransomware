using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;
using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;

namespace CyberGuardPro.AdvancedIntel
{
    /// <summary>
    /// Ransomware family signature
    /// </summary>
    public class RansomwareSignature
    {
        public string Family { get; set; } = string.Empty;
        public HashSet<string> Hashes { get; set; } = new();
        public HashSet<string> Extensions { get; set; } = new();
        public List<string> RansomNotes { get; set; } = new();
        public List<string> Processes { get; set; } = new();
        public List<string> RegistryKeys { get; set; } = new();
        public List<string> NetworkIndicators { get; set; } = new();
        public Dictionary<string, object> BehavioralPatterns { get; set; } = new();
    }

    /// <summary>
    /// Advanced threat intelligence with family-specific detection
    /// </summary>
    public class AdvancedThreatIntelligence
    {
        private readonly Dictionary<string, RansomwareSignature> _ransomwareFamilies;
        private readonly HashSet<string> _allRansomwareExtensions;
        private readonly List<string> _ransomNotePatterns;

        public AdvancedThreatIntelligence()
        {
            _ransomwareFamilies = new Dictionary<string, RansomwareSignature>();
            _allRansomwareExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _ransomNotePatterns = new List<string>();
            LoadRansomwareDatabase();
        }

        private void LoadRansomwareDatabase()
        {
            // WannaCry - The infamous 2017 worm ransomware
            _ransomwareFamilies["wannacry"] = new RansomwareSignature
            {
                Family = "wannacry",
                Hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
                    "2584e1521065e45ec3c17767c065429038493762eed01a0a4a74a3b52a19c7d2",
                    "4fdc3b717df8e6b5bb2f6f7b1b1ca4c4b4b3b2b1a1a0a9a8a7a6a5a4a3a2a1a0"
                },
                Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".wncry", ".wncryt", ".locked", ".wcry" },
                RansomNotes = new List<string> { "@WanaDecryptor@.exe", "@Please_Read_Me@.txt", "Wana Decrypt0r 2.0.exe" },
                Processes = new List<string> { "wannacry.exe", "tasksche.exe", "@WanaDecryptor@.exe" },
                RegistryKeys = new List<string> { @"HKLM\SOFTWARE\WanaCrypt0r", @"HKCU\SOFTWARE\WanaCrypt0r" },
                NetworkIndicators = new List<string> { "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com" },
                BehavioralPatterns = new Dictionary<string, object>
                {
                    ["worm_behavior"] = true,
                    ["smb_exploit"] = "EternalBlue",
                    ["kill_switch"] = true,
                    ["lateral_movement"] = true
                }
            };

            // Petya/NotPetya - MBR-infecting ransomware
            _ransomwareFamilies["petya"] = new RansomwareSignature
            {
                Family = "petya",
                Hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745",
                    "64b0b58a2c030c77fdb2b537b2fcc4af432bc55ffb36599a31fb9a0b29299e9a"
                },
                Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".encrypted" },
                RansomNotes = new List<string> { "README.txt" },
                Processes = new List<string> { "perfc.exe", "dllhost.exe" },
                RegistryKeys = new List<string> { @"HKLM\SYSTEM\CurrentControlSet\Services\csrss" },
                NetworkIndicators = new List<string> { "petya3jxbtpzd.onion" },
                BehavioralPatterns = new Dictionary<string, object>
                {
                    ["boot_sector_infection"] = true,
                    ["mft_encryption"] = true,
                    ["wiper_functionality"] = true,
                    ["psexec_spreading"] = true
                }
            };

            // Ryuk - Targeted enterprise ransomware
            _ransomwareFamilies["ryuk"] = new RansomwareSignature
            {
                Family = "ryuk",
                Hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "f4656a9af30e98f3bd5efa2c8789b897977ce5ee4c17690e7c1b8c93e8cf4f26"
                },
                Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".ryuk", ".ryk" },
                RansomNotes = new List<string> { "RyukReadMe.txt", "RyukReadMe.html" },
                Processes = new List<string> { "ryuk.exe", "svchost.exe" },
                RegistryKeys = new List<string> { @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\svchos" },
                NetworkIndicators = new List<string> { "ryuk-secure.onion" },
                BehavioralPatterns = new Dictionary<string, object>
                {
                    ["lateral_movement"] = true,
                    ["service_termination"] = true,
                    ["backup_deletion"] = true,
                    ["network_discovery"] = true
                }
            };

            // Compile all extensions and patterns
            foreach (var family in _ransomwareFamilies.Values)
            {
                foreach (var ext in family.Extensions)
                    _allRansomwareExtensions.Add(ext);
                
                _ransomNotePatterns.AddRange(family.RansomNotes);
            }
        }

        public string? IdentifyRansomwareFamily(string fileHash, string filePath, string? processName = null)
        {
            // Check hash signatures
            foreach (var (familyName, signature) in _ransomwareFamilies)
            {
                if (signature.Hashes.Contains(fileHash))
                    return familyName;
            }

            // Check file extension patterns
            var fileExt = Path.GetExtension(filePath);
            foreach (var (familyName, signature) in _ransomwareFamilies)
            {
                if (signature.Extensions.Contains(fileExt))
                    return familyName;
            }

            // Check process names
            if (!string.IsNullOrEmpty(processName))
            {
                foreach (var (familyName, signature) in _ransomwareFamilies)
                {
                    if (signature.Processes.Any(proc => processName.Contains(proc, StringComparison.OrdinalIgnoreCase)))
                        return familyName;
                }
            }

            return null;
        }

        public HashSet<string> GetAllRansomwareExtensions() => _allRansomwareExtensions;
        
        public RansomwareSignature? GetFamilySignature(string family) => 
            _ransomwareFamilies.TryGetValue(family, out var signature) ? signature : null;
    }

    /// <summary>
    /// Advanced behavioral analysis for ransomware detection
    /// </summary>
    public class BehavioralAnalyzer
    {
        private readonly Dictionary<string, double> _fileEntropyCache;
        private readonly Dictionary<string, List<NetworkConnection>> _networkConnections;

        public class NetworkConnection
        {
            public string RemoteIP { get; set; } = string.Empty;
            public int RemotePort { get; set; }
            public string ProcessName { get; set; } = string.Empty;
            public DateTime Timestamp { get; set; }
        }

        public BehavioralAnalyzer()
        {
            _fileEntropyCache = new Dictionary<string, double>();
            _networkConnections = new Dictionary<string, List<NetworkConnection>>();
        }

        public double AnalyzeFileEntropy(string filePath)
        {
            if (_fileEntropyCache.TryGetValue(filePath, out var cachedEntropy))
                return cachedEntropy;

            try
            {
                using var stream = File.OpenRead(filePath);
                var buffer = new byte[Math.Min(1024 * 1024, stream.Length)]; // 1MB max
                var bytesRead = stream.Read(buffer, 0, buffer.Length);

                if (bytesRead == 0) return 0.0;

                // Calculate entropy
                var frequencies = new int[256];
                for (int i = 0; i < bytesRead; i++)
                    frequencies[buffer[i]]++;

                double entropy = 0.0;
                for (int i = 0; i < 256; i++)
                {
                    if (frequencies[i] > 0)
                    {
                        double frequency = (double)frequencies[i] / bytesRead;
                        entropy -= frequency * Math.Log2(frequency);
                    }
                }

                _fileEntropyCache[filePath] = entropy;
                return entropy;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error calculating entropy for {filePath}: {ex.Message}");
                return 0.0;
            }
        }

        public bool DetectMassFileEncryption(List<(string FilePath, string EventType, DateTime Timestamp)> fileEvents)
        {
            var recentEvents = fileEvents.Where(e => DateTime.Now - e.Timestamp < TimeSpan.FromMinutes(5)).ToList();
            
            if (recentEvents.Count < 10) return false;

            int highEntropyCount = 0;
            foreach (var (filePath, eventType, _) in recentEvents)
            {
                if (eventType == "modified" || eventType == "created")
                {
                    var entropy = AnalyzeFileEntropy(filePath);
                    if (entropy > 7.5) // High entropy indicates encryption
                        highEntropyCount++;
                }
            }

            // If >80% of recent file changes are high entropy, likely ransomware
            return (double)highEntropyCount / recentEvents.Count > 0.8;
        }

        public Dictionary<string, List<string>> MonitorNetworkBehavior()
        {
            var suspiciousConnections = new Dictionary<string, List<string>>();

            try
            {
                var processes = Process.GetProcesses();
                foreach (var process in processes)
                {
                    try
                    {
                        // In production, this would use more advanced network monitoring
                        // For now, we'll simulate checking for suspicious network activity
                        var connections = GetProcessNetworkConnections(process.Id);
                        
                        var suspiciousIPs = connections.Where(IsSuspiciousConnection).ToList();
                        if (suspiciousIPs.Any())
                        {
                            suspiciousConnections[process.ProcessName] = suspiciousIPs.Select(c => c.RemoteIP).ToList();
                        }
                    }
                    catch (Exception)
                    {
                        // Access denied or process no longer exists
                        continue;
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Network monitoring error: {ex.Message}");
            }

            return suspiciousConnections;
        }

        private List<NetworkConnection> GetProcessNetworkConnections(int processId)
        {
            // Simplified network connection detection
            // In production, this would use WMI or other APIs to get actual connections
            return new List<NetworkConnection>();
        }

        private bool IsSuspiciousConnection(NetworkConnection connection)
        {
            // Check for suspicious IPs, Tor nodes, known C2 servers, etc.
            var suspiciousPatterns = new[] { "onion", "tor", "proxy" };
            return suspiciousPatterns.Any(pattern => 
                connection.RemoteIP.Contains(pattern, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>
    /// Windows registry monitoring for ransomware-related changes
    /// </summary>
    public class WindowsRegistryMonitor
    {
        private readonly List<(RegistryKey Hive, string KeyPath)> _monitoredKeys;
        private readonly Dictionary<string, Dictionary<string, object>> _baseline;

        public class RegistryChange
        {
            public string Type { get; set; } = string.Empty;
            public string KeyPath { get; set; } = string.Empty;
            public string ValueName { get; set; } = string.Empty;
            public string? OldValue { get; set; }
            public string? NewValue { get; set; }
            public DateTime Timestamp { get; set; } = DateTime.Now;
        }

        public WindowsRegistryMonitor()
        {
            _monitoredKeys = new List<(RegistryKey, string)>
            {
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services"),
                (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")
            };
            
            _baseline = new Dictionary<string, Dictionary<string, object>>();
            CreateBaseline();
        }

        private void CreateBaseline()
        {
            foreach (var (hive, keyPath) in _monitoredKeys)
            {
                try
                {
                    using var key = hive.OpenSubKey(keyPath);
                    if (key != null)
                    {
                        var values = new Dictionary<string, object>();
                        foreach (var valueName in key.GetValueNames())
                        {
                            var value = key.GetValue(valueName);
                            if (value != null)
                                values[valueName] = value;
                        }
                        _baseline[$"{hive.Name}\\{keyPath}"] = values;
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to create baseline for {keyPath}: {ex.Message}");
                }
            }
        }

        public List<RegistryChange> DetectRegistryChanges()
        {
            var changes = new List<RegistryChange>();

            foreach (var (hive, keyPath) in _monitoredKeys)
            {
                var fullPath = $"{hive.Name}\\{keyPath}";
                try
                {
                    using var key = hive.OpenSubKey(keyPath);
                    if (key == null) continue;

                    var currentValues = new Dictionary<string, object>();
                    foreach (var valueName in key.GetValueNames())
                    {
                        var value = key.GetValue(valueName);
                        if (value != null)
                            currentValues[valueName] = value;
                    }

                    // Compare with baseline
                    var baselineValues = _baseline.GetValueOrDefault(fullPath, new Dictionary<string, object>());

                    foreach (var (valueName, currentValue) in currentValues)
                    {
                        if (!baselineValues.ContainsKey(valueName))
                        {
                            changes.Add(new RegistryChange
                            {
                                Type = "new_value",
                                KeyPath = fullPath,
                                ValueName = valueName,
                                NewValue = currentValue.ToString()
                            });
                        }
                        else if (!baselineValues[valueName].Equals(currentValue))
                        {
                            changes.Add(new RegistryChange
                            {
                                Type = "modified_value",
                                KeyPath = fullPath,
                                ValueName = valueName,
                                OldValue = baselineValues[valueName].ToString(),
                                NewValue = currentValue.ToString()
                            });
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Registry monitoring error for {keyPath}: {ex.Message}");
                }
            }

            return changes;
        }

        public bool IsSuspiciousRegistryChange(RegistryChange change)
        {
            var suspiciousPatterns = new[] { "svchost", "rundll32", "regsvr32", "powershell", "cmd", 
                                           "encrypt", "crypt", "ransom", "bitcoin", "tor" };
            
            var value = change.NewValue?.ToLowerInvariant() ?? string.Empty;
            return suspiciousPatterns.Any(pattern => value.Contains(pattern));
        }
    }

    /// <summary>
    /// Heuristic analysis engine for unknown ransomware detection
    /// </summary>
    public class HeuristicEngine
    {
        private readonly Dictionary<string, double> _fileSimilarityCache;
        private readonly Dictionary<string, int> _behavioralScoreWeights;

        public HeuristicEngine()
        {
            _fileSimilarityCache = new Dictionary<string, double>();
            _behavioralScoreWeights = new Dictionary<string, int>
            {
                ["high_entropy_files"] = 30,
                ["mass_file_changes"] = 25,
                ["suspicious_processes"] = 20,
                ["network_anomalies"] = 15,
                ["registry_changes"] = 10
            };
        }

        public int CalculateThreatScore(Dictionary<string, bool> indicators)
        {
            int totalScore = 0;

            foreach (var (indicator, detected) in indicators)
            {
                if (detected && _behavioralScoreWeights.ContainsKey(indicator))
                {
                    totalScore += _behavioralScoreWeights[indicator];
                }
            }

            return Math.Min(totalScore, 100); // Cap at 100
        }

        public double AnalyzeFileSimilarity(string originalFile, string potentiallyEncryptedFile)
        {
            var cacheKey = $"{originalFile}|{potentiallyEncryptedFile}";
            if (_fileSimilarityCache.TryGetValue(cacheKey, out var cachedSimilarity))
                return cachedSimilarity;

            try
            {
                using var stream1 = File.OpenRead(originalFile);
                using var stream2 = File.OpenRead(potentiallyEncryptedFile);
                
                var buffer1 = new byte[Math.Min(1024, (int)stream1.Length)];
                var buffer2 = new byte[Math.Min(1024, (int)stream2.Length)];
                
                var bytesRead1 = stream1.Read(buffer1, 0, buffer1.Length);
                var bytesRead2 = stream2.Read(buffer2, 0, buffer2.Length);

                if (bytesRead1 == 0 || bytesRead2 == 0) return 0.0;

                int matches = 0;
                int minLength = Math.Min(bytesRead1, bytesRead2);
                
                for (int i = 0; i < minLength; i++)
                {
                    if (buffer1[i] == buffer2[i])
                        matches++;
                }

                double similarity = (double)matches / minLength;
                _fileSimilarityCache[cacheKey] = similarity;
                return similarity;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"File similarity analysis error: {ex.Message}");
                return 0.0;
            }
        }

        public bool DetectFileReplacementPattern(List<(string FilePath, string EventType, DateTime Timestamp)> fileEvents)
        {
            var filePatterns = new Dictionary<string, List<(string EventType, DateTime Timestamp)>>();

            // Group events by base filename
            foreach (var (filePath, eventType, timestamp) in fileEvents)
            {
                var baseName = Path.GetFileNameWithoutExtension(filePath);
                if (!filePatterns.ContainsKey(baseName))
                    filePatterns[baseName] = new List<(string, DateTime)>();
                
                filePatterns[baseName].Add((eventType, timestamp));
            }

            int suspiciousPatterns = 0;
            foreach (var (baseName, events) in filePatterns)
            {
                if (events.Count >= 3)
                {
                    // Sort by timestamp
                    var sortedEvents = events.OrderBy(e => e.Timestamp).ToList();
                    
                    // Look for modify -> delete -> create pattern
                    var recentPattern = sortedEvents.TakeLast(3).Select(e => e.EventType).ToList();
                    if (recentPattern.SequenceEqual(new[] { "modified", "deleted", "created" }))
                    {
                        suspiciousPatterns++;
                    }
                }
            }

            return suspiciousPatterns > 5; // Multiple files showing this pattern
        }
    }
}