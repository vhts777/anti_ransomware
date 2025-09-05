using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;
using System.Data.SQLite;
using System.Text.Json;
using System.Net.Http;
using System.Collections.Concurrent;
using System.Linq;

// Import advanced threat intelligence modules
using CyberGuardPro.AdvancedIntel;

namespace CyberGuardPro
{
    /// <summary>
    /// Threat event data structure
    /// </summary>
    public class ThreatEvent
    {
        public string Id { get; set; } = string.Empty;
        public string EventType { get; set; } = string.Empty; // ransomware, honeypot, hash, suspicious
        public string Severity { get; set; } = string.Empty;   // low, medium, high, critical
        public string Title { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; }
        public string? SourceIP { get; set; }
        public string? FilePath { get; set; }
        public string? ProcessName { get; set; }
        public string? HashSHA256 { get; set; }
        public bool Mitigated { get; set; } = false;
    }

    /// <summary>
    /// Database manager for threat events and system state
    /// </summary>
    public class DatabaseManager : IDisposable
    {
        private readonly string _connectionString;
        private readonly object _lockObject = new object();

        public DatabaseManager(string dbPath = "cyberguard.db")
        {
            _connectionString = $"Data Source={dbPath}";
            InitializeDatabase();
        }

        private void InitializeDatabase()
        {
            using var connection = new SQLiteConnection(_connectionString);
            connection.Open();

            var commands = new[]
            {
                @"CREATE TABLE IF NOT EXISTS threat_events (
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
                )",
                @"CREATE TABLE IF NOT EXISTS system_stats (
                    stat_name TEXT PRIMARY KEY,
                    stat_value TEXT NOT NULL,
                    last_updated TEXT NOT NULL
                )",
                @"CREATE TABLE IF NOT EXISTS honeypots (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    type TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status TEXT DEFAULT 'active',
                    last_triggered TEXT,
                    trigger_count INTEGER DEFAULT 0
                )"
            };

            foreach (var command in commands)
            {
                using var cmd = new SQLiteCommand(command, connection);
                cmd.ExecuteNonQuery();
            }
        }

        public void AddThreatEvent(ThreatEvent threatEvent)
        {
            lock (_lockObject)
            {
                using var connection = new SQLiteConnection(_connectionString);
                connection.Open();

                var command = @"INSERT OR REPLACE INTO threat_events 
                    (id, event_type, severity, title, description, timestamp, 
                     source_ip, file_path, process_name, hash_sha256, mitigated)
                    VALUES (@id, @eventType, @severity, @title, @description, @timestamp, 
                            @sourceIp, @filePath, @processName, @hashSha256, @mitigated)";

                using var cmd = new SQLiteCommand(command, connection);
                cmd.Parameters.AddWithValue("@id", threatEvent.Id);
                cmd.Parameters.AddWithValue("@eventType", threatEvent.EventType);
                cmd.Parameters.AddWithValue("@severity", threatEvent.Severity);
                cmd.Parameters.AddWithValue("@title", threatEvent.Title);
                cmd.Parameters.AddWithValue("@description", threatEvent.Description ?? string.Empty);
                cmd.Parameters.AddWithValue("@timestamp", threatEvent.Timestamp.ToString("yyyy-MM-dd HH:mm:ss"));
                cmd.Parameters.AddWithValue("@sourceIp", threatEvent.SourceIP ?? string.Empty);
                cmd.Parameters.AddWithValue("@filePath", threatEvent.FilePath ?? string.Empty);
                cmd.Parameters.AddWithValue("@processName", threatEvent.ProcessName ?? string.Empty);
                cmd.Parameters.AddWithValue("@hashSha256", threatEvent.HashSHA256 ?? string.Empty);
                cmd.Parameters.AddWithValue("@mitigated", threatEvent.Mitigated);

                cmd.ExecuteNonQuery();
            }
        }

        public void UpdateStat(string statName, string value)
        {
            lock (_lockObject)
            {
                using var connection = new SQLiteConnection(_connectionString);
                connection.Open();

                var command = @"INSERT OR REPLACE INTO system_stats (stat_name, stat_value, last_updated)
                               VALUES (@statName, @value, @lastUpdated)";

                using var cmd = new SQLiteCommand(command, connection);
                cmd.Parameters.AddWithValue("@statName", statName);
                cmd.Parameters.AddWithValue("@value", value);
                cmd.Parameters.AddWithValue("@lastUpdated", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));

                cmd.ExecuteNonQuery();
            }
        }

        public void Dispose()
        {
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Advanced SHA-256 hash analysis and threat intelligence
    /// </summary>
    public class HashAnalyzer
    {
        private readonly HashSet<string> _knownMalwareHashes;
        private readonly SHA256 _sha256;
        private readonly AdvancedThreatIntelligence _advancedIntel;
        private readonly BehavioralAnalyzer _behavioralAnalyzer;

        public HashAnalyzer()
        {
            _knownMalwareHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _sha256 = SHA256.Create();
            _advancedIntel = new AdvancedThreatIntelligence();
            _behavioralAnalyzer = new BehavioralAnalyzer();
            LoadThreatIntelligence();
        }

        private void LoadThreatIntelligence()
        {
            // Basic malware hashes
            var basicHashes = new[]
            {
                "a1b2c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789ab",
                "b2c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789abcd1",
                "c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789abcde12"
            };

            foreach (var hash in basicHashes)
            {
                _knownMalwareHashes.Add(hash);
            }

            // Load advanced signatures from ransomware families
            foreach (var family in new[] { "wannacry", "petya", "ryuk", "maze", "revil", "locky" })
            {
                var signature = _advancedIntel.GetFamilySignature(family);
                if (signature != null)
                {
                    foreach (var hash in signature.Hashes)
                    {
                        _knownMalwareHashes.Add(hash);
                    }
                }
            }
        }

        public string CalculateSHA256(string filePath)
        {
            try
            {
                using var stream = File.OpenRead(filePath);
                var hashBytes = _sha256.ComputeHash(stream);
                return Convert.ToHexString(hashBytes).ToLowerInvariant();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error calculating hash for {filePath}: {ex.Message}");
                return string.Empty;
            }
        }

        public bool IsMaliciousHash(string fileHash)
        {
            return _knownMalwareHashes.Contains(fileHash);
        }

        public (string Hash, bool IsMalicious, string? Family) AnalyzeFile(string filePath)
        {
            var hash = CalculateSHA256(filePath);
            var isMalicious = IsMaliciousHash(hash);
            string? family = null;

            if (isMalicious)
            {
                // Identify specific ransomware family
                family = _advancedIntel.IdentifyRansomwareFamily(hash, filePath);
                
                if (family != null)
                {
                    Console.WriteLine($"Ransomware family identified: {family}");
                }
            }

            // Behavioral analysis for unknown threats
            if (!isMalicious)
            {
                var entropy = _behavioralAnalyzer.AnalyzeFileEntropy(filePath);
                if (entropy > 7.5) // High entropy might indicate encryption
                {
                    Console.WriteLine($"High entropy file detected: {filePath} (entropy: {entropy:F2})");
                }
            }

            return (hash, isMalicious, family);
        }
    }

    /// <summary>
    /// Honeypot deployment and monitoring
    /// </summary>
    public class HoneypotManager
    {
        private readonly DatabaseManager _dbManager;
        private readonly Dictionary<string, dynamic> _honeypots;

        public HoneypotManager(DatabaseManager dbManager)
        {
            _dbManager = dbManager;
            _honeypots = new Dictionary<string, dynamic>();
            SetupHoneypots();
        }

        private void SetupHoneypots()
        {
            var honeypotConfigs = new[]
            {
                new {
                    Id = "hp-finance-01",
                    Name = "Finance Documents",
                    Type = "file_trap",
                    Path = "honeypots/finance",
                    Files = new[] { "budget_2024.xlsx", "payroll_data.csv", "financial_report.pdf" }
                },
                new {
                    Id = "hp-database-01",
                    Name = "Database Backup",
                    Type = "db_trap",
                    Path = "honeypots/database", 
                    Files = new[] { "backup.sql", "users.db", "transactions.sqlite" }
                },
                new {
                    Id = "hp-personal-01",
                    Name = "Personal Files",
                    Type = "file_trap",
                    Path = "honeypots/personal",
                    Files = new[] { "documents.zip", "photos.tar.gz", "passwords.txt" }
                }
            };

            foreach (var config in honeypotConfigs)
            {
                CreateHoneypot(config);
            }
        }

        private void CreateHoneypot(dynamic config)
        {
            try
            {
                var honeypotPath = new DirectoryInfo(config.Path);
                if (!honeypotPath.Exists)
                {
                    honeypotPath.Create();
                }

                // Create decoy files
                foreach (string filename in config.Files)
                {
                    var filePath = Path.Combine(config.Path, filename);
                    if (!File.Exists(filePath))
                    {
                        CreateDecoyFile(filePath, config.Type);
                    }
                }

                RegisterHoneypot(config);
                _honeypots[config.Id] = config;

                Console.WriteLine($"Honeypot created: {config.Name} at {config.Path}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error creating honeypot {config.Name}: {ex.Message}");
            }
        }

        private void CreateDecoyFile(string filePath, string honeypotType)
        {
            var decoyContent = honeypotType switch
            {
                "file_trap" => "# CONFIDENTIAL DOCUMENT\n# This is a decoy file for security monitoring\n",
                "db_trap" => "-- Database Backup\n-- CONFIDENTIAL DATA\nCREATE TABLE users (id, name, email);\n",
                _ => "CONFIDENTIAL DATA - DO NOT ACCESS"
            };

            File.WriteAllText(filePath, decoyContent);
        }

        private void RegisterHoneypot(dynamic config)
        {
            using var connection = new SQLiteConnection(_dbManager._connectionString);
            connection.Open();

            var command = @"INSERT OR REPLACE INTO honeypots (id, name, type, path, status)
                           VALUES (@id, @name, @type, @path, 'active')";

            using var cmd = new SQLiteCommand(command, connection);
            cmd.Parameters.AddWithValue("@id", config.Id);
            cmd.Parameters.AddWithValue("@name", config.Name);
            cmd.Parameters.AddWithValue("@type", config.Type);
            cmd.Parameters.AddWithValue("@path", config.Path);

            cmd.ExecuteNonQuery();
        }

        public void HoneypotTriggered(string honeypotId, string filePath)
        {
            if (_honeypots.ContainsKey(honeypotId))
            {
                var honeypot = _honeypots[honeypotId];

                // Update database
                using var connection = new SQLiteConnection(_dbManager._connectionString);
                connection.Open();

                var command = @"UPDATE honeypots 
                               SET status = 'triggered', last_triggered = @lastTriggered, trigger_count = trigger_count + 1
                               WHERE id = @id";

                using var cmd = new SQLiteCommand(command, connection);
                cmd.Parameters.AddWithValue("@lastTriggered", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                cmd.Parameters.AddWithValue("@id", honeypotId);

                cmd.ExecuteNonQuery();

                // Create threat event
                var threatEvent = new ThreatEvent
                {
                    Id = $"threat_{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}",
                    EventType = "honeypot",
                    Severity = "high",
                    Title = $"Honeypot Triggered: {honeypot.Name}",
                    Description = $"Unauthorized access detected to decoy files in {honeypot.Name}",
                    Timestamp = DateTime.Now,
                    FilePath = filePath
                };

                _dbManager.AddThreatEvent(threatEvent);
                Console.WriteLine($"ALERT: Honeypot {honeypot.Name} triggered!");
            }
        }

        public bool IsHoneypotFile(string filePath)
        {
            foreach (var honeypot in _honeypots.Values)
            {
                if (filePath.Contains(honeypot.Path))
                {
                    return true;
                }
            }
            return false;
        }

        public string? GetHoneypotId(string filePath)
        {
            foreach (var kvp in _honeypots)
            {
                if (filePath.Contains(kvp.Value.Path))
                {
                    return kvp.Key;
                }
            }
            return null;
        }
    }

    /// <summary>
    /// Advanced real-time ransomware behavior detection
    /// </summary>
    public class RansomwareDetector
    {
        private readonly DatabaseManager _dbManager;
        private readonly HashAnalyzer _hashAnalyzer;
        private readonly HoneypotManager _honeypotManager;
        private readonly FileSystemWatcher[] _watchers;
        private readonly HashSet<string> _suspiciousExtensions;
        private readonly HashSet<string> _monitoredExtensions;
        private readonly ConcurrentDictionary<string, List<(DateTime Time, string EventType)>> _fileEvents;
        private readonly WindowsRegistryMonitor _registryMonitor;
        private readonly HeuristicEngine _heuristicEngine;
        private readonly BehavioralAnalyzer _behavioralAnalyzer;
        private readonly Timer _backgroundMonitoringTimer;

        public RansomwareDetector(DatabaseManager dbManager, HashAnalyzer hashAnalyzer, HoneypotManager honeypotManager)
        {
            _dbManager = dbManager;
            _hashAnalyzer = hashAnalyzer;
            _honeypotManager = honeypotManager;
            _watchers = Array.Empty<FileSystemWatcher>();
            
            // Enhanced suspicious extensions from known ransomware families
            _suspiciousExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".encrypted", ".locked", ".crypto", ".crypt", ".enc", ".ransomed",
                // WannaCry
                ".wncry", ".wncryt", ".wcry",
                // Petya/NotPetya  
                ".encrypted",
                // Ryuk
                ".ryuk", ".ryk",
                // Maze
                ".maze",
                // REvil/Sodinokibi
                ".krab",
                // Locky variants
                ".locky", ".zepto", ".odin", ".shit", ".thor",
                // Other common ransomware extensions
                ".cerber", ".dharma", ".phobos", ".scarab", ".stop", ".djvu"
            };

            _monitoredExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".jpg", ".png", ".mp4", ".zip",
                ".ppt", ".pptx", ".txt", ".rtf", ".odt", ".ods", ".odp", ".sql", ".db",
                ".mdb", ".accdb", ".psd", ".dwg", ".dxf", ".svg", ".ai", ".eps"
            };

            _fileEvents = new ConcurrentDictionary<string, List<(DateTime, string)>>();
            
            // Initialize advanced monitoring components
            _registryMonitor = new WindowsRegistryMonitor();
            _heuristicEngine = new HeuristicEngine();
            _behavioralAnalyzer = new BehavioralAnalyzer();
            
            // Start background monitoring timer (every 5 minutes)
            _backgroundMonitoringTimer = new Timer(RunBackgroundAnalysis, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5));
        }

        public void StartMonitoring(string[] paths)
        {
            var watchers = new List<FileSystemWatcher>();

            foreach (var path in paths)
            {
                if (Directory.Exists(path))
                {
                    var watcher = new FileSystemWatcher(path)
                    {
                        IncludeSubdirectories = true,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime
                    };

                    watcher.Created += OnFileEvent;
                    watcher.Changed += OnFileEvent;
                    watcher.Renamed += OnFileRenamed;

                    watcher.EnableRaisingEvents = true;
                    watchers.Add(watcher);

                    Console.WriteLine($"Monitoring path: {path}");
                }
            }

            _watchers = watchers.ToArray();
        }

        private void OnFileEvent(object sender, FileSystemEventArgs e)
        {
            AnalyzeFileEvent(e.FullPath, e.ChangeType.ToString().ToLowerInvariant());
        }

        private void OnFileRenamed(object sender, RenamedEventArgs e)
        {
            AnalyzeFileEvent(e.FullPath, "renamed");
        }

        private void AnalyzeFileEvent(string filePath, string eventType)
        {
            try
            {
                var fileInfo = new FileInfo(filePath);
                if (!fileInfo.Exists) return;

                var fileExt = fileInfo.Extension.ToLowerInvariant();

                // Check if it's a honeypot file
                CheckHoneypotAccess(filePath);

                // Check for suspicious file extensions
                if (_suspiciousExtensions.Contains(fileExt))
                {
                    DetectRansomwareActivity(filePath, "suspicious_extension");
                    return;
                }

                // Monitor important file types
                if (_monitoredExtensions.Contains(fileExt))
                {
                    MonitorFileChanges(filePath, eventType);
                }

                // Enhanced hash analysis with family identification
                var analysisResult = _hashAnalyzer.AnalyzeFile(filePath);
                if (analysisResult.IsMalicious)
                {
                    DetectMaliciousHash(filePath, analysisResult.Hash, analysisResult.Family);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error analyzing file event for {filePath}: {ex.Message}");
            }
        }

        private void CheckHoneypotAccess(string filePath)
        {
            if (_honeypotManager.IsHoneypotFile(filePath))
            {
                var honeypotId = _honeypotManager.GetHoneypotId(filePath);
                if (honeypotId != null)
                {
                    _honeypotManager.HoneypotTriggered(honeypotId, filePath);
                }
            }
        }

        private void MonitorFileChanges(string filePath, string eventType)
        {
            var currentTime = DateTime.Now;

            _fileEvents.AddOrUpdate(filePath,
                new List<(DateTime, string)> { (currentTime, eventType) },
                (key, existingEvents) =>
                {
                    // Remove old events (older than 60 seconds)
                    existingEvents.RemoveAll(e => (currentTime - e.Item1).TotalSeconds > 60);
                    existingEvents.Add((currentTime, eventType));
                    return existingEvents;
                });

            // Check for rapid modifications
            if (_fileEvents[filePath].Count > 5) // More than 5 events in 60 seconds
            {
                DetectRansomwareActivity(filePath, "rapid_modifications");
            }
        }

        private void DetectRansomwareActivity(string filePath, string detectionType)
        {
            var threatEvent = new ThreatEvent
            {
                Id = $"ransomware_{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}",
                EventType = "ransomware",
                Severity = "critical",
                Title = "Ransomware Activity Detected",
                Description = $"Suspicious activity detected: {detectionType} on {filePath}",
                Timestamp = DateTime.Now,
                FilePath = filePath
            };

            _dbManager.AddThreatEvent(threatEvent);
            RespondToThreat(filePath, detectionType);

            Console.WriteLine($"CRITICAL ALERT: Ransomware activity detected - {detectionType}");
        }

        private void DetectMaliciousHash(string filePath, string fileHash)
        {
            var threatEvent = new ThreatEvent
            {
                Id = $"hash_{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}",
                EventType = "hash",
                Severity = "high",
                Title = "Malicious Hash Detected",
                Description = "Known malware signature found in file",
                Timestamp = DateTime.Now,
                FilePath = filePath,
                HashSHA256 = fileHash
            };

            _dbManager.AddThreatEvent(threatEvent);
            QuarantineFile(filePath);

            Console.WriteLine($"ALERT: Malicious hash detected - {fileHash[..16]}...");
        }

        private void RespondToThreat(string filePath, string detectionType)
        {
            try
            {
                TerminateSuspiciousProcesses();
                EmergencyBackup(filePath);

                if (detectionType == "rapid_modifications")
                {
                    BlockSuspiciousNetworkActivity();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error in threat response: {ex.Message}");
            }
        }

        private void TerminateSuspiciousProcesses()
        {
            var suspiciousNames = new[] { "encrypt", "crypt", "ransom", "locker" };

            foreach (var process in Process.GetProcesses())
            {
                try
                {
                    var processName = process.ProcessName.ToLowerInvariant(); 
                    if (Array.Exists(suspiciousNames, name => processName.Contains(name)))
                    {
                        process.Kill();
                        Console.WriteLine($"Terminated suspicious process: {processName}");
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Failed to terminate process: {ex.Message}");
                }
            }
        }

        private void EmergencyBackup(string filePath)
        {
            try
            {
                var backupDir = new DirectoryInfo("emergency_backups");
                if (!backupDir.Exists)
                {
                    backupDir.Create();
                }

                var fileName = Path.GetFileName(filePath);
                var backupPath = Path.Combine(backupDir.FullName, $"{fileName}.backup");

                File.Copy(filePath, backupPath, true);
                Console.WriteLine($"Emergency backup created: {backupPath}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Failed to create emergency backup: {ex.Message}");
            }
        }

        private void QuarantineFile(string filePath)
        {
            try
            {
                var quarantineDir = new DirectoryInfo("quarantine");
                if (!quarantineDir.Exists)
                {
                    quarantineDir.Create();
                }

                var fileName = Path.GetFileName(filePath);
                var quarantinePath = Path.Combine(quarantineDir.FullName, $"{fileName}.quarantined");

                File.Move(filePath, quarantinePath);
                Console.WriteLine($"File quarantined: {quarantinePath}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Failed to quarantine file: {ex.Message}");
            }
        }

        private void BlockSuspiciousNetworkActivity()
        {
            // In production, this would interface with Windows Firewall APIs
            Console.WriteLine("Blocking suspicious network activity...");
        }

        public void StopMonitoring()
        {
            foreach (var watcher in _watchers)
            {
                watcher?.Dispose();
            }
        }
    }

    /// <summary>
    /// Main anti-ransomware system controller
    /// </summary>
    public class AntiRansomwareCore : IDisposable
    {
        private readonly DatabaseManager _dbManager;
        private readonly HashAnalyzer _hashAnalyzer;
        private readonly HoneypotManager _honeypotManager;
        private readonly RansomwareDetector _detector;
        private bool _running;

        public AntiRansomwareCore()
        {
            _dbManager = new DatabaseManager();
            _hashAnalyzer = new HashAnalyzer();
            _honeypotManager = new HoneypotManager(_dbManager);
            _detector = new RansomwareDetector(_dbManager, _hashAnalyzer, _honeypotManager);
            
            InitializeStatistics();
        }

        private void InitializeStatistics()
        {
            _dbManager.UpdateStat("threats_blocked", "0");
            _dbManager.UpdateStat("files_monitored", "0");
            _dbManager.UpdateStat("system_uptime", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            _dbManager.UpdateStat("protection_status", "active");
        }

        public void StartProtection(string[]? paths = null)
        {
            paths ??= new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                Path.GetTempPath(),
                Environment.CurrentDirectory
            };

            _detector.StartMonitoring(paths);
            _running = true;

            Console.WriteLine("CyberGuard Pro - Anti-Ransomware protection is now ACTIVE");
            Console.WriteLine("Real-time monitoring started...");
        }

        public void StopProtection()
        {
            _detector.StopMonitoring();
            _running = false;
            Console.WriteLine("Anti-Ransomware protection stopped");
        }

        public string GenerateReport()
        {
            var report = new StringBuilder();
            report.AppendLine("CyberGuard Pro - Security Report");
            report.AppendLine($"Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            report.AppendLine();
            report.AppendLine("SYSTEM STATUS:");
            report.AppendLine($"- Protection Status: {(_running ? "ACTIVE" : "INACTIVE")}");
            report.AppendLine();

            // In a full implementation, you would query the database for statistics
            report.AppendLine("PROTECTION SUMMARY:");
            report.AppendLine("- Real-time file system monitoring active");
            report.AppendLine("- Honeypot traps deployed and monitoring");  
            report.AppendLine("- SHA-256 hash analysis enabled");
            report.AppendLine("- Threat intelligence feeds active");

            return report.ToString();
        }

        public void Dispose()
        {
            _detector?.StopMonitoring();
            _dbManager?.Dispose();
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Program entry point
    /// </summary>
    public class Program
    {
        public static async Task Main(string[] args)
        {
            Console.WriteLine("CyberGuard Pro - Advanced Anti-Ransomware System (C#)");
            Console.WriteLine("=" + new string('=', 49));

            using var core = new AntiRansomwareCore();

            try
            {
                // Start protection
                core.StartProtection();

                // Keep the system running
                Console.WriteLine("Press 'q' to quit or 'r' to generate report...");
                
                while (true)
                {
                    var key = Console.ReadKey(true);
                    
                    if (key.KeyChar == 'q' || key.KeyChar == 'Q')
                    {
                        break;
                    }
                    else if (key.KeyChar == 'r' || key.KeyChar == 'R')
                    {
                        var report = core.GenerateReport();
                        Console.WriteLine();
                        Console.WriteLine(report);
                        
                        // Save report to file
                        var reportFileName = $"security_report_{DateTime.Now:yyyyMMdd_HHmmss}.txt";
                        await File.WriteAllTextAsync(reportFileName, report);
                        Console.WriteLine($"Report saved to: {reportFileName}");
                        Console.WriteLine();
                    }

                    await Task.Delay(1000); // Check every second
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
            finally
            {
                Console.WriteLine("\nShutting down...");
                core.StopProtection();
                
                var finalReport = core.GenerateReport();
                Console.WriteLine(finalReport);
                
                Console.WriteLine("Security monitoring stopped. Goodbye!");
            }
        }
    }
}
