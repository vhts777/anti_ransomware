import { useState, useEffect } from "react";
import { DashboardHeader } from "@/components/dashboard/dashboard-header";
import { StatCard } from "@/components/ui/stat-card";
import { ThreatAlert } from "@/components/ui/threat-alert";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { 
  Shield, 
  AlertTriangle, 
  Eye, 
  Hash, 
  Activity,
  Lock,
  Zap,
  FileText
} from "lucide-react";

interface HoneypotStatus {
  id: string;
  name: string;
  type: string;
  status: "active" | "triggered" | "offline";
  lastActivity: string;
}

const Index = () => {
  const [stats, setStats] = useState({
    threatsBlocked: 1247,
    activeHoneypots: 8,
    hashesAnalyzed: 15847,
    systemUptime: "99.97%"
  });

  const [recentAlerts] = useState([
    {
      id: "1",
      type: "ransomware" as const,
      severity: "critical" as const,
      title: "Ransomware Activity Detected",
      description: "Suspicious file encryption behavior detected on endpoint WIN-SVR-01",
      timestamp: "2024-01-15 14:23:17",
      source: "192.168.1.100",
      hash: "a1b2c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789ab"
    },
    {
      id: "2",
      type: "honeypot" as const,
      severity: "high" as const,
      title: "Honeypot Triggered",
      description: "File access attempt detected on decoy documents in honeypot-finance-01",
      timestamp: "2024-01-15 14:18:45",
      source: "192.168.1.75"
    },
    {
      id: "3",
      type: "hash" as const,
      severity: "medium" as const,
      title: "Malicious Hash Detected",
      description: "Known malware signature found in uploaded file",
      timestamp: "2024-01-15 14:15:32",
      hash: "b2c3d4e5f6789abcdef0123456789abcdef0123456789abcdef0123456789abcd1"
    }
  ]);

  const [honeypots] = useState<HoneypotStatus[]>([
    { id: "hp-01", name: "Finance Documents", type: "File Trap", status: "active", lastActivity: "2min ago" },
    { id: "hp-02", name: "Database Decoy", type: "DB Trap", status: "triggered", lastActivity: "5min ago" },
    { id: "hp-03", name: "Email Archive", type: "File Trap", status: "active", lastActivity: "12min ago" },
    { id: "hp-04", name: "Backup Server", type: "Service Trap", status: "active", lastActivity: "45min ago" }
  ]);

  // Simulate real-time updates
  useEffect(() => {
    const interval = setInterval(() => {
      setStats(prev => ({
        ...prev,
        threatsBlocked: prev.threatsBlocked + Math.floor(Math.random() * 3),
        hashesAnalyzed: prev.hashesAnalyzed + Math.floor(Math.random() * 10)
      }));
    }, 5000);

    return () => clearInterval(interval);
  }, []);

  return (
    <div className="min-h-screen bg-background p-6">
      <div className="max-w-7xl mx-auto space-y-8">
        <DashboardHeader />
        
        {/* Stats Overview */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          <StatCard
            title="Threats Blocked"
            value={stats.threatsBlocked.toLocaleString()}
            icon={<Shield />}
            trend={{ value: 12, isPositive: true }}
            variant="success"
          />
          <StatCard
            title="Active Honeypots"
            value={stats.activeHoneypots}
            icon={<Eye />}
            variant="default"
          />
          <StatCard
            title="Hashes Analyzed"
            value={stats.hashesAnalyzed.toLocaleString()}
            icon={<Hash />}
            trend={{ value: 8, isPositive: true }}
            variant="default"
          />
          <StatCard
            title="System Uptime"
            value={stats.systemUptime}
            icon={<Activity />}
            variant="success"
          />
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          {/* Recent Threats */}
          <Card className="p-6 bg-gradient-card backdrop-blur-sm">
            <div className="flex items-center gap-2 mb-6">
              <AlertTriangle className="w-5 h-5 text-destructive" />
              <h2 className="text-xl font-semibold">Recent Threats</h2>
            </div>
            <div className="space-y-4">
              {recentAlerts.map((alert) => (
                <ThreatAlert key={alert.id} {...alert} />
              ))}
            </div>
          </Card>

          {/* Honeypot Status */}
          <Card className="p-6 bg-gradient-card backdrop-blur-sm">
            <div className="flex items-center gap-2 mb-6">
              <Eye className="w-5 h-5 text-secondary" />
              <h2 className="text-xl font-semibold">Honeypot Status</h2>
            </div>
            <div className="space-y-4">
              {honeypots.map((honeypot) => (
                <div key={honeypot.id} className="flex items-center justify-between p-4 bg-card/50 rounded-lg border">
                  <div>
                    <h4 className="font-medium">{honeypot.name}</h4>
                    <p className="text-sm text-muted-foreground">{honeypot.type}</p>
                  </div>
                  <div className="text-right">
                    <Badge 
                      variant={
                        honeypot.status === "active" ? "default" : 
                        honeypot.status === "triggered" ? "destructive" : "secondary"
                      }
                      className="mb-1"
                    >
                      {honeypot.status}
                    </Badge>
                    <p className="text-xs text-muted-foreground">{honeypot.lastActivity}</p>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>

        {/* System Status */}
        <Card className="p-6 bg-gradient-card backdrop-blur-sm">
          <div className="flex items-center gap-2 mb-6">
            <Lock className="w-5 h-5 text-primary" />
            <h2 className="text-xl font-semibold">Protection Modules</h2>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="flex items-center gap-3 p-4 bg-card/50 rounded-lg border">
              <Zap className="w-8 h-8 text-success" />
              <div>
                <h4 className="font-medium">Real-time Scanner</h4>
                <p className="text-sm text-success">Active</p>
              </div>
            </div>
            <div className="flex items-center gap-3 p-4 bg-card/50 rounded-lg border">
              <FileText className="w-8 h-8 text-success" />
              <div>
                <h4 className="font-medium">Behavior Analysis</h4>
                <p className="text-sm text-success">Active</p>
              </div>
            </div>
            <div className="flex items-center gap-3 p-4 bg-card/50 rounded-lg border">
              <Hash className="w-8 h-8 text-success" />
              <div>
                <h4 className="font-medium">Hash Verification</h4>
                <p className="text-sm text-success">Active</p>
              </div>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
};

export default Index;