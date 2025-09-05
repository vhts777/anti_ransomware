import { Shield, Activity, AlertTriangle } from "lucide-react";

export function DashboardHeader() {
  return (
    <div className="relative overflow-hidden rounded-lg border bg-gradient-card p-8 backdrop-blur-sm">
      <div className="relative z-10">
        <div className="flex items-center gap-3 mb-4">
          <Shield className="w-8 h-8 text-primary" />
          <h1 className="text-3xl font-bold bg-gradient-primary bg-clip-text text-transparent">
            CyberGuard Pro
          </h1>
        </div>
        
        <p className="text-muted-foreground mb-6 max-w-2xl">
          Advanced Anti-Ransomware Protection System with Real-time Threat Detection, 
          Honeypot Monitoring, and SHA-256 Hash Analysis
        </p>

        <div className="flex items-center gap-6">
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 bg-success rounded-full animate-pulse"></div>
            <span className="text-sm text-success">System Active</span>
          </div>
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-primary" />
            <span className="text-sm">Real-time Monitoring</span>
          </div>
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-warning" />
            <span className="text-sm">Threat Intelligence</span>
          </div>
        </div>
      </div>
      
      <div className="absolute inset-0 bg-gradient-to-r from-primary/5 to-secondary/5"></div>
    </div>
  );
}